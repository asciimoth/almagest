package vless

import (
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	wire "github.com/sagernet/sing-vmess/vless"
)

type clientNode struct {
	settings
	in, out, upstreamLink uint64
	upstream              links.NetworkCloser
	network               *clientNetwork
	outputs               links.NetworkOutputCache
}

func (n *clientNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.in = nodekit.RestoredLeft(restored, 0)
	n.out = nodekit.RestoredRight(restored, 0)
	if err := n.SetPrimary(links.TypeNetwork); err != nil {
		return err
	}
	n.rebuild()
	nodekit.SendNodeMenuSnapshot(n.W, n.ID, false, n.block())
	return nil
}

func (n *clientNode) OnReady() error {
	if !links.NetworkIsReady(n.upstream) {
		n.RequestPort(n.out)
	}
	n.sendAll()
	return nil
}

func (n *clientNode) OnStop() {
	n.stopSave()
	n.closeNetwork()
	_ = links.CloseNetwork(n.upstream)
	n.upstream = nil
}

func (n *clientNode) PreLinkAdd(port uint64, linkType, direction string) error {
	if linkType != links.TypeNetwork {
		return pasta.LinkTypeErr(linkType)
	}
	switch port {
	case n.in:
		if direction == "left" {
			return nil
		}
	case n.out:
		if direction == "right" {
			if n.PortHasLinks(port) {
				return pasta.ErrLinkDup
			}
			return nil
		}
	}
	return pasta.LinkTypeErr(linkType)
}

func (n *clientNode) OnLinkAdd(link, port uint64, _, _ string) error {
	switch port {
	case n.in:
		n.sendTo(link)
	case n.out:
		n.upstreamLink = link
		n.checkNetworkLink(link)
	}
	return nil
}

func (n *clientNode) OnLinkRemoved(link, port uint64, _, _ string) error {
	switch port {
	case n.in:
		n.outputs.Close(link)
	case n.out:
		if link != n.upstreamLink {
			return nil
		}
		n.upstreamLink = 0
		_ = links.CloseNetwork(n.upstream)
		n.upstream = nil
		n.rebuild()
	}
	return nil
}

func (n *clientNode) OnEvent(event pasta.Event, linkType string, _ []string, direction string) error {
	if linkType != links.TypeNetwork {
		return nil
	}
	if event.ReceiverPort == n.in && direction == "left" && std.IsRequest(event.Payload) {
		n.outputs.RefreshLocked(n.W, n.ID, event.Link, n.network)
		return nil
	}
	if event.ReceiverPort == n.out && event.Link == n.upstreamLink && direction == "right" {
		next, changed := links.AcceptNetworkPayload(n.W, n.ID, event, n.upstream)
		if changed || links.NetworkIsReady(next) != (n.network != nil) {
			n.upstream = next
			n.rebuild()
			n.sendConfig()
		}
	}
	return nil
}

func (n *clientNode) OnInbox(m pasta.InboxMessage) error {
	if msg, ok := m.Payload.(networkLinkAdded); ok {
		if msg.link == n.upstreamLink && !links.NetworkIsReady(n.upstream) {
			std.RequestLocked(n.W, n.ID, msg.link)
		}
		return nil
	}
	if msg, ok := m.Payload.(credentialSaved); ok {
		n.finishSave(msg, n.rebuild)
		return nil
	}
	if req, ok := m.Payload.(*shareRequest); ok {
		req.run(&n.settings)
		return nil
	}
	if !n.changed(m.Payload) {
		return nil
	}
	defer n.sendConfig()
	if _, ok := m.Payload.(storage.SecretValueChanged); ok && n.network != nil {
		id, err := resolveUUID(&n.Base, n.config.uuidSecret)
		if err == nil && id == n.network.credential {
			return nil
		}
	}
	n.rebuild()
	return nil
}

func (n *clientNode) OnFormularMsg(m any) error { return n.form(m, n.rebuild) }

func (n *clientNode) closeNetwork() {
	if n.network != nil && n.network.pool != nil {
		n.network.pool.Close()
	}
	n.outputs.InvalidateAllLocked(n.W, n.ID)
	n.network = nil
}

func (n *clientNode) rebuild() {
	n.closeNetwork()
	n.runtimeError = ""
	n.issues = nil
	if err := n.config.validate(); err != nil {
		n.runtimeError = err.Error()
		_ = n.SetLabel("invalid VLESS config")
		return
	}
	id, err := resolveUUID(&n.Base, n.config.uuidSecret)
	if err != nil {
		n.issues = map[string]string{"client": err.Error()}
		_ = n.SetLabel("UUID secret unavailable")
		return
	}
	reality, err := n.config.realitySettings(&n.Base)
	if err != nil {
		n.runtimeError = err.Error()
		_ = n.SetLabel("invalid REALITY config")
		return
	}
	cfg, effective, err := n.config.tlsSettings(&n.Base)
	n.effectiveTLS = effective
	if err != nil {
		n.runtimeError = err.Error()
		_ = n.SetLabel("invalid TLS config")
		return
	}
	if !links.NetworkIsReady(n.upstream) {
		_ = n.SetLabel("waiting for out")
		return
	}
	client, err := wire.NewClient(id.String(), "", nil)
	if err != nil {
		n.runtimeError = "cannot initialize VLESS client"
		_ = n.SetLabel("invalid VLESS config")
		return
	}
	enc, err := n.config.encryptionClient()
	if err != nil {
		n.runtimeError = err.Error()
		_ = n.SetLabel("invalid VLESS encryption")
		return
	}
	n.network = &clientNetwork{stream: n.config.stream, downloadAddress: n.config.effectiveDownloadAddress(), encryption: enc, reality: reality, flow: n.config.flow, upstream: n.upstream, address: n.config.address, tls: cfg, credential: id, client: client, udpEnabled: n.config.udpEnabled, packetEncoding: n.config.packetEncoding}
	if n.config.mux.Enabled() {
		n.network.mux = n.config.mux
		n.network.pool = streammux.NewPool(n.config.mux, n.network.openMux)
	}
	_ = n.SetLabel(n.config.address)
	n.sendAll()
}

func (n *clientNode) sendAll() {
	if n.network != nil {
		n.outputs.SendPortLocked(n.W, n.ID, n.in, n.network)
	}
}

func (n *clientNode) sendTo(link uint64) {
	if n.network != nil {
		n.outputs.SendLocked(n.W, n.ID, link, n.network)
	}
}
