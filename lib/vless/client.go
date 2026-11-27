package vless

import (
	"context"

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
	reversePort           uint64
	listeners             *reverseNetwork
	reverseOutputs        links.NetworkOutputCache
	cancelReverse         context.CancelFunc
	upstream              links.NetworkCloser
	network               *clientNetwork
	outputs               links.NetworkOutputCache
}

func (n *clientNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.in = nodekit.RestoredLeft(restored, 0)
	n.out = nodekit.RestoredRight(restored, 0)
	n.reversePort = nodekit.RestoredLeft(restored, 1)
	if n.reversePort == 0 {
		port := links.NetworkPort("left", "Reverse")
		port.Node = id
		var err error
		n.reversePort, err = w.AddPortLocked(port)
		if err != nil {
			return err
		}
	}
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
	if n.listeners != nil {
		n.reverseOutputs.SendPortLocked(n.W, n.ID, n.reversePort, n.listeners)
	}
	n.sendAll()
	return nil
}

func (n *clientNode) OnStop() {
	n.stopSave()
	n.closeNetwork()
	_ = links.CloseNetwork(n.upstream)
	n.upstream = nil
	n.withdrawReverse()
}

func (n *clientNode) PreLinkAdd(port uint64, linkType, direction string) error {
	if linkType != links.TypeNetwork {
		return pasta.LinkTypeErr(linkType)
	}
	switch port {
	case n.in, n.reversePort:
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
	case n.reversePort:
		if n.listeners != nil {
			n.reverseOutputs.SendLocked(n.W, n.ID, link, n.listeners)
		}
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
	case n.reversePort:
		n.reverseOutputs.Close(link)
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
	if !n.config.reverseEnabled && event.ReceiverPort == n.in && direction == "left" && std.IsRequest(event.Payload) {
		n.outputs.RefreshLocked(n.W, n.ID, event.Link, n.network)
		return nil
	}
	if event.ReceiverPort == n.reversePort && direction == "left" && std.IsRequest(event.Payload) {
		n.reverseOutputs.RefreshLocked(n.W, n.ID, event.Link, n.listeners)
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
	if msg, ok := m.Payload.(reverseStatus); ok {
		if n.network == msg.network {
			_ = n.SetLabel(msg.label)
		}
		return nil
	}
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
	if n.cancelReverse != nil {
		n.cancelReverse()
		n.cancelReverse = nil
	}
	if n.network != nil && n.network.cancelMKCP != nil {
		n.network.cancelMKCP()
	}
	if n.network != nil && n.network.quic != nil {
		n.network.quic.Close()
	}
	if n.network != nil && n.network.httpPool != nil {
		n.network.httpPool.Close()
		if n.network.downloadPool != nil {
			n.network.downloadPool.Close()
		}
	}
	if n.network != nil && n.network.pool != nil {
		n.network.pool.Close()
	}
	n.outputs.InvalidateAllLocked(n.W, n.ID)
	n.network = nil
}

func (n *clientNode) withdrawReverse() {
	n.reverseOutputs.InvalidateAllLocked(n.W, n.ID)
	n.listeners = nil
}

func (n *clientNode) rebuild() {
	n.closeNetwork()
	n.runtimeError = ""
	n.issues = nil
	// Listener lifetime belongs to the service links, independently of the carrier.
	if !n.config.reverseEnabled {
		n.withdrawReverse()
	} else if n.listeners == nil {
		n.listeners = newReverseNetwork()
		n.reverseOutputs.Metadata = links.NetworkMetadata{AddrHints: []string{"127.0.0.1", "::1"}}
		n.reverseOutputs.SendPortLocked(n.W, n.ID, n.reversePort, n.listeners)
	}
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
	down := n.config.downloadProfile()
	downTLS, downReality := cfg, reality
	if n.config.effectiveDownloadAddress() != "" && (n.config.downloadSecurity != "" || n.config.stream.DownloadALPN != "") {
		downTLS, n.effectiveDownloadTLS, err = n.config.downloadTLSSettings(&n.Base)
		if err == nil {
			downReality, err = down.realitySettings(&n.Base)
		}
		if err != nil {
			n.runtimeError = err.Error()
			_ = n.SetLabel("invalid download security")
			return
		}
	}
	n.network = &clientNetwork{stream: n.config.runtimeStream(), downloadAddress: n.config.effectiveDownloadAddress(), encryption: enc, reality: reality, flow: n.config.flow, upstream: n.upstream, address: n.config.address, tls: cfg, credential: id, client: client, udpEnabled: n.config.udpEnabled, packetEncoding: n.config.packetEncoding}
	n.network.hello, n.network.downloadHello = n.config.clientHello(), down.clientHello()
	n.network.ech, err = newECHDiscovery(&n.Base, n.config.echConfigList, n.config.tlsServerName())
	if err == nil && n.network.downloadAddress != "" {
		n.network.downloadECH, err = newECHDiscovery(&n.Base, down.echConfigList, down.tlsServerName())
		if n.network.downloadECH != nil && n.network.ech != nil && n.network.downloadECH.resolver == n.network.ech.resolver {
			n.network.downloadECH = n.network.ech
		}
	}
	if err == nil {
		err = n.network.initTransportPools(downTLS, downReality)
	}
	if err != nil {
		n.closeNetwork()
		n.runtimeError = err.Error()
		_ = n.SetLabel("invalid stream transport config")
		return
	}
	if n.config.reverseEnabled {
		ctx, cancel := context.WithCancel(n.Context())
		network, listeners := n.network, n.listeners
		_ = n.SetLabel("connecting reverse bridge")
		err := n.SpawnWorker("VLESS reverse bridge", func() {
			network.runReverse(ctx, listeners, func(label string) {
				n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: reverseStatus{network, label}})
			})
		})
		if err != nil {
			cancel()
			n.network = nil
			n.runtimeError = err.Error()
			_ = n.SetLabel(n.runtimeError)
			return
		}
		n.cancelReverse = cancel
		return
	}
	if n.config.mux.Enabled() {
		n.network.mux = n.config.mux
		n.network.pool = streammux.NewPool(n.config.mux, n.network.openMux)
	}
	_ = n.SetLabel(n.config.address)
	n.sendAll()
}

func (n *clientNode) sendAll() {
	if n.network != nil && !n.config.reverseEnabled {
		n.outputs.SendPortLocked(n.W, n.ID, n.in, n.network)
	}
}

func (n *clientNode) sendTo(link uint64) {
	if n.network != nil && !n.config.reverseEnabled {
		n.outputs.SendLocked(n.W, n.ID, link, n.network)
	}
}
