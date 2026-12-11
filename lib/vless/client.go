package vless

import (
	"context"
	"slices"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	wire "github.com/sagernet/sing-vmess/vless"
)

type clientNode struct {
	settings
	in, out, bootstrapPort uint64
	bootstrapLink          uint64
	bootstrap              dns.Interface
	bootstrapGuard         *dnsnodes.DetachedDNS
	reversePort            uint64
	listeners              *reverseNetwork
	reverseOutputs         links.NetworkOutputCache
	cancelReverse          context.CancelFunc
	upstream               networkInput
	network                *clientNetwork
	outputs                links.NetworkOutputCache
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
	// Reuse the existing DNS port on restore, even if its display name changed.
	// Snapshots from before DNS discovery only have a Network input.
	for _, port := range nodekit.RestoredRightPorts(restored) {
		if snapshot, ok := w.PortSnapshotLocked(port); ok && slices.Contains(snapshot.Types, dnsnodes.TypeDNS) {
			n.bootstrapPort = port
			break
		}
	}
	if n.bootstrapPort == 0 {
		port := dnsnodes.DNSPort("right", bootstrapDNSPortName)
		port.Node = id
		var err error
		n.bootstrapPort, err = w.AddPortLocked(port)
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
	if !n.upstream.ready() {
		n.RequestPort(n.out)
	}
	if !n.bootstrapReady() {
		n.RequestPort(n.bootstrapPort)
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
	n.upstream.close()
	n.closeBootstrapGuard()
	dnsnodes.CloseDNS(n.bootstrap)
	n.bootstrap = nil
	n.withdrawReverse()
}

func (n *clientNode) PreLinkAdd(port uint64, linkType, direction string) error {
	if port == n.bootstrapPort && linkType == dnsnodes.TypeDNS && direction == "right" {
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}
		return nil
	}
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
		n.upstream.link = link
		n.checkInputLink(link)
	case n.bootstrapPort:
		n.bootstrapLink = link
		n.checkInputLink(link)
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
		if link != n.upstream.link {
			return nil
		}
		n.upstream.close()
		n.rebuild()
	case n.bootstrapPort:
		if link != n.bootstrapLink {
			return nil
		}
		n.bootstrapLink = 0
		if n.bootstrap != nil {
			n.closeBootstrapGuard()
			dnsnodes.CloseDNS(n.bootstrap)
			n.setBootstrapDNS(nil)
		}
	}
	return nil
}

func (n *clientNode) OnEvent(event pasta.Event, linkType string, _ []string, direction string) error {
	if linkType == dnsnodes.TypeDNS && event.ReceiverPort == n.bootstrapPort && n.bootstrapLink != 0 && event.Link == n.bootstrapLink && direction == "right" {
		next, changed := dnsnodes.AcceptDNSPayload(n.W, n.ID, event, n.bootstrap)
		if _, payload := event.Payload.(dnsnodes.DNSPayload); payload && !changed && n.config.usesBootstrapDNS() {
			// The linked resolver can report down and up on the same object.
			ready := n.upstream.ready() && n.bootstrapReady()
			changed = ready != (n.network != nil)
		}
		if changed {
			n.setBootstrapDNS(next)
		}
		return nil
	}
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
	if event.ReceiverPort == n.out && event.Link == n.upstream.link && direction == "right" {
		change := n.upstream.update(n.W, n.ID, event)
		ready := n.upstream.ready() && (!n.config.usesBootstrapDNS() || n.bootstrapReady())
		if change == links.NetworkReplaced || ready != (n.network != nil) {
			n.rebuild()
			n.sendConfig()
		}
	}
	return nil
}

func (n *clientNode) setBootstrapDNS(next dns.Interface) {
	n.closeBootstrapGuard()
	n.bootstrap = next
	if _, detached := next.(*dnsnodes.DetachedDNS); next != nil && !detached {
		n.bootstrapGuard = dnsnodes.NewDetachedDNS(next)
	}
	if n.config.usesBootstrapDNS() {
		// Pools and discovery caches belong to the runtime that selected this
		// resolver. Rebuild on link changes so none carry results across routes.
		n.rebuild()
		n.sendConfig()
	}
}

func (n *clientNode) closeBootstrapGuard() {
	if n.bootstrapGuard != nil {
		dnsnodes.CloseDNS(n.bootstrapGuard)
		n.bootstrapGuard = nil
	}
}

func (n *clientNode) bootstrapReady() bool {
	return n.bootstrapLink != 0 && dnsnodes.DNSIsReady(n.bootstrap)
}

func (n *clientNode) OnInbox(m pasta.InboxMessage) error {
	if msg, ok := m.Payload.(reverseStatus); ok {
		if n.network == msg.network {
			_ = n.SetLabel(msg.label)
		}
		return nil
	}
	if msg, ok := m.Payload.(inputLinkAdded); ok {
		if (msg.link == n.upstream.link && !n.upstream.ready()) ||
			(msg.link == n.bootstrapLink && !n.bootstrapReady()) {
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
	if !n.upstream.ready() {
		_ = n.SetLabel("waiting for out")
		return
	}
	if n.config.usesBootstrapDNS() && !n.bootstrapReady() {
		_ = n.SetLabel("waiting for Bootstrap DNS")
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
	n.network = &clientNetwork{stream: n.config.runtimeStream(), downloadAddress: n.config.effectiveDownloadAddress(), encryption: enc, reality: reality, flow: n.config.flow, upstream: n.upstream.network(), address: n.config.address, tls: cfg, credential: id, client: client, udpEnabled: n.config.udpEnabled, packetEncoding: n.config.packetEncoding}
	n.network.hello, n.network.downloadHello = n.config.clientHello(), down.clientHello()
	bootstrap := n.bootstrap
	if n.bootstrapGuard != nil {
		bootstrap = n.bootstrapGuard
	}
	n.network.ech, err = newECHDiscovery(&n.Base, n.config.echConfigList, n.config.tlsServerName(), bootstrap)
	if err == nil && n.network.downloadAddress != "" {
		n.network.downloadECH, err = newECHDiscovery(&n.Base, down.echConfigList, down.tlsServerName(), bootstrap)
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
		n.cancelReverse = cancel
		network, listeners := n.network, n.listeners
		_ = n.SetLabel("connecting reverse bridge")
		err := n.SpawnWorker("VLESS reverse bridge", func() {
			network.runReverse(ctx, listeners, func(label string) {
				n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: reverseStatus{network, label}})
			})
		})
		if err != nil {
			n.closeNetwork()
			n.runtimeError = err.Error()
			_ = n.SetLabel(n.runtimeError)
			return
		}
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
