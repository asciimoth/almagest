package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	"github.com/gofrs/uuid/v5"
)

type serverNode struct {
	settings
	listen, proxy, fallback, listenLink, proxyLink, fallbackLink uint64
	stopped                                                      bool
	listenNetwork, proxyNetwork, fallbackNetwork                 links.NetworkCloser
	routePorts                                                   map[uint64]*routePort
	listenMetadata                                               links.NetworkMetadata
	listenHost                                                   string
	worker                                                       *nodekit.RestartableWorker
	activeReality                                                *realityProfile
	activeECHKeys                                                []tls.EncryptedClientHelloKey
	activeDecryptionKey                                          string
	activeForwardUsers                                           map[uuid.UUID]account
	activeReverse                                                *reverseAccounts
	stopping                                                     *nodekit.RestartableWorker
	generation                                                   uint64
	boundLabel                                                   string
	ready                                                        bool
}

type serverStopped struct{ worker *nodekit.RestartableWorker }

type serverStatus struct {
	generation uint64
	err        error
	label      string
	ready      bool
}

func (n *serverNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.listen = nodekit.RestoredRight(restored, 0)
	n.proxy = nodekit.RestoredRight(restored, 1)
	n.fallback = nodekit.RestoredRight(restored, 2)
	if n.fallback == 0 {
		port := links.NetworkPort("right", "fallback")
		port.Node = n.ID
		var err error
		n.fallback, err = n.W.AddPortLocked(port)
		if err != nil {
			return err
		}
	}
	n.restoreRoutePorts(nodekit.RestoredRightPorts(restored))
	if err := n.reviewRoutePorts(true); err != nil {
		return err
	}
	if err := n.config.validate(); err != nil {
		n.runtimeError = err.Error()
	}
	if err := n.SetPrimary(links.TypeNetwork); err != nil {
		return err
	}
	n.updateLabel()
	nodekit.SendNodeMenuSnapshot(n.W, n.ID, false, n.block())
	return nil
}

func (n *serverNode) OnReady() error {
	if err := n.reviewRoutePorts(false); err != nil {
		return err
	}
	if !links.NetworkIsReady(n.listenNetwork) {
		n.RequestPort(n.listen)
	}
	if !links.NetworkIsReady(n.proxyNetwork) {
		n.RequestPort(n.proxy)
	}
	if len(n.config.fallbacks) > 0 && !links.NetworkIsReady(n.fallbackNetwork) {
		n.RequestPort(n.fallback)
	}
	for port, route := range n.routePorts {
		if !links.NetworkIsReady(route.network) {
			n.RequestPort(port)
		}
	}
	if n.worker == nil && n.stopping == nil {
		n.restart()
	}
	return nil
}

func (n *serverNode) OnStop() {
	n.stopSave()
	n.stopped = true
	n.generation++
	if n.worker != nil {
		n.worker.Stop()
		n.worker = nil
		n.activeForwardUsers = nil
		n.activeReverse.replace(nil)
		n.activeReverse = nil
		n.activeReality = nil
		n.activeECHKeys = nil
		n.activeDecryptionKey = ""
	}
	_ = links.CloseNetwork(n.listenNetwork)
	_ = links.CloseNetwork(n.proxyNetwork)
	_ = links.CloseNetwork(n.fallbackNetwork)
	for _, route := range n.routePorts {
		_ = links.CloseNetwork(route.network)
		route.network = nil
	}
	n.fallbackNetwork = nil
	n.listenNetwork = nil
	n.proxyNetwork = nil
}

func (n *serverNode) PreLinkAdd(port uint64, linkType, direction string) error {
	if (port != n.listen && port != n.proxy && port != n.fallback && n.routePorts[port] == nil) || linkType != links.TypeNetwork || direction != "right" {
		return pasta.LinkTypeErr(linkType)
	}
	if n.PortHasLinks(port) {
		return pasta.ErrLinkDup
	}
	return nil
}

func (n *serverNode) OnLinkAdd(link, port uint64, _, _ string) error {
	if route := n.routePorts[port]; route != nil {
		route.link = link
		n.checkInputLink(link)
		return nil
	}
	if port == n.listen {
		n.listenLink = link
	}
	if port == n.proxy {
		n.proxyLink = link
	}
	if port == n.fallback {
		n.fallbackLink = link
	}
	if port == n.listen || port == n.proxy || port == n.fallback {
		n.checkInputLink(link)
	}
	return nil
}

func (n *serverNode) OnLinkRemoved(link uint64, port uint64, _, _ string) error {
	switch port {
	case n.listen:
		if link != n.listenLink {
			return nil
		}
		n.listenLink = 0
		_ = links.CloseNetwork(n.listenNetwork)
		n.listenNetwork = nil
		n.listenMetadata = links.NetworkMetadata{}
		n.listenHost = ""
	case n.proxy:
		if link != n.proxyLink {
			return nil
		}
		n.proxyLink = 0
		_ = links.CloseNetwork(n.proxyNetwork)
		n.proxyNetwork = nil
	case n.fallback:
		if link != n.fallbackLink {
			return nil
		}
		n.fallbackLink = 0
		_ = links.CloseNetwork(n.fallbackNetwork)
		n.fallbackNetwork = nil
		if len(n.config.fallbacks) == 0 {
			return nil
		}
	default:
		route := n.routePorts[port]
		if route == nil || route.link != link {
			return nil
		}
		route.link = 0
		_ = links.CloseNetwork(route.network)
		route.network = nil
		if !n.config.hasRoute(route.value) {
			// Keep the endpoint so workspace Undo can restore the link.
			return nil
		}
	}
	n.restart()
	return nil
}

func (n *serverNode) OnEvent(event pasta.Event, linkType string, _ []string, direction string) error {
	if linkType != links.TypeNetwork || direction != "right" {
		return nil
	}
	switch event.ReceiverPort {
	case n.listen:
		if event.Link != n.listenLink {
			return nil
		}
		next, change := links.AcceptNetworkUpdate(n.W, n.ID, event, links.NetworkPayload{Network: n.listenNetwork, Metadata: n.listenMetadata})
		n.listenNetwork, n.listenMetadata = next.Network, next.Metadata
		previous := ""
		if n.ready {
			previous = n.listenHost
		}
		if change == links.NetworkReplaced || (change == links.NetworkUpdated && n.selectListenHost(previous) != n.listenHost) {
			n.restart()
			return nil
		}
	case n.proxy:
		if event.Link != n.proxyLink {
			return nil
		}
		next, changed := links.AcceptNetworkPayload(n.W, n.ID, event, n.proxyNetwork)
		if changed {
			n.proxyNetwork = next
			n.restart()
			return nil
		}
	case n.fallback:
		if event.Link != n.fallbackLink {
			return nil
		}
		next, changed := links.AcceptNetworkPayload(n.W, n.ID, event, n.fallbackNetwork)
		n.fallbackNetwork = next
		if len(n.config.fallbacks) == 0 {
			return nil
		}
		if changed {
			n.restart()
			return nil
		}
	default:
		route := n.routePorts[event.ReceiverPort]
		if route == nil || route.link != event.Link {
			return nil
		}
		next, changed := links.AcceptNetworkPayload(n.W, n.ID, event, route.network)
		route.network = next
		if n.config.hasRoute(route.value) && changed {
			n.restart()
		}
		return nil
	}
	// A router can go down and back up while keeping the same wrapper.
	// Reconcile its readiness even when the payload identity did not change.
	if n.worker != nil && (!links.NetworkIsReady(n.listenNetwork) || !links.NetworkIsReady(n.proxyNetwork) || !n.fallbackReady()) {
		n.restart()
	} else if n.worker == nil {
		n.start()
	} else {
		n.updateLabel()
	}
	return nil
}

func (n *serverNode) OnInbox(m pasta.InboxMessage) error {
	if msg, ok := m.Payload.(credentialSaved); ok {
		n.finishSave(msg, func() {
			if !n.updateUsers() {
				n.restart()
			}
		})
		return nil
	}
	if req, ok := m.Payload.(*shareRequest); ok {
		req.run(&n.settings)
		return nil
	}
	switch msg := m.Payload.(type) {
	case inputLinkAdded:
		link := msg.link
		if (link == n.listenLink && !links.NetworkIsReady(n.listenNetwork)) || (link == n.proxyLink && !links.NetworkIsReady(n.proxyNetwork)) || (link == n.fallbackLink && !links.NetworkIsReady(n.fallbackNetwork)) {
			std.RequestLocked(n.W, n.ID, link)
		}
		for _, route := range n.routePorts {
			if link == route.link && !links.NetworkIsReady(route.network) {
				std.RequestLocked(n.W, n.ID, link)
				break
			}
		}
	case serverStopped:
		if msg.worker == n.stopping {
			n.stopping = nil
			n.start()
		}
	case serverStatus:
		if msg.generation != n.generation {
			return nil
		}
		n.runtimeError = ""
		if msg.err != nil {
			n.runtimeError = msg.err.Error()
		}
		n.boundLabel = msg.label
		n.ready = msg.ready
		if msg.err != nil && n.selectListenHost("") != n.listenHost {
			n.restart()
			return nil
		}
		n.updateLabel()
		n.sendConfig()
	default:
		if !n.changed(msg) {
			return nil
		}
		if _, ok := msg.(storage.SecretValueChanged); ok && n.updateUsers() {
			n.sendConfig()
			return nil
		}
		n.restart()
	}
	return nil
}

func forwardAccounts(users map[uuid.UUID]account) map[uuid.UUID]account {
	forward := make(map[uuid.UUID]account)
	for id, user := range users {
		if user.Reverse == "" {
			forward[id] = user
		}
	}
	return forward
}

// Reverse-only changes can take effect without closing the listener or other
// routes. Forward sessions keep their existing worker-level lifecycle.
func (n *serverNode) updateUsers() bool {
	if n.worker == nil {
		return false
	}
	users, issues := n.config.credentials(&n.Base)
	key := ""
	if n.config.decryption != "none" {
		key, _ = nodeSecret(&n.Base, n.config.decryptionSecret)
	}
	if len(users) == 0 || !maps.Equal(forwardAccounts(users), n.activeForwardUsers) || !n.sameRealityKey() || !n.sameECHKeys() || key != n.activeDecryptionKey {
		return false
	}
	n.activeReverse.replace(users)
	n.issues = issues
	return true
}

func (n *serverNode) sameRealityKey() bool {
	if n.activeReality == nil {
		return true
	}
	next, err := n.config.realitySettings(&n.Base)
	return err == nil && next != nil && bytes.Equal(next.privateKey, n.activeReality.privateKey) && bytes.Equal(next.signingKey, n.activeReality.signingKey)
}

func (n *serverNode) sameECHKeys() bool {
	if n.config.echKeySecret == "" {
		return len(n.activeECHKeys) == 0
	}
	keys, err := n.config.echServerKeys(&n.Base)
	return err == nil && slices.EqualFunc(keys, n.activeECHKeys, func(a, b tls.EncryptedClientHelloKey) bool {
		return bytes.Equal(a.Config, b.Config) && bytes.Equal(a.PrivateKey, b.PrivateKey)
	})
}

func (n *serverNode) OnFormularMsg(m any) error {
	var reviewErr error
	previous := n.config
	err := n.form(m, func() {
		reviewErr = n.reviewRoutePorts(false)
		if !previous.sameRuntimeExceptUsers(n.config) || !n.updateUsers() {
			n.restart()
		}
	})
	if reviewErr != nil {
		n.formError = reviewErr.Error()
		n.sendConfig()
	}
	return err
}

func (n *serverNode) OnPortRemoved(port uint64, _ string) error {
	delete(n.routePorts, port)
	return nil
}

func (n *serverNode) selectListenHost(previous string) string {
	host, _, _ := net.SplitHostPort(n.config.address)
	if host == "" {
		host = "0.0.0.0"
	}
	return n.listenMetadata.ListenHost(host, previous)
}

func (n *serverNode) restart() {
	n.generation++
	n.ready = false
	n.boundLabel = ""
	n.runtimeError = ""
	if old := n.worker; old != nil {
		n.worker = nil
		n.activeForwardUsers = nil
		n.activeReverse.replace(nil)
		n.activeReverse = nil
		n.activeReality = nil
		n.activeECHKeys = nil
		n.activeDecryptionKey = ""
		n.stopping = old
		old.Stop()
		go func() {
			<-old.Done()
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: serverStopped{old}})
		}()
	}
	n.updateLabel()
	n.start()
}

func (n *serverNode) start() {
	if n.stopped || n.worker != nil || n.stopping != nil {
		return
	}
	defer n.sendConfig()
	defer n.updateLabel()
	if err := n.config.validate(); err != nil {
		n.runtimeError = err.Error()
		return
	}
	users, issues := n.config.credentials(&n.Base)
	n.issues = issues
	if len(users) == 0 {
		n.runtimeError = "no usable UUID secrets"
		return
	}
	reality, err := n.config.realitySettings(&n.Base)
	if err != nil {
		n.runtimeError = err.Error()
		return
	}
	cfg, _, err := n.config.tlsSettings(&n.Base)
	if err != nil {
		n.runtimeError = err.Error()
		return
	}
	if !links.NetworkIsReady(n.listenNetwork) || !links.NetworkIsReady(n.proxyNetwork) || !n.fallbackReady() {
		return
	}
	n.listenHost = n.selectListenHost("")
	_, portText, _ := net.SplitHostPort(n.config.address)
	port, _ := strconv.ParseUint(portText, 10, 16)
	address := net.JoinHostPort(n.listenHost, strconv.FormatUint(port, 10))
	generation, listen, ctx := n.generation, n.listenNetwork, n.Context()
	dec, key, err := n.config.decryptionServer(&n.Base)
	if err != nil {
		n.runtimeError = err.Error()
		return
	}
	reverse := &reverseAccounts{ctx: ctx}
	reverse.replace(users)
	forward := forwardAccounts(users)
	service := inbound{
		reverse: reverse, fallbacks: newFallbackTable(n.config.fallbacks), fallback: n.fallbackNetwork,
		mux: n.config.mux, muxSlots: make(chan struct{}, n.config.mux.Connections), stream: n.config.runtimeStream(),
		decryption: dec, reality: reality, tls: cfg, users: forward, udpEnabled: n.config.udpEnabled,
		proxy: n.proxyNetwork, vlessRoute: n.config.vlessRoute, routes: n.routeNetworks(),
	}
	worker, err := n.NewRestartableWorker("VLESS server", func(stop <-chan struct{}) {
		if dec != nil {
			defer dec.Close() //nolint:errcheck
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			select {
			case <-stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		status := func(label string, err error) {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: serverStatus{generation: generation, label: label, err: err, ready: err == nil}})
		}
		for ctx.Err() == nil {
			err := service.listen(ctx, listen, address, func(label string) { status(label, nil) })
			if ctx.Err() != nil {
				return
			}
			status("", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	})
	if err != nil {
		reverse.replace(nil)
		if dec != nil {
			_ = dec.Close()
		}
		n.runtimeError = err.Error()
		return
	}
	n.worker = worker
	n.activeForwardUsers = forward
	n.activeReverse = reverse
	n.activeDecryptionKey = key
	n.activeReality = reality
	if cfg != nil {
		n.activeECHKeys = cfg.EncryptedClientHelloKeys
	}
}

func (n *serverNode) updateLabel() {
	label := "starting"
	switch {
	case n.runtimeError != "":
		label = n.runtimeError
	case !links.NetworkIsReady(n.listenNetwork):
		label = "waiting for listen"
	case !links.NetworkIsReady(n.proxyNetwork):
		label = "waiting for proxy"
	case !n.fallbackReady():
		label = "waiting for fallback"
	case n.ready:
		label = n.boundLabel
	}
	_ = n.SetLabel(label)
}

func (n *serverNode) fallbackReady() bool {
	return len(n.config.fallbacks) == 0 || links.NetworkIsReady(n.fallbackNetwork)
}

const maxSessions = 256

func (s inbound) listen(ctx context.Context, network gonnect.Network, address string, ready func(string)) error {
	ctx, cancel := context.WithCancel(ctx)
	if s.udpEnabled {
		s.xudp = newXUDPAssociations(ctx)
		defer s.xudp.close()
	}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	publish := func(bound net.Addr) {
		label := links.ListenerAddress(address, bound)
		// The Network also selects the endpoint for an omitted host or port zero.
		if host, port, _ := net.SplitHostPort(address); (host == "" || port == "0") && bound != nil {
			label = bound.String()
		}
		ready(label)
	}
	if s.stream.Network == "kcp" {
		return s.stream.ServeMKCP(ctx, network, address, maxSessions, publish, func(ctx context.Context, c net.Conn) {
			s.serve(ctx, c, handshakeTimeout)
		})
	}
	if s.stream.Network == "quic" || s.stream.UsesHTTP3() {
		serve := s.stream.ServeHTTP3
		if s.stream.Network == "quic" {
			serve = s.stream.ServeV2RayQUIC
		}
		cfg := s.tls
		s.tls = nil
		return serve(ctx, network, address, cfg, maxSessions, handshakeTimeout, publish, func(ctx context.Context, c net.Conn) { s.serve(ctx, c, handshakeTimeout) })
	}
	listener, err := network.Listen(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	publish(listener.Addr())
	if s.stream.HTTP() {
		httpListener := listener
		if s.reality != nil {
			// REALITY authenticates the carrier before the HTTP/2 preface.
			// Xray uses prior knowledge of HTTP/2 in place of TLS ALPN.
			httpListener = &realityListener{Listener: listener, ctx: ctx, profile: s.reality, proxy: s.proxy}
			s.reality = nil
		}
		cfg := s.tls
		s.tls = nil // Serve owns the outer TLS handshake on this listener.
		return s.stream.Serve(ctx, httpListener, cfg, maxSessions, handshakeTimeout, func(ctx context.Context, conn net.Conn) { s.serve(ctx, conn, handshakeTimeout) })
	}
	slots := make(chan struct{}, maxSessions)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				s.serve(ctx, conn, handshakeTimeout)
			})
		default:
			_ = conn.Close()
		}
	}
}

// Authenticate on the HTTP server's per-connection goroutine. A slow handshake
// then occupies one carrier slot and leaves Accept available to other clients.
type realityListener struct {
	net.Listener
	ctx     context.Context
	profile *realityProfile
	proxy   gonnect.Network
}

func (l *realityListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	handshake := sync.OnceValues(func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(l.ctx, handshakeTimeout)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		defer stop()
		return l.profile.server(ctx, raw, l.proxy)
	})
	return &realityCarrier{Conn: raw, handshake: handshake}, nil
}

type realityCarrier struct {
	net.Conn
	handshake func() (net.Conn, error)
}

func (c *realityCarrier) Read(b []byte) (int, error) {
	secure, err := c.handshake()
	if err != nil {
		return 0, err
	}
	return secure.Read(b)
}
func (c *realityCarrier) Write(b []byte) (int, error) {
	secure, err := c.handshake()
	if err != nil {
		return 0, err
	}
	return secure.Write(b)
}
