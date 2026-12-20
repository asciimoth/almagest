package amnezianodes

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"
	wgdevice "github.com/asciimoth/wgo/device"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	wireguardnodes "github.com/asciimoth/almagest/lib/wireguard"
)

const (
	// NodeTypeAmneziaCtrl is the class name of the AmneziaCtrl node.
	NodeTypeAmneziaCtrl = "almagest/AmneziaCtrl"

	amneziaCtrlDeprecationWarning = "@amnezia_ctrl_deprecated"
	amneziaImportTimeout          = 2 * time.Minute
)

var (
	// ErrCaptchaUnsupported reports that an Amnezia service requested a
	// CAPTCHA from the deprecated AmneziaCtrl node, which does not support
	// interactive imports.
	ErrCaptchaUnsupported = errors.New("amnezia CAPTCHA is not supported")
)

// Client is the part of wgo/amnesia.Client used by the node. The interface
// permits deterministic control-plane tests without changing production
// behavior.
type Client interface {
	ImportNonInteractive(context.Context, string, wgoamnezia.NegotiationOptions) (*wgoamnezia.Profile, error)
}

// ClientFactory constructs one wgo/amnesia client for one import attempt.
type ClientFactory func(wgoamnezia.ClientOptions) (Client, error)

// AmneziaCtrlClass creates nodes that import an Amnezia connection and own one
// tracked peer on a shared WireGuard device. A service-key import uses the
// device's current WireGuard identity. The identity remains unchanged across
// imports, reconnects, and daemon restarts until the WireGuard node rotates
// its private key.
type AmneziaCtrlClass struct {
	Runtime   nodekit.Runtime
	NewClient ClientFactory
}

func (AmneziaCtrlClass) ClassName() string        { return NodeTypeAmneziaCtrl }
func (AmneziaCtrlClass) ShortDescription() string { return "AmneziaCtrl VPN controller" }
func (AmneziaCtrlClass) LongDescription() string {
	return "Controls an Amnezia peer on an attached WireGuard device."
}
func (AmneziaCtrlClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: wireguardnodes.TypeWGCtrl, InitialPorts: []pasta.Port{
		wireguardnodes.WGCtrlPort("right", "WireGuard"),
		nodekit.NetworkPort("right", "Network"),
	}}
}

func (c AmneziaCtrlClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	newClient := c.NewClient
	if newClient == nil {
		newClient = func(options wgoamnezia.ClientOptions) (Client, error) {
			return wgoamnezia.NewClient(options)
		}
	}
	var secrets storage.SecretsStorage
	var kv storage.KVManager
	if c.Runtime != nil {
		secrets = c.Runtime.SecretsStorage()
		kv = c.Runtime.KVManager()
	}
	return &amneziaNode{
		Base:      nodekit.Base{Runtime: c.Runtime},
		config:    readAmneziaConfig(cfg),
		secrets:   secrets,
		kv:        kv,
		newClient: newClient,
	}, nil
}

// amneziaNode separates Pasta callbacks from HTTP and wgo operations.
// Workspace callbacks update desired state and schedule a generation-tagged
// reconcile. reconcileMu serializes client, tracked-peer, subscription, and
// detached-controller operations outside the workspace lock.
type amneziaNode struct {
	nodekit.Base

	nodeName string
	secrets  storage.SecretsStorage
	kv       storage.KVManager

	ctrlp uint64
	netp  uint64

	ctrlLink uint64
	netLink  uint64

	controller wireguardnodes.WGCtrlAPI
	network    nodekit.NetworkCloser
	config     amneziaConfig

	tlsConfig          *tls.Config
	tlsConfigEffective string
	tlsConfigErr       string
	tlsRevision        uint64
	forceRevision      uint64

	newClient ClientFactory

	generation atomic.Uint64
	cancelMu   sync.Mutex
	cancelRun  context.CancelFunc

	reconcileMu sync.Mutex
	nodeStore   storage.KVStore
	ephemeralID string

	runtimeController  wireguardnodes.WGCtrlAPI
	runtimeSession     wgdevice.DeviceAPI
	runtimeNetwork     nodekit.NetworkCloser
	runtimeMaterial    [32]byte
	runtimePeerKey     wgdevice.NoisePublicKey
	runtimeProfile     amneziaProfileStatus
	runtimeFormat      wgoamnezia.InputFormat
	runtimeUUID        string
	runtimePersistent  bool
	runtimeUnsubscribe func()

	pending            bool
	runtimeReady       bool
	runtimeWGReady     bool
	apiNetworkRequired bool
	inputFormat        wgoamnezia.InputFormat
	profileStatus      amneziaProfileStatus
	peerStatus         wgdevice.PeerSnapshot
	installationUUID   string
	uuidPersistent     bool
	formError          string
	runtimeError       string
	loggedState        string
}

type amneziaRuntimeRequest struct {
	generation         uint64
	config             amneziaConfig
	controller         wireguardnodes.WGCtrlAPI
	network            nodekit.NetworkCloser
	tlsConfig          *tls.Config
	tlsConfigErr       string
	tlsRevision        uint64
	forceRevision      uint64
	nodeName           string
	ctx                context.Context
	setInterfaceConfig func(context.Context, uint64, []string, []string, string, int) error
}

type amneziaRuntimeResult struct {
	generation       uint64
	wgReady          bool
	ready            bool
	requiresNetwork  bool
	format           wgoamnezia.InputFormat
	profile          amneziaProfileStatus
	peer             wgdevice.PeerSnapshot
	installationUUID string
	persistent       bool
	err              error
}

type amneziaControllerClosed struct {
	controller wireguardnodes.WGCtrlAPI
}

type amneziaPeerStatus struct {
	generation uint64
	peer       wgdevice.PeerSnapshot
}

type amneziaWGCtrlInterfaceConfigRequest struct {
	generation uint64
	addresses  []string
	routes     []string
	dns        string
	mtu        int
	result     chan<- error
}

type amneziaProfileStatus struct {
	name          string
	serverCountry string
	endpoint      string
	publicKey     string
	addresses     []string
	dns           []string
	allowedIPs    []string
	mtu           int
	profileMTU    int
	carrierMaxUDP int
	transportS4   int
	mtuConstraint *links.MTUConstraint
}

func (n *amneziaNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	if w != nil {
		if _, err := w.AddNodePopupLocked(id, pasta.NodePopupWard, amneziaCtrlDeprecationWarning, true); err != nil {
			return fmt.Errorf("add AmneziaCtrl deprecation warning: %w", err)
		}
	}
	n.nodeName = nodekit.InitialNodeName(w, id, restored)
	if n.nodeName == "" {
		return errors.New("amnezia controller node name is unavailable during initialization")
	}
	if !validAmneziaStorageID(n.config.storageID) {
		n.config.storageID = amneziaStorageID(n.nodeName)
	}
	n.ctrlp = nodekit.RestoredRight(restored, 0)
	n.netp = nodekit.RestoredRight(restored, 1)
	store, err := amneziaNodeStore(n.Context(), n.kv, n.config.storageID, n.nodeName)
	if err != nil {
		return err
	}
	n.nodeStore = store
	n.refreshTLSConfig()
	n.logDebugf(
		"Amnezia initialized: node=%d name=%q restored=%t storage_id=%s enabled=%t connection_secret_configured=%t country=%q connect_event=%t tls_configured=%t custom_gateway=%t gateway_public_key_configured=%t",
		n.ID, n.nodeName, restored != nil, n.config.storageID, n.config.enabled,
		n.config.connectionSecret != "", n.config.serverCountryCode, n.config.connectEvent,
		n.config.tlsConfigName != "", n.config.gatewayURL != "", n.config.gatewayPublicKeySecret != "",
	)
	if err := n.SetPrimary(wireguardnodes.TypeWGCtrl); err != nil {
		return err
	}
	_ = n.updateLabel()
	n.sendMenuSnapshot()
	return nil
}

func (n *amneziaNode) OnReady() error {
	n.logDebugf("Amnezia ready callback: requesting controller_port=%d network_port=%d", n.ctrlp, n.netp)
	n.RequestPort(n.ctrlp)
	n.RequestPort(n.netp)
	n.scheduleReconcile(true)
	return nil
}

func (n *amneziaNode) OnStop() {
	generation := n.generation.Add(1)
	n.logDebugf("Amnezia stopping: invalidated_generation=%d", generation)
	n.cancelCurrentRun()
	go n.stopRuntime()
}

func (n *amneziaNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	var err error
	switch port {
	case n.ctrlp:
		err = wireguardnodes.WGCtrlPreLinkAdd(n.W, port, linkType, portDirection)
	case n.netp:
		if portDirection != "right" || linkType != nodekit.TypeNetwork {
			err = pasta.LinkTypeErr(linkType)
		} else if n.PortHasLinks(port) {
			err = pasta.ErrLinkDup
		}
	default:
		err = pasta.LinkTypeErr(linkType)
	}
	n.logDebugf("Amnezia link validation: port=%d type=%q direction=%q accepted=%t", port, linkType, portDirection, err == nil)
	return err
}

func (n *amneziaNode) OnLinkAdd(link, port uint64, linkType, portDirection string) error {
	role := "unknown"
	switch {
	case port == n.ctrlp && portDirection == "right" && linkType == wireguardnodes.TypeWGCtrl:
		role = "WireGuard controller"
		n.ctrlLink = link
		std.RequestLocked(n.W, n.ID, link)
	case port == n.netp && portDirection == "right" && linkType == nodekit.TypeNetwork:
		role = "API network"
		n.netLink = link
		std.RequestLocked(n.W, n.ID, link)
	}
	n.logDebugf("Amnezia link added: role=%q link=%d port=%d type=%q direction=%q", role, link, port, linkType, portDirection)
	n.scheduleReconcile(true)
	return nil
}

func (n *amneziaNode) OnLinkRemoved(link, port uint64, linkType, portDirection string) error {
	role := "unknown"
	matched := false
	switch {
	case port == n.ctrlp && portDirection == "right" && linkType == wireguardnodes.TypeWGCtrl && link == n.ctrlLink:
		role = "WireGuard controller"
		matched = true
		n.ctrlLink = 0
		n.controller = nil
	case port == n.netp && portDirection == "right" && linkType == nodekit.TypeNetwork && link == n.netLink:
		role = "API network"
		matched = true
		n.netLink = 0
		n.network = nil
	}
	invalidate := port == n.ctrlp || n.inputFormat == wgoamnezia.InputFormatUnknown || n.apiNetworkRequired
	n.logDebugf("Amnezia link removed: role=%q link=%d port=%d type=%q direction=%q matched=%t invalidate=%t", role, link, port, linkType, portDirection, matched, invalidate)
	n.scheduleReconcile(invalidate)
	return nil
}

func (n *amneziaNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.ctrlp && receiverPortDirection == "right" && linkType == wireguardnodes.TypeWGCtrl {
		if event.Link != n.ctrlLink {
			n.logDebugf("Amnezia ignored stale controller event: link=%d current_link=%d payload_type=%T", event.Link, n.ctrlLink, event.Payload)
			return nil
		}
		next, changed := wireguardnodes.AcceptWGCtrlPayload(n.W, event, n.ctrlLink, n.controller)
		if !changed {
			n.logDebugf("Amnezia ignored unchanged controller event: link=%d payload_type=%T", event.Link, event.Payload)
			return nil
		}
		n.controller = next
		n.logDebugf("Amnezia accepted controller event: link=%d ready=%t", event.Link, wireguardnodes.WGCtrlIsReady(next))
		n.watchController(next)
		n.scheduleReconcile(true)
		return nil
	}
	if event.ReceiverPort == n.netp && receiverPortDirection == "right" && linkType == nodekit.TypeNetwork {
		if std.IsRequest(event.Payload) || event.Link != n.netLink {
			n.logDebugf("Amnezia ignored network event: link=%d current_link=%d request=%t payload_type=%T", event.Link, n.netLink, std.IsRequest(event.Payload), event.Payload)
			return nil
		}
		next, changed := nodekit.AcceptNetworkPayload(n.W, n.ID, event, n.network)
		if !changed {
			n.logDebugf("Amnezia ignored unchanged network event: link=%d payload_type=%T", event.Link, event.Payload)
			return nil
		}
		n.network = next
		invalidate := n.inputFormat == wgoamnezia.InputFormatUnknown || n.apiNetworkRequired
		n.logDebugf("Amnezia accepted network event: link=%d ready=%t invalidate=%t", event.Link, nodekit.NetworkIsReady(next), invalidate)
		n.scheduleReconcile(invalidate)
	}
	return nil
}

func (n *amneziaNode) OnInbox(message pasta.InboxMessage) error {
	switch msg := message.Payload.(type) {
	case amneziaRuntimeResult:
		n.handleRuntimeResult(msg)
	case amneziaWGCtrlInterfaceConfigRequest:
		n.handleWGCtrlInterfaceConfigRequest(msg)
	case amneziaPeerStatus:
		n.handlePeerStatus(msg)
	case amneziaControllerClosed:
		if wireguardnodes.SameWGCtrlInstance(n.controller, msg.controller) {
			n.logDebugf("Amnezia controller closed: current=true")
			n.controller = nil
			n.scheduleReconcile(true)
		} else {
			n.logDebugf("Amnezia ignored stale controller close: current=false")
		}
	case storage.SecretValueChanged:
		n.handleSecretChanged(msg)
	case storage.TlsConfigChanged:
		n.handleTLSConfigChanged(msg)
	}
	return nil
}

func (n *amneziaNode) OnFormularMsg(message any) error {
	switch msg := message.(type) {
	case formular.FormApplyMessage:
		if msg.MenuID != pasta.NodeMenuID(n.ID) || msg.BlockID != "config" {
			return nil
		}
		return n.commitConfig(msg.Values)
	case formular.FieldValidateMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.Field.BlockID == "config" {
			n.validateConfigField(msg)
		}
	case formular.ButtonPressMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.BlockID == "config" && msg.ButtonID == "reconnect" {
			n.forceRevision++
			n.logDebugf("Amnezia reconnect requested: force_revision=%d", n.forceRevision)
			n.scheduleReconcile(true)
		}
	}
	return nil
}

func (n *amneziaNode) OnSave(cfg configer.Config) error {
	n.logDebugf("Amnezia saving config: storage_id=%s", n.config.storageID)
	return nodekit.SaveConfigMap(cfg, n.config.values(), defaultAmneziaConfig().values())
}

func (n *amneziaNode) commitConfig(values map[string]any) error {
	next := n.config
	applyAmneziaConfigValues(&next, values)
	if err := validateAmneziaConfig(next); err != nil {
		n.logDebugf("Amnezia config rejected: submitted_fields=%s error=%v", amneziaSubmittedFields(values), err)
		n.formError = err.Error()
		n.sendForcedMenuSnapshot()
		_ = n.updateLabel()
		return nil
	}
	if next.equal(n.config) {
		n.logDebugf("Amnezia config unchanged: submitted_fields=%s", amneziaSubmittedFields(values))
		n.formError = ""
		n.sendForcedMenuSnapshot()
		return nil
	}
	tlsChanged := next.tlsConfigName != n.config.tlsConfigName
	changedFields := amneziaChangedConfigFields(n.config, next)
	n.config = next
	n.logDebugf(
		"Amnezia config committed: changed_fields=%s enabled=%t connection_secret_configured=%t country=%q connect_event=%t tls_configured=%t custom_gateway=%t gateway_public_key_configured=%t",
		changedFields, n.config.enabled, n.config.connectionSecret != "", n.config.serverCountryCode,
		n.config.connectEvent, n.config.tlsConfigName != "", n.config.gatewayURL != "",
		n.config.gatewayPublicKeySecret != "",
	)
	n.formError = ""
	if tlsChanged {
		n.refreshTLSConfig()
		n.tlsRevision++
	}
	n.sendForcedMenuSnapshot()
	n.scheduleReconcile(true)
	return nil
}

func (n *amneziaNode) validateConfigField(msg formular.FieldValidateMessage) {
	next := n.config
	values := map[string]any{msg.Field.FieldID: msg.Value}
	applyAmneziaConfigValues(&next, values)
	var err error
	switch msg.Field.FieldID {
	case fieldConnectionSecret:
		err = n.validateConnectionSecret(next.connectionSecret)
	case fieldGatewayPublicKeySecret:
		err = n.validateGatewayPublicKeySecret(next.gatewayPublicKeySecret)
	default:
		err = validateAmneziaConfigField(next, msg.Field.FieldID)
	}
	nodekit.SendNodeFieldStatus(n.W, n.ID, msg.Field, err)
	n.logDebugf("Amnezia config field validated: field=%q valid=%t", msg.Field.FieldID, err == nil)
}

func (n *amneziaNode) validateConnectionSecret(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("connection secret is required")
	}
	if n.secrets == nil {
		return errors.New("secret storage is unavailable")
	}
	secret, err := n.secrets.GetSecret(name, n.currentNodeName())
	if err != nil {
		return err
	}
	_, err = parseAmneziaCtrlInput(secret.Value)
	return err
}

func parseAmneziaCtrlInput(input string) (*wgoamnezia.ParsedInput, error) {
	parsed, err := wgoamnezia.ParseInput(input)
	if err != nil {
		return nil, err
	}
	if parsed.Profile != nil && parsed.Profile.VLESS != nil {
		return nil, errors.New("AmneziaCtrl requires WireGuard. Use Amnezia for VLESS profiles")
	}
	return parsed, nil
}

func (n *amneziaNode) validateGatewayPublicKeySecret(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if n.secrets == nil {
		return errors.New("secret storage is unavailable")
	}
	secret, err := n.secrets.GetSecret(name, n.currentNodeName())
	if err != nil {
		return err
	}
	if strings.TrimSpace(secret.Value) == "" {
		return errors.New("gateway public key secret is empty")
	}
	return nil
}

func (n *amneziaNode) handleSecretChanged(msg storage.SecretValueChanged) {
	prev := strings.TrimSpace(msg.SecretNamePrev)
	next := strings.TrimSpace(msg.SecretNameNew)
	relevant := false
	if n.config.connectionSecret == prev || n.config.connectionSecret == next {
		relevant = true
		if n.config.connectionSecret == prev && next != "" {
			n.config.connectionSecret = next
		}
	}
	if n.config.gatewayPublicKeySecret == prev || n.config.gatewayPublicKeySecret == next {
		relevant = true
		if n.config.gatewayPublicKeySecret == prev && next != "" {
			n.config.gatewayPublicKeySecret = next
		}
	}
	if !relevant {
		return
	}
	n.logDebugf(
		"Amnezia relevant secret event: connection_secret=%t gateway_public_key=%t renamed=%t",
		n.config.connectionSecret == prev || n.config.connectionSecret == next,
		n.config.gatewayPublicKeySecret == prev || n.config.gatewayPublicKeySecret == next,
		prev != next && next != "",
	)
	n.sendForcedMenuSnapshot()
	n.scheduleReconcile(true)
}

func (n *amneziaNode) handleTLSConfigChanged(msg storage.TlsConfigChanged) {
	next, relevant := nodekit.HandleTLSConfigChanged(n.config.tlsConfigName, n.tlsConfigEffective, msg)
	if !relevant {
		n.logDebugf("Amnezia ignored unrelated TLS config event")
		n.sendConfigBlock()
		return
	}
	n.config.tlsConfigName = next
	n.refreshTLSConfig()
	n.tlsRevision++
	n.logDebugf("Amnezia TLS config event applied: revision=%d configured=%t valid=%t", n.tlsRevision, next != "", n.tlsConfigErr == "")
	n.sendForcedMenuSnapshot()
	invalidate := n.inputFormat == wgoamnezia.InputFormatUnknown || n.apiNetworkRequired
	n.scheduleReconcile(invalidate)
}

func (n *amneziaNode) refreshTLSConfig() {
	result, err := nodekit.ResolveTLSClientConfig(&n.Base, n.config.tlsConfigName)
	n.tlsConfig = result.Config
	n.tlsConfigEffective = result.EffectiveName
	n.tlsConfigErr = ""
	if err != nil {
		n.tlsConfigErr = err.Error()
	}
	n.logDebugf("Amnezia TLS config resolved: configured=%t effective=%t valid=%t", n.config.tlsConfigName != "", n.tlsConfigEffective != "", err == nil)
}

func (n *amneziaNode) currentNodeName() string {
	if n.W != nil && n.ID != 0 {
		if snapshot, ok := n.W.NodeSnapshotLocked(n.ID); ok {
			return snapshot.Name
		}
	}
	return n.nodeName
}

func (n *amneziaNode) watchController(controller wireguardnodes.WGCtrlAPI) {
	if !wireguardnodes.WGCtrlIsReady(controller) || n.W == nil || n.ID == 0 {
		n.logDebugf("Amnezia controller watcher not started: controller_ready=%t workspace_ready=%t", wireguardnodes.WGCtrlIsReady(controller), n.W != nil && n.ID != 0)
		return
	}
	n.logDebugf("Amnezia controller watcher starting")
	_ = n.SpawnWorker("Amnezia controller watcher", func() {
		<-controller.Wait()
		n.logDebugf("Amnezia controller watcher observed close")
		n.W.SendInbox(pasta.InboxMessage{
			ReceiverNode: n.ID,
			Payload:      amneziaControllerClosed{controller: controller},
		})
	})
}

func (n *amneziaNode) scheduleReconcile(invalidate bool) {
	if n.W == nil || n.ID == 0 {
		n.logDebugf("Amnezia reconcile not scheduled: workspace unavailable")
		return
	}
	generation := n.generation.Add(1)
	ctx, cancel := context.WithCancel(n.Context())
	n.cancelMu.Lock()
	if n.cancelRun != nil {
		n.cancelRun()
	}
	n.cancelRun = cancel
	n.cancelMu.Unlock()
	if invalidate {
		n.pending = true
		n.runtimeReady = false
		n.peerStatus = wgdevice.PeerSnapshot{}
		n.runtimeError = ""
	}
	n.logDebugf(
		"Amnezia reconcile scheduled: generation=%d invalidate=%t enabled=%t controller_ready=%t network_ready=%t connection_secret_configured=%t force_revision=%d tls_revision=%d",
		generation, invalidate, n.config.enabled, wireguardnodes.WGCtrlIsReady(n.controller),
		nodekit.NetworkIsReady(n.network), n.config.connectionSecret != "", n.forceRevision, n.tlsRevision,
	)
	_ = n.updateLabel()
	n.sendStatusBlock()

	request := amneziaRuntimeRequest{
		generation: generation, config: n.config,
		controller: n.controller, network: n.network,
		tlsConfig: nodekit.CloneTLSClientConfig(n.tlsConfig), tlsConfigErr: n.tlsConfigErr,
		tlsRevision: n.tlsRevision, forceRevision: n.forceRevision,
		nodeName: n.currentNodeName(), ctx: ctx,
		setInterfaceConfig: n.setWGCtrlInterfaceConfig,
	}
	if err := n.SpawnWorker("Amnezia reconcile", func() {
		result, ok := n.reconcile(request)
		if ok {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: result})
		} else {
			n.logDebugf("Amnezia reconcile produced no result: generation=%d stale_or_cancelled=true", request.generation)
		}
	}); err != nil {
		n.logDebugf("Amnezia reconcile worker failed to start: generation=%d", generation)
		cancel()
		n.W.SendInboxLocked(pasta.InboxMessage{ReceiverNode: n.ID, Payload: amneziaRuntimeResult{
			generation: generation, err: err,
		}})
	}
}

func (n *amneziaNode) setWGCtrlInterfaceConfig(
	ctx context.Context,
	generation uint64,
	addresses, routes []string,
	dns string,
	mtu int,
) error {
	if n.W == nil || n.ID == 0 {
		return errors.New("workspace is unavailable")
	}
	result := make(chan error, 1)
	n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: amneziaWGCtrlInterfaceConfigRequest{
		generation: generation,
		addresses:  append([]string(nil), addresses...),
		routes:     append([]string(nil), routes...),
		dns:        dns,
		mtu:        mtu,
		result:     result,
	}})
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (n *amneziaNode) handleWGCtrlInterfaceConfigRequest(msg amneziaWGCtrlInterfaceConfigRequest) {
	if msg.generation != n.generation.Load() {
		msg.result <- context.Canceled
		return
	}
	cfg := wireguardnodes.WGCtrlInterfaceConfig{
		OwnedIPs: append([]string(nil), msg.addresses...),
		Routes:   append([]string(nil), msg.routes...),
		DNS:      msg.dns,
		MTU:      msg.mtu,
	}
	n.logDebugf(
		"Amnezia WGCtrl interface update preparing before peer apply: link=%d generation=%d address_count=%d addresses=%v routes=%v dns=%q",
		n.ctrlLink, msg.generation, len(cfg.OwnedIPs), cfg.OwnedIPs, cfg.Routes, cfg.DNS,
	)
	if !wireguardnodes.EmitWGCtrlInterfaceConfigApply(n.W, n.ID, n.ctrlLink, cfg, msg.result) {
		msg.result <- errors.New("WireGuard controller link is unavailable")
	}
}

func (n *amneziaNode) cancelCurrentRun() {
	n.cancelMu.Lock()
	if n.cancelRun != nil {
		n.logDebugf("Amnezia cancelling current reconcile")
		n.cancelRun()
		n.cancelRun = nil
	}
	n.cancelMu.Unlock()
}

func (n *amneziaNode) handleRuntimeResult(msg amneziaRuntimeResult) {
	if msg.generation != n.generation.Load() {
		n.logDebugf("Amnezia ignored stale runtime result: result_generation=%d current_generation=%d", msg.generation, n.generation.Load())
		return
	}
	n.pending = false
	n.runtimeWGReady = msg.wgReady
	n.runtimeReady = msg.ready
	n.apiNetworkRequired = msg.requiresNetwork
	n.inputFormat = msg.format
	n.profileStatus = msg.profile
	n.peerStatus = msg.peer
	if msg.installationUUID != "" {
		n.installationUUID = msg.installationUUID
		n.uuidPersistent = msg.persistent
	}
	n.runtimeError = ""
	if msg.err != nil {
		n.runtimeError = msg.err.Error()
		if n.Logger != nil {
			n.Logger.Errf("AmneziaCtrl node error: %v", msg.err)
		}
	}
	n.logDebugf(
		"Amnezia runtime result applied: generation=%d ready=%t wireguard_ready=%t network_required=%t format=%s uuid=%q uuid_persistent=%t error=%t",
		msg.generation, msg.ready, msg.wgReady, msg.requiresNetwork, msg.format,
		n.installationUUID, n.uuidPersistent, msg.err != nil,
	)
	n.sendWGCtrlInterfaceConfig()
	_ = n.updateLabel()
	n.sendStatusBlock()
}

func (n *amneziaNode) sendWGCtrlInterfaceConfig() {
	if n.W == nil || n.ID == 0 || n.ctrlLink == 0 {
		n.logDebugf("Amnezia WireGuard interface config not sent: workspace_ready=%t controller_link=%d", n.W != nil && n.ID != 0, n.ctrlLink)
		return
	}
	var cfg wireguardnodes.WGCtrlInterfaceConfig
	action := "withdraw"
	if n.runtimeReady {
		cfg.OwnedIPs = append([]string(nil), n.profileStatus.addresses...)
		cfg.Routes = append([]string(nil), n.profileStatus.allowedIPs...)
		cfg.DNS = firstAmneziaDNS(n.profileStatus.dns)
		cfg.MTU = n.profileStatus.mtu
		if !cfg.IsZero() {
			action = "replace"
		}
	}
	n.logDebugf(
		"Amnezia WGCtrl interface update preparing: link=%d action=%s runtime_ready=%t address_count=%d addresses=%v routes=%v dns=%q",
		n.ctrlLink, action, n.runtimeReady, len(cfg.OwnedIPs), cfg.OwnedIPs, cfg.Routes, cfg.DNS,
	)
	emitted := wireguardnodes.EmitWGCtrlInterfaceConfig(n.W, n.ID, n.ctrlLink, cfg)
	n.logDebugf(
		"Amnezia WGCtrl interface update submitted: link=%d action=%s address_count=%d addresses=%v routes=%v dns=%q emitted=%t",
		n.ctrlLink, action, len(cfg.OwnedIPs), cfg.OwnedIPs, cfg.Routes, cfg.DNS, emitted,
	)
}

func firstAmneziaDNS(values []string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func (n *amneziaNode) handlePeerStatus(msg amneziaPeerStatus) {
	if msg.generation != n.generation.Load() {
		n.logDebugf("Amnezia ignored stale peer status: result_generation=%d current_generation=%d", msg.generation, n.generation.Load())
		return
	}
	n.peerStatus = msg.peer
	n.logDebugf(
		"Amnezia peer status changed: generation=%d peer_public_key=%s active=%t connected=%t rx_bytes=%d tx_bytes=%d latest_handshake=%s revision=%d",
		msg.generation, amneziaPublicKeyText(msg.peer.Spec.PublicKey), msg.peer.Active, msg.peer.Connected,
		msg.peer.RxBytes, msg.peer.TxBytes, amneziaTimeText(msg.peer.LastHandshakeTime), msg.peer.Revision,
	)
	n.sendStatusBlock()
}

func (n *amneziaNode) stateText() string {
	switch {
	case !n.config.enabled:
		return "disabled"
	case n.formError != "":
		return "error"
	case n.ctrlLink == 0:
		return "waiting for WireGuard"
	case n.config.connectionSecret == "":
		return "waiting for connection secret"
	case n.apiNetworkRequired && n.netLink == 0:
		return "waiting for API network"
	case n.runtimeError != "":
		return "error"
	case n.pending || !n.runtimeWGReady:
		return "starting"
	case n.runtimeReady:
		return "up"
	default:
		return "starting"
	}
}

func (n *amneziaNode) updateLabel() error {
	state := n.stateText()
	if state != n.loggedState {
		n.logDebugf("Amnezia state changed: previous=%q current=%q", n.loggedState, state)
		n.loggedState = state
	}
	return n.SetLabel(state)
}

func (n *amneziaNode) stopRuntime() {
	n.logDebugf("Amnezia runtime shutdown starting")
	n.reconcileMu.Lock()
	n.closeRuntimeControllerLocked()
	n.reconcileMu.Unlock()
	n.logDebugf("Amnezia runtime shutdown complete")
}

func (n *amneziaNode) logDebugf(format string, args ...any) {
	if n.Logger != nil {
		n.Logger.Debugf(format, args...)
	}
}

func formatRuntimeError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

func amneziaPublicKeyText(key wgdevice.NoisePublicKey) string {
	if key.IsZero() {
		return "none"
	}
	return key.Base64()
}

func amneziaSubmittedFields(values map[string]any) string {
	fields := make([]string, 0, len(values))
	for _, field := range []string{
		fieldEnabled, fieldConnectionSecret, fieldServerCountryCode, fieldConnectEvent,
		nodekit.TLSConfigFieldID, fieldGatewayURL, fieldGatewayPublicKeySecret,
	} {
		if _, ok := values[field]; ok {
			fields = append(fields, field)
		}
	}
	return strings.Join(fields, ",")
}

func amneziaChangedConfigFields(previous, next amneziaConfig) string {
	fields := make([]string, 0, 7)
	if previous.enabled != next.enabled {
		fields = append(fields, fieldEnabled)
	}
	if previous.connectionSecret != next.connectionSecret {
		fields = append(fields, fieldConnectionSecret)
	}
	if previous.serverCountryCode != next.serverCountryCode {
		fields = append(fields, fieldServerCountryCode)
	}
	if previous.connectEvent != next.connectEvent {
		fields = append(fields, fieldConnectEvent)
	}
	if previous.tlsConfigName != next.tlsConfigName {
		fields = append(fields, nodekit.TLSConfigFieldID)
	}
	if previous.gatewayURL != next.gatewayURL {
		fields = append(fields, fieldGatewayURL)
	}
	if previous.gatewayPublicKeySecret != next.gatewayPublicKeySecret {
		fields = append(fields, fieldGatewayPublicKeySecret)
	}
	return strings.Join(fields, ",")
}
