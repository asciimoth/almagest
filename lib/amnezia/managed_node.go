package amnezianodes

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"
	wgdevice "github.com/asciimoth/wgo/device"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/vless"
	wireguardnodes "github.com/asciimoth/almagest/lib/wireguard"
)

const (
	// NodeTypeAmnezia is the class name of the managed Amnezia VPN node.
	NodeTypeAmnezia = "almagest/Amnezia"

	managedAmneziaRetryInitialDelay = 100 * time.Millisecond
	managedAmneziaRetryMaxDelay     = 10 * time.Second
)

// AmneziaClass creates nodes that own an Amnezia API client and an ephemeral
// WireGuard device or VLESS forwarder. Neither tunnel credential is saved.
type AmneziaClass struct {
	Runtime   nodekit.Runtime
	NewClient ClientFactory
}

func (AmneziaClass) ClassName() string        { return NodeTypeAmnezia }
func (AmneziaClass) ShortDescription() string { return "Amnezia VPN" }
func (AmneziaClass) LongDescription() string {
	return "Connects to an Amnezia VPN and owns its tunnel runtime."
}
func (AmneziaClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{
		On: true, OnEnabled: true,
		PrimaryType: wireguardnodes.TypeWGCtrl,
		InitialPorts: []pasta.Port{
			nodekit.TunPort("left", "Tun"),
			dnsnodes.DNSPort("left", "DNS"),
			nodekit.NetworkPort("right", "Network"),
		},
	}
}

func (c AmneziaClass) NewNode(cfg configer.Config, previous ...*pasta.NodeClassState) (pasta.Node, error) {
	// Older workspaces stored the menu checkbox under "enabled". Prefer the
	// native switch when both keys exist, including an explicit Off.
	if len(previous) > 0 && previous[0] != nil {
		state := previous[0]
		if !state.OnEnabled {
			state.On, state.OnEnabled = true, true
		}
		if cfg != nil {
			if on, ok := configer.BoolAt(cfg, configer.Path{"On"}); ok {
				state.On = on
			} else {
				state.On = configer.Bool(cfg, configer.Path{fieldEnabled}, state.On)
			}
		}
	}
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
	return &managedAmneziaNode{
		Base:      nodekit.Base{Runtime: c.Runtime},
		config:    readManagedAmneziaConfig(cfg),
		secrets:   secrets,
		kv:        kv,
		newClient: newClient,
	}, nil
}

// managedAmneziaNode keeps graph callbacks separate from API and device work.
// Callbacks only update desired state and start a generation-tagged worker.
// managedMu serializes client and wgo calls outside the workspace lock.
type managedAmneziaNode struct {
	nodekit.Base

	nodeName string
	secrets  storage.SecretsStorage
	kv       storage.KVManager

	tunp uint64
	dnsp uint64
	netp uint64

	tunLink uint64
	netLink uint64

	tun                   tun.Tun
	network               nodekit.NetworkCloser
	networkPayload        links.NetworkPayload
	unsubscribeNetworkMTU func()
	networkMTUGeneration  uint64
	networkMTURevision    uint64
	config                managedAmneziaConfig

	dnsProvider dns.Interface
	dnsOutputs  dnsnodes.DNSOutputCache

	tlsConfig          *tls.Config
	tlsConfigEffective string
	tlsConfigErr       string
	tlsRevision        uint64

	newClient   ClientFactory
	startImport managedAmneziaImportStarter

	on          bool
	resetEpoch  uint64 // Workspace-owned count of Off and input unlink callbacks.
	generation  atomic.Uint64
	cancelMu    sync.Mutex
	cancelRun   context.CancelFunc
	retryMu     sync.Mutex
	retryDelay  time.Duration
	retryCancel chan struct{}

	managedMu   sync.Mutex
	closedEpoch uint64 // Last reset handled under managedMu.
	nodeStore   storage.KVStore
	ephemeralID string

	runtimeClient        Client
	runtimeImport        managedAmneziaImportSession
	runtimeCaptcha       *amneziaCaptchaPrompt
	runtimeConfig        *wgoamnezia.Profile
	runtimeDevice        *wgdevice.Device
	runtimeVLESS         vless.RawClientFactory
	stopVLESS            func() // Mutually exclusive with runtimeDevice.
	runtimeDNS           dns.Interface
	runtimeHTTP          interface{ CloseIdleConnections() }
	runtimeTunSource     tun.Tun
	runtimeTunObserver   *nodekit.TunFailureObserver
	runtimeTunGeneration uint64
	nextTunGeneration    uint64
	runtimeNetwork       nodekit.NetworkCloser
	runtimeMaterial      [32]byte
	runtimeProfile       amneziaProfileStatus
	runtimeFormat        wgoamnezia.InputFormat
	runtimeUUID          string
	runtimePersistent    bool
	runtimeTunConfigured bool
	runtimeAnnounced     bool
	runtimeID            uint64
	nextRuntimeID        uint64
	runtimeUnsubscribe   func()
	runtimeMTURevision   uint64

	pending          bool
	runtimeReady     bool
	inputFormat      wgoamnezia.InputFormat
	profileStatus    amneziaProfileStatus
	runtimeStats     wgdevice.RuntimeStats
	installationUUID string
	formError        string
	runtimeError     string
	loggedState      string
	captchaPrompt    *amneziaCaptchaPrompt
	captchaPopupID   uint64
	captchaResponse  *managedAmneziaCaptchaResponse
}

type managedAmneziaRuntimeRequest struct {
	on                 bool
	resetEpoch         uint64
	generation         uint64
	config             managedAmneziaConfig
	tunLinked          bool
	tun                tun.Tun
	networkLinked      bool
	network            nodekit.NetworkCloser
	networkMTURevision uint64
	tlsConfig          *tls.Config
	tlsConfigErr       string
	tlsRevision        uint64
	nodeName           string
	ctx                context.Context
	captcha            *managedAmneziaCaptchaResponse
}

type managedAmneziaRuntimeResult struct {
	generation        uint64
	runtimeID         uint64
	waitingForTun     bool
	waitingForNetwork bool
	prepared          bool
	ready             bool
	format            wgoamnezia.InputFormat
	profile           amneziaProfileStatus
	stats             wgdevice.RuntimeStats
	installationUUID  string
	persistent        bool
	dns               dns.Interface
	captcha           *amneziaCaptchaPrompt
	err               error
	retry             bool
}

type managedAmneziaRetry struct {
	generation uint64
}

type managedAmneziaCaptchaResponse struct {
	runtimeID uint64
	dialogID  string
	solution  string
}

type managedAmneziaImportSession interface {
	Next(context.Context) (wgoamnezia.Step, error)
	Resume(context.Context, wgoamnezia.InteractionResponse) (wgoamnezia.Step, error)
}

type managedAmneziaImportStarter func(
	Client,
	string,
	wgoamnezia.NegotiationOptions,
) (managedAmneziaImportSession, error)

type managedAmneziaStats struct {
	generation uint64
	stats      wgdevice.RuntimeStats
}

type managedAmneziaTunFailure struct {
	generation    uint64
	tunGeneration uint64
	runtimeID     uint64
	observer      *nodekit.TunFailureObserver
	err           error
}

func (n *managedAmneziaNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.nodeName = nodekit.InitialNodeName(w, id, restored)
	if n.nodeName == "" {
		return errors.New("amnezia node name is unavailable during initialization")
	}
	if !validAmneziaStorageID(n.config.storageID) {
		n.config.storageID = amneziaStorageID(n.nodeName)
	}
	n.tunp = nodekit.RestoredLeft(restored, 0)
	n.dnsp = nodekit.RestoredLeft(restored, 1)
	n.netp = nodekit.RestoredRight(restored, 0)
	store, err := amneziaNodeStore(n.Context(), n.kv, n.config.storageID, n.nodeName)
	if err != nil {
		return err
	}
	n.nodeStore = store
	n.refreshTLSConfig()
	if err := n.SetPrimary(wireguardnodes.TypeWGCtrl); err != nil {
		return err
	}
	n.logDebugf("Amnezia initialized: node=%d name=%q restored=%t storage_id=%s", n.ID, n.nodeName, restored != nil, n.config.storageID)
	_ = n.updateLabel()
	n.sendMenuSnapshot()
	return nil
}

func (n *managedAmneziaNode) OnReady() error {
	n.sendTunConfig()
	n.RequestPort(n.tunp)
	n.RequestPort(n.netp)
	return nil
}

// OnToggle starts the first reconcile after Pasta restores the links. Keep
// accepting input updates while Off so the next On uses current payloads.
func (n *managedAmneziaNode) OnToggle(on bool) error {
	n.on = on
	if !on {
		n.resetEpoch++
		n.captchaResponse = nil
	}
	n.cancelRetry()
	n.startReconcile(true)
	return nil
}

func (n *managedAmneziaNode) OnStop() {
	n.generation.Add(1)
	n.cancelCurrentRun()
	n.cancelRetry()
	n.unsubscribeManagedNetworkMTU()
	n.dnsOutputs.CloseAll()
	n.dnsProvider = nil
	go n.stopRuntime()
}

func (n *managedAmneziaNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	switch port {
	case n.tunp:
		if portDirection != "left" {
			return pasta.LinkTypeErr(linkType)
		}
		return nodekit.TunPreLinkAdd(n.W, port, linkType)
	case n.dnsp:
		if portDirection != "left" || linkType != dnsnodes.TypeDNS {
			return pasta.LinkTypeErr(linkType)
		}
		return nil
	case n.netp:
		if portDirection != "right" || linkType != nodekit.TypeNetwork {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}
		return nil
	default:
		return pasta.LinkTypeErr(linkType)
	}
}

func (n *managedAmneziaNode) OnLinkAdd(link, port uint64, linkType, portDirection string) error {
	changedInput := false
	switch {
	case port == n.tunp && portDirection == "left" && linkType == nodekit.TypeTun:
		n.tunLink = link
		n.sendTunConfigToLink(link)
		std.RequestLocked(n.W, n.ID, link)
		changedInput = true
	case port == n.dnsp && portDirection == "left" && linkType == dnsnodes.TypeDNS:
		n.sendDNSToLink(link)
	case port == n.netp && portDirection == "right" && linkType == nodekit.TypeNetwork:
		n.unsubscribeManagedNetworkMTU()
		n.networkPayload = links.NetworkPayload{}
		n.netLink = link
		std.RequestLocked(n.W, n.ID, link)
		changedInput = true
	}
	if changedInput {
		n.scheduleReconcile(true)
	}
	return nil
}

func (n *managedAmneziaNode) OnLinkRemoved(link, port uint64, linkType, portDirection string) error {
	changedInput := false
	switch {
	case port == n.tunp && portDirection == "left" && linkType == nodekit.TypeTun && link == n.tunLink:
		n.tunLink = 0
		n.tun = nil
		changedInput = true
	case port == n.dnsp && portDirection == "left" && linkType == dnsnodes.TypeDNS:
		n.dnsOutputs.Close(link)
	case port == n.netp && portDirection == "right" && linkType == nodekit.TypeNetwork && link == n.netLink:
		n.unsubscribeManagedNetworkMTU()
		n.netLink = 0
		n.network = nil
		n.networkPayload = links.NetworkPayload{}
		changedInput = true
	}
	if changedInput {
		// An explicit detach ends the registration, even if a new link
		// arrives before the worker observes the missing input.
		n.resetEpoch++
		n.scheduleReconcile(true)
	}
	return nil
}

func (n *managedAmneziaNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.tunp && receiverPortDirection == "left" && linkType == nodekit.TypeTun {
		if std.IsRequest(event.Payload) {
			n.sendTunConfigToLink(event.Link)
			return nil
		}
		if event.Link != n.tunLink {
			return nil
		}
		next, changed := nodekit.AcceptTunPayload(n.W, n.ID, event, n.tunLink, n.tun)
		if changed {
			n.tun = next
			n.scheduleReconcile(true)
		}
		return nil
	}
	if event.ReceiverPort == n.netp && receiverPortDirection == "right" && linkType == nodekit.TypeNetwork {
		if std.IsRequest(event.Payload) || event.Link != n.netLink {
			return nil
		}
		previous := n.networkPayload
		nextPayload, change := links.AcceptNetworkUpdate(n.W, n.ID, event, previous)
		if change != links.NetworkUnchanged {
			n.network = nextPayload.Network
			n.networkPayload = nextPayload
			if change == links.NetworkUpdated &&
				links.SameDatagramMTUProvider(previous.DatagramMTU, nextPayload.DatagramMTU) &&
				previous.CapabilityRevision == nextPayload.CapabilityRevision {
				return nil
			}
			n.setManagedNetworkMTU(nextPayload.DatagramMTU, nextPayload.CapabilityRevision)
			// VLESS uses a stream even for XUDP. Only a replacement
			// carrier needs to interrupt the import or active DNS links.
			if change == links.NetworkReplaced || !n.config.useVLESS {
				n.scheduleReconcile(true)
			}
		}
		return nil
	}
	if event.ReceiverPort == n.dnsp && receiverPortDirection == "left" &&
		linkType == dnsnodes.TypeDNS && std.IsRequest(event.Payload) {
		n.refreshDNSLink(event.Link)
	}
	return nil
}

func (n *managedAmneziaNode) OnInbox(message pasta.InboxMessage) error {
	switch msg := message.Payload.(type) {
	case managedAmneziaRuntimeResult:
		n.handleRuntimeResult(msg)
	case managedAmneziaRetry:
		n.handleRetry(msg)
	case managedAmneziaStats:
		if msg.generation == n.generation.Load() {
			n.runtimeStats = msg.stats
			n.sendStatusBlock()
		}
	case managedAmneziaTunFailure:
		n.handleTunFailure(msg)
	case managedAmneziaMTUChanged:
		n.handleManagedNetworkMTUChanged(msg)
	case storage.SecretValueChanged:
		n.handleSecretChanged(msg)
	case storage.TlsConfigChanged:
		n.handleTLSConfigChanged(msg)
	}
	return nil
}

// handleTunFailure handles a terminal failure from the exact data-plane TUN
// that is still current. It keeps the negotiated service profile and requests
// a replacement graph payload so recovery does not register a second key.
func (n *managedAmneziaNode) handleTunFailure(msg managedAmneziaTunFailure) {
	if msg.observer == nil || msg.err == nil || msg.generation != n.generation.Load() {
		return
	}
	if !n.managedMu.TryLock() {
		n.deferTunFailure(msg)
		return
	}
	current := msg.generation == n.generation.Load() &&
		msg.tunGeneration != 0 && msg.tunGeneration == n.runtimeTunGeneration &&
		msg.runtimeID != 0 && msg.runtimeID == n.runtimeID &&
		msg.observer == n.runtimeTunObserver && n.hasDataPlaneLocked()
	n.managedMu.Unlock()
	if !current {
		return
	}

	n.logDebugf(
		"Amnezia TUN input failed; requesting replacement: generation=%d runtime=%d error=%v",
		msg.generation, msg.runtimeID, msg.err,
	)
	n.tun = nil
	n.scheduleReconcile(true)
	if n.tunLink != 0 {
		std.RequestLocked(n.W, n.ID, n.tunLink)
	}
}

func (n *managedAmneziaNode) deferTunFailure(msg managedAmneziaTunFailure) {
	if n.W == nil || n.ID == 0 {
		return
	}
	go func() {
		timer := time.NewTimer(10 * time.Millisecond)
		defer timer.Stop()
		<-timer.C
		n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: msg})
	}()
}

func (n *managedAmneziaNode) OnFormularMsg(message any) error {
	switch msg := message.(type) {
	case formular.FormApplyMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.BlockID == "config" {
			return n.commitConfig(msg.Values)
		}
	case formular.FieldValidateMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.Field.BlockID == "config" {
			n.validateConfigField(msg)
		}
	case formular.ButtonPressMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.BlockID == amneziaCaptchaBlockID &&
			msg.ButtonID == amneziaCaptchaButtonID {
			n.showCaptchaDialog()
		}
	case formular.DialogResponseMessage:
		n.handleCaptchaResponse(msg)
	}
	return nil
}

func (n *managedAmneziaNode) OnSave(cfg configer.Config) error {
	return nodekit.SaveConfigMap(cfg, n.config.values(), readManagedAmneziaConfig(nil).values())
}

func (n *managedAmneziaNode) commitConfig(values map[string]any) error {
	next := n.config
	applyManagedAmneziaConfigValues(&next, values)
	if err := validateManagedAmneziaConfig(next); err != nil {
		n.formError = err.Error()
		n.sendForcedMenuSnapshot()
		_ = n.updateLabel()
		return nil
	}
	if next == n.config {
		n.formError = ""
		n.sendForcedMenuSnapshot()
		return nil
	}
	tlsChanged := next.tlsConfigName != n.config.tlsConfigName
	if next.useVLESS != n.config.useVLESS {
		n.profileStatus = amneziaProfileStatus{}
	}
	n.config = next
	n.formError = ""
	if tlsChanged {
		n.refreshTLSConfig()
		n.tlsRevision++
	}
	n.scheduleReconcile(true)
	n.sendForcedMenuSnapshot()
	return nil
}

func (n *managedAmneziaNode) validateConfigField(msg formular.FieldValidateMessage) {
	next := n.config
	applyManagedAmneziaConfigValues(&next, map[string]any{msg.Field.FieldID: msg.Value})
	var err error
	switch msg.Field.FieldID {
	case fieldConnectionSecret:
		err = n.validateConnectionSecret(next.connectionSecret)
	case fieldGatewayPublicKeySecret:
		err = n.validateGatewayPublicKeySecret(next.gatewayPublicKeySecret)
	default:
		err = validateManagedAmneziaConfigField(next, msg.Field.FieldID)
	}
	nodekit.SendNodeFieldStatus(n.W, n.ID, msg.Field, err)
}

func (n *managedAmneziaNode) validateConnectionSecret(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("connection secret is required")
	}
	value, err := n.readSecret(name, n.currentNodeName())
	if err != nil {
		return err
	}
	_, err = wgoamnezia.ParseInput(value)
	return err
}

func (n *managedAmneziaNode) validateGatewayPublicKeySecret(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	_, err := n.readSecret(name, n.currentNodeName())
	return err
}

func (n *managedAmneziaNode) handleSecretChanged(msg storage.SecretValueChanged) {
	previous := strings.TrimSpace(msg.SecretNamePrev)
	next := strings.TrimSpace(msg.SecretNameNew)
	relevant := false
	if n.config.connectionSecret == previous || n.config.connectionSecret == next {
		relevant = true
		if n.config.connectionSecret == previous && next != "" {
			n.config.connectionSecret = next
		}
	}
	if n.config.gatewayPublicKeySecret == previous || n.config.gatewayPublicKeySecret == next {
		relevant = true
		if n.config.gatewayPublicKeySecret == previous && next != "" {
			n.config.gatewayPublicKeySecret = next
		}
	}
	if relevant {
		n.sendForcedMenuSnapshot()
		n.scheduleReconcile(true)
	}
}

func (n *managedAmneziaNode) handleTLSConfigChanged(msg storage.TlsConfigChanged) {
	next, relevant := nodekit.HandleTLSConfigChanged(n.config.tlsConfigName, n.tlsConfigEffective, msg)
	if !relevant {
		n.sendConfigBlock()
		return
	}
	n.config.tlsConfigName = next
	n.refreshTLSConfig()
	n.tlsRevision++
	n.sendForcedMenuSnapshot()
	n.scheduleReconcile(true)
}

func (n *managedAmneziaNode) refreshTLSConfig() {
	result, err := nodekit.ResolveTLSClientConfig(&n.Base, n.config.tlsConfigName)
	n.tlsConfig = result.Config
	n.tlsConfigEffective = result.EffectiveName
	n.tlsConfigErr = ""
	if err != nil {
		n.tlsConfigErr = err.Error()
	}
}

func (n *managedAmneziaNode) currentNodeName() string {
	if n.W != nil && n.ID != 0 {
		if snapshot, ok := n.W.NodeSnapshotLocked(n.ID); ok {
			return snapshot.Name
		}
	}
	return n.nodeName
}

func (n *managedAmneziaNode) scheduleReconcile(invalidate bool) {
	if !n.on {
		return
	}
	n.cancelRetry()
	n.startReconcile(invalidate)
}

func (n *managedAmneziaNode) startReconcile(invalidate bool) {
	if n.W == nil || n.ID == 0 {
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
		captchaCleared := n.captchaPrompt != nil && n.captchaResponse == nil
		if captchaCleared {
			n.clearCaptchaPrompt()
		}
		n.pending = true
		n.runtimeReady = false
		n.runtimeStats = wgdevice.RuntimeStats{}
		n.runtimeError = ""
		// A detached DNS output must not keep using the previous profile while
		// this generation negotiates or activates its replacement.
		n.dnsOutputs.InvalidateAllLocked(n.W, n.ID)
		n.dnsProvider = nil
		if captchaCleared {
			n.sendForcedMenuSnapshot()
		}
	}
	_ = n.updateLabel()
	n.sendStatusBlock()
	request := managedAmneziaRuntimeRequest{
		on:         n.on,
		resetEpoch: n.resetEpoch,
		generation: generation,
		config:     n.config, tunLinked: n.tunLink != 0, tun: n.tun,
		networkLinked: n.netLink != 0, network: n.network,
		networkMTURevision: n.networkMTURevision,
		tlsConfig:          nodekit.CloneTLSClientConfig(n.tlsConfig), tlsConfigErr: n.tlsConfigErr,
		tlsRevision: n.tlsRevision, nodeName: n.currentNodeName(), ctx: ctx,
		captcha: n.captchaResponse,
	}
	n.captchaResponse = nil
	if err := n.SpawnWorker("Amnezia reconcile", func() {
		result, ok := n.reconcile(request)
		if ok {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: result})
		}
	}); err != nil {
		cancel()
		if !request.on {
			// Shutdown must still release a live device if the spawner cannot
			// accept work. An On worker can handle this epoch first.
			go func() {
				n.managedMu.Lock()
				n.closeForResetLocked(request.resetEpoch)
				n.managedMu.Unlock()
				n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: managedAmneziaRuntimeResult{generation: generation}})
			}()
			return
		}
		n.W.SendInboxLocked(pasta.InboxMessage{ReceiverNode: n.ID, Payload: managedAmneziaRuntimeResult{
			generation: generation,
			err:        err,
		}})
	}
}

func (n *managedAmneziaNode) cancelCurrentRun() {
	n.cancelMu.Lock()
	if n.cancelRun != nil {
		n.cancelRun()
		n.cancelRun = nil
	}
	n.cancelMu.Unlock()
}

func (n *managedAmneziaNode) handleRuntimeResult(msg managedAmneziaRuntimeResult) {
	if msg.generation != n.generation.Load() {
		return
	}
	n.pending = false
	n.runtimeReady = false
	n.inputFormat = msg.format
	n.profileStatus = msg.profile
	n.runtimeStats = msg.stats
	if msg.installationUUID != "" {
		n.installationUUID = msg.installationUUID
	}
	n.runtimeError = ""
	hadCaptcha := n.captchaPrompt != nil
	if msg.err != nil {
		n.clearCaptchaPrompt()
		n.runtimeError = msg.err.Error()
		if n.Logger != nil {
			n.Logger.Errf("Amnezia node error: %v", msg.err)
		}
		n.profileStatus = amneziaProfileStatus{}
		n.runtimeStats = wgdevice.RuntimeStats{}
		n.dnsOutputs.InvalidateAllLocked(n.W, n.ID)
		n.dnsProvider = nil
		n.sendTunConfig()
		if msg.retry {
			n.scheduleRetry(msg.generation)
		} else {
			n.cancelRetry()
		}
	} else if msg.captcha != nil {
		n.cancelRetry()
		n.setCaptchaPrompt(msg.captcha)
		n.profileStatus = amneziaProfileStatus{}
		n.runtimeStats = wgdevice.RuntimeStats{}
		n.dnsOutputs.InvalidateAllLocked(n.W, n.ID)
		n.dnsProvider = nil
		n.sendTunConfig()
	} else if msg.waitingForTun || msg.waitingForNetwork {
		n.cancelRetry()
		n.clearCaptchaPrompt()
		// A worker can retire a failed observer before its failure reaches
		// the inbox. Request a replacement for that dead input here. A nil
		// payload already means the provider knows about the gap.
		if msg.waitingForTun && n.tun != nil && n.tunLink != 0 {
			n.tun = nil
			std.RequestLocked(n.W, n.ID, n.tunLink)
		}
	} else if msg.prepared {
		n.cancelRetry()
		n.clearCaptchaPrompt()
		// Configure the graph TUN before starting either data plane. A provider
		// can synchronously replace its TUN and advance the generation here. The
		// next reconcile attaches to the final configured TUN.
		if !n.markRuntimeTunConfigured(msg.runtimeID) {
			return
		}
		n.sendProfileTunConfig(msg.profile)
		if msg.generation != n.generation.Load() {
			return
		}
		// Some providers apply configuration without replacing their TUN. Run
		// the activation phase explicitly when no replacement event did it.
		n.scheduleReconcile(false)
		return
	} else if msg.ready {
		n.cancelRetry()
		n.clearCaptchaPrompt()
		n.runtimeReady = true
		n.dnsProvider = msg.dns
		// A previous activation error or interaction can withdraw the TUN
		// configuration while the negotiated profile stays reusable. Publish the
		// successful runtime's desired configuration again. Equivalent consumers
		// ignore it, while a consumer that applied the withdrawal converges back
		// to the profile addresses, routes, MTU, and DNS.
		n.sendProfileTunConfig(msg.profile)
		n.sendDNSAll()
	} else {
		n.cancelRetry()
		n.clearCaptchaPrompt()
		n.profileStatus = amneziaProfileStatus{}
		n.runtimeStats = wgdevice.RuntimeStats{}
		n.dnsOutputs.InvalidateAllLocked(n.W, n.ID)
		n.dnsProvider = nil
		n.sendTunConfig()
	}
	_ = n.updateLabel()
	if hadCaptcha || n.captchaPrompt != nil {
		n.sendForcedMenuSnapshot()
	} else {
		n.sendStatusBlock()
	}
}

func (n *managedAmneziaNode) scheduleRetry(generation uint64) {
	if n.W == nil || n.ID == 0 || generation != n.generation.Load() {
		return
	}
	n.retryMu.Lock()
	if n.retryCancel != nil {
		n.retryMu.Unlock()
		return
	}
	delay := n.retryDelay
	if delay <= 0 {
		delay = managedAmneziaRetryInitialDelay
	}
	n.retryDelay = min(delay*2, managedAmneziaRetryMaxDelay)
	cancel := make(chan struct{})
	n.retryCancel = cancel
	n.retryMu.Unlock()

	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-cancel:
			return
		}
		n.retryMu.Lock()
		if n.retryCancel != cancel {
			n.retryMu.Unlock()
			return
		}
		n.retryCancel = nil
		n.retryMu.Unlock()
		n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: managedAmneziaRetry{generation: generation}})
	}()
}

func (n *managedAmneziaNode) handleRetry(msg managedAmneziaRetry) {
	if !n.on || msg.generation != n.generation.Load() {
		return
	}
	n.startReconcile(true)
}

func (n *managedAmneziaNode) cancelRetry() {
	n.retryMu.Lock()
	if n.retryCancel != nil {
		close(n.retryCancel)
		n.retryCancel = nil
	}
	n.retryDelay = managedAmneziaRetryInitialDelay
	n.retryMu.Unlock()
}

// markRuntimeTunConfigured advances only the negotiated runtime named by the
// result. A late result must not create a device for a replacement profile.
func (n *managedAmneziaNode) markRuntimeTunConfigured(runtimeID uint64) bool {
	n.managedMu.Lock()
	defer n.managedMu.Unlock()
	if runtimeID == 0 || runtimeID != n.runtimeID || n.runtimeClient == nil ||
		n.runtimeConfig == nil || n.hasDataPlaneLocked() {
		return false
	}
	n.runtimeTunConfigured = true
	return true
}

func (n *managedAmneziaNode) sendTunConfig() {
	if n.tunLink == 0 {
		return
	}
	n.sendTunConfigToLink(n.tunLink)
}

func (n *managedAmneziaNode) sendTunConfigToLink(link uint64) {
	if n.W == nil || n.ID == 0 || link == 0 || link != n.tunLink {
		return
	}
	if !n.runtimeReady {
		nodekit.EmitTunConfig(n.W, n.ID, link, nodekit.TunConfig{})
		return
	}
	n.sendProfileTunConfig(n.profileStatus)
}

func (n *managedAmneziaNode) sendProfileTunConfig(profile amneziaProfileStatus) {
	if n.W == nil || n.ID == 0 || n.tunLink == 0 {
		return
	}
	nodekit.EmitTunConfig(n.W, n.ID, n.tunLink, nodekit.TunConfig{
		Addrs:         append([]string(nil), profile.addresses...),
		Routes:        append([]string(nil), profile.allowedIPs...),
		MTU:           profile.mtu,
		MTUConstraint: cloneMTUConstraint(profile.mtuConstraint),
		DNS:           firstAmneziaDNS(profile.dns),
	})
}

func cloneMTUConstraint(constraint *links.MTUConstraint) *links.MTUConstraint {
	if constraint == nil {
		return nil
	}
	clone := constraint.Clone()
	return &clone
}

func (n *managedAmneziaNode) sendDNSAll() {
	n.dnsOutputs.SendPortLocked(n.W, n.ID, n.dnsp, n.dnsProvider)
}

func (n *managedAmneziaNode) sendDNSToLink(link uint64) {
	n.dnsOutputs.SendLocked(n.W, n.ID, link, n.dnsProvider)
}

func (n *managedAmneziaNode) refreshDNSLink(link uint64) {
	n.dnsOutputs.RefreshLocked(n.W, n.ID, link, n.dnsProvider)
}

func (n *managedAmneziaNode) stateText() string {
	switch {
	case !n.on && n.pending:
		return "stopping"
	case !n.on:
		return "disabled"
	case n.formError != "" || n.runtimeError != "":
		return "error"
	case n.captchaPrompt != nil:
		return "waiting for captcha"
	case n.config.connectionSecret == "":
		return "waiting for connection secret"
	case n.tunLink == 0:
		return "waiting for TUN"
	case n.netLink == 0:
		return "waiting for network"
	case n.pending || !nodekit.TunIsReady(n.tun) || !nodekit.NetworkIsReady(n.network):
		return "starting"
	case n.runtimeReady:
		return "up"
	default:
		return "starting"
	}
}

func (n *managedAmneziaNode) updateLabel() error {
	state := n.stateText()
	if state != n.loggedState {
		n.logDebugf("Amnezia state changed: previous=%q current=%q", n.loggedState, state)
		n.loggedState = state
	}
	return n.SetLabel(state)
}

func (n *managedAmneziaNode) stopRuntime() {
	n.managedMu.Lock()
	n.closeRuntimeLocked()
	n.managedMu.Unlock()
}

func (n *managedAmneziaNode) readSecret(name, nodeName string) (string, error) {
	if n.secrets == nil {
		return "", errors.New("secret storage is unavailable")
	}
	secret, err := n.secrets.GetSecret(name, nodeName)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(secret.Value) == "" {
		return "", errors.New("secret is empty")
	}
	return secret.Value, nil
}

func (n *managedAmneziaNode) logDebugf(format string, args ...any) {
	if n.Logger != nil {
		n.Logger.Debugf(format, args...)
	}
}
