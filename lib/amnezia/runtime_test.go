package amnezianodes

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"
	wgdevice "github.com/asciimoth/wgo/device"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
)

func TestAmneziaServiceReconcileTracksRuntimeChanges(t *testing.T) {
	device, controller, privateKey := newAmneziaTestController(t)
	apiNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = apiNetwork.Close() })
	peerKey := amneziaTestPrivateKey(t).PublicKey()
	profile := amneziaTestProfile(privateKey.PublicKey(), peerKey, "de")
	profile.HostName = "vpn.example.test"
	secrets := &amneziaTestSecrets{values: map[string]string{
		"connection": amneziaTestActivationKey(t, "first"),
	}}
	recorder := &amneziaClientRecorder{profile: profile}
	node := &amneziaNode{
		secrets: secrets,
		config: amneziaConfig{
			enabled: true, connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)

	req := amneziaRuntimeRequest{
		config: node.config, controller: controller, network: apiNetwork,
		tlsConfig:   &tls.Config{ServerName: "gateway.test", MinVersion: tls.VersionTLS13},
		tlsRevision: 1, nodeName: "Amnezia", ctx: context.Background(),
	}
	result := runAmneziaReconcile(t, node, &req)
	if !result.ready || !result.requiresNetwork || result.format != wgoamnezia.InputFormatServiceKey {
		t.Fatalf("first reconcile result = %#v", result)
	}
	if recorder.count() != 1 {
		t.Fatalf("client imports = %d, want 1", recorder.count())
	}
	if recorder.negotiation(0).ServiceProtocol != wgoamnezia.ServiceProtocolAWG {
		t.Fatal("AmneziaCtrl must explicitly request a WireGuard profile")
	}
	assertAmneziaPeer(t, device, peerKey, true)
	firstUUID := recorder.option(0).Metadata.InstallationUUID
	if firstUUID == "" {
		t.Fatal("client received an empty installation UUID")
	}
	if result.installationUUID != firstUUID {
		t.Fatalf("status installation UUID = %q, want %q", result.installationUUID, firstUUID)
	}

	// An equivalent reconcile must keep the live tracked peer and must not
	// negotiate another profile.
	result = runAmneziaReconcile(t, node, &req)
	if recorder.count() != 1 {
		t.Fatalf("equivalent reconcile imports = %d, want 1", recorder.count())
	}
	if result.installationUUID != firstUUID {
		t.Fatalf("reused installation UUID = %q, want %q", result.installationUUID, firstUUID)
	}

	secrets.values["connection"] = amneziaTestActivationKey(t, "second")
	runAmneziaReconcile(t, node, &req)
	if recorder.count() != 2 {
		t.Fatalf("changed connection secret imports = %d, want 2", recorder.count())
	}
	if got := recorder.option(1).Metadata.InstallationUUID; got != firstUUID {
		t.Fatalf("installation UUID changed from %q to %q", firstUUID, got)
	}

	req.tlsRevision++
	req.tlsConfig = &tls.Config{ServerName: "replacement.test", MinVersion: tls.VersionTLS13}
	runAmneziaReconcile(t, node, &req)
	if recorder.count() != 3 {
		t.Fatalf("changed TLS config imports = %d, want 3", recorder.count())
	}
	transport, ok := recorder.option(2).HTTPClient.Transport.(interface{ CloseIdleConnections() })
	if !ok || transport == nil {
		t.Fatal("Amnezia client did not receive a dedicated HTTP transport")
	}

	req.config.serverCountryCode = "nl"
	runAmneziaReconcile(t, node, &req)
	if recorder.count() != 4 || recorder.negotiation(3).ServerCountryCode != "nl" {
		t.Fatalf("country update imports=%d options=%#v", recorder.count(), recorder.negotiation(3))
	}

	// A service profile cannot remain installed without its API network.
	req.network = nil
	result = runAmneziaReconcile(t, node, &req)
	if result.ready || !result.requiresNetwork || result.err != nil {
		t.Fatalf("detached API network result = %#v", result)
	}
	assertAmneziaPeer(t, device, peerKey, false)

	req.network = apiNetwork
	result = runAmneziaReconcile(t, node, &req)
	if !result.ready || recorder.count() != 5 {
		t.Fatalf("reattached API network result=%#v imports=%d", result, recorder.count())
	}
	assertAmneziaPeer(t, device, peerKey, true)

	// Detaching the controller removes only this controller's tracked peer.
	req.controller = nil
	result = runAmneziaReconcile(t, node, &req)
	if result.wgReady || result.ready {
		t.Fatalf("detached controller result = %#v", result)
	}
	assertAmneziaPeer(t, device, peerKey, false)

	replacement := wgdevice.DetachDevice(device)
	req.controller = replacement
	result = runAmneziaReconcile(t, node, &req)
	if !result.ready || recorder.count() != 6 {
		t.Fatalf("reattached controller result=%#v imports=%d", result, recorder.count())
	}
	assertAmneziaPeer(t, device, peerKey, true)
}

func TestAmneziaSetsInterfaceAddressesBeforeTrackedPeerUpsert(t *testing.T) {
	device, controller, privateKey := newAmneziaTestController(t)
	apiNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = apiNetwork.Close() })
	peerKey := amneziaTestPrivateKey(t).PublicKey()
	profile := amneziaTestProfile(privateKey.PublicKey(), peerKey, "de")
	node := &amneziaNode{
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "ordered"),
		}},
		config: amneziaConfig{
			enabled: true, connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: (&amneziaClientRecorder{profile: profile}).factory,
	}
	t.Cleanup(node.stopRuntime)

	interfaceConfigApplied := false
	req := amneziaRuntimeRequest{
		config: node.config, controller: controller, network: apiNetwork,
		nodeName: "Amnezia", ctx: context.Background(),
		setInterfaceConfig: func(_ context.Context, generation uint64, addresses, routes []string, dns string, mtu int) error {
			if generation != node.generation.Load() {
				t.Fatalf("interface config generation = %d, want %d", generation, node.generation.Load())
			}
			if !slices.Equal(addresses, profile.Interface.Addresses) {
				t.Fatalf("interface addresses = %v, want %v", addresses, profile.Interface.Addresses)
			}
			if !slices.Equal(routes, profile.Peer.AllowedIPs) {
				t.Fatalf("interface routes = %v, want %v", routes, profile.Peer.AllowedIPs)
			}
			if dns != profile.Interface.DNS[0] {
				t.Fatalf("interface DNS = %q, want %q", dns, profile.Interface.DNS[0])
			}
			if mtu != profile.Interface.MTU {
				t.Fatalf("interface MTU = %d, want %d", mtu, profile.Interface.MTU)
			}
			if _, found := device.PeerSpec(peerKey); found {
				t.Fatal("tracked peer exists before interface addresses are applied")
			}
			interfaceConfigApplied = true
			return nil
		},
	}
	result := runAmneziaReconcile(t, node, &req)
	if !result.ready || !interfaceConfigApplied {
		t.Fatalf("reconcile result = %#v, interface config applied = %t", result, interfaceConfigApplied)
	}
	assertAmneziaPeer(t, device, peerKey, true)
}

func TestAmneziaCtrlRejectsVLESSGuest(t *testing.T) {
	_, controller, _ := newAmneziaTestController(t)
	node := &amneziaNode{secrets: &amneziaTestSecrets{values: map[string]string{
		"guest": testAmneziaVLESSGuest(t),
	}}}
	t.Cleanup(node.stopRuntime)
	if err := node.validateConnectionSecret("guest"); err == nil {
		t.Fatal("AmneziaCtrl accepted a VLESS guest in the menu")
	}
	result, ok := node.reconcile(amneziaRuntimeRequest{
		ctx: t.Context(), controller: controller, generation: node.generation.Add(1),
		config: amneziaConfig{enabled: true, connectionSecret: "guest"},
	})
	if !ok || result.err == nil || !strings.Contains(result.err.Error(), "VLESS") || node.runtimeSession != nil {
		t.Fatal("expected the controller to reject VLESS before setting up a peer")
	}
}

func TestAmneziaNativeConfigDoesNotRequireAPIConnection(t *testing.T) {
	device, controller, privateKey := newAmneziaTestController(t)
	peerKey := amneziaTestPrivateKey(t).PublicKey()
	input := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.30.0.2/32

[Peer]
PublicKey = %s
Endpoint = 127.0.0.1:51820
AllowedIPs = 0.0.0.0/0
`, privateKey.Base64(), peerKey.Base64())
	node := &amneziaNode{
		secrets:   &amneziaTestSecrets{values: map[string]string{"native": input}},
		config:    amneziaConfig{enabled: true, connectionSecret: "native"},
		newClient: func(wgoamnezia.ClientOptions) (Client, error) { return nil, errors.New("unexpected client creation") },
	}
	t.Cleanup(node.stopRuntime)
	req := amneziaRuntimeRequest{config: node.config, controller: controller, nodeName: "Amnezia", ctx: context.Background()}
	result := runAmneziaReconcile(t, node, &req)
	if !result.ready || result.requiresNetwork || result.format != wgoamnezia.InputFormatNativeConfig {
		t.Fatalf("native reconcile result = %#v", result)
	}
	assertAmneziaPeer(t, device, peerKey, true)
	firstSession := node.runtimeSession

	apiNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = apiNetwork.Close() })
	req.network = apiNetwork
	runAmneziaReconcile(t, node, &req)
	if node.runtimeSession != firstSession {
		t.Fatal("API network attachment rebuilt a native-config session")
	}
	req.network = nil
	runAmneziaReconcile(t, node, &req)
	if node.runtimeSession != firstSession {
		t.Fatal("API network detachment rebuilt a native-config session")
	}
}

func TestAmneziaDebugLogsIncludeUUIDAndRedactSecrets(t *testing.T) {
	_, controller, privateKey := newAmneziaTestController(t)
	apiNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = apiNetwork.Close() })

	peerKey := amneziaTestPrivateKey(t).PublicKey()
	profile := amneziaTestProfile(privateKey.PublicKey(), peerKey, "de")
	profile.HostName = "vpn.example.test"
	profile.Interface.PrivateKey = privateKey.Base64()
	presharedKey := amneziaTestPrivateKey(t).Base64()
	profile.Peer.PresharedKey = presharedKey

	connectionValue := amneziaTestActivationKey(t, "api-secret-value")
	gatewayKeyValue := "gateway-public-key-secret-value"
	secrets := &amneziaTestSecrets{values: map[string]string{
		"connection-name":  connectionValue,
		"gateway-key-name": gatewayKeyValue,
	}}
	recorder := &amneziaClientRecorder{profile: profile}
	logFactory := logging.NewDebugLogFactory(256)
	node := &amneziaNode{
		Base:    nodekit.Base{Logger: logFactory.NodeLogger(42, NodeTypeAmneziaCtrl)},
		secrets: secrets,
		config: amneziaConfig{
			enabled: true, connectionSecret: "connection-name", serverCountryCode: "de",
			gatewayURL: "https://user:gateway-password@gateway.test/", gatewayPublicKeySecret: "gateway-key-name",
		},
		newClient: recorder.factory,
	}
	req := amneziaRuntimeRequest{
		config: node.config, controller: controller, network: apiNetwork,
		tlsConfig: &tls.Config{MinVersion: tls.VersionTLS13}, nodeName: "Amnezia", ctx: context.Background(),
	}
	result := runAmneziaReconcile(t, node, &req)
	node.stopRuntime()

	var messages strings.Builder
	for _, entry := range logFactory.Drain() {
		messages.WriteString(entry.Message)
		messages.WriteByte('\n')
	}
	logs := messages.String()
	for _, expected := range []string{
		result.installationUUID,
		peerKey.Base64(),
		"API client state changed",
		"API client profile received",
		`name="test-profile"`,
		`hostname="vpn.example.test"`,
		`endpoint_host="127.0.0.1"`,
		`country="de"`,
		"tracked peer upsert complete",
	} {
		if !strings.Contains(logs, expected) {
			t.Errorf("debug logs do not contain %q\nlogs:\n%s", expected, logs)
		}
	}
	for _, secret := range []string{
		connectionValue,
		privateKey.Base64(),
		presharedKey,
		gatewayKeyValue,
		"gateway-password",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("debug logs expose secret %q", secret)
		}
	}
}

func TestAmneziaWGDebugSummaryRedactsHeaderProtectionKey(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0xa7}, 32)
	var key wgdevice.AmneziaWGHeaderProtectionKey
	copy(key[:], rawKey)
	summary := amneziaWGDebugSummary(&wgdevice.AmneziaWGConfig{HeaderProtectionKey: key})
	if !strings.Contains(summary, "header_protection_key_configured=true") {
		t.Fatalf("summary does not report configured header protection: %s", summary)
	}
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(rawKey),
		fmt.Sprintf("%x", rawKey),
	} {
		if strings.Contains(summary, encoded) {
			t.Fatalf("summary exposes header protection key %q", encoded)
		}
	}
}

func TestAmneziaCaptchaIsAnExplicitError(t *testing.T) {
	err := amneziaImportError(&wgoamnezia.InteractionRequiredError{
		Request: wgoamnezia.InteractionRequest{Kind: wgoamnezia.InteractionCaptcha},
	})
	if !errors.Is(err, ErrCaptchaUnsupported) {
		t.Fatalf("captcha error = %v, want %v", err, ErrCaptchaUnsupported)
	}
}

func TestAmneziaHTTPTransportClonesTLSConfig(t *testing.T) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	transport := amneziaHTTPTransport(nil, tlsConfig)
	defer transport.CloseIdleConnections()
	if transport.TLSClientConfig == nil || transport.TLSClientConfig == tlsConfig {
		t.Fatal("HTTP transport did not clone the selected TLS config")
	}
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("minimum TLS version = %d, want %d", transport.TLSClientConfig.MinVersion, tls.VersionTLS13)
	}
}

func TestAmneziaPreConnectUsesGraphNetwork(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	listener, err := network.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	serverErr := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = connection.Close() }()
		request := make([]byte, 2)
		if _, readErr := io.ReadFull(connection, request); readErr != nil {
			serverErr <- readErr
			return
		}
		if string(request) != "\xaa\xbb" {
			serverErr <- fmt.Errorf("request = %x", request)
			return
		}
		_, writeErr := connection.Write([]byte{0xcc, 0xdd})
		serverErr <- writeErr
	}()

	err = executePreConnectActions(context.Background(), network, []wgoamnezia.PreConnectAction{{
		Protocol: "tcp", Endpoint: listener.Addr().String(), Timeout: time.Second,
		PayloadSpec: "<b 0xaabb>", ExpectedResponseSpec: "<b 0xccdd>",
	}})
	if err != nil {
		t.Fatalf("execute pre-connect action: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("pre-connect server: %v", err)
	}
}

func runAmneziaReconcile(t *testing.T, node *amneziaNode, req *amneziaRuntimeRequest) amneziaRuntimeResult {
	t.Helper()
	req.generation = node.generation.Add(1)
	result, ok := node.reconcile(*req)
	if !ok {
		t.Fatal("reconcile returned a stale result")
	}
	if result.err != nil {
		t.Fatalf("reconcile: %v", result.err)
	}
	return result
}

func assertAmneziaPeer(t *testing.T, device *wgdevice.Device, key wgdevice.NoisePublicKey, want bool) {
	t.Helper()
	spec, found := device.PeerSpec(key)
	if found != want {
		t.Fatalf("peer found = %t, want %t", found, want)
	}
	if found && (spec.Endpoint == nil || spec.Endpoint.Transport != wgdevice.DefaultTransportID) {
		t.Fatalf("peer endpoint = %#v, want WireGuard default transport", spec.Endpoint)
	}
}

func amneziaTestActivationKey(t *testing.T, apiKey string) string {
	t.Helper()
	encoded, err := wgoamnezia.EncodeActivationKey(wgoamnezia.ActivationKey{
		Name: "test", ConfigVersion: 2,
		APIConfig: wgoamnezia.ActivationAPIConfig{ServiceType: "vpn", ServiceProtocol: "awg"},
		AuthData:  json.RawMessage(fmt.Sprintf(`{"api_key":%q}`, apiKey)),
	})
	if err != nil {
		t.Fatalf("encode activation key: %v", err)
	}
	return encoded
}

type amneziaTestSecrets struct {
	values map[string]string
}

func (s *amneziaTestSecrets) GetSecret(key, _ string) (storage.Secret, error) {
	value, ok := s.values[key]
	if !ok {
		return storage.Secret{}, storage.ErrSecretAccessDenied
	}
	return storage.Secret{Value: value}, nil
}

func (*amneziaTestSecrets) NewSecret(storage.Secret, string) (string, error) {
	return "", errors.New("not implemented")
}

type amneziaClientRecorder struct {
	mu           sync.Mutex
	profile      *wgoamnezia.Profile
	options      []wgoamnezia.ClientOptions
	negotiations []wgoamnezia.NegotiationOptions
}

func (r *amneziaClientRecorder) factory(options wgoamnezia.ClientOptions) (Client, error) {
	r.mu.Lock()
	r.options = append(r.options, options)
	r.mu.Unlock()
	return amneziaRecordingClient{owner: r}, nil
}

func (r *amneziaClientRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.negotiations)
}

func (r *amneziaClientRecorder) option(index int) wgoamnezia.ClientOptions {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.options[index]
}

func (r *amneziaClientRecorder) negotiation(index int) wgoamnezia.NegotiationOptions {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.negotiations[index]
}

type amneziaRecordingClient struct {
	owner *amneziaClientRecorder
}

func (c amneziaRecordingClient) ImportNonInteractive(_ context.Context, _ string, options wgoamnezia.NegotiationOptions) (*wgoamnezia.Profile, error) {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	c.owner.negotiations = append(c.owner.negotiations, options)
	copy := *c.owner.profile
	return &copy, nil
}
