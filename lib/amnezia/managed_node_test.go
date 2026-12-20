package amnezianodes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"
	wgdevice "github.com/asciimoth/wgo/device"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	wireguardnodes "github.com/asciimoth/almagest/lib/wireguard"
)

func TestAmneziaClassHasOnlyManagedPortsAndMenuFields(t *testing.T) {
	class := AmneziaClass{}
	if NodeTypeAmnezia != "almagest/Amnezia" || class.ClassName() != NodeTypeAmnezia {
		t.Fatalf("Amnezia class name = %q", class.ClassName())
	}
	params := class.DefaultNodeParams()
	if params.PrimaryType != wireguardnodes.TypeWGCtrl || len(params.InitialPorts) != 3 {
		t.Fatalf("default params = %#v", params)
	}
	if port := params.InitialPorts[0]; port.Direction != "left" || port.Name != "Tun" || len(port.Types) != 1 || port.Types[0] != nodekit.TypeTun {
		t.Fatalf("TUN port = %#v", port)
	}
	if port := params.InitialPorts[1]; port.Direction != "left" || port.Name != "DNS" || len(port.Types) != 1 || port.Types[0] != dnsnodes.TypeDNS {
		t.Fatalf("DNS port = %#v", port)
	}
	if port := params.InitialPorts[2]; port.Direction != "right" || port.Name != "Network" || len(port.Types) != 1 || port.Types[0] != nodekit.TypeNetwork {
		t.Fatalf("network port = %#v", port)
	}

	raw, err := class.NewNode(configer.NewMemory(map[string]any{
		fieldConnectionSecret:  "connection",
		fieldServerCountryCode: "DE",
		// A legacy/controller field must not become managed-node config.
		fieldConnectEvent: false,
	}))
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	node := raw.(*managedAmneziaNode)
	if err := node.OnInit(nil, nil, 0, NodeTypeAmnezia, &pasta.NodeInitData{Name: "Amnezia Service"}, false, false, false, false); err != nil {
		t.Fatalf("initialize node: %v", err)
	}
	if want := amneziaStorageID("Amnezia Service"); node.config.storageID != want {
		t.Fatalf("storage ID = %q, want %q", node.config.storageID, want)
	}
	if node.config.serverCountryCode != "de" {
		t.Fatalf("server country = %q, want de", node.config.serverCountryCode)
	}
	for _, id := range []string{
		fieldConnectionSecret,
		fieldUseVLESS,
		fieldServerCountryCode,
		nodekit.TLSConfigFieldID,
		fieldGatewayURL,
		fieldGatewayPublicKeySecret,
	} {
		item, ok := amneziaMenuItem(node.configBlock(), id)
		if !ok || item.Field == nil {
			t.Errorf("managed config field %q = %#v", id, item)
		}
		if (id == fieldConnectionSecret || id == fieldGatewayPublicKeySecret) && item.Selector != nodekit.SecretNameSelector {
			t.Errorf("managed secret field %q selector = %q, want %q", id, item.Selector, nodekit.SecretNameSelector)
		}
	}
	for _, id := range []string{fieldEnabled, fieldConnectEvent, "reconnect", "privateKey", "peers"} {
		if item, ok := amneziaMenuItem(node.configBlock(), id); ok {
			t.Errorf("unexpected managed config item %q = %#v", id, item)
		}
	}
	for _, id := range []string{
		"state", "inputFormat", "profile", "country", "addresses", "dns",
		"installationUUID", "rxBytes", "txBytes",
	} {
		item, ok := amneziaMenuItem(node.statusBlock(), id)
		if !ok || item.Field == nil || !item.Readonly {
			t.Errorf("managed status field %q = %#v", id, item)
		}
	}
	for _, id := range []string{"latestHandshake", "peerPublicKey", "allowedIPs", "peerActive", "peerConnected", "wireGuard"} {
		if item, ok := amneziaMenuItem(node.statusBlock(), id); ok {
			t.Errorf("unexpected managed status item %q = %#v", id, item)
		}
	}

	saved := configer.NewMemory(map[string]any{})
	if err := node.OnSave(saved); err != nil {
		t.Fatalf("save node: %v", err)
	}
	if _, err := saved.Get(configer.Path{fieldConnectEvent}); err == nil {
		t.Fatal("managed node persisted the controller connect-event setting")
	}
	for _, field := range []string{"privateKey", "privateKeySecret", "listenPort", "peers", "amneziaWG"} {
		if _, err := saved.Get(configer.Path{field}); err == nil {
			t.Errorf("managed node persisted WireGuard field %q", field)
		}
	}
}

func TestRetryableAmneziaImportError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "DNS lookup", err: &net.DNSError{Err: "not found", Name: "gateway.test", IsNotFound: true}, want: true},
		{name: "socket operation", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, want: true},
		{name: "deadline", err: context.DeadlineExceeded, want: true},
		{name: "truncated response", err: io.ErrUnexpectedEOF, want: true},
		{name: "invalid credential", err: errors.New("invalid activation key"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := retryableAmneziaImportError(tt.err); got != tt.want {
				t.Fatalf("retryableAmneziaImportError(%T) = %t, want %t", tt.err, got, tt.want)
			}
		})
	}
}

func TestManagedAmneziaRuntimeUsesEphemeralDeviceAndRotatesKey(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	secrets := &amneziaTestSecrets{values: map[string]string{
		"connection": amneziaTestActivationKey(t, "8f2c41d7a693b5e0"),
	}}
	peerKey := amneziaTestPrivateKey(t).PublicKey()
	recorder := &managedAmneziaClientRecorder{
		t: t, peerKey: peerKey,
		dnsByCountry: map[string][]string{
			"de": {"10.20.0.1"},
			"nl": {"10.20.0.3"},
		},
	}
	node := &managedAmneziaNode{
		secrets: secrets,
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on:     true,
		config: node.config, tunLinked: true, tun: tunSource, network: network,
		nodeName: "Amnezia", ctx: context.Background(),
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !prepared.prepared || prepared.ready || prepared.format != wgoamnezia.InputFormatServiceKey {
		t.Fatalf("prepared reconcile = %#v", prepared)
	}
	if node.runtimeDevice != nil || len(recorder.privateKeys) != 1 {
		t.Fatalf("first connection device_created=%t keys=%d", node.runtimeDevice != nil, len(recorder.privateKeys))
	}
	if !recorder.negotiations[0].ConnectEvent {
		t.Fatal("managed connection did not enable the connect event")
	}
	if recorder.options[0].Device != nil {
		t.Fatal("Amnezia client received a device before profile negotiation")
	}
	firstKey := recorder.privateKeys[0]
	if !node.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("prepared runtime could not be marked as TUN-configured")
	}
	req.tun = nil
	waiting := runManagedAmneziaReconcile(t, node, &req)
	if !waiting.waitingForTun || len(recorder.negotiations) != 1 || node.runtimeDevice != nil {
		t.Fatalf(
			"temporary TUN gap=%#v negotiations=%d device_created=%t",
			waiting, len(recorder.negotiations), node.runtimeDevice != nil,
		)
	}

	// Model the TUN replacement caused by publishing the negotiated interface
	// configuration. Activation must create only one device for the registered
	// profile key.
	replacementTun, replacementPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = replacementTun.Close()
		_ = replacementPeer.Close()
	})
	req.tun = replacementTun
	activated := runManagedAmneziaReconcile(t, node, &req)
	if !activated.ready || activated.prepared {
		t.Fatalf("activation reconcile = %#v", activated)
	}
	if node.runtimeDevice == nil || len(recorder.negotiations) != 1 {
		t.Fatal("TUN configuration replacement negotiated a second connection")
	}
	if activated.dns == nil || !dnsnodes.SameDNSInstance(activated.dns, node.runtimeDNS) {
		t.Fatal("activated runtime did not publish its tunnel DNS resolver")
	}
	firstDNS := activated.dns
	firstDevice := node.runtimeDevice
	if firstDevice.PrivateKey() != firstKey {
		t.Fatal("managed device did not receive the negotiated private key")
	}

	// An equivalent reconcile keeps the same live connection.
	reused := runManagedAmneziaReconcile(t, node, &req)
	if !reused.ready {
		t.Fatalf("equivalent reconcile = %#v", reused)
	}
	if node.runtimeDevice != firstDevice {
		t.Fatal("equivalent reconcile rebuilt the managed connection")
	}
	if !dnsnodes.SameDNSInstance(reused.dns, firstDNS) {
		t.Fatal("equivalent reconcile replaced the tunnel DNS resolver")
	}

	// A graph TUN replacement changes the device attachment, not the service
	// identity. Reuse the configured device and replace only its detached TUN.
	hotReplacementTun, hotReplacementPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = hotReplacementTun.Close()
		_ = hotReplacementPeer.Close()
	})
	req.tun = hotReplacementTun
	hotReplaced := runManagedAmneziaReconcile(t, node, &req)
	if !hotReplaced.ready || len(recorder.negotiations) != 1 {
		t.Fatalf("hot TUN replacement=%#v negotiations=%d", hotReplaced, len(recorder.negotiations))
	}
	if node.runtimeDevice != firstDevice || node.runtimeDevice.PrivateKey() != firstKey {
		t.Fatal("hot TUN replacement rebuilt the registered WireGuard identity")
	}
	if hotReplaced.dns == nil || dnsnodes.SameDNSInstance(hotReplaced.dns, firstDNS) ||
		!dnsnodes.DNSIsReady(hotReplaced.dns) {
		t.Fatal("hot TUN replacement did not publish a fresh ready tunnel DNS resolver")
	}
	if dnsnodes.DNSIsReady(firstDNS) {
		t.Fatal("hot TUN replacement left the old tunnel DNS resolver ready")
	}
	firstDNS = hotReplaced.dns

	// A material connection change creates a new zero-key device. The client
	// generates a new identity while it imports the new connection.
	req.config.serverCountryCode = "nl"
	secondPrepared := runManagedAmneziaReconcile(t, node, &req)
	if !secondPrepared.prepared || secondPrepared.ready || node.runtimeDevice != nil || len(recorder.privateKeys) != 2 {
		t.Fatalf("second prepared result=%#v device_created=%t keys=%d", secondPrepared, node.runtimeDevice != nil, len(recorder.privateKeys))
	}
	if recorder.privateKeys[1] == firstKey {
		t.Fatal("replacement connection reused the old WireGuard private key")
	}
	select {
	case <-firstDevice.Wait():
	default:
		t.Fatal("old WireGuard device remained open after rotation")
	}
	if dnsnodes.DNSIsReady(firstDNS) {
		t.Fatal("old tunnel DNS resolver remained ready after country change")
	}
	if !node.markRuntimeTunConfigured(secondPrepared.runtimeID) {
		t.Fatal("replacement runtime could not be marked as TUN-configured")
	}
	secondActivated := runManagedAmneziaReconcile(t, node, &req)
	if !secondActivated.ready || len(recorder.negotiations) != 2 || node.runtimeDevice == nil {
		t.Fatalf("second activation result=%#v negotiations=%d", secondActivated, len(recorder.negotiations))
	}
	if node.runtimeDevice == firstDevice {
		t.Fatal("material change reused the old WireGuard device")
	}
	if node.runtimeDevice.PrivateKey() != recorder.privateKeys[1] {
		t.Fatal("replacement device did not receive the new private key")
	}
	if secondActivated.dns == nil || dnsnodes.SameDNSInstance(secondActivated.dns, firstDNS) ||
		!dnsnodes.DNSIsReady(secondActivated.dns) {
		t.Fatal("country change did not publish a fresh ready tunnel DNS resolver")
	}
	if len(node.runtimeProfile.dns) != 1 || node.runtimeProfile.dns[0] != "10.20.0.3" {
		t.Fatalf("replacement country DNS servers = %v, want [10.20.0.3]", node.runtimeProfile.dns)
	}
	if !nodekit.TunIsReady(tunSource) || !nodekit.TunIsReady(replacementTun) {
		t.Fatal("device rotation consumed the graph-owned TUN")
	}
}

func TestManagedAmneziaRuntimeKeepsSuccessfulNegotiationAcrossStaleGeneration(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	recorder := &managedAmneziaClientRecorder{
		t:       t,
		peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	node := &managedAmneziaNode{
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "3a9e71c4d860f2b5"),
		}},
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	recorder.onImport = func() {
		// Model an equivalent graph notification that invalidates the request
		// after the service has accepted its generated public key.
		node.generation.Add(1)
	}
	req := managedAmneziaRuntimeRequest{
		on:         true,
		generation: node.generation.Add(1), config: node.config, tunLinked: true,
		tun: tunSource, network: network, nodeName: "Amnezia", ctx: context.Background(),
	}
	if result, ok := node.reconcile(req); ok {
		t.Fatalf("stale reconcile returned a result: %#v", result)
	}
	if node.runtimeDevice != nil || node.runtimeConfig == nil {
		t.Fatal("successful stale negotiation did not retain its profile")
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !prepared.prepared || len(recorder.negotiations) != 1 || node.runtimeDevice != nil {
		t.Fatalf(
			"next reconcile=%#v negotiations=%d device_created=%t",
			prepared, len(recorder.negotiations), node.runtimeDevice != nil,
		)
	}
}

func TestManagedAmneziaRuntimeKeepsPreparedProfileWhenTunGoesDownDuringReconcile(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	recorder := &managedAmneziaClientRecorder{
		t:       t,
		peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	node := &managedAmneziaNode{
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "c7d1408a5e3f926b"),
		}},
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on:     true,
		config: node.config, tunLinked: true, tun: tunSource, network: network,
		nodeName: "Amnezia", ctx: context.Background(),
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !prepared.prepared || len(recorder.negotiations) != 1 {
		t.Fatalf("initial reconcile=%#v negotiations=%d", prepared, len(recorder.negotiations))
	}
	if !node.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("prepared runtime could not be marked as TUN-configured")
	}
	privateKey := recorder.privateKeys[0]

	// Model a provider that was ready when the worker captured its input but
	// went down before the worker decided whether it could reuse the prepared
	// profile. This is the ordering exposed by coverage instrumentation in the
	// managed self-host E2E case.
	req.tun = &readyThenDownTun{Tun: tunSource}
	waiting := runManagedAmneziaReconcile(t, node, &req)
	if !waiting.waitingForTun || waiting.prepared || len(recorder.negotiations) != 1 {
		t.Fatalf("TUN transition=%#v negotiations=%d", waiting, len(recorder.negotiations))
	}
	if node.runtimeConfig == nil || node.runtimeID != prepared.runtimeID {
		t.Fatal("TUN transition discarded the registered profile")
	}

	replacementTun, replacementPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = replacementTun.Close()
		_ = replacementPeer.Close()
	})
	req.tun = replacementTun
	activated := runManagedAmneziaReconcile(t, node, &req)
	if !activated.ready || len(recorder.negotiations) != 1 || node.runtimeDevice == nil {
		t.Fatalf("replacement reconcile=%#v negotiations=%d", activated, len(recorder.negotiations))
	}
	if node.runtimeDevice.PrivateKey() != privateKey {
		t.Fatal("TUN replacement did not reuse the registered profile key")
	}
	activeDevice := node.runtimeDevice

	// A graph unlink is not a temporary provider gap. It ends ownership of the
	// registration. A later link must create a new service identity.
	req.tunLinked = false
	req.tun = nil
	detached := runManagedAmneziaReconcile(t, node, &req)
	if detached.ready || node.runtimeConfig != nil || len(recorder.negotiations) != 1 {
		t.Fatalf("TUN detach=%#v negotiations=%d", detached, len(recorder.negotiations))
	}
	select {
	case <-activeDevice.Wait():
	default:
		t.Fatal("TUN detach left the data-plane device open")
	}

	reattachedTun, reattachedPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = reattachedTun.Close()
		_ = reattachedPeer.Close()
	})
	req.tunLinked = true
	req.tun = reattachedTun
	reprepared := runManagedAmneziaReconcile(t, node, &req)
	if !reprepared.prepared || len(recorder.negotiations) != 2 {
		t.Fatalf("TUN reattach=%#v negotiations=%d", reprepared, len(recorder.negotiations))
	}
	if recorder.privateKeys[1] == privateKey {
		t.Fatal("TUN reattach reused the detached profile key")
	}
}

func TestManagedAmneziaRuntimeKeepsProfileAcrossCarrierReplacement(t *testing.T) {
	firstNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = firstNetwork.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	recorder := &managedAmneziaClientRecorder{
		t:       t,
		peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	node := &managedAmneziaNode{
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "61b8e30f4a9d725c"),
		}},
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on:     true,
		config: node.config, tunLinked: true, tun: tunSource,
		networkLinked: true, network: firstNetwork,
		nodeName: "Amnezia", ctx: context.Background(),
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !prepared.prepared || len(recorder.negotiations) != 1 {
		t.Fatalf("initial reconcile=%#v negotiations=%d", prepared, len(recorder.negotiations))
	}
	runtimeID := prepared.runtimeID
	privateKey := recorder.privateKeys[0]

	// A carrier wrapper replacement during startup must not register a second
	// key. The first connection has not become active yet.
	secondNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = secondNetwork.Close() })
	req.network = secondNetwork
	replaced := runManagedAmneziaReconcile(t, node, &req)
	if !replaced.prepared || len(recorder.negotiations) != 1 || replaced.runtimeID != runtimeID {
		t.Fatalf("startup carrier replacement=%#v negotiations=%d", replaced, len(recorder.negotiations))
	}
	if !node.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("prepared runtime could not be marked as TUN-configured")
	}
	activated := runManagedAmneziaReconcile(t, node, &req)
	if !activated.ready || node.runtimeDevice == nil {
		t.Fatalf("initial activation=%#v", activated)
	}
	firstDevice := node.runtimeDevice
	if firstDevice.PrivateKey() != privateKey {
		t.Fatal("startup carrier replacement changed the registered profile key")
	}

	// A linked network can also become temporarily unavailable after the
	// connection is active. This is common when a nested tunnel replaces one of
	// its wrappers. Close the old bind and device, but retain the registration.
	req.network = &downNetwork{NetworkCloser: secondNetwork}
	waiting := runManagedAmneziaReconcile(t, node, &req)
	if !waiting.waitingForNetwork || waiting.ready || len(recorder.negotiations) != 1 ||
		node.runtimeConfig == nil {
		t.Fatalf("linked carrier gap=%#v negotiations=%d", waiting, len(recorder.negotiations))
	}
	if node.runtimeDevice != nil {
		t.Fatal("linked carrier gap retained a device bound to the unavailable network")
	}
	select {
	case <-firstDevice.Wait():
	default:
		t.Fatal("linked carrier gap left the old data-plane device open")
	}

	thirdNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = thirdNetwork.Close() })
	req.network = thirdNetwork
	reactivated := runManagedAmneziaReconcile(t, node, &req)
	if !reactivated.ready || len(recorder.negotiations) != 1 || node.runtimeDevice == nil {
		t.Fatalf("linked carrier recovery=%#v negotiations=%d", reactivated, len(recorder.negotiations))
	}
	if node.runtimeID != runtimeID || node.runtimeDevice.PrivateKey() != privateKey {
		t.Fatal("linked carrier recovery changed the registered profile identity")
	}
	recoveredDevice := node.runtimeDevice

	// An explicit carrier detach after activation ends the connection. A later
	// attach must import a new profile and rotate its ephemeral identity.
	req.networkLinked = false
	req.network = nil
	detached := runManagedAmneziaReconcile(t, node, &req)
	if detached.ready || len(recorder.negotiations) != 1 || node.runtimeConfig != nil {
		t.Fatalf("carrier detach=%#v negotiations=%d", detached, len(recorder.negotiations))
	}
	if node.runtimeDevice != nil {
		t.Fatal("carrier detach retained its data-plane device")
	}
	select {
	case <-recoveredDevice.Wait():
	default:
		t.Fatal("carrier detach left the data-plane device open")
	}

	fourthNetwork := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = fourthNetwork.Close() })
	req.networkLinked = true
	req.network = fourthNetwork
	recovered := runManagedAmneziaReconcile(t, node, &req)
	if !recovered.prepared || len(recorder.negotiations) != 2 || node.runtimeDevice != nil {
		t.Fatalf("carrier recovery=%#v negotiations=%d", recovered, len(recorder.negotiations))
	}
	if recorder.privateKeys[1] == privateKey {
		t.Fatal("carrier recovery reused the previous profile key")
	}
}

func TestManagedAmneziaRuntimeReattachesTunAfterStaleActivation(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	recorder := &managedAmneziaClientRecorder{
		t:       t,
		peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	logFactory := logging.NewDebugLogFactory(1024)
	node := &managedAmneziaNode{
		Base: nodekit.Base{Logger: logFactory.NodeLogger(42, NodeTypeAmnezia)},
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "d4a7601e9c3b825f"),
		}},
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on:     true,
		config: node.config, tunLinked: true, tun: tunSource, network: network,
		nodeName: "Amnezia", ctx: context.Background(),
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !node.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("prepared runtime could not be marked as TUN-configured")
	}
	privateKey := recorder.privateKeys[0]
	staleTun := &invalidateOnMTUTun{
		Tun: tunSource,
		invalidate: func() {
			node.generation.Add(1)
		},
	}
	req.tun = staleTun
	req.generation = node.generation.Add(1)
	if result, ok := node.reconcile(req); ok {
		t.Fatalf("stale activation returned a result: %#v", result)
	}
	if node.runtimeDevice != nil || node.runtimeConfig == nil || node.runtimeTunSource != nil {
		t.Fatal("stale activation did not discard only its data plane")
	}

	replacementTun, replacementPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = replacementTun.Close()
		_ = replacementPeer.Close()
	})
	req.tun = replacementTun
	activated := runManagedAmneziaReconcile(t, node, &req)
	if !activated.ready || len(recorder.negotiations) != 1 {
		t.Fatalf("replacement activation=%#v negotiations=%d", activated, len(recorder.negotiations))
	}
	activeDevice := node.runtimeDevice
	if activeDevice == nil || activeDevice.PrivateKey() != privateKey {
		t.Fatal("replacement activation changed the registered profile key")
	}
	runtimeID := node.runtimeID

	currentFailingTun := &invalidateAndFailMTUTun{Tun: replacementTun}
	req.tun = currentFailingTun
	req.generation = node.generation.Add(1)
	failed, ok := node.reconcile(req)
	if !ok || failed.err == nil {
		t.Fatalf("current TUN setup failure result=%#v current=%t", failed, ok)
	}
	if node.runtimeConfig == nil || node.runtimeID != runtimeID || len(recorder.negotiations) != 1 {
		t.Fatal("current TUN setup failure discarded the registered profile")
	}
	select {
	case <-activeDevice.Wait():
	default:
		t.Fatal("current TUN setup failure left the active device open")
	}
	// Do not apply the error result. A new graph event can advance the
	// generation before the event loop receives it. The cleanup above must be
	// safe even though its request was current when it returned.
	recoveryTun, recoveryPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = recoveryTun.Close()
		_ = recoveryPeer.Close()
	})
	req.tun = recoveryTun
	recovered := runManagedAmneziaReconcile(t, node, &req)
	if !recovered.ready || len(recorder.negotiations) != 1 || node.runtimeDevice == nil {
		t.Fatalf("current failure recovery=%#v negotiations=%d", recovered, len(recorder.negotiations))
	}
	if node.runtimeDevice.PrivateKey() != privateKey {
		t.Fatal("current failure recovery changed the registered profile key")
	}
	logs := drainAmneziaCaptchaLogs(logFactory)
	if count := strings.Count(logs, "Amnezia connection created:"); count != 1 {
		t.Fatalf("connection-created log count = %d, want 1\nlogs:\n%s", count, logs)
	}
}

func TestManagedAmneziaRuntimeKeepsProfileAfterStaleTunSetupFailure(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	tunSource, tunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = tunSource.Close()
		_ = tunPeer.Close()
	})

	recorder := &managedAmneziaClientRecorder{
		t:       t,
		peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	node := &managedAmneziaNode{
		secrets: &amneziaTestSecrets{values: map[string]string{
			"connection": amneziaTestActivationKey(t, "95e2c70a4f1d638b"),
		}},
		config: managedAmneziaConfig{
			connectionSecret: "connection", serverCountryCode: "de",
		},
		newClient: recorder.factory,
	}
	t.Cleanup(node.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on:     true,
		config: node.config, tunLinked: true, tun: tunSource, network: network,
		nodeName: "Amnezia", ctx: context.Background(),
	}

	prepared := runManagedAmneziaReconcile(t, node, &req)
	if !node.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("prepared runtime could not be marked as TUN-configured")
	}
	runtimeID := node.runtimeID
	privateKey := recorder.privateKeys[0]
	failingTun := &invalidateAndFailMTUTun{
		Tun: tunSource,
		invalidate: func() {
			node.generation.Add(1)
		},
	}
	req.tun = failingTun
	req.generation = node.generation.Add(1)
	if result, ok := node.reconcile(req); ok {
		t.Fatalf("stale TUN setup returned a result: %#v", result)
	}
	if node.runtimeConfig == nil || node.runtimeID != runtimeID || len(recorder.negotiations) != 1 {
		t.Fatalf(
			"stale TUN setup discarded profile: runtime=%d profile=%t negotiations=%d",
			node.runtimeID, node.runtimeConfig != nil, len(recorder.negotiations),
		)
	}

	replacementTun, replacementPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = replacementTun.Close()
		_ = replacementPeer.Close()
	})
	req.tun = replacementTun
	activated := runManagedAmneziaReconcile(t, node, &req)
	if !activated.ready || len(recorder.negotiations) != 1 {
		t.Fatalf("replacement activation=%#v negotiations=%d", activated, len(recorder.negotiations))
	}
	if node.runtimeDevice == nil || node.runtimeDevice.PrivateKey() != privateKey {
		t.Fatal("replacement activation changed the registered profile key")
	}
}

func runManagedAmneziaReconcile(
	t *testing.T,
	node *managedAmneziaNode,
	req *managedAmneziaRuntimeRequest,
) managedAmneziaRuntimeResult {
	t.Helper()
	req.generation = node.generation.Add(1)
	result, ok := node.reconcile(*req)
	if !ok {
		t.Fatal("managed reconcile returned stale")
	}
	if result.err != nil {
		t.Fatalf("managed reconcile: %v", result.err)
	}
	return result
}

type managedAmneziaClientRecorder struct {
	t *testing.T

	peerKey      wgdevice.NoisePublicKey
	options      []wgoamnezia.ClientOptions
	privateKeys  []wgdevice.NoisePrivateKey
	negotiations []wgoamnezia.NegotiationOptions
	dnsByCountry map[string][]string
	onImport     func()
}

type readyThenDownTun struct {
	tun.Tun
	isUpCalls int
}

type downNetwork struct {
	nodekit.NetworkCloser
}

func (*downNetwork) IsUp() (bool, error) {
	return false, nil
}

func (t *readyThenDownTun) IsUp() (bool, error) {
	t.isUpCalls++
	return t.isUpCalls == 1, nil
}

type invalidateOnMTUTun struct {
	tun.Tun
	once       sync.Once
	invalidate func()
}

func (t *invalidateOnMTUTun) MTU() (int, error) {
	t.once.Do(t.invalidate)
	return t.Tun.MTU()
}

type invalidateAndFailMTUTun struct {
	tun.Tun
	once       sync.Once
	invalidate func()
}

func (t *invalidateAndFailMTUTun) MTU() (int, error) {
	if t.invalidate != nil {
		t.once.Do(t.invalidate)
	}
	return 0, errors.New("forced TUN MTU failure")
}

func (r *managedAmneziaClientRecorder) factory(options wgoamnezia.ClientOptions) (Client, error) {
	if options.Device != nil {
		return nil, errors.New("managed client received a device before negotiation")
	}
	r.options = append(r.options, options)
	return &recordingManagedAmneziaClient{owner: r}, nil
}

type recordingManagedAmneziaClient struct {
	owner *managedAmneziaClientRecorder
}

func (c *recordingManagedAmneziaClient) ImportNonInteractive(
	_ context.Context,
	_ string,
	options wgoamnezia.NegotiationOptions,
) (*wgoamnezia.Profile, error) {
	if options.ServiceProtocol == wgoamnezia.ServiceProtocolVLESS {
		c.owner.negotiations = append(c.owner.negotiations, options)
		metadata := map[string]string{}
		if servers := c.owner.dnsByCountry[options.ServerCountryCode]; len(servers) > 0 {
			metadata["dns1"] = servers[0]
		}
		raw, err := json.Marshal(metadata)
		if err != nil {
			return nil, err
		}
		return &wgoamnezia.Profile{
			VLESS:     &wgoamnezia.VLESSConfig{Address: "127.0.0.1", Port: 8443, UUID: testManagedVLESSUUID, Network: "tcp"},
			RawConfig: raw,
		}, nil
	}
	privateKey, err := wgdevice.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	c.owner.privateKeys = append(c.owner.privateKeys, privateKey)
	c.owner.negotiations = append(c.owner.negotiations, options)
	profile := amneziaTestProfile(privateKey.PublicKey(), c.owner.peerKey, options.ServerCountryCode)
	profile.Interface.PrivateKey = privateKey.Base64()
	if servers, ok := c.owner.dnsByCountry[options.ServerCountryCode]; ok {
		profile.Interface.DNS = append([]string(nil), servers...)
	}
	if c.owner.onImport != nil {
		onImport := c.owner.onImport
		c.owner.onImport = nil
		onImport()
	}
	return profile, nil
}
