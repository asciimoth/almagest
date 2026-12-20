package amnezianodes

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/bufpool"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	netstackvtun "github.com/asciimoth/gonnect-netstack/vtun"
	"github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/gonnect/sysnet"
	"github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	tunnodes "github.com/asciimoth/almagest/lib/tun"
)

func TestManagedAmneziaLinksAttachDetachReattach(t *testing.T) {
	spawner := &managedAmneziaLifecycleSpawner{}
	runtime := managedAmneziaLifecycleRuntime{
		kv:      managedAmneziaKVManager{store: newAmneziaMemoryKV()},
		spawner: spawner,
	}
	class := &recordingManagedAmneziaClass{base: AmneziaClass{Runtime: runtime}}
	w, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{class},
		managedAmneziaLifecycleConfig("amnezia"),
		logging.NewDebugLogFactory(256),
	)
	if err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	spawner.wait()
	t.Cleanup(func() {
		w.Close()
		spawner.wait()
	})
	node := class.onlyNode(t)

	tunProvider := &managedAmneziaLinkPeer{}
	tunProviderID, err := w.AddNode(tunProvider, "test/AmneziaTunProvider", "tun provider")
	if err != nil {
		t.Fatalf("add TUN provider: %v", err)
	}
	tunPort, err := w.AddPort(pasta.Port{
		Node: tunProviderID, Direction: "right", Name: "Tun", Types: []string{nodekit.TypeTun},
	})
	if err != nil {
		t.Fatalf("add TUN provider port: %v", err)
	}
	networkProvider := &managedAmneziaLinkPeer{}
	networkProviderID, err := w.AddNode(networkProvider, "test/AmneziaNetworkProvider", "network provider")
	if err != nil {
		t.Fatalf("add network provider: %v", err)
	}
	networkPort, err := w.AddPort(pasta.Port{
		Node: networkProviderID, Direction: "left", Name: "Network", Types: []string{nodekit.TypeNetwork},
	})
	if err != nil {
		t.Fatalf("add network provider port: %v", err)
	}

	firstTunLink, _, err := w.AddLink(tunPort, node.tunp)
	if err != nil {
		t.Fatalf("attach TUN link: %v", err)
	}
	firstNetworkLink, _, err := w.AddLink(networkPort, node.netp)
	if err != nil {
		t.Fatalf("attach network link: %v", err)
	}
	firstTun, firstTunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = firstTun.Close()
		_ = firstTunPeer.Close()
	})
	firstNetwork := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	firstMTU := links.NewLayer3DatagramMTUProvider(1500, true, false, links.MTUConstraint{Source: "first carrier"})
	w.EmitEvent(tunProviderID, firstTunLink, nodekit.TunPayload{Tun: firstTun})
	w.EmitEvent(networkProviderID, firstNetworkLink, nodekit.NetworkPayload{
		Network: firstNetwork, DatagramMTU: firstMTU, CapabilityRevision: firstMTU.Revision(),
	})
	spawner.wait()
	if node.tunLink != firstTunLink || node.tun != firstTun {
		t.Fatalf("attached TUN = link %d value %p, want link %d value %p", node.tunLink, node.tun, firstTunLink, firstTun)
	}
	if node.netLink != firstNetworkLink || node.network != firstNetwork {
		t.Fatalf("attached network = link %d value %p, want link %d value %p", node.netLink, node.network, firstNetworkLink, firstNetwork)
	}
	if !links.SameDatagramMTUProvider(node.networkPayload.DatagramMTU, firstMTU) ||
		node.networkPayload.CapabilityRevision != firstMTU.Revision() || node.unsubscribeNetworkMTU == nil {
		t.Fatal("first network did not attach its MTU capability")
	}

	w.RemoveLink(firstTunLink)
	w.RemoveLink(firstNetworkLink)
	spawner.wait()
	if node.tunLink != 0 || node.tun != nil || node.netLink != 0 || node.network != nil {
		t.Fatalf(
			"detached inputs = tun_link %d tun %p network_link %d network %p",
			node.tunLink, node.tun, node.netLink, node.network,
		)
	}
	if node.networkPayload.Network != nil || node.networkPayload.DatagramMTU != nil ||
		node.networkMTURevision != 0 || node.unsubscribeNetworkMTU != nil {
		t.Fatalf("detached MTU state was not cleared: %+v", node.networkPayload)
	}
	firstMTU.SetMTU(1400, true, false, links.MTUConstraint{Source: "stale carrier update"})
	spawner.wait()
	secondTunLink, _, err := w.AddLink(tunPort, node.tunp)
	if err != nil {
		t.Fatalf("reattach TUN link: %v", err)
	}
	secondNetworkLink, _, err := w.AddLink(networkPort, node.netp)
	if err != nil {
		t.Fatalf("reattach network link: %v", err)
	}
	secondTun, secondTunPeer := tun.Pipe(1, 1500, 0, 0)
	t.Cleanup(func() {
		_ = secondTun.Close()
		_ = secondTunPeer.Close()
	})
	secondNetwork := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	secondMTU := links.NewLayer3DatagramMTUProvider(1350, true, false, links.MTUConstraint{Source: "second carrier"})
	w.EmitEvent(tunProviderID, secondTunLink, nodekit.TunPayload{Tun: secondTun})
	w.EmitEvent(networkProviderID, secondNetworkLink, nodekit.NetworkPayload{
		Network: secondNetwork, DatagramMTU: secondMTU, CapabilityRevision: secondMTU.Revision(),
	})
	spawner.wait()
	if secondTunLink == firstTunLink || secondNetworkLink == firstNetworkLink {
		t.Fatal("reattach reused a removed link ID")
	}
	if node.tunLink != secondTunLink || node.tun != secondTun {
		t.Fatalf("reattached TUN = link %d value %p, want link %d value %p", node.tunLink, node.tun, secondTunLink, secondTun)
	}
	if node.netLink != secondNetworkLink || node.network != secondNetwork {
		t.Fatalf("reattached network = link %d value %p, want link %d value %p", node.netLink, node.network, secondNetworkLink, secondNetwork)
	}
	if !links.SameDatagramMTUProvider(node.networkPayload.DatagramMTU, secondMTU) ||
		node.networkPayload.CapabilityRevision != secondMTU.Revision() || node.unsubscribeNetworkMTU == nil {
		t.Fatal("reattached network did not replace the MTU capability")
	}
	firstMTU.SetMTU(1300, true, false, links.MTUConstraint{Source: "second stale update"})
	spawner.wait()
	if !links.SameDatagramMTUProvider(node.networkPayload.DatagramMTU, secondMTU) ||
		node.networkPayload.CapabilityRevision != secondMTU.Revision() {
		t.Fatal("detached MTU provider changed the reattached network")
	}
	secondMTU.SetMTU(1320, true, false, links.MTUConstraint{Source: "second carrier update"})
	waitManagedAmneziaLifecycle(t, func() bool {
		w.Lock()
		defer w.Unlock()
		return node.networkPayload.CapabilityRevision == secondMTU.Revision()
	}, "reattached MTU provider update was not processed")
	spawner.wait()
}

func TestManagedAmneziaRecoveryRepublishesProfileTunConfig(t *testing.T) {
	profile := amneziaProfileStatus{
		addresses:  []string{"10.205.10.1/32", "fd2b:12d:6d40:b125::1/128"},
		allowedIPs: []string{"0.0.0.0/0", "::/0"},
		dns:        []string{"10.205.20.53"},
		mtu:        1280,
	}
	tests := []struct {
		name       string
		withdrawal managedAmneziaRuntimeResult
	}{
		{name: "activation error", withdrawal: managedAmneziaRuntimeResult{err: errors.New("activate data plane")}},
		{name: "captcha", withdrawal: managedAmneziaRuntimeResult{captcha: testAmneziaCaptchaPrompt(t, 1, 1)}},
		{name: "inactive result", withdrawal: managedAmneziaRuntimeResult{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spawner := &managedAmneziaLifecycleSpawner{}
			runtime := managedAmneziaLifecycleRuntime{
				kv: managedAmneziaKVManager{store: newAmneziaMemoryKV()}, spawner: spawner,
			}
			class := &recordingManagedAmneziaClass{base: AmneziaClass{Runtime: runtime}}
			w, err := pasta.WorkspaceFromConfig(
				[]pasta.NodeClass{class}, managedAmneziaEnabledLifecycleConfig("amnezia recovery"),
				logging.NewDebugLogFactory(64),
			)
			if err != nil {
				t.Fatalf("build workspace: %v", err)
			}
			spawner.wait()
			t.Cleanup(func() {
				w.Close()
				spawner.wait()
			})
			node := class.onlyNode(t)
			peer := &managedAmneziaLinkPeer{}
			peerID, err := w.AddNode(peer, "test/AmneziaTunConfigPeer", "TUN config peer")
			if err != nil {
				t.Fatalf("add TUN peer: %v", err)
			}
			peerPort, err := w.AddPort(pasta.Port{
				Node: peerID, Direction: "right", Name: "Tun", Types: []string{nodekit.TypeTun},
			})
			if err != nil {
				t.Fatalf("add TUN peer port: %v", err)
			}
			if _, _, err := w.AddLink(peerPort, node.tunp); err != nil {
				t.Fatalf("attach TUN peer: %v", err)
			}
			spawner.wait()

			w.Lock()
			node.runtimeReady = true
			node.profileStatus = profile
			node.sendTunConfig()
			w.Unlock()
			waitManagedAmneziaTunConfig(t, w, peer, func(config nodekit.TunConfig) bool {
				return managedAmneziaTunConfigMatches(config, profile)
			}, "profile config")

			generation := node.generation.Load()
			withdrawal := tt.withdrawal
			withdrawal.generation = generation
			w.Lock()
			node.handleRuntimeResult(withdrawal)
			w.Unlock()
			waitManagedAmneziaTunConfig(t, w, peer, nodekit.TunConfig.IsZero, "withdrawn config")

			w.Lock()
			node.handleRuntimeResult(managedAmneziaRuntimeResult{
				generation: generation,
				ready:      true,
				profile:    profile,
			})
			w.Unlock()
			waitManagedAmneziaTunConfig(t, w, peer, func(config nodekit.TunConfig) bool {
				return managedAmneziaTunConfigMatches(config, profile)
			}, "recovered profile config")
		})
	}
}

func TestManagedAmneziaRetriesTransientImportFailure(t *testing.T) {
	spawner := &managedAmneziaLifecycleSpawner{}
	secrets := &amneziaTestSecrets{values: map[string]string{
		"connection-secret": amneziaTestActivationKey(t, "8f2c41d7a693b5e0"),
	}}
	runtime := managedAmneziaLifecycleRuntime{
		kv: managedAmneziaKVManager{store: newAmneziaMemoryKV()}, spawner: spawner,
		secrets: secrets,
	}
	recorder := &managedAmneziaClientRecorder{
		t: t, peerKey: amneziaTestPrivateKey(t).PublicKey(),
	}
	var attempts atomic.Uint64
	class := &recordingManagedAmneziaClass{base: AmneziaClass{
		Runtime: runtime,
		NewClient: func(options wgoamnezia.ClientOptions) (Client, error) {
			if attempts.Add(1) == 1 {
				return managedAmneziaImportErrorClient{err: &net.DNSError{
					Err: "temporary fixture failure", Name: "gateway.test", IsNotFound: true,
				}}, nil
			}
			return recorder.factory(options)
		},
	}}
	w, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{class}, managedAmneziaEnabledLifecycleConfig("amnezia"),
		logging.NewDebugLogFactory(128),
	)
	if err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	t.Cleanup(func() {
		w.Close()
		spawner.wait()
	})
	node := class.onlyNode(t)

	attachManagedAmneziaInputs(t, w, node)

	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	if got := attempts.Load(); got != 2 {
		t.Fatalf("Amnezia import attempts = %d, want 2", got)
	}
}

// attachManagedAmneziaInputs supplies live graph payloads without a remote VPN.
func attachManagedAmneziaInputs(t *testing.T, w *pasta.Workspace, node *managedAmneziaNode) *managedAmneziaLinkPeer {
	t.Helper()
	tunProvider := &managedAmneziaLinkPeer{}
	tunProviderID, err := w.AddNode(tunProvider, "test/AmneziaTunProvider", "tun provider")
	if err != nil {
		t.Fatalf("add TUN provider: %v", err)
	}
	tunPort, err := w.AddPort(pasta.Port{
		Node: tunProviderID, Direction: "right", Name: "Tun", Types: []string{nodekit.TypeTun},
	})
	if err != nil {
		t.Fatalf("add TUN provider port: %v", err)
	}
	networkProvider := &managedAmneziaLinkPeer{}
	networkProviderID, err := w.AddNode(networkProvider, "test/AmneziaNetworkProvider", "network provider")
	if err != nil {
		t.Fatalf("add network provider: %v", err)
	}
	networkPort, err := w.AddPort(pasta.Port{
		Node: networkProviderID, Direction: "left", Name: "Network", Types: []string{nodekit.TypeNetwork},
	})
	if err != nil {
		t.Fatalf("add network provider port: %v", err)
	}
	tunLink, _, err := w.AddLink(tunPort, node.tunp)
	if err != nil {
		t.Fatalf("attach TUN link: %v", err)
	}
	networkLink, _, err := w.AddLink(networkPort, node.netp)
	if err != nil {
		t.Fatalf("attach network link: %v", err)
	}
	network := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	t.Cleanup(func() { _ = network.Close() })
	w.EmitEvent(networkProviderID, networkLink, nodekit.NetworkPayload{Network: network})
	tunSource, _ := newManagedAmneziaLifecycleTun(t)
	w.EmitEvent(tunProviderID, tunLink, nodekit.TunPayload{Tun: tunSource})
	return tunProvider
}

type managedAmneziaImportErrorClient struct {
	err error
}

func (c managedAmneziaImportErrorClient) ImportNonInteractive(
	context.Context,
	string,
	wgoamnezia.NegotiationOptions,
) (*wgoamnezia.Profile, error) {
	return nil, c.err
}

func TestManagedAmneziaRecoveryReconfiguresVTunThroughJoiner(t *testing.T) {
	w, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{
			tunnodes.TunJoinerClass{},
			tunnodes.VTunClass{},
		},
		configer.NewMemory(nil),
		logging.NewDebugLogFactory(64),
	)
	if err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	t.Cleanup(w.Close)
	joinerID, err := w.AddNodeByClass(tunnodes.NodeTypeTunJoiner, "joiner")
	if err != nil {
		t.Fatalf("add TUN joiner: %v", err)
	}
	vtunID, err := w.AddNodeByClass(tunnodes.NodeTypeVTun, "vtun")
	if err != nil {
		t.Fatalf("add VTun: %v", err)
	}
	joiner, ok := w.NodeSnapshot(joinerID)
	if !ok {
		t.Fatal("TUN joiner snapshot is unavailable")
	}
	vtun, ok := w.NodeSnapshot(vtunID)
	if !ok {
		t.Fatal("VTun snapshot is unavailable")
	}
	configSource := &managedAmneziaLinkPeer{}
	configSourceID, err := w.AddNode(configSource, "test/AmneziaTunConfigSource", "Amnezia TUN config source")
	if err != nil {
		t.Fatalf("add TUN config source: %v", err)
	}
	configSourcePort, err := w.AddPort(pasta.Port{
		Node: configSourceID, Direction: "left", Name: "Tun", Types: []string{nodekit.TypeTun},
	})
	if err != nil {
		t.Fatalf("add TUN config source port: %v", err)
	}
	configLink, _, err := w.AddLink(configSourcePort, joiner.RightPorts[0])
	if err != nil {
		t.Fatalf("attach TUN config source to joiner: %v", err)
	}
	if _, _, err := w.AddLink(joiner.LeftPorts[1], vtun.RightPorts[0]); err != nil {
		t.Fatalf("attach VTun to TUN joiner secondary: %v", err)
	}
	receiver := &managedAmneziaNetworkPeer{}
	receiverID, err := w.AddNode(receiver, "test/AmneziaNetworkPeer", "network peer")
	if err != nil {
		t.Fatalf("add network peer: %v", err)
	}
	receiverPort, err := w.AddPort(pasta.Port{
		Node: receiverID, Direction: "right", Name: "Network", Types: []string{nodekit.TypeNetwork},
	})
	if err != nil {
		t.Fatalf("add network peer port: %v", err)
	}
	if _, _, err := w.AddLink(vtun.LeftPorts[0], receiverPort); err != nil {
		t.Fatalf("attach VTun network peer: %v", err)
	}

	profile := amneziaProfileStatus{
		addresses:  []string{"10.205.10.1/32", "fd2b:12d:6d40:b125::1/128"},
		allowedIPs: []string{"0.0.0.0/0", "::/0"},
		dns:        []string{"10.205.20.53"},
		mtu:        1280,
	}
	w.EmitEvent(configSourceID, configLink, nodekit.TunConfig{
		Addrs:  slices.Clone(profile.addresses),
		Routes: slices.Clone(profile.allowedIPs),
		DNS:    firstAmneziaDNS(profile.dns),
		MTU:    profile.mtu,
	})
	configured := waitManagedAmneziaVTunRuntime(t, w, receiver, profile)

	w.EmitEvent(configSourceID, configLink, nodekit.TunConfig{})
	withdrawn := waitManagedAmneziaVTunRuntime(t, w, receiver, amneziaProfileStatus{
		dns: []string{tunnodes.DefaultVTunDNSServer},
		mtu: tunnodes.DefaultVTunMTU,
	})
	if nodekit.SameNetworkInstance(configured, withdrawn) {
		t.Fatal("TUN config withdrawal did not rebuild VTun")
	}
	if nodekit.NetworkIsReady(configured) {
		t.Fatal("TUN config withdrawal left the configured network ready")
	}

	w.EmitEvent(configSourceID, configLink, nodekit.TunConfig{
		Addrs:  slices.Clone(profile.addresses),
		Routes: slices.Clone(profile.allowedIPs),
		DNS:    firstAmneziaDNS(profile.dns),
		MTU:    profile.mtu,
	})
	recovered := waitManagedAmneziaVTunRuntime(t, w, receiver, profile)
	if nodekit.SameNetworkInstance(withdrawn, recovered) {
		t.Fatal("runtime recovery did not rebuild the withdrawn VTun")
	}
	if nodekit.NetworkIsReady(withdrawn) {
		t.Fatal("runtime recovery left the fallback network ready")
	}
}

func managedAmneziaTunConfigMatches(got nodekit.TunConfig, want amneziaProfileStatus) bool {
	return slices.Equal(got.Addrs, want.addresses) &&
		slices.Equal(got.Routes, want.allowedIPs) &&
		got.DNS == firstAmneziaDNS(want.dns) && got.MTU == want.mtu
}

func waitManagedAmneziaTunConfig(
	t *testing.T,
	w *pasta.Workspace,
	peer *managedAmneziaLinkPeer,
	match func(nodekit.TunConfig) bool,
	description string,
) nodekit.TunConfig {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		w.Lock()
		var config nodekit.TunConfig
		if len(peer.configs) > 0 {
			config = peer.configs[len(peer.configs)-1].Clone()
		}
		w.Unlock()
		if match(config) {
			return config
		}
		if time.Now().After(deadline) {
			t.Fatalf("latest TUN config = %#v, did not reach %s", config, description)
		}
		time.Sleep(time.Millisecond)
	}
}

func assertManagedAmneziaVTunRuntime(
	t *testing.T,
	network nodekit.NetworkCloser,
	want amneziaProfileStatus,
) {
	t.Helper()
	vtun, ok := nodekit.NetworkSource(network).(*netstackvtun.VTun)
	if !ok {
		t.Fatalf("network source = %T, want *vtun.VTun", nodekit.NetworkSource(network))
	}
	wantAddrs := make([]netip.Addr, 0, len(want.addresses))
	for _, prefix := range want.addresses {
		parsed, err := netip.ParsePrefix(prefix)
		if err != nil {
			t.Fatalf("parse wanted address %q: %v", prefix, err)
		}
		wantAddrs = append(wantAddrs, parsed.Addr())
	}
	wantDNS := make([]netip.Addr, 0, len(want.dns))
	for _, address := range want.dns {
		wantDNS = append(wantDNS, netip.MustParseAddr(address))
	}
	actualAddrs := slices.DeleteFunc(vtun.LocalAddrs(), func(address netip.Addr) bool {
		return address.IsLoopback()
	})
	actualMTU, mtuErr := vtun.MTU()
	if (want.addresses != nil && !slices.Equal(actualAddrs, wantAddrs)) ||
		!slices.Equal(vtun.GetDnsServers(), wantDNS) ||
		mtuErr != nil || actualMTU != want.mtu {
		t.Fatalf(
			"VTun runtime addresses=%v DNS=%v MTU=%d error=%v, want addresses=%v DNS=%v MTU=%d",
			actualAddrs, vtun.GetDnsServers(), actualMTU, mtuErr, wantAddrs, wantDNS, want.mtu,
		)
	}
}

func waitManagedAmneziaVTunRuntime(
	t *testing.T,
	w *pasta.Workspace,
	receiver *managedAmneziaNetworkPeer,
	want amneziaProfileStatus,
) nodekit.NetworkCloser {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		w.Lock()
		var network nodekit.NetworkCloser
		if len(receiver.networks) > 0 {
			network = receiver.networks[len(receiver.networks)-1]
		}
		w.Unlock()
		if managedAmneziaVTunRuntimeMatches(network, want) {
			return network
		}
		if time.Now().After(deadline) {
			assertManagedAmneziaVTunRuntime(t, network, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func managedAmneziaVTunRuntimeMatches(network nodekit.NetworkCloser, want amneziaProfileStatus) bool {
	if !nodekit.NetworkIsReady(network) {
		return false
	}
	vtun, ok := nodekit.NetworkSource(network).(*netstackvtun.VTun)
	if !ok {
		return false
	}
	wantAddrs := make([]netip.Addr, 0, len(want.addresses))
	for _, prefix := range want.addresses {
		parsed, err := netip.ParsePrefix(prefix)
		if err != nil {
			return false
		}
		wantAddrs = append(wantAddrs, parsed.Addr())
	}
	wantDNS := make([]netip.Addr, 0, len(want.dns))
	for _, address := range want.dns {
		parsed, err := netip.ParseAddr(address)
		if err != nil {
			return false
		}
		wantDNS = append(wantDNS, parsed)
	}
	actualAddrs := slices.DeleteFunc(vtun.LocalAddrs(), func(address netip.Addr) bool {
		return address.IsLoopback()
	})
	actualMTU, err := vtun.MTU()
	return (want.addresses == nil || slices.Equal(actualAddrs, wantAddrs)) &&
		slices.Equal(vtun.GetDnsServers(), wantDNS) && err == nil && actualMTU == want.mtu
}

func TestManagedAmneziaDNSLinkAndCountryChangeLifecycle(t *testing.T) {
	spawner := &managedAmneziaLifecycleSpawner{}
	runtime := managedAmneziaLifecycleRuntime{
		kv: managedAmneziaKVManager{store: newAmneziaMemoryKV()}, spawner: spawner,
	}
	class := &recordingManagedAmneziaClass{base: AmneziaClass{Runtime: runtime}}
	w, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{class}, managedAmneziaEnabledLifecycleConfig("amnezia DNS"),
		logging.NewDebugLogFactory(256),
	)
	if err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	spawner.wait()
	t.Cleanup(func() {
		w.Close()
		spawner.wait()
	})
	node := class.onlyNode(t)
	firstSource := newManagedAmneziaTestDNS()
	replacementSource := newManagedAmneziaTestDNS()
	t.Cleanup(func() {
		_ = firstSource.Close()
		_ = replacementSource.Close()
	})
	w.Lock()
	node.runtimeReady = true
	node.dnsProvider = firstSource
	w.Unlock()

	consumer := &managedAmneziaDNSPeer{}
	consumerID, err := w.AddNode(consumer, "test/AmneziaDNSConsumer", "DNS consumer")
	if err != nil {
		t.Fatalf("add DNS consumer: %v", err)
	}
	consumerPort, err := w.AddPort(pasta.Port{
		Node: consumerID, Direction: "right", Name: "DNS", Types: []string{dnsnodes.TypeDNS},
	})
	if err != nil {
		t.Fatalf("add DNS consumer port: %v", err)
	}
	firstLink, _, err := w.AddLink(node.dnsp, consumerPort)
	if err != nil {
		t.Fatalf("attach first DNS link: %v", err)
	}
	firstOutput := consumer.latest(t)
	if !dnsnodes.DNSIsReady(firstOutput) || !dnsnodes.SameDNSSource(firstOutput, firstSource) {
		t.Fatal("first DNS link did not receive a ready detached resolver")
	}

	generationBeforeRelink := node.generation.Load()
	w.RemoveLink(firstLink)
	if dnsnodes.DNSIsReady(firstOutput) {
		t.Fatal("removed DNS link left its detached resolver ready")
	}
	if !dnsnodes.DNSIsReady(firstSource) {
		t.Fatal("removing a DNS link closed the runtime resolver")
	}
	secondLink, _, err := w.AddLink(node.dnsp, consumerPort)
	if err != nil {
		t.Fatalf("reattach DNS link: %v", err)
	}
	secondOutput := consumer.latest(t)
	if secondLink == firstLink || dnsnodes.SameDNSInstance(firstOutput, secondOutput) ||
		!dnsnodes.SameDNSSource(secondOutput, firstSource) {
		t.Fatal("reattached DNS link did not receive a fresh detached resolver")
	}
	if node.generation.Load() != generationBeforeRelink {
		t.Fatal("DNS-only detach and reattach rebuilt the VPN runtime")
	}

	// Apply a country change through the node menu. The old output must close
	// before negotiation starts, so downstream nodes cannot use stale profile
	// DNS servers during the replacement.
	w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
		MessageBase: formular.MessageBase{
			Type: formular.MessageFormApply, MenuID: pasta.NodeMenuID(node.ID),
		},
		BlockID: "config",
		Values:  map[string]any{fieldServerCountryCode: "de"},
	})
	if node.config.serverCountryCode != "de" {
		t.Fatalf("country after menu apply = %q, want de", node.config.serverCountryCode)
	}
	if dnsnodes.DNSIsReady(secondOutput) {
		t.Fatal("country change left the old detached resolver ready")
	}
	spawner.wait()

	// Model the ready result from the replacement runtime. The existing link
	// must receive a new wrapper without detach and reattach operations.
	w.Lock()
	node.handleRuntimeResult(managedAmneziaRuntimeResult{
		generation: node.generation.Load(), ready: true, dns: replacementSource,
	})
	w.Unlock()
	replacementOutput := consumer.latest(t)
	if dnsnodes.SameDNSInstance(replacementOutput, secondOutput) ||
		!dnsnodes.DNSIsReady(replacementOutput) ||
		!dnsnodes.SameDNSSource(replacementOutput, replacementSource) {
		t.Fatal("ready country replacement did not refresh the attached DNS link")
	}
	if !dnsnodes.DNSIsReady(firstSource) {
		t.Fatal("country replacement output handling closed the old runtime source")
	}

	std.Request(w, consumerID, secondLink)
	refreshedOutput := consumer.latest(t)
	if dnsnodes.DNSIsReady(replacementOutput) ||
		dnsnodes.SameDNSInstance(refreshedOutput, replacementOutput) ||
		!dnsnodes.SameDNSSource(refreshedOutput, replacementSource) {
		t.Fatal("DNS value request did not replace the per-link wrapper")
	}
}

func TestManagedAmneziaTerminalTunFailureRequestsReplacementAndKeepsRegistration(t *testing.T) {
	for _, test := range []struct {
		name       string
		dnsServers []string
		useVLESS   bool
	}{
		{name: "detached TUN"},
		{name: "VLESS detached TUN", useVLESS: true},
		{name: "VLESS tunnel DNS TUN", useVLESS: true, dnsServers: []string{"10.20.0.1"}},
		{name: "tunnel DNS TUN", dnsServers: []string{"10.20.0.1"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			spawner := &managedAmneziaLifecycleSpawner{}
			secrets := &amneziaTestSecrets{values: map[string]string{
				"connection-secret": amneziaTestActivationKey(t, "8f2c41d7a693b5e0"),
			}}
			runtime := managedAmneziaLifecycleRuntime{
				kv: managedAmneziaKVManager{store: newAmneziaMemoryKV()}, spawner: spawner,
				secrets: secrets,
			}
			recorder := &managedAmneziaClientRecorder{
				t: t, peerKey: amneziaTestPrivateKey(t).PublicKey(),
				dnsByCountry: map[string][]string{"nl": test.dnsServers},
			}
			class := &recordingManagedAmneziaClass{base: AmneziaClass{
				Runtime: runtime, NewClient: recorder.factory,
			}}
			cfg := managedAmneziaEnabledLifecycleConfig("amnezia")
			if err := cfg.Set(configer.Path{"amnezia", fieldUseVLESS}, test.useVLESS); err != nil {
				t.Fatal(err)
			}
			w, err := pasta.WorkspaceFromConfig(
				[]pasta.NodeClass{class}, cfg,
				logging.NewDebugLogFactory(512),
			)
			if err != nil {
				t.Fatalf("build workspace: %v", err)
			}
			t.Cleanup(func() {
				w.Close()
				spawner.wait()
			})
			node := class.onlyNode(t)

			tunProvider := &managedAmneziaLinkPeer{}
			tunProviderID, err := w.AddNode(tunProvider, "test/AmneziaTunProvider", "tun provider")
			if err != nil {
				t.Fatalf("add TUN provider: %v", err)
			}
			tunPort, err := w.AddPort(pasta.Port{
				Node: tunProviderID, Direction: "right", Name: "Tun", Types: []string{nodekit.TypeTun},
			})
			if err != nil {
				t.Fatalf("add TUN provider port: %v", err)
			}
			networkProvider := &managedAmneziaLinkPeer{}
			networkProviderID, err := w.AddNode(networkProvider, "test/AmneziaNetworkProvider", "network provider")
			if err != nil {
				t.Fatalf("add network provider: %v", err)
			}
			networkPort, err := w.AddPort(pasta.Port{
				Node: networkProviderID, Direction: "left", Name: "Network", Types: []string{nodekit.TypeNetwork},
			})
			if err != nil {
				t.Fatalf("add network provider port: %v", err)
			}
			tunLink, _, err := w.AddLink(tunPort, node.tunp)
			if err != nil {
				t.Fatalf("attach TUN link: %v", err)
			}
			networkLink, _, err := w.AddLink(networkPort, node.netp)
			if err != nil {
				t.Fatalf("attach network link: %v", err)
			}
			network := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
			t.Cleanup(func() { _ = network.Close() })
			w.EmitEvent(networkProviderID, networkLink, nodekit.NetworkPayload{Network: network})

			firstTun, closeFirstTun := newManagedAmneziaLifecycleTun(t)
			w.EmitEvent(tunProviderID, tunLink, nodekit.TunPayload{Tun: firstTun})
			waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
			firstObserver, firstTunGeneration, runtimeID, runtimeClient := managedAmneziaRuntimeIdentity(t, node)
			if len(recorder.negotiations) != 1 || firstObserver == nil || runtimeClient == nil {
				t.Fatalf(
					"initial runtime imports=%d observer=%p client=%v",
					len(recorder.negotiations), firstObserver, runtimeClient,
				)
			}
			initialRequests := managedAmneziaRequestCount(w, tunProvider)
			generationBeforeReconcile := node.generation.Load()

			// A reconcile can keep the same data-plane TUN. The observer must
			// report a later failure against the then-current node generation.
			w.Lock()
			node.scheduleReconcile(true)
			w.Unlock()
			waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
			reconciledObserver, reconciledTunGeneration, reconciledRuntimeID, reconciledClient :=
				managedAmneziaRuntimeIdentity(t, node)
			if node.generation.Load() <= generationBeforeReconcile ||
				reconciledObserver != firstObserver || reconciledTunGeneration != firstTunGeneration ||
				reconciledRuntimeID != runtimeID || reconciledClient != runtimeClient {
				t.Fatal("same-TUN reconcile replaced or invalidated the active attachment identity")
			}

			closeFirstTun()
			waitManagedAmneziaRequestAfterFailure(t, w, node, tunProvider, initialRequests)
			assertManagedAmneziaRegistrationKept(t, node, runtimeID, runtimeClient)

			secondTun, closeSecondTun := newManagedAmneziaLifecycleTun(t)
			w.EmitEvent(tunProviderID, tunLink, nodekit.TunPayload{Tun: secondTun})
			waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
			secondObserver, secondTunGeneration, secondRuntimeID, secondClient := managedAmneziaRuntimeIdentity(t, node)
			if secondObserver == nil || secondObserver == firstObserver || secondRuntimeID != runtimeID ||
				secondClient != runtimeClient || len(recorder.negotiations) != 1 {
				t.Fatalf(
					"first recovery observer=%p->%p runtime=%d->%d client_same=%t imports=%d",
					firstObserver, secondObserver, runtimeID, secondRuntimeID,
					secondClient == runtimeClient, len(recorder.negotiations),
				)
			}

			// A delayed failure from the replaced observer must not invalidate the
			// live replacement or request another payload.
			requestsBeforeStale := managedAmneziaRequestCount(w, tunProvider)
			currentGeneration := node.generation.Load()
			w.Lock()
			node.handleTunFailure(managedAmneziaTunFailure{
				generation:    currentGeneration,
				tunGeneration: firstTunGeneration,
				runtimeID:     runtimeID,
				observer:      firstObserver,
				err:           errors.New("stale TUN attachment failure"),
			})
			node.handleTunFailure(managedAmneziaTunFailure{
				generation:    currentGeneration,
				tunGeneration: secondTunGeneration,
				runtimeID:     runtimeID + 1,
				observer:      secondObserver,
				err:           errors.New("stale Amnezia runtime failure"),
			})
			w.Unlock()
			waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
			if got := managedAmneziaRequestCount(w, tunProvider); got != requestsBeforeStale {
				t.Fatalf("stale failure request count = %d, want %d", got, requestsBeforeStale)
			}

			// A reconcile can see the closed source and retire its observer
			// before the terminal failure reaches the workspace inbox.
			w.Lock()
			closeSecondTun()
			node.scheduleReconcile(true)
			w.Unlock()
			waitManagedAmneziaRequestAfterFailure(t, w, node, tunProvider, requestsBeforeStale)
			assertManagedAmneziaRegistrationKept(t, node, runtimeID, runtimeClient)
			thirdTun, _ := newManagedAmneziaLifecycleTun(t)
			w.EmitEvent(tunProviderID, tunLink, nodekit.TunPayload{Tun: thirdTun})
			waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
			thirdObserver, _, thirdRuntimeID, thirdClient := managedAmneziaRuntimeIdentity(t, node)
			if thirdObserver == nil || thirdObserver == secondObserver || thirdRuntimeID != runtimeID ||
				thirdClient != runtimeClient || len(recorder.negotiations) != 1 {
				t.Fatalf(
					"second recovery observer=%p->%p runtime=%d->%d client_same=%t imports=%d",
					secondObserver, thirdObserver, runtimeID, thirdRuntimeID,
					thirdClient == runtimeClient, len(recorder.negotiations),
				)
			}
		})
	}
}

func newManagedAmneziaLifecycleTun(t *testing.T) (tun.Tun, func()) {
	t.Helper()
	source, peer := tun.Pipe(1, 1500, 0, 0)
	detached := tun.Detach(source, nil, nil)
	var once sync.Once
	closeTun := func() {
		once.Do(func() { _ = detached.Close() })
	}
	t.Cleanup(func() {
		closeTun()
		_ = source.Close()
		_ = peer.Close()
	})
	return detached, closeTun
}

func managedAmneziaRuntimeIdentity(
	t *testing.T,
	node *managedAmneziaNode,
) (*nodekit.TunFailureObserver, uint64, uint64, Client) {
	t.Helper()
	node.managedMu.Lock()
	defer node.managedMu.Unlock()
	return node.runtimeTunObserver, node.runtimeTunGeneration, node.runtimeID, node.runtimeClient
}

func assertManagedAmneziaRegistrationKept(
	t *testing.T,
	node *managedAmneziaNode,
	runtimeID uint64,
	client Client,
) {
	t.Helper()
	waitManagedAmneziaLifecycle(t, func() bool {
		node.managedMu.Lock()
		defer node.managedMu.Unlock()
		return !node.hasDataPlaneLocked()
	}, "failed Amnezia data plane was not closed")
	node.managedMu.Lock()
	defer node.managedMu.Unlock()
	if node.runtimeID != runtimeID || node.runtimeClient != client || node.runtimeConfig == nil {
		t.Fatalf(
			"TUN failure discarded registration: runtime=%d want=%d client_same=%t config=%p",
			node.runtimeID, runtimeID, node.runtimeClient == client, node.runtimeConfig,
		)
	}
}

func waitManagedAmneziaRequestAfterFailure(
	t *testing.T,
	w *pasta.Workspace,
	node *managedAmneziaNode,
	provider *managedAmneziaLinkPeer,
	previous int,
) {
	t.Helper()
	waitManagedAmneziaLifecycle(t, func() bool {
		snapshot, ok := w.NodeSnapshot(node.ID)
		return ok && snapshot.Label != "up" && managedAmneziaRequestCount(w, provider) > previous
	}, "Amnezia did not leave up state and request a replacement TUN")
}

func waitManagedAmneziaNodeLabel(t *testing.T, w *pasta.Workspace, node uint64, want string) {
	t.Helper()
	waitManagedAmneziaLifecycle(t, func() bool {
		snapshot, ok := w.NodeSnapshot(node)
		return ok && snapshot.Label == want
	}, "Amnezia did not reach state "+want)
}

func managedAmneziaRequestCount(w *pasta.Workspace, provider *managedAmneziaLinkPeer) int {
	w.Lock()
	defer w.Unlock()
	return provider.requests
}

func TestManagedAmneziaSaveRestorePreservesConfigAndInstallationUUID(t *testing.T) {
	manager := managedAmneziaKVManager{store: newAmneziaMemoryKV()}
	spawner := &managedAmneziaLifecycleSpawner{}
	runtime := managedAmneziaLifecycleRuntime{kv: manager, spawner: spawner}
	class := &recordingManagedAmneziaClass{base: AmneziaClass{Runtime: runtime}}
	w, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{class},
		managedAmneziaLifecycleConfig("saved amnezia"),
		logging.NewDebugLogFactory(256),
	)
	if err != nil {
		t.Fatalf("build workspace: %v", err)
	}
	spawner.wait()
	node := class.onlyNode(t)
	uuid, persistent, err := node.runtimeInstallationUUID(context.Background())
	if err != nil || !persistent || uuid == "" {
		t.Fatalf("initial installation UUID = %q persistent=%t err=%v", uuid, persistent, err)
	}

	saved := configer.NewMemory(nil)
	if err := w.SaveConfig(saved); err != nil {
		t.Fatalf("save workspace: %v", err)
	}
	w.Close()
	spawner.wait()

	restoredClass := &recordingManagedAmneziaClass{base: AmneziaClass{Runtime: runtime}}
	restoredWorkspace, err := pasta.WorkspaceFromConfig(
		[]pasta.NodeClass{restoredClass},
		saved,
		logging.NewDebugLogFactory(256),
	)
	if err != nil {
		t.Fatalf("restore workspace: %v", err)
	}
	spawner.wait()
	t.Cleanup(func() {
		restoredWorkspace.Close()
		spawner.wait()
	})
	restored := restoredClass.onlyNode(t)
	if restored.config != node.config {
		t.Fatalf("restored config = %#v, want %#v", restored.config, node.config)
	}
	restoredUUID, restoredPersistent, err := restored.runtimeInstallationUUID(context.Background())
	if err != nil || !restoredPersistent || restoredUUID != uuid {
		t.Fatalf(
			"restored installation UUID = %q persistent=%t err=%v, want %q",
			restoredUUID, restoredPersistent, err, uuid,
		)
	}
	snapshot, ok := restoredWorkspace.NodeSnapshot(restored.ID)
	if !ok || len(snapshot.LeftPorts) != 2 || len(snapshot.RightPorts) != 1 {
		t.Fatalf("restored Amnezia ports = %#v", snapshot)
	}
}

func managedAmneziaLifecycleConfig(name string) configer.Config {
	return configer.NewMemory(map[string]any{
		name: map[string]any{
			"Class":                     NodeTypeAmnezia,
			fieldEnabled:                false,
			fieldConnectionSecret:       "connection-secret",
			fieldServerCountryCode:      "nl",
			nodekit.TLSConfigFieldID:    "default",
			fieldGatewayURL:             "https://gateway.example.test/",
			fieldGatewayPublicKeySecret: "gateway-key-secret",
		},
	})
}

func managedAmneziaEnabledLifecycleConfig(name string) configer.Config {
	return configer.NewMemory(map[string]any{
		name: map[string]any{
			"Class":                NodeTypeAmnezia,
			fieldEnabled:           true,
			fieldConnectionSecret:  "connection-secret",
			fieldServerCountryCode: "nl",
		},
	})
}

type recordingManagedAmneziaClass struct {
	base  AmneziaClass
	nodes []*managedAmneziaNode
}

func (c *recordingManagedAmneziaClass) ClassName() string { return c.base.ClassName() }
func (c *recordingManagedAmneziaClass) ShortDescription() string {
	return c.base.ShortDescription()
}
func (c *recordingManagedAmneziaClass) LongDescription() string { return c.base.LongDescription() }
func (c *recordingManagedAmneziaClass) DefaultNodeParams() pasta.NodeClassParams {
	return c.base.DefaultNodeParams()
}
func (c *recordingManagedAmneziaClass) NewNode(
	cfg configer.Config,
	previous ...*pasta.NodeClassState,
) (pasta.Node, error) {
	raw, err := c.base.NewNode(cfg, previous...)
	if err != nil {
		return nil, err
	}
	node := raw.(*managedAmneziaNode)
	c.nodes = append(c.nodes, node)
	return node, nil
}

func (c *recordingManagedAmneziaClass) onlyNode(t *testing.T) *managedAmneziaNode {
	t.Helper()
	if len(c.nodes) != 1 {
		t.Fatalf("constructed Amnezia nodes = %d, want 1", len(c.nodes))
	}
	return c.nodes[0]
}

type managedAmneziaLinkPeer struct {
	pasta.BasicNode
	requests int
	configs  []nodekit.TunConfig
}

type managedAmneziaNetworkPeer struct {
	pasta.BasicNode
	networks []nodekit.NetworkCloser
}

func (*managedAmneziaNetworkPeer) PreLinkAdd(uint64, string, string) error { return nil }

func (p *managedAmneziaNetworkPeer) OnEvent(
	event pasta.Event,
	_ string,
	_ []string,
	_ string,
) error {
	payload, ok := event.Payload.(nodekit.NetworkPayload)
	if ok && payload.Network != nil {
		p.networks = append(p.networks, payload.Network)
	}
	return nil
}

func (*managedAmneziaLinkPeer) PreLinkAdd(uint64, string, string) error { return nil }

func (p *managedAmneziaLinkPeer) OnEvent(
	event pasta.Event,
	_ string,
	_ []string,
	_ string,
) error {
	if std.IsRequest(event.Payload) {
		p.requests++
	}
	if config, ok := event.Payload.(nodekit.TunConfig); ok {
		p.configs = append(p.configs, config.Clone())
	}
	return nil
}

type managedAmneziaDNSPeer struct {
	pasta.BasicNode

	received []dns.Interface
}

func (*managedAmneziaDNSPeer) PreLinkAdd(uint64, string, string) error { return nil }

func (p *managedAmneziaDNSPeer) OnEvent(
	event pasta.Event,
	linkType string,
	_ []string,
	receiverPortDirection string,
) error {
	if linkType != dnsnodes.TypeDNS || receiverPortDirection != "right" {
		return nil
	}
	payload, ok := event.Payload.(dnsnodes.DNSPayload)
	if ok && payload.DNS != nil {
		p.received = append(p.received, payload.DNS)
	}
	return nil
}

func (p *managedAmneziaDNSPeer) latest(t *testing.T) dns.Interface {
	t.Helper()
	if len(p.received) == 0 {
		t.Fatal("DNS consumer received no resolver")
	}
	return p.received[len(p.received)-1]
}

type managedAmneziaTestDNS struct {
	requests chan dns.Request
	closed   atomic.Bool
}

func newManagedAmneziaTestDNS() *managedAmneziaTestDNS {
	return &managedAmneziaTestDNS{requests: make(chan dns.Request)}
}

func (d *managedAmneziaTestDNS) Requests() chan<- dns.Request { return d.requests }
func (d *managedAmneziaTestDNS) Close() error {
	d.closed.Store(true)
	return nil
}
func (d *managedAmneziaTestDNS) IsUp() (bool, error) { return !d.closed.Load(), nil }

type managedAmneziaKVManager struct{ store *amneziaMemoryKV }

func (m managedAmneziaKVManager) DefaultStore() storage.KVStore { return m.store }
func (m managedAmneziaKVManager) PluginStore(name string) storage.KVStore {
	return m.store.Subtree("plugins", name)
}

type managedAmneziaLifecycleRuntime struct {
	kv      storage.KVManager
	spawner nodekit.WorkerSpawner
	secrets storage.SecretsStorage
}

func (managedAmneziaLifecycleRuntime) Context() context.Context { return context.Background() }
func (managedAmneziaLifecycleRuntime) Pool() bufpool.Pool       { return nil }
func (managedAmneziaLifecycleRuntime) System() sysnet.System    { return nil }
func (r managedAmneziaLifecycleRuntime) KVManager() storage.KVManager {
	return r.kv
}
func (managedAmneziaLifecycleRuntime) DnsCacheManager() storage.DnsCacheManager { return nil }
func (r managedAmneziaLifecycleRuntime) SecretsStorage() storage.SecretsStorage { return r.secrets }
func (managedAmneziaLifecycleRuntime) TlsConfigStorage() storage.TlsConfigStorage {
	return nil
}
func (r managedAmneziaLifecycleRuntime) WorkerSpawner(uint64) nodekit.WorkerSpawner {
	return r.spawner
}
func (managedAmneziaLifecycleRuntime) ObserveNodeSnapshot(uint64, pasta.NodeSnapshot) {
}

type managedAmneziaLifecycleSpawner struct {
	next atomic.Uint64
	wg   sync.WaitGroup
}

func (s *managedAmneziaLifecycleSpawner) Spawn(worker func(), _ string) (uint64, error) {
	id := s.next.Add(1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		worker()
	}()
	return id, nil
}

func (s *managedAmneziaLifecycleSpawner) SpawnWg(
	worker func(),
	wg *sync.WaitGroup,
	name string,
) (uint64, error) {
	wg.Add(1)
	return s.Spawn(func() {
		defer wg.Done()
		worker()
	}, name)
}

func (s *managedAmneziaLifecycleSpawner) wait() { s.wg.Wait() }

func waitManagedAmneziaLifecycle(t *testing.T, condition func() bool, failure string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal(failure)
		}
		time.Sleep(time.Millisecond)
	}
}
