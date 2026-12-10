package links

import (
	"net"
	"slices"
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

func TestListenHost(t *testing.T) {
	meta := NetworkMetadata{AddrHints: []string{"server.test", "2001:db8::2", "::ffff:0.0.0.0", "192.0.2.1", "192.0.2.2"}}
	for _, tc := range []struct{ configured, previous, want string }{
		{"0.0.0.0", "", "192.0.2.1"},
		{"::ffff:0.0.0.0", "", "192.0.2.1"},
		{"::", "", "2001:db8::2"},
		{"0.0.0.0", "192.0.2.2", "192.0.2.2"},
		{"0.0.0.0", "server.test", "server.test"},
		{"::", "gone.test", "2001:db8::2"},
		{"explicit.test", "", "explicit.test"},
	} {
		if got := meta.ListenHost(tc.configured, tc.previous); got != tc.want {
			t.Errorf("ListenHost(%q, %q) = %q, want %q", tc.configured, tc.previous, got, tc.want)
		}
	}
	meta.AddrHints = meta.AddrHints[:2]
	if got := meta.ListenHost("0.0.0.0", ""); got != "server.test" {
		t.Errorf("hostname fallback = %q", got)
	}
	meta.AddrHints = nil
	if got := meta.ListenHost("0.0.0.0", ""); got != "0.0.0.0" {
		t.Errorf("wildcard fallback = %q", got)
	}
}

func TestListenHostOtherFamilyFallback(t *testing.T) {
	const (
		v4 = "192.0.2.1"
		v6 = "2001:db8::1"
	)
	for _, tc := range []struct {
		name, configured, previous string
		hints                      []string
		want                       string
	}{
		{"IPv6 only", "0.0.0.0", "", []string{v6, "2001:db8::2"}, v6},
		{"IPv4 only", "::", "", []string{v4, "192.0.2.2"}, v4},
		{"keep healthy fallback", "::", "192.0.2.2", []string{v4, "192.0.2.2"}, "192.0.2.2"},
		{"matching family appears", "0.0.0.0", v6, []string{v6, v4}, v4},
		{"hostname appears", "::", v4, []string{v4, "server.test"}, "server.test"},
		{"IPv4-mapped hint", "::", "", []string{"::ffff:192.0.2.1"}, "::ffff:192.0.2.1"},
		{"skip unspecified fallback", "0.0.0.0", "", []string{"::", v6}, v6},
		{"only unspecified hints", "::", "", []string{"0.0.0.0", "::"}, "::"},
		{"matching family wildcard in hints", "0.0.0.0", v6, []string{v6, "0.0.0.0"}, "0.0.0.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := NetworkMetadata{AddrHints: tc.hints}
			if got := meta.ListenHost(tc.configured, tc.previous); got != tc.want {
				t.Errorf("ListenHost(%q, %q) with %v = %q, want %q", tc.configured, tc.previous, tc.hints, got, tc.want)
			}
		})
	}
}

func TestUDPListenHostOtherFamilyFallback(t *testing.T) {
	for _, tc := range []struct{ network, wildcard, hint, want string }{
		{"udp", "0.0.0.0", "::1", "::1"},
		{"udp", "::", "127.0.0.1", "127.0.0.1"},
		{"udp4", "0.0.0.0", "::1", "0.0.0.0"},
		{"udp6", "::", "127.0.0.1", "::"},
		{"udp4", "::", "127.0.0.1", "127.0.0.1"},
		{"udp6", "0.0.0.0", "::1", "::1"},
	} {
		meta := NetworkMetadata{AddrHints: []string{tc.hint}}
		if got := meta.UDPListenHost(tc.network, tc.wildcard, ""); got != tc.want {
			t.Errorf("UDPListenHost(%q, %q) with %q = %q, want %q", tc.network, tc.wildcard, tc.hint, got, tc.want)
		}
	}
}

func TestNetworkMetadataSnapshots(t *testing.T) {
	m1 := NetworkMetadata{AddrHints: []string{"a.test", "::1"}}
	m2 := NetworkMetadata{AddrHints: []string{"::1", "b.test"}}
	merged := MergeNetworkMetadata(m1, m2)
	if !slices.Equal(merged.AddrHints, []string{"a.test", "::1", "b.test"}) {
		t.Fatalf("merged hints = %v", merged.AddrHints)
	}
	event := pasta.Event{Payload: merged}
	if _, changed := AcceptNetworkPayloadUpdate(event, NetworkPayload{}); changed {
		t.Fatal("metadata accepted before a network was available")
	}
	n := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	defer closeTestNetwork(n)
	state, changed := AcceptNetworkPayloadUpdate(event, NetworkPayload{Network: n, Metadata: m1})
	if !changed || state.Network != n || !NetworkIsReady(n) {
		t.Fatal("metadata update failed to preserve live network")
	}
	if _, changed = AcceptNetworkPayloadUpdate(event, state); changed {
		t.Fatal("duplicate snapshot changed state")
	}
	merged.AddrHints[0] = "changed"
	if state.Metadata.AddrHints[0] != "a.test" || m1.AddrHints[0] != "a.test" {
		t.Fatal("metadata snapshots share a mutable slice")
	}
	state, changed = AcceptNetworkPayloadUpdate(pasta.Event{Payload: NetworkMetadata{}}, state)
	if !changed || len(state.Metadata.AddrHints) != 0 || state.Network != n {
		t.Fatalf("clearing hints invalidated network: %+v", state)
	}
}

func TestNetworkUpdateWithUncomparableInterfaceField(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	defer w.Close()
	node, _ := addNetworkOutputCacheTestPort(t, w)
	base := gonnect.NewLoopbackNetwork()
	defer closeTestNetwork(base)
	type valueNetwork struct {
		NetworkCloser
		info any
	}
	network := valueNetwork{NetworkCloser: gonnect.DetachNetwork(base, nil, nil), info: []string{"hint"}}
	w.Lock()
	defer w.Unlock()
	state, change := AcceptNetworkUpdate(w, node, pasta.Event{Payload: NetworkPayload{Network: network}}, NetworkPayload{})
	if change != NetworkReplaced || !NetworkIsReady(state.Network) {
		t.Fatal("value network was not accepted")
	}
	_, change = AcceptNetworkUpdate(w, node, pasta.Event{Payload: NetworkMetadata{AddrHints: []string{"bind.test"}}}, state)
	if change != NetworkUpdated {
		t.Fatal("metadata update replaced a non-comparable network")
	}
	if SameNetworkInstance(network, network) {
		t.Fatal("non-comparable networks compared equal")
	}
}

func TestNetworkUpdateIgnoresTypedNilPointers(t *testing.T) {
	var absent *testNetworkWrapper
	bad := NetworkPayload{Network: absent}
	if _, change := AcceptNetworkUpdate(nil, 0, pasta.Event{Payload: bad}, NetworkPayload{}); change != NetworkUnchanged {
		t.Fatal("accepted a nil network pointer")
	}
	if err := bad.Close(); err != nil {
		t.Fatal(err)
	}
	network := gonnect.NewLoopbackNetwork()
	defer closeTestNetwork(network)
	var provider *failingMTUProvider
	next, change := AcceptNetworkUpdate(nil, 0, pasta.Event{Payload: NetworkPayload{Network: network, DatagramMTU: provider}}, NetworkPayload{})
	if change != NetworkReplaced || next.DatagramMTU != nil {
		t.Fatal("nil capability prevented acceptance of the live network")
	}
}

func TestListenerAddress(t *testing.T) {
	bound := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 49152}
	for _, tc := range []struct{ requested, want string }{
		{"0.0.0.0:0", "[fe80::1%eth0]:49152"},
		{"[::]:1234", "[fe80::1%eth0]:49152"},
		{"server.test:1234", "server.test:1234"},
		{"192.0.2.1:1234", "192.0.2.1:1234"},
	} {
		if got := ListenerAddress(tc.requested, bound); got != tc.want {
			t.Errorf("ListenerAddress(%q) = %q, want %q", tc.requested, got, tc.want)
		}
	}
}
