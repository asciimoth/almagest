package amnezianodes

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
)

func TestCalculateAmneziaProfileMTUUsesProfileCeilingAndS4(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	provider := links.NewLayer3DatagramMTUProvider(1500, true, false, links.MTUConstraint{Source: "carrier"})
	links.AttachDatagramMTUProvider(network, provider)
	defer links.DetachDatagramMTUProvider(network)
	profile := &wgoamnezia.Profile{
		Interface: wgoamnezia.WireGuardInterface{MTU: 1400, Addresses: []string{"10.0.0.2/32"}},
		Peer:      wgoamnezia.WireGuardPeer{Endpoint: "192.0.2.1:51820"},
		AmneziaWG: wgoamnezia.AmneziaWGConfig{TransportPadding: 16},
	}
	status, warning, err := calculateAmneziaProfileMTU(context.Background(), network, profile, 11, "NL")
	if err != nil || warning != "" {
		t.Fatalf("calculateAmneziaProfileMTU() warning = %q, error = %v", warning, err)
	}
	if status.mtu != 1400 || status.profileMTU != 1400 || status.carrierMaxUDP != 1472 {
		t.Fatalf("status = %+v", status)
	}
	profile.Interface.MTU = 1500
	status, warning, err = calculateAmneziaProfileMTU(context.Background(), network, profile, 11, "NL")
	if err != nil || warning != "" || status.mtu != 1424 {
		t.Fatalf("carrier-limited status = %+v, warning = %q, error = %v", status, warning, err)
	}
}

func TestCalculateAmneziaProfileMTURejectsIPv6BelowMinimum(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	provider := links.NewLayer3DatagramMTUProvider(1300, false, true, links.MTUConstraint{Source: "carrier"})
	links.AttachDatagramMTUProvider(network, provider)
	defer links.DetachDatagramMTUProvider(network)
	profile := &wgoamnezia.Profile{
		Interface: wgoamnezia.WireGuardInterface{Addresses: []string{"2001:db8::2/128"}},
		Peer:      wgoamnezia.WireGuardPeer{Endpoint: "[2001:db8::1]:51820"},
	}
	_, _, err := calculateAmneziaProfileMTU(context.Background(), network, profile, 12, "")
	if err == nil || !strings.Contains(err.Error(), "incompatible with IPv6") {
		t.Fatalf("error = %v, want IPv6 incompatibility", err)
	}
}

func TestManagedAmneziaMTUProviderCallbackDoesNotReenterWorkspaceLock(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(16))
	node := &managedAmneziaNode{}
	node.W = w
	node.ID = 1
	provider := links.NewLayer3DatagramMTUProvider(
		1500, true, false, links.MTUConstraint{Source: "carrier"},
	)
	node.setManagedNetworkMTU(provider, provider.Revision())
	defer node.unsubscribeManagedNetworkMTU()

	w.Lock()
	returned := make(chan struct{})
	go func() {
		provider.SetMTU(1400, true, false, links.MTUConstraint{Source: "changed carrier"})
		close(returned)
	}()
	select {
	case <-returned:
		w.Unlock()
	case <-time.After(time.Second):
		// Release a callback that incorrectly tries to reenter the workspace so
		// the failed test does not leave a blocked goroutine.
		w.Unlock()
		<-returned
		t.Fatal("MTU provider callback blocked on the workspace lock")
	}
}

func TestValidateAmneziaProfileDatagrams(t *testing.T) {
	profile := &wgoamnezia.Profile{AmneziaWG: wgoamnezia.AmneziaWGConfig{
		JunkPacketCount: 1, JunkPacketMaxSize: 1400,
	}}
	if err := validateAmneziaProfileDatagrams(1399, profile); err == nil {
		t.Fatal("validateAmneziaProfileDatagrams() accepted oversized junk")
	}
	profile.AmneziaWG.JunkPacketMaxSize = 1200
	profile.AmneziaWG.InitiationPackets[0] = "<r 1300>"
	if err := validateAmneziaProfileDatagrams(1299, profile); err == nil {
		t.Fatal("validateAmneziaProfileDatagrams() accepted oversized custom packet")
	}
	profile.AmneziaWG.InitiationPackets[0] = ""
	profile.AmneziaWG.RandomTrailers = wgoamnezia.Toggle{Set: true, Enabled: true}
	if err := validateAmneziaProfileDatagrams(1500, profile); err == nil {
		t.Fatal("validateAmneziaProfileDatagrams() accepted oversized random trailer maximum")
	}
}
