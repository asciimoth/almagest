package vless

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

// This provider leaves its network usable when the payload is closed.
type networkInputTestProvider struct{ gonnect.Network }

func (*networkInputTestProvider) Close() error { return nil }

func TestNetworkInputRevokesOldNetwork(t *testing.T) {
	for _, action := range []string{"unlink", "withdraw", "replace"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			source := &networkInputTestProvider{gonnect.NewLoopbackNetwork()}
			input := networkInput{}
			event := pasta.Event{Payload: links.NetworkPayload{Network: source}}
			if change := input.update(nil, 0, event); change != links.NetworkUnchanged || input.network() != nil {
				t.Fatal("accepted a network without a link")
			}
			input.link, event.Link = 1, 1
			if change := input.update(nil, 0, event); change != links.NetworkReplaced || !input.ready() {
				t.Fatal("linked network did not become ready")
			}
			t.Cleanup(input.close)
			old := input.network()
			listener, err := old.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			conn, err := old.Dial(ctx, "tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			packet, err := old.ListenPacket(ctx, "udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = packet.Close() })
			packetAddr := packet.LocalAddr()

			switch action {
			case "unlink":
				input.close()
			case "withdraw":
				event.Payload = links.NetworkPayload{}
				input.update(nil, 0, event)
			case "replace":
				event.Payload = links.NetworkPayload{Network: &networkInputTestProvider{gonnect.NewLoopbackNetwork()}}
				input.update(nil, 0, event)
			}
			if input.ready() != (action == "replace") || links.NetworkIsReady(old) {
				t.Fatal("old network stayed active after the link changed")
			}
			// Bind the same address on the original provider. A stale dial
			// would still succeed if it could reach the provider directly.
			rebound, err := source.Listen(ctx, "tcp", listener.Addr().String())
			if err != nil {
				t.Fatalf("listener kept its address: %v", err)
			}
			t.Cleanup(func() { _ = rebound.Close() })
			if stale, err := old.Dial(ctx, "tcp", rebound.Addr().String()); !errors.Is(err, net.ErrClosed) {
				if stale != nil {
					_ = stale.Close()
				}
				t.Errorf("stale dial returned %v, want net.ErrClosed", err)
			}
			for _, c := range []net.Conn{conn, peer} {
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := c.Write([]byte("stale")); !errors.Is(err, net.ErrClosed) {
					t.Errorf("connection remained open at %v: %v", c.LocalAddr(), err)
				}
			}
			if _, err := packet.WriteTo([]byte("stale"), packetAddr); !errors.Is(err, net.ErrClosed) {
				t.Errorf("stale UDP write returned %v, want net.ErrClosed", err)
			}
			if _, err := old.LookupHost(ctx, "localhost"); !errors.Is(err, net.ErrClosed) {
				t.Errorf("stale lookup returned %v, want net.ErrClosed", err)
			}
		})
	}
}
