package obfs4

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

type networkRequest struct {
	method, protocol, local, address string
	ctx                              context.Context
}

type rejectingNetwork struct {
	gonnect.RejectNetwork
	requests []networkRequest
	err      error
}

// The obfs4 wrapper must stay non-native even over a host network link.
func (*rejectingNetwork) IsNative() bool { return true }

func (n *rejectingNetwork) Dial(ctx context.Context, protocol, address string) (net.Conn, error) {
	n.requests = append(n.requests, networkRequest{"Dial", protocol, "", address, ctx})
	return nil, n.err
}

func (n *rejectingNetwork) DialTCP(ctx context.Context, protocol, local, address string) (gonnect.TCPConn, error) {
	n.requests = append(n.requests, networkRequest{"DialTCP", protocol, local, address, ctx})
	return nil, n.err
}

func (n *rejectingNetwork) Listen(ctx context.Context, protocol, address string) (net.Listener, error) {
	n.requests = append(n.requests, networkRequest{"Listen", protocol, "", address, ctx})
	return nil, n.err
}

func (n *rejectingNetwork) ListenTCP(ctx context.Context, protocol, address string) (gonnect.TCPListener, error) {
	n.requests = append(n.requests, networkRequest{"ListenTCP", protocol, "", address, ctx})
	return nil, n.err
}

func TestOperationsUseOnlySuppliedNetwork(t *testing.T) {
	client, server := peers(t, 0)
	for _, target := range []struct {
		protocol, local, address string
	}{
		{"tcp", "source.invalid:1234", "bridge.invalid:443"},
		{"tcp4", "192.0.2.2:1234", "192.0.2.1:443"},
		{"tcp6", "[2001:db8::2]:1234", "[2001:db8::1]:443"},
	} {
		t.Run(target.protocol, func(t *testing.T) {
			for _, method := range []string{"Dial", "DialTCP", "Listen", "ListenTCP"} {
				t.Run(method, func(t *testing.T) {
					denied := errors.New("supplied network denied operation")
					upstream := &rejectingNetwork{err: denied}
					client.upstream, server.upstream = upstream, upstream
					if client.IsNative() || server.IsNative() {
						t.Fatal("obfs4 exposes a native network bypass")
					}
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					want := networkRequest{method: method, protocol: target.protocol, address: target.address, ctx: ctx}
					var err error
					switch method {
					case "Dial":
						_, err = client.Dial(ctx, target.protocol, target.address)
					case "DialTCP":
						want.local = target.local
						_, err = client.DialTCP(ctx, target.protocol, target.local, target.address)
					case "Listen":
						_, err = server.Listen(ctx, target.protocol, target.address)
					case "ListenTCP":
						_, err = server.ListenTCP(ctx, target.protocol, target.address)
					}
					if !errors.Is(err, denied) {
						t.Fatalf("supplied network error replaced with %v", err)
					}
					if len(upstream.requests) != 1 || upstream.requests[0] != want {
						t.Fatalf("requests %v, want exactly %v", upstream.requests, want)
					}
				})
			}
		})
	}
}
