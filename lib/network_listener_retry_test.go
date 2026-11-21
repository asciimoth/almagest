//go:build !wasm

package almagest

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/gonnect"
)

// Fail the first bind and hold its retry until the server cancels it.
// A bind on loopback succeeds, so the test can observe recovery.
type retryListenNetwork struct {
	*gonnect.LoopbackNetwork
	attempts atomic.Int32
	retrying chan struct{}
	bound    chan string
}

func (n *retryListenNetwork) waitForHost(ctx context.Context, addr string) error {
	if !strings.HasPrefix(addr, "192.0.2.1:") {
		return nil
	}
	switch n.attempts.Add(1) {
	case 1:
		return errors.New("bind failed")
	case 2:
		close(n.retrying)
	}
	<-ctx.Done()
	return ctx.Err()
}

func (n *retryListenNetwork) Listen(ctx context.Context, network, addr string) (net.Listener, error) {
	if err := n.waitForHost(ctx, addr); err != nil {
		return nil, err
	}
	ln, err := n.LoopbackNetwork.Listen(ctx, network, addr)
	if err == nil {
		n.bound <- addr
	}
	return ln, err
}

func (n *retryListenNetwork) ListenPacket(ctx context.Context, network, addr string) (gonnect.PacketConn, error) {
	return n.ListenUDP(ctx, network, addr)
}

func (n *retryListenNetwork) ListenUDP(ctx context.Context, network, addr string) (gonnect.UDPConn, error) {
	if err := n.waitForHost(ctx, addr); err != nil {
		return nil, err
	}
	conn, err := n.LoopbackNetwork.ListenUDP(ctx, network, addr)
	if err == nil {
		n.bound <- addr
	}
	return conn, err
}

func TestServersReselectHintDuringBindRetry(t *testing.T) {
	for _, tc := range []struct {
		class, listenPort, address string
	}{
		{"almagest/HttpServer", "Network", "127.0.0.1:8080"},
		{"almagest/PortMapping", "Network", "127.0.0.1:7000"},
		{"almagest/UDPPingServer", "Network", "127.0.0.1:9099"},
		{"almagest/DnsServer", "Network", "127.0.0.1:5353"},
		{"almagest/SocksServer", "listen", "127.0.0.1:1080"},
		{"almagest/ShadowsocksServer", "listen", "127.0.0.1:8388"},
	} {
		t.Run(tc.class, func(t *testing.T) {
			t.Parallel()
			serverConfig := map[string]any{"Class": tc.class}
			if tc.class == "almagest/PortMapping" {
				serverConfig["protocol"] = "udp"
				serverConfig["listenPort"] = 7000
				serverConfig["targetPort"] = 7001
			}
			if tc.class == "almagest/ShadowsocksServer" {
				serverConfig["Links"] = []string{"proxy -> [source] Network"}
				serverConfig["password"] = "test"
				serverConfig["udp"] = false
			}
			cfg := configer.NewMemory(map[string]any{"nodes": map[string]any{
				"server": serverConfig, "source": map[string]any{"Class": "almagest/MockNetwork"},
			}})
			e, err := BuildEngine(t.Context(), cfg, logging.NewDebugLogFactory(32), newEngineTestDebugSystem(), nil, nil, nil, nil, nil, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = e.Close() })
			server := testkit.NodeIDByName(t, e, "main", "server")
			source := testkit.NodeIDByName(t, e, "main", "source")
			w := e.(*engine).mainWorkspace
			out := testkit.MustNodeSnapshot(t, w, source).LeftPorts[0]
			in := testkit.MustNodeSnapshot(t, w, server).RightPorts[0]
			port, ok := w.PortSnapshot(in)
			if !ok || port.Name != tc.listenPort {
				t.Fatalf("expected listen port %q, got %q", tc.listenPort, port.Name)
			}
			link, _, err := w.AddLink(out, in)
			if err != nil {
				t.Fatal(err)
			}
			network := &retryListenNetwork{LoopbackNetwork: gonnect.NewLoopbackNetwork(), retrying: make(chan struct{}), bound: make(chan string, 1)}
			w.EmitEvent(source, link, links.NetworkPayload{Network: network, Metadata: links.NetworkMetadata{AddrHints: []string{"192.0.2.1"}}})
			select {
			case <-network.retrying:
			case <-time.After(5 * time.Second):
				t.Fatal("server did not retry the failed bind")
			}
			w.EmitEvent(source, link, links.NetworkMetadata{AddrHints: []string{"127.0.0.1", "192.0.2.1"}})
			select {
			case addr := <-network.bound:
				if addr != tc.address {
					t.Fatalf("bound %q, want %q", addr, tc.address)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server kept the failed address after receiving a new first hint")
			}
		})
	}
}
