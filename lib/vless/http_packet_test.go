package vless

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
)

func TestHTTPPackets(t *testing.T) {
	for _, mode := range []string{"ws", "grpc", "stream-one", "stream-up", "packet-up"} {
		profile := streamtransport.Profile{Host: "carrier.test", Path: "/udp", ServiceName: "Packets", Network: mode}
		if mode != "ws" && mode != "grpc" {
			profile.Network = "xhttp"
			profile.Mode = mode
		}
		if mode == "packet-up" {
			profile.MaxPostBytes = 128
		}
		for _, enc := range []string{"native", "xudp", "packetaddr"} {
			t.Run(mode+"/"+enc, func(t *testing.T) {
				transport, proxy := gonnect.NewLoopbackNetwork(), gonnect.NewLoopbackNetwork()
				t.Cleanup(func() { _ = transport.Close() })
				t.Cleanup(func() { _ = proxy.Close() })
				id := uuid.Must(uuid.NewV4())
				server := inbound{stream: profile, users: map[uuid.UUID]account{id: {}}, udpEnabled: true, proxy: proxy}
				client := startTestClient(t, transport, server, id, nil)
				client.packetEncoding = enc
				ctx := t.Context()
				first := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
				second := first
				var conn gonnect.PacketConn
				var err error
				if enc == "native" {
					conn, err = client.PacketDial(ctx, "udp", first.LocalAddr().String())
				} else {
					second = targetSocket(t, proxy, "udp4", "127.0.0.1:0")
					conn, err = client.ListenPacket(ctx, "udp", ":0")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close() //nolint:errcheck
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				large := strings.Repeat("data", 250)
				send(t, conn, first.LocalAddr(), large)
				send(t, conn, second.LocalAddr(), "two")
				from := receive(t, first, large)
				other := receive(t, second, "two")
				// No target has replied yet. A read deadline must leave the
				// first response header and both datagrams readable on retry.
				if err := conn.SetReadDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, _, err := conn.ReadFrom(make([]byte, 1)); !isTimeout(err) {
					t.Fatalf("read before first reply: %v", err)
				}
				if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				send(t, second, other, "")
				if src := receive(t, conn, ""); src.String() != second.LocalAddr().String() {
					t.Fatal(src)
				}
				send(t, first, from, "first reply")
				if src := receive(t, conn, "first reply"); src.String() != first.LocalAddr().String() {
					t.Fatal(src)
				}
			})
		}
	}
}

func startTestClient(t *testing.T, transport gonnect.Network, server inbound, id uuid.UUID, clientTLS *tls.Config) *clientNetwork {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan struct{})
	var listenErr error
	go func() {
		defer close(done)
		listenErr = server.listen(ctx, transport, "127.0.0.1:0", func(address string) { ready <- address })
	}()
	select {
	case address := <-ready:
		t.Cleanup(func() { cancel(); <-done })
		protocol, err := wire.NewClient(id.String(), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &clientNetwork{
			upstream: transport, address: address, credential: id, client: protocol, tls: clientTLS,
			stream: server.stream, udpEnabled: server.udpEnabled, packetEncoding: "native",
		}
		initTestHTTPPools(t, client)
		if client.quic != nil {
			t.Cleanup(client.quic.Close)
		}
		return client
	case <-done:
		cancel()
		t.Fatalf("start listener: %v", listenErr)
		return nil
	}
}

type packetProxyProbe struct {
	gonnect.RejectNetwork
	called atomic.Bool
}

func (p *packetProxyProbe) Dial(context.Context, string, string) (net.Conn, error) {
	p.called.Store(true)
	return nil, gonnect.ErrUnsupported
}

func (p *packetProxyProbe) PacketDial(context.Context, string, string) (gonnect.PacketConn, error) {
	p.called.Store(true)
	return nil, gonnect.ErrUnsupported
}

func (p *packetProxyProbe) ListenPacket(context.Context, string, string) (gonnect.PacketConn, error) {
	p.called.Store(true)
	return nil, gonnect.ErrUnsupported
}

func TestHTTPPacketRejection(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		enabled bool
	}{{"disabled", false}, {"unknown user", true}} {
		t.Run(tc.mode, func(t *testing.T) {
			transport := gonnect.NewLoopbackNetwork()
			t.Cleanup(func() { _ = transport.Close() })
			id := uuid.Must(uuid.NewV4())
			proxy := &packetProxyProbe{}
			server := inbound{proxy: proxy, stream: streamtransport.Profile{Network: "grpc", Host: "carrier.test", ServiceName: "Packets"}, users: map[uuid.UUID]account{id: {}}, udpEnabled: tc.enabled}
			if tc.enabled {
				id = uuid.Must(uuid.NewV4())
			}
			client := startTestClient(t, transport, server, id, nil)
			client.udpEnabled = true
			conn, err := client.PacketDial(t.Context(), "udp", "192.0.2.1:53")
			if err == nil {
				defer conn.Close() //nolint:errcheck
				if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err == nil {
					// Rejection can arrive before or after the first datagram is written.
					_, _ = conn.Write([]byte("probe"))
					_, err = conn.Read(make([]byte, 1))
				}
				if err == nil || isTimeout(err) {
					t.Fatal("expected rejected carrier", err)
				}
			} else if !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			if proxy.called.Load() {
				t.Fatal("rejected request reached the egress network")
			}
		})
	}
}
