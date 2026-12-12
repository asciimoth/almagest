package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

type packetProxy struct{ *gonnect.LoopbackNetwork }

func (p packetProxy) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if network == "ip" && host == "backend.test" {
		// A graph resolver can return an IPv4-mapped IPv6 address for an A record.
		return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, nil
	}
	return p.LoopbackNetwork.LookupNetIP(ctx, network, host)
}

type latePacketResolver struct {
	gonnect.Network
	listens int
}

func (p *latePacketResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	<-ctx.Done()
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func (p *latePacketResolver) ListenPacket(context.Context, string, string) (gonnect.PacketConn, error) {
	p.listens++
	return nil, gonnect.ErrUnsupported
}

func TestPacketRelayDiscardsDestinationResolvedAfterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		route := new(latePacketResolver)
		relay := packetRelay{ctx: t.Context(), proxy: route, encoding: "xudp"}
		frame := packetFrame{destination: M.ParseSocksaddr("target.test:53"), payload: []byte("query")}
		binding := newPacketAssociation(t.Context(), &relay, frame, nil)
		defer binding.release(false)
		err := relay.forward(binding, frame)
		if !errors.Is(err, context.DeadlineExceeded) || route.listens != 0 {
			t.Fatalf("late destination returned %v after opening %d sockets", err, route.listens)
		}
	})
}

// The two graphs have separate socket registries. The carrier Network exposes
// only TCP Dial. The targets can only receive packets sent on the proxy graph.
func packetFixture(t *testing.T, encoding string) (*clientNetwork, *gonnect.LoopbackNetwork, context.CancelFunc) {
	t.Helper()
	proxy := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = proxy.Close() })
	id := uuid.Must(uuid.NewV4())
	client, _ := wire.NewClient(id.String(), "", nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	server := inbound{proxy: packetProxy{proxy}, users: map[uuid.UUID]account{id: {}}, udpEnabled: true}
	upstream := &dialNetwork{dial: func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "carrier.test:443" {
			return nil, gonnect.ErrUnsupported
		}
		a, b := net.Pipe()
		go server.serve(ctx, b, handshakeTimeout)
		return a, nil
	}}
	return &clientNetwork{client: client, credential: id, upstream: upstream, address: "carrier.test:443", udpEnabled: true, packetEncoding: encoding}, proxy, cancel
}

// A wire peer controls exactly how much of a packet the carrier transfers.
func packetPipe(t *testing.T, encoding string) (*clientNetwork, net.Conn, net.Conn) {
	t.Helper()
	raw, peer := net.Pipe()
	t.Cleanup(func() { _ = raw.Close(); _ = peer.Close() })
	upstream := &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		return raw, nil
	}}
	return &clientNetwork{udpEnabled: true, packetEncoding: encoding, upstream: upstream}, raw, peer
}

func targetSocket(t *testing.T, proxy gonnect.Network, family, address string) gonnect.PacketConn {
	t.Helper()
	c, err := proxy.ListenPacket(t.Context(), family, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err = c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func receive(t *testing.T, c net.PacketConn, want string) net.Addr {
	t.Helper()
	data := make([]byte, len(want)+1)
	n, from, err := c.ReadFrom(data)
	if err != nil || string(data[:n]) != want {
		t.Fatalf("received %q from %v, want %q: %v", data[:n], from, want, err)
	}
	return from
}

func send(t *testing.T, c net.PacketConn, to net.Addr, data string) {
	t.Helper()
	n, err := c.WriteTo([]byte(data), to)
	if err != nil || n != len(data) {
		t.Fatalf("write to %v = %d, %v", to, n, err)
	}
}

func TestXUDPInterleavedReplies(t *testing.T)       { testInterleavedReplies(t, "xudp") }
func TestPacketAddrInterleavedReplies(t *testing.T) { testInterleavedReplies(t, "packetaddr") }

func testInterleavedReplies(t *testing.T, encoding string) {
	t.Helper()
	client, proxy, cancel := packetFixture(t, encoding)
	first := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	second := targetSocket(t, proxy, "udp6", "[::1]:0")
	third := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	c, err := client.ListenUDP(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = c.Write([]byte("no destination")); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
	send(t, c, first.LocalAddr(), "first")
	send(t, c, second.LocalAddr(), "second")
	send(t, c, third.LocalAddr(), "third")
	a := receive(t, first, "first")
	b := receive(t, second, "second")
	if from := receive(t, third, "third"); a.String() != from.String() {
		t.Fatalf("IPv4 destinations saw different source addresses: %v and %v", a, from)
	}
	send(t, second, b, "second reply")
	if src := receive(t, c, "second reply"); src.String() != second.LocalAddr().String() {
		t.Fatal(src)
	}
	send(t, first, a, "first reply")
	if src := receive(t, c, "first reply"); src.String() != first.LocalAddr().String() {
		t.Fatal(src)
	}
	send(t, c, first.LocalAddr(), "")
	receive(t, first, "")
	cancel()
	want := io.EOF
	if encoding == "xudp" {
		// A carrier failure leaves XUDP reads pending for a replacement.
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		want = os.ErrDeadlineExceeded
	}
	if _, _, err = c.ReadFrom(make([]byte, 1)); !errors.Is(err, want) {
		t.Fatal("canceled relay", err)
	}
}

func TestNativeDatagramBoundaries(t *testing.T) {
	client, proxy, _ := packetFixture(t, "native")
	if _, err := client.ListenPacket(t.Context(), "udp", ""); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
	for _, family := range []string{"udp4", "udp6"} {
		t.Run(family, func(t *testing.T) {
			host := "127.0.0.1"
			if family == "udp6" {
				host = "::1"
			}
			target := targetSocket(t, proxy, family, net.JoinHostPort(host, "0"))
			c, err := client.PacketDial(t.Context(), family, target.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = c.WriteTo(nil, M.ParseSocksaddr("another.test:1234")); !errors.Is(err, gonnect.ErrUnsupported) {
				t.Fatal(err)
			}
			if _, err = c.Write(make([]byte, 65536)); err == nil {
				t.Fatal("accepted oversized datagram")
			}
			for _, data := range []string{"hello", "next"} {
				if _, err = c.Write([]byte(data)); err != nil {
					t.Fatal(err)
				}
				from := receive(t, target, data)
				send(t, target, from, data)
				// A short read consumes exactly one datagram.
				var one [1]byte
				n, src, err := c.ReadFrom(one[:])
				if err != nil || n != 1 || one[0] != data[0] || src.String() != target.LocalAddr().String() {
					t.Fatal(n, src, err)
				}
			}
		})
	}
}

type packetDialCounter struct {
	gonnect.Network
	dials atomic.Int32
}

func (n *packetDialCounter) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	n.dials.Add(1)
	return n.Network.PacketDial(ctx, network, address)
}

func TestV2RayQUICPacketStreamClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	transport, proxy := gonnect.NewLoopbackNetwork(), gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = transport.Close(); _ = proxy.Close() })
	route, egress := &packetDialCounter{Network: transport}, &packetDialCounter{Network: proxy}
	site := httptest.NewTLSServer(nil)
	t.Cleanup(site.Close)
	cfg := site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.ServerName = "example.com"
	serverTLS := &tls.Config{Certificates: site.TLS.Certificates}
	id := uuid.Must(uuid.NewV4())
	server := inbound{stream: streamtransport.Profile{Network: "quic"}, tls: serverTLS,
		users: map[uuid.UUID]account{id: {}}, udpEnabled: true, proxy: egress}
	client := startTestClient(t, route, server, id, cfg)
	tcpTarget, err := proxy.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTarget.Close() //nolint:errcheck
	tcp, err := client.Dial(ctx, "tcp", tcpTarget.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close() //nolint:errcheck
	peer, err := tcpTarget.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close() //nolint:errcheck
	deadline, _ := ctx.Deadline()
	for _, conn := range []net.Conn{tcp, peer} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	exchange := func(data string) {
		t.Helper()
		for _, pair := range [][2]net.Conn{{tcp, peer}, {peer, tcp}} {
			if _, err := io.WriteString(pair[0], data); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(data))
			if _, err := io.ReadFull(pair[1], buf); err != nil || string(buf) != data {
				t.Fatalf("TCP received %q, want %q: %v", buf, data, err)
			}
		}
	}
	exchange("before UDP")
	udpTarget := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	packet, err := client.PacketDial(ctx, "udp", udpTarget.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close() //nolint:errcheck
	if err := packet.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := packet.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := packet.Write([]byte("expired query")); n != 0 || !isTimeout(err) {
		t.Fatalf("expired QUIC write = %d, %v", n, err)
	}
	if err := packet.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	send(t, packet, udpTarget.LocalAddr(), "query")
	from := receive(t, udpTarget, "query")
	send(t, udpTarget, from, "reply")
	if src := receive(t, packet, "reply"); src.String() != udpTarget.LocalAddr().String() {
		t.Fatalf("reply from %v, want %v", src, udpTarget.LocalAddr())
	}
	if n := egress.dials.Load(); n != 1 {
		t.Fatalf("native UDP must open one connected graph socket, got %d", n)
	}
	if err := packet.Close(); err != nil {
		t.Fatal(err)
	}
	exchange("after UDP close")
	if n := route.dials.Load(); n != 1 {
		t.Fatalf("TCP and UDP must share one QUIC connection, opened %d", n)
	}
}

func TestConnectedUDPMessageWrites(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, proxy, _ := packetFixture(t, encoding)
			target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
			c, err := client.DialUDP(t.Context(), "udp4", "", target.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			if _, _, err := c.WriteMsgUDP([]byte("control"), []byte{1}, nil); !errors.Is(err, gonnect.ErrUnsupported) {
				t.Fatalf("control data: %v", err)
			}
			if n, oobn, err := c.WriteMsgUDP([]byte("first"), nil, nil); err != nil || n != 5 || oobn != 0 {
				t.Fatalf("WriteMsgUDP = %d, %d, %v", n, oobn, err)
			}
			receive(t, target, "first")
			if n, oobn, err := c.WriteMsgUDPAddrPort([]byte("next"), nil, netip.AddrPort{}); err != nil || n != 4 || oobn != 0 {
				t.Fatalf("WriteMsgUDPAddrPort = %d, %d, %v", n, oobn, err)
			}
			receive(t, target, "next")
		})
	}
}

func TestPacketIdleExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, encoding := range []string{"native", "xudp", "packetaddr"} {
			client, _, peer := packetPipe(t, encoding)
			// The peer has no idle timer. Only the client can close the carrier.
			go func() {
				_, _ = wire.ReadRequest(peer)
				_, _ = io.Copy(io.Discard, peer)
			}()
			c, err := client.PacketDial(t.Context(), "udp", "192.0.2.1:53")
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(packetIdleTimeout * 3 / 4)
			if _, err = c.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			// A timer callback can already be running when the write refreshes the socket.
			c.(*packetSocket).expire()
			time.Sleep(packetIdleTimeout / 2)
			if got := client.packetCount.Load(); got != 1 {
				t.Fatalf("%s active slots after traffic = %d, want 1", encoding, got)
			}
			time.Sleep(packetIdleTimeout / 2)
			synctest.Wait()
			if got := client.packetCount.Load(); got != 0 {
				t.Fatalf("%s active slots after idle timeout = %d, want 0", encoding, got)
			}
			_ = peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("%s carrier after idle timeout: %v", encoding, err)
			}
		}
	})
}

func TestXUDPRejectsMuxTCP(t *testing.T) {
	var frame bytes.Buffer
	if _, err := writeFrame(&frame, "xudp", packetFrame{status: vmess.StatusNew, destination: M.ParseSocksaddr("private.test:80"), payload: []byte("data")}); err != nil {
		t.Fatal(err)
	}
	frame.Bytes()[6] = vmess.NetworkTCP
	if _, err := readFrame(packetReader(&frame), "xudp"); !errors.Is(err, errPacketFrame) {
		t.Fatal(err)
	}
}

func TestXUDPReadPaddedReply(t *testing.T) {
	// The reply inherits the destination from New. The padded End has
	// its own data, which must be consumed before reading another frame.
	reader := packetReader(bytes.NewReader([]byte{
		0, 6, 0, 0, vmess.StatusKeep, vmess.OptionData, 0, 0, 0, 1, 'x',
		0, 5, 0, 0, vmess.StatusEnd, vmess.OptionData, 0, 0, 1, 'y',
		0, 4, 0, 0, vmess.StatusKeepAlive, 0,
	}))
	dst := M.ParseSocksaddr("192.0.2.1:53")
	carrier := &packetCarrier{reader: reader}
	carrier.first.Store(&dst)
	socket := packetSocket{encoding: "xudp"}
	var data [1]byte
	n, source, err := socket.readDatagram(carrier, data[:])
	if err != nil || n != 1 || data[0] != 'x' || source.String() != dst.String() {
		t.Fatalf("padded reply = %q from %v, %v", data[:n], source, err)
	}
	if _, _, err = socket.readDatagram(carrier, data[:]); !errors.Is(err, errXUDPPeerEnd) {
		t.Fatalf("padded End = %v", err)
	}
	frame, err := readFrame(reader, "xudp")
	if err != nil || frame.status != vmess.StatusKeepAlive {
		t.Fatalf("frame after End = %+v, %v", frame, err)
	}
}

func TestPacketEncodingConfig(t *testing.T) {
	t.Run("form", func(t *testing.T) {
		for _, server := range []bool{false, true} {
			n := settings{config: defaults(server)}
			var hasEncoding bool
			for _, item := range n.block().Items {
				if item.ID == "packetEncoding" {
					hasEncoding = true
					break
				}
			}
			if hasEncoding == server {
				t.Errorf("server=%t: packetEncoding present=%t, want %t", server, hasEncoding, !server)
			}
		}
	})
	t.Run("client", func(t *testing.T) {
		c := defaults(false)
		if c.udpEnabled || c.packetEncoding != "native" {
			t.Fatal("invalid defaults")
		}
		for _, stored := range []bool{true, false} {
			if _, err := c.withValues(map[string]any{"packetEncoding": "unknown"}, stored); err == nil {
				t.Fatal("accepted unsupported encoding")
			}
		}
		active, err := c.withValues(map[string]any{"udpEnabled": true}, false)
		if err != nil || c.sameRuntime(active) {
			t.Fatal("enabling UDP did not replace runtime", err)
		}
		for _, encoding := range []string{"xudp", "packetaddr"} {
			edit := map[string]any{"packetEncoding": encoding}
			inactive, err := c.withValues(edit, false)
			if err != nil || !c.sameRuntime(inactive) {
				t.Fatal("inactive packet encoding changed runtime", encoding, err)
			}
			next, err := active.withValues(edit, false)
			if err != nil || active.sameRuntime(next) {
				t.Fatal("active packet encoding did not replace runtime", encoding, err)
			}
			restored, err := readConfig(configer.NewMemory(next.values()), false)
			if err != nil || !next.sameRuntime(restored) {
				t.Fatal("lost packet profile", err)
			}
		}
	})
	t.Run("server", func(t *testing.T) {
		active, err := defaults(true).withValues(map[string]any{"udpEnabled": true}, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, encoding := range []string{"native", "xudp", "packetaddr"} {
			doc := configer.NewMemory(map[string]any{"udpEnabled": true, "packetEncoding": encoding})
			legacy, err := readConfig(doc, true)
			if err != nil || !active.sameRuntime(legacy) {
				t.Fatalf("legacy server with %s: %v", encoding, err)
			}
			if err := (&settings{config: legacy}).OnSave(doc); err != nil {
				t.Fatal(err)
			}
			if _, ok := doc.Snapshot().(map[string]any)["packetEncoding"]; ok {
				t.Fatalf("saved legacy server field with %s", encoding)
			}
			restored, err := readConfig(doc, true)
			if err != nil || !active.sameRuntime(restored) {
				t.Fatalf("restored server with %s: %v", encoding, err)
			}
		}
	})
}

func TestPacketDomainDestination(t *testing.T) {
	for _, encoding := range []string{"native", "xudp"} {
		t.Run(encoding, func(t *testing.T) {
			client, proxy, _ := packetFixture(t, encoding)
			target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
			_, port, _ := net.SplitHostPort(target.LocalAddr().String())
			host := "localhost"
			if encoding == "xudp" {
				host = "backend.test"
			}
			dst := net.JoinHostPort(host, port)
			c, err := client.Dial(t.Context(), "udp", dst)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if c.RemoteAddr().String() != dst {
				t.Fatal(c.RemoteAddr())
			}
			if _, err = c.Write([]byte("dns")); err != nil {
				t.Fatal(err)
			}
			from := receive(t, target, "dns")
			send(t, target, from, "reply")
			var reply [8]byte
			if n, err := c.Read(reply[:]); err != nil || string(reply[:n]) != "reply" {
				t.Fatal("domain reply", err)
			}
		})
	}
}

func TestServerRejectsPacketCommand(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	for _, tt := range []struct {
		name, encoding, requestFlow, userFlow string
		udpEnabled, tcpMux                    bool
	}{
		{name: "native disabled", encoding: "native"},
		{name: "packetaddr disabled", encoding: "packetaddr"},
		{name: "xudp disabled", encoding: "xudp"},
		{name: "xudp disabled with TCP mux", encoding: "xudp", tcpMux: true},
		{name: "native with Vision", encoding: "native", requestFlow: visionFlow, userFlow: visionFlow, udpEnabled: true},
		{name: "packetaddr with Vision", encoding: "packetaddr", requestFlow: visionFlow, userFlow: visionFlow, udpEnabled: true},
		{name: "missing Vision flow", encoding: "xudp", userFlow: visionFlow, udpEnabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id := uuid.Must(uuid.NewV4())
			a, b := net.Pipe()
			defer a.Close() //nolint:errcheck
			proxy := &packetProxyProbe{}
			server := inbound{tls: site.TLS, users: map[uuid.UUID]account{id: {Flow: tt.userFlow}}, udpEnabled: tt.udpEnabled, proxy: proxy}
			if tt.tcpMux {
				server.mux = streammux.Config{Protocol: streammux.Xray, Connections: 1, Streams: 1}
				server.muxSlots = make(chan struct{}, 1)
			}
			done := make(chan struct{})
			go func() { server.serve(t.Context(), b, time.Second); close(done) }()
			cfg := site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.ServerName = "example.com"
			secure := tls.Client(a, cfg)
			_ = secure.SetDeadline(time.Now().Add(time.Second))
			command := byte(vmess.CommandUDP)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			frame := packetFrame{destination: dst, status: vmess.StatusNew, payload: []byte("probe")}
			switch tt.encoding {
			case "packetaddr":
				dst = packetAddrEndpoint
			case "xudp":
				command = vmess.CommandMux
			}
			if err := secure.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			c := wire.NewConn(secure, id, command, dst, tt.requestFlow)
			var upload net.Conn = c
			if tt.requestFlow == visionFlow {
				vision, err := newVisionStream(c, secure, id, false)
				if err != nil {
					t.Fatal(err)
				}
				upload = vision
			}
			var body bytes.Buffer
			if _, err := writeFrame(&body, tt.encoding, frame); err != nil {
				t.Fatal(err)
			}
			if _, err := upload.Write(body.Bytes()); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatal("server did not close the rejected carrier", err)
			}
			<-done
			if proxy.called.Load() {
				t.Fatal("rejected carrier reached the proxy Network")
			}
		})
	}
}

func TestCancelPacketDial(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, _, b := packetPipe(t, encoding)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := client.PacketDial(ctx, "udp", "192.0.2.1:53"); done <- err }()
			// Interrupt the request after the carrier has accepted its version byte.
			_ = b.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := b.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) || client.packetCount.Load() != 0 {
				t.Fatal("canceled packet dial", err)
			}
		})
	}
}

func TestServerExpiresIdlePacketRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, encoding := range []string{"native", "xudp", "packetaddr"} {
			network := gonnect.NewLoopbackNetwork()
			defer network.Close() //nolint:errcheck
			target := targetSocket(t, network, "udp4", "127.0.0.1:0")
			id := uuid.Must(uuid.NewV4())
			a, b := net.Pipe()
			defer a.Close() //nolint:errcheck
			s := inbound{proxy: network, users: map[uuid.UUID]account{id: {}}, udpEnabled: true}
			done := make(chan struct{})
			go func() { s.serve(t.Context(), b, handshakeTimeout); close(done) }()
			dst := M.ParseSocksaddr(target.LocalAddr().String())
			req := wire.Request{UUID: id, Command: vmess.CommandUDP, Destination: dst}
			switch encoding {
			case "xudp":
				req.Command = vmess.CommandMux
			case "packetaddr":
				req.Destination = packetAddrEndpoint
			}
			if err := wire.WriteRequest(a, req, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := writeFrame(a, encoding, packetFrame{destination: dst, status: vmess.StatusNew, payload: []byte("active")}); err != nil {
				t.Fatal(err)
			}
			receive(t, target, "active")
			time.Sleep(packetIdleTimeout * 3 / 4)
			if err := target.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := writeFrame(a, encoding, packetFrame{destination: dst, status: vmess.StatusKeep, payload: []byte("refresh")}); err != nil {
				t.Fatal(err)
			}
			receive(t, target, "refresh")
			time.Sleep(packetIdleTimeout / 2)
			select {
			case <-done:
				t.Fatal("server expired the active", encoding, "relay")
			default:
			}
			time.Sleep(packetIdleTimeout / 2)
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("server retained the idle", encoding, "relay")
			}
		}
	})
}

func TestXUDPAssociationLimit(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	_ = a.SetDeadline(time.Now().Add(time.Second))
	server := inbound{udpEnabled: true, users: map[uuid.UUID]account{id: {}}}
	go server.serve(t.Context(), b, handshakeTimeout)
	if err := wire.WriteRequest(a, wire.Request{UUID: id, Command: vmess.CommandMux}, nil); err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if _, err := writeFrame(&frame, "xudp", packetFrame{status: vmess.StatusNew, destination: M.ParseSocksaddr("host.test:53")}); err != nil {
		t.Fatal(err)
	}
	// Open idle associations without asking for a UDP socket.
	header := frame.Bytes()[:frame.Len()-2]
	header[5] = 0
	for i := 0; i <= maxMuxAssociations; i++ {
		header[3] = byte(i)
		if _, err := a.Write(header); err != nil {
			t.Fatal("opening association", i, err)
		}
	}
	if err := wire.ReadResponse(a); err != nil {
		t.Fatal(err)
	}
	r := packetReader(a)
	header, err := r.Peek(6)
	if err != nil || header[5] != vmess.OptionError {
		t.Fatalf("association limit must signal a failed session: %x, %v", header, err)
	}
	f, err := readFrame(r, "xudp")
	if err != nil || f.status != vmess.StatusEnd || f.id != maxMuxAssociations {
		t.Fatalf("association above limit: %v, %v", f, err)
	}
	// A session admitted before the limit must still be present.
	if _, err := writeFrame(a, "xudp", packetFrame{id: 1, status: vmess.StatusEnd}); err != nil {
		t.Fatal(err)
	}
	f, err = readFrame(r, "xudp")
	if err != nil || f.status != vmess.StatusEnd || f.id != 1 {
		t.Fatalf("close existing association: %v, %v", f, err)
	}
}

func TestXUDPInvalidResponseReleasesClientSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, _, peer := packetPipe(t, "xudp")
		go func() {
			_, _ = wire.ReadRequest(peer)
			_, _ = peer.Write([]byte{wire.Version, 2, 0x18, 0x80})
		}()
		c, err := client.ListenPacket(t.Context(), "udp", "")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, _, err = c.ReadFrom(nil)
		if !errors.Is(err, errInvalidResponse) || client.packetCount.Load() != 0 {
			t.Fatalf("invalid response returned %v with %d active sockets", err, client.packetCount.Load())
		}
	})
}

func TestXUDPPeerEndReleasesClientSlot(t *testing.T) {
	for _, tt := range []struct {
		name  string
		flags byte
		want  error
	}{
		{"closed", 0, io.EOF},
		{"failed", vmess.OptionError, net.ErrClosed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, _, peer := packetPipe(t, "xudp")
			go func() {
				_, _ = wire.ReadRequest(peer)
				_, _ = peer.Write([]byte{wire.Version, 0})
				_, _ = peer.Write([]byte{0, 4, 0, 0, vmess.StatusEnd, tt.flags})
			}()
			c, err := client.ListenPacket(t.Context(), "udp", "")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if _, _, err := c.ReadFrom(nil); !errors.Is(err, tt.want) {
				t.Fatalf("end frame: %v", err)
			}
			if _, _, err := c.ReadFrom(nil); !errors.Is(err, tt.want) {
				t.Fatalf("second read after peer end: %v", err)
			}
			if slots := client.packetCount.Load(); slots != 0 {
				t.Fatalf("peer ended the association but %d slot remains in use", slots)
			}
		})
	}
}

func TestXUDPLatePacketKeepsOtherAssociation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		defer proxy.Close() //nolint:errcheck
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		_ = target.SetDeadline(time.Time{})
		id := uuid.Must(uuid.NewV4())
		server := inbound{proxy: proxy, users: map[uuid.UUID]account{id: {}}, udpEnabled: true}
		peer, raw := net.Pipe()
		defer peer.Close() //nolint:errcheck
		go server.serve(t.Context(), raw, handshakeTimeout)
		if err := wire.WriteRequest(peer, wire.Request{UUID: id, Command: vmess.CommandMux}, nil); err != nil {
			t.Fatal(err)
		}
		sendFrame := func(id uint16, status byte, payload string) {
			t.Helper()
			if _, err := writeFrame(peer, "xudp", packetFrame{id: id, status: status, destination: M.ParseSocksaddr(target.LocalAddr().String()), payload: []byte(payload)}); err != nil {
				t.Fatal(err)
			}
		}
		sendFrame(1, vmess.StatusNew, "first")
		receive(t, target, "first")
		time.Sleep(packetIdleTimeout * 2 / 3)
		sendFrame(2, vmess.StatusNew, "second")
		receive(t, target, "second")
		time.Sleep(packetIdleTimeout * 2 / 3)
		// A Keep without data is a no-op even after its association expires.
		if _, err := peer.Write([]byte{0, 4, 0, 1, vmess.StatusKeep, 0}); err != nil {
			t.Fatal(err)
		}
		sendFrame(1, vmess.StatusKeep, "late")
		if err := wire.ReadResponse(peer); err != nil {
			t.Fatal("late packet closed the carrier", err)
		}
		f, err := readFrame(packetReader(peer), "xudp")
		if err != nil || f.id != 1 || f.status != vmess.StatusEnd {
			t.Fatalf("expired session response = %v, %v", f, err)
		}
		sendFrame(2, vmess.StatusKeep, "still active")
		receive(t, target, "still active")
	})
}

func TestPacketWriteAfterDeadline(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, proxy, _ := packetFixture(t, encoding)
			target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
			c, err := client.PacketDial(t.Context(), "udp", target.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetWriteDeadline(time.Now())
			if _, err := c.Write([]byte("expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expired write = %v", err)
			}
			if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write([]byte("retry")); err != nil {
				t.Fatal(err)
			}
			receive(t, target, "retry")
		})
	}
}

func TestXUDPRejectsScopedUDPAddr(t *testing.T) {
	client, _, _ := packetFixture(t, "xudp")
	c, err := client.ListenUDP(t.Context(), "udp6", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	addr := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 1234}
	if _, err := c.WriteToUDP(nil, addr); err == nil {
		t.Fatal("XUDP accepted an address with a zone it cannot transmit")
	}
}

func TestPacketReadAfterPartialDatagramDeadline(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, raw, peer := packetPipe(t, encoding)
			dst := M.ParseSocksaddr("127.0.0.1:53")
			var frame bytes.Buffer
			frame.Write([]byte{wire.Version, 0})
			if _, err := writeFrame(&frame, encoding, packetFrame{status: vmess.StatusKeep, destination: dst, payload: []byte("reply")}); err != nil {
				t.Fatal(err)
			}
			go func() {
				_, _ = wire.ReadRequest(peer)
				// Leave the last byte of the packet pending until the caller retries.
				_, _ = peer.Write(frame.Bytes()[:frame.Len()-1])
				_ = raw.SetReadDeadline(time.Now())
			}()
			c, err := client.PacketDial(t.Context(), "udp", dst.String())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			var data [16]byte
			if n, _, err := c.ReadFrom(data[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("incomplete packet = %d bytes, %v", n, err)
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = peer.Write(frame.Bytes()[frame.Len()-1:]) }()
			if src := receive(t, c, "reply"); src.String() != dst.String() {
				t.Fatalf("reply from %v, want %v", src, dst)
			}
		})
	}
}

func TestPacketFrameEOF(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr", singPacketEncoding} {
		t.Run(encoding, func(t *testing.T) {
			var frame bytes.Buffer
			if _, err := writeFrame(&frame, encoding, packetFrame{
				status: vmess.StatusKeep, destination: M.ParseSocksaddr("192.0.2.1:53"), payload: []byte("reply"),
			}); err != nil {
				t.Fatal(err)
			}
			for end := 0; end < frame.Len(); end++ {
				want := io.ErrUnexpectedEOF
				if end == 0 {
					want = io.EOF
				}
				r := packetReader(bytes.NewReader(frame.Bytes()[:end]))
				if f, err := readFrame(r, encoding); f.payload != nil || !errors.Is(err, want) {
					t.Fatalf("frame cut at byte %d: payload %q, error %v, want %v", end, f.payload, err, want)
				}
			}
		})
	}
}

func TestSingMuxPacketFrameAfterAddressDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close() //nolint:errcheck
		defer peer.Close()   //nolint:errcheck
		want := packetFrame{
			destination: M.ParseSocksaddr("backend.test:53"),
			payload:     bytes.Repeat([]byte{0x5a}, maxDatagram),
		}
		var frame bytes.Buffer
		if _, err := writeFrame(&frame, singPacketEncoding, want); err != nil {
			t.Fatal(err)
		}
		const split = 3 // Address type, name length, and the first name byte.
		go func() { _, _ = peer.Write(frame.Bytes()[:split]) }()
		reader := packetReader(client)
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := readFrame(reader, singPacketEncoding); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial address: %v", err)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		go func() { _, _ = peer.Write(frame.Bytes()[split:]) }()
		got, err := readFrame(reader, singPacketEncoding)
		if err != nil || got.destination != want.destination || !bytes.Equal(got.payload, want.payload) {
			t.Fatalf("retried frame: destination %v, payload length %d, error %v", got.destination, len(got.payload), err)
		}
	})
}

func TestClosedPacketSocketDiscardsBufferedReplies(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, _, peer := packetPipe(t, encoding)
			dst := M.ParseSocksaddr("127.0.0.1:53")
			var replies bytes.Buffer
			replies.Write([]byte{wire.Version, 0})
			for _, payload := range []string{"first", "second", "third"} {
				if _, err := writeFrame(&replies, encoding, packetFrame{
					status: vmess.StatusKeep, destination: dst, payload: []byte(payload),
				}); err != nil {
					t.Fatal(err)
				}
			}
			go func() {
				_, _ = wire.ReadRequest(peer)
				_, _ = readFrame(packetReader(peer), encoding)
				_, _ = peer.Write(replies.Bytes())
			}()
			c, err := client.PacketDial(t.Context(), "udp", dst.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			if _, err := c.Write([]byte("request")); err != nil {
				t.Fatal(err)
			}
			receive(t, c, "first")
			if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if n, addr, err := c.ReadFrom(make([]byte, 8)); n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read past deadline = %d, %v, %v", n, addr, err)
			}
			if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			receive(t, c, "second")
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if n, addr, err := c.ReadFrom(make([]byte, 8)); n != 0 || addr != nil || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after close = %d, %v, %v", n, addr, err)
			}
		})
	}
}

func TestPacketPartialWriteClosesCarrier(t *testing.T) {
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run(encoding, func(t *testing.T) {
			client, raw, peer := packetPipe(t, encoding)
			go func() {
				_, _ = wire.ReadRequest(peer)
				_, _ = io.ReadFull(peer, make([]byte, 1))
				_ = raw.SetWriteDeadline(time.Now())
			}()
			c, err := client.PacketDial(t.Context(), "udp", "127.0.0.1:53")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			if n, err := c.Write([]byte("incomplete")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("partial packet write = %d, %v", n, err)
			}
			_ = peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("carrier after partial frame = %v", err)
			}
		})
	}
}

func TestVisionUDP443BeforeDial(t *testing.T) {
	n := clientNetwork{flow: visionFlow, udpEnabled: true, packetEncoding: "xudp"}
	for _, address := range []string{"target.test:443", "192.0.2.1:443", "[2001:db8::1]:443"} {
		if _, err := n.PacketDial(t.Context(), "udp", address); !errors.Is(err, errVisionUDP443) {
			t.Fatalf("dial %s: %v", address, err)
		}
	}
}

func TestVisionXUDPDatagramAfterBlockedWrite(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	proxy := gonnect.NewLoopbackNetwork()
	defer proxy.Close() //nolint:errcheck
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:5353")
	client, _, peer := packetPipe(t, "xudp")
	client.credential = uuid.Must(uuid.NewV4())
	client.flow = visionFlow
	client.tls = site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client.tls.ServerName = "example.com"
	server := inbound{tls: site.TLS, users: map[uuid.UUID]account{client.credential: {Flow: visionFlow}},
		proxy: proxy, udpEnabled: true}
	go server.serve(t.Context(), peer, handshakeTimeout)
	c, err := client.ListenPacket(t.Context(), "udp4", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	// Reject port 443 before and after the first allowed destination. A
	// datagram that spans several Vision frames must still arrive in one read.
	blocked := M.ParseSocksaddr("127.0.0.1:443")
	buf := make([]byte, 32<<10)
	for _, payload := range [][]byte{bytes.Repeat([]byte("large"), 5000), []byte("next")} {
		if n, err := c.WriteTo([]byte("blocked"), blocked); n != 0 || !errors.Is(err, errVisionUDP443) {
			t.Fatalf("write to UDP/443 = %d, %v", n, err)
		}
		if n, err := c.WriteTo(payload, target.LocalAddr()); err != nil || n != len(payload) {
			t.Fatalf("write to target = %d, %v", n, err)
		}
		n, from, err := target.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("target received %d bytes, want %d: %v", n, len(payload), err)
		}
		if _, err := target.WriteTo(payload, from); err != nil {
			t.Fatal(err)
		}
		n, from, err = c.ReadFrom(buf)
		if err != nil || from.String() != target.LocalAddr().String() || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("reply = %d bytes from %v, want %d from %v: %v", n, from, len(payload), target.LocalAddr(), err)
		}
	}
}

func TestSecurePacketWriteTimeoutReleasesSlot(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	for _, flow := range []string{"", visionFlow} {
		t.Run("flow="+flow, func(t *testing.T) {
			client, _, peer := packetPipe(t, "xudp")
			client.flow = flow
			client.tls = site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			client.tls.ServerName = "example.com"
			secure := tls.Server(peer, site.TLS)
			go func() {
				_, _ = wire.ReadRequest(secure)
				_, _ = io.Copy(io.Discard, secure)
			}()
			socket, err := client.ListenPacket(t.Context(), "udp", "")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close() //nolint:errcheck
			if err := socket.SetWriteDeadline(time.Now()); err != nil {
				t.Fatal(err)
			}
			if n, err := socket.WriteTo([]byte("packet"), M.ParseSocksaddr("target.test:53")); n != 0 || !isTimeout(err) {
				t.Fatalf("expired write = %d, %v", n, err)
			}
			if got := client.packetCount.Load(); got != 0 {
				t.Fatalf("failed TLS carrier still holds %d packet slots", got)
			}
		})
	}
}

func TestPacketAddrFrameLimits(t *testing.T) {
	for _, tt := range []struct {
		address  string
		overhead int
	}{
		{"192.0.2.1:53", 7}, {"[2001:db8::1]:53", 19},
	} {
		dst := M.ParseSocksaddr(tt.address)
		var stream bytes.Buffer
		limit := maxDatagram - tt.overhead
		f := packetFrame{destination: dst, payload: make([]byte, limit+1)}
		if n, err := writeFrame(&stream, "packetaddr", f); n != 0 || !errors.Is(err, errPacketFrame) || stream.Len() != 0 {
			t.Fatal("oversize frame", n, err)
		}
		f.payload = f.payload[:limit]
		if _, err := writeFrame(&stream, "packetaddr", f); err != nil {
			t.Fatal(err)
		}
		got, err := readFrame(packetReader(&stream), "packetaddr")
		if err != nil || got.destination != dst || !bytes.Equal(got.payload, f.payload) {
			t.Fatal("maximum-size frame", len(got.payload), err)
		}
	}
	// The decoder must reject an incomplete address, an unknown family, and port zero.
	for _, data := range [][]byte{{0, 2, 1, 127}, {0, 1, 3}, {0, 7, 1, 127, 0, 0, 1, 0, 0}} {
		if _, err := readFrame(packetReader(bytes.NewReader(data)), "packetaddr"); !errors.Is(err, errPacketFrame) {
			t.Fatalf("decoded %x: %v", data, err)
		}
	}
}

func TestPacketAddrRejectsDomain(t *testing.T) {
	client, proxy, _ := packetFixture(t, "packetaddr")
	dst := M.ParseSocksaddr("target.test:53")
	if _, err := client.PacketDial(t.Context(), "udp", dst.String()); err == nil {
		t.Fatal("dial accepted domain")
	}
	c, err := client.ListenPacket(t.Context(), "udp4", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if _, err := c.WriteTo(nil, dst); err == nil {
		t.Fatal("write accepted domain")
	}
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	send(t, c, target.LocalAddr(), "next")
	receive(t, target, "next")
}

func TestPacketAddrConnectedReplySource(t *testing.T) {
	client, _, peer := packetPipe(t, "packetaddr")
	dst := M.ParseSocksaddr("192.0.2.1:53")
	go func() {
		_, _ = wire.ReadRequest(peer)
		_, _ = peer.Write([]byte{wire.Version, 0})
		for _, source := range []M.Socksaddr{
			M.ParseSocksaddr("192.0.2.2:53"), M.ParseSocksaddr("192.0.2.1:54"), dst,
		} {
			if _, err := writeFrame(peer, "packetaddr", packetFrame{destination: source, payload: []byte(source.String())}); err != nil {
				return
			}
		}
	}()
	c, err := client.PacketDial(t.Context(), "udp4", dst.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if src := receive(t, c, dst.String()); src.String() != dst.String() {
		t.Fatalf("connected reply source = %v, want %v", src, dst)
	}
}

func TestPacketAddrUnreachableDestinationKeepsAssociation(t *testing.T) {
	client, proxy, _ := packetFixture(t, "packetaddr")
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	socket, err := client.ListenPacket(t.Context(), "udp4", "")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close() //nolint:errcheck
	if err := socket.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	send(t, socket, target.LocalAddr(), "before")
	source := receive(t, target, "before")
	// The graph has no route to this address. A write to it must not
	// interrupt the conversation with the reachable target.
	send(t, socket, M.ParseSocksaddr("192.0.2.1:53"), "unreachable")
	send(t, socket, target.LocalAddr(), "after")
	if next := receive(t, target, "after"); next.String() != source.String() {
		t.Fatalf("source changed from %v to %v", source, next)
	}
	send(t, target, source, "reply")
	receive(t, socket, "reply")
}

type packetReplySources struct {
	gonnect.PacketConn
	sources []*net.UDPAddr
}

func (s *packetReplySources) ReadFrom(buf []byte) (int, net.Addr, error) {
	if len(s.sources) == 0 {
		return 0, nil, io.EOF
	}
	addr := s.sources[0]
	s.sources = s.sources[1:]
	return copy(buf, "reply"), addr, nil
}

func (*packetReplySources) Close() error { return nil }

func TestPacketDestinationValidatesUDPAddrBeforeConversion(t *testing.T) {
	sources := &packetReplySources{sources: []*net.UDPAddr{
		{IP: net.ParseIP("fe80::1"), Port: 53, Zone: "eth0"},
		{IP: net.IPv4(192, 0, 2, 1), Port: 65537},
		{IP: net.IPv4(192, 0, 2, 2), Port: 53},
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	relay := packetRelay{encoding: "packetaddr", stream: stream, ctx: ctx, cancel: cancel}
	b := newPacketAssociation(ctx, &relay, packetFrame{}, nil)
	go func() {
		defer stream.Close() //nolint:errcheck
		b.association.readReplies(sources)
	}()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	// A lost zone or truncated port would make one of the first two replies
	// appear to come from an unrelated endpoint.
	reader := packetReader(peer)
	f, err := readFrame(reader, "packetaddr")
	if err != nil || f.destination.String() != "192.0.2.2:53" || string(f.payload) != "reply" {
		t.Fatalf("first forwarded reply from %v = %q, %v", f.destination, f.payload, err)
	}
	if _, err := readFrame(reader, "packetaddr"); !errors.Is(err, io.EOF) {
		t.Fatal("expected end of replies", err)
	}
}

func TestPacketAddrOversizeKeepsAssociation(t *testing.T) {
	client, proxy, _ := packetFixture(t, "packetaddr")
	target := targetSocket(t, proxy, "udp6", "[::1]:0")
	c, err := client.PacketDial(t.Context(), "udp6", target.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	// A legal IPv6 UDP payload can exceed the 16-bit packetaddr frame.
	oversize := make([]byte, maxDatagram-19+1)
	if n, err := c.Write(oversize); n != 0 || !errors.Is(err, errPacketFrame) {
		t.Fatalf("oversize write = %d, %v", n, err)
	}
	send(t, c, target.LocalAddr(), "ping")
	from := receive(t, target, "ping")
	if n, err := target.WriteTo(oversize, from); n != len(oversize) || err != nil {
		t.Fatalf("graph reply = %d, %v", n, err)
	}
	send(t, target, from, "next")
	if src := receive(t, c, "next"); src.String() != target.LocalAddr().String() {
		t.Fatal(src)
	}
}

func TestPacketAddrDropsFirstOversizeReplyWithoutWriting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, peer := net.Pipe()
		defer stream.Close() //nolint:errcheck
		defer peer.Close()   //nolint:errcheck
		relay := packetRelay{stream: stream, headerWriter: stream, encoding: "packetaddr", ctx: t.Context()}
		// The client has not started reading. Dropping a datagram must not
		// block on the initial VLESS response or hit its write deadline.
		f := packetFrame{destination: M.ParseSocksaddr("[::1]:53"), payload: make([]byte, maxDatagram-19+1)}
		if err := relay.reply(f, nil); !errors.Is(err, errPacketFrame) {
			t.Fatalf("oversize first reply: %v", err)
		}
	})
}
