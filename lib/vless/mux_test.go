package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTCPMuxConfig(t *testing.T) {
	for _, server := range []bool{false, true} {
		c := defaults(server)
		if c.mux.Enabled() {
			t.Fatal("enabled by default")
		}
		for _, values := range []map[string]any{
			{"muxProtocol": ""}, {"muxProtocol": "invalid"}, {"muxPadding": "invalid"}, {"muxMaxStreams": 0}, {"muxMaxConnections": 257},
			{"muxProtocol": "yamux", "flow": visionFlow}, {"muxProtocol": "yamux", "network": "xhttp"},
			{"muxProtocol": "xray", "network": "xhttp", "xhttpMode": "packet-up"},
		} {
			if _, err := c.withValues(values, true); err == nil {
				t.Fatalf("accepted %v", values)
			}
		}
		protocols := []string{streammux.Xray, streammux.Yamux, streammux.Smux, streammux.H2mux}
		if server {
			protocols = append(protocols, streammux.SingAuto)
		} else if _, err := c.withValues(map[string]any{"muxProtocol": streammux.SingAuto}, false); err == nil {
			t.Fatal("accepted sing-auto on a client")
		}
		for _, protocol := range protocols {
			next, err := c.withValues(map[string]any{"muxProtocol": protocol, "muxPadding": protocol != streammux.Xray, "muxMaxStreams": 3, "muxMaxConnections": 2}, false)
			if err != nil || c.sameRuntime(next) {
				t.Fatalf("enable %s: %v", protocol, err)
			}
			changed := next
			changed.mux.Padding = !changed.mux.Padding
			if next.sameRuntime(changed) == next.mux.Sing() {
				t.Fatalf("incorrect runtime comparison for %s padding", protocol)
			}
			if !server {
				next.udpEnabled = true
				changed = next
				changed.packetEncoding = "packetaddr"
				if next.sameRuntime(changed) != next.mux.Sing() {
					t.Fatalf("incorrect runtime comparison for %s packet encoding", protocol)
				}
				uri, err := (shareProfile{config: next}).export(ShareOptions{})
				if err != nil {
					t.Fatal(err)
				}
				imported, err := parseShare(uri)
				if err != nil || !imported.sameRuntime(next) {
					t.Fatalf("share link changed the %s profile: %v", protocol, err)
				}
			}
			stored, err := defaults(server).withValues(next.values(), true)
			if err != nil || stored.mux != next.mux {
				t.Fatalf("restore %s: %v", protocol, err)
			}
		}
		next, err := c.withValues(map[string]any{"muxMaxStreams": 1}, false)
		if err != nil || !c.sameRuntime(next) {
			t.Fatal("inactive limit changed runtime")
		}
	}
}

// A standalone XUDP carrier can open while the TCP mux carrier limit is full.
func TestTCPMuxAlongsideXUDP(t *testing.T) {
	t.Run("plain", func(t *testing.T) {
		testTCPMuxAlongsideXUDP(t, nil, nil)
	})
	t.Run("encrypted", func(t *testing.T) {
		private, public, _, err := encryption.GenX25519("")
		if err != nil {
			t.Fatal(err)
		}
		decryption, err := encryption.NewServer(encMethod + ".native.0s." + private)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = decryption.Close() })
		client, err := encryption.NewClient(encPrefix + public)
		if err != nil {
			t.Fatal(err)
		}
		testTCPMuxAlongsideXUDP(t, client, decryption)
	})
}

func testTCPMuxAlongsideXUDP(t *testing.T, encrypt *encryption.ClientInstance, decrypt *encryption.ServerInstance) {
	t.Helper()
	proxy := gonnect.NewLoopbackNetwork()
	defer proxy.Close() //nolint:errcheck
	id := uuid.Must(uuid.NewV4())
	cfg := streammux.Config{Protocol: streammux.Xray, Connections: 1, Streams: 2}
	server := inbound{mux: cfg, muxSlots: make(chan struct{}, 1), proxy: proxy, users: map[uuid.UUID]account{id: {}}, udpEnabled: true, decryption: decrypt}
	up := dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go server.serve(t.Context(), b, handshakeTimeout)
		return a, nil
	}}
	client, _ := wire.NewClient(id.String(), "", nil)
	n := clientNetwork{mux: cfg, credential: id, client: client, upstream: &up, encryption: encrypt}
	n.pool = streammux.NewPool(cfg, n.openMux)
	defer n.pool.Close()
	listener, err := proxy.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	tcp, err := n.DialTCP(t.Context(), "tcp", "", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close() //nolint:errcheck
	delivered := make(chan net.Conn, 1)
	go func() { c, _ := listener.Accept(); delivered <- c }()
	var tcpPeer net.Conn
	select {
	case tcpPeer = <-delivered:
		if tcpPeer == nil {
			t.Fatal("TCP target closed before accept")
		}
		defer tcpPeer.Close() //nolint:errcheck
	case <-time.After(time.Second):
		t.Fatal("TCP target unavailable")
	}
	// A second independent client cannot open another TCP carrier.
	second := streammux.NewPool(cfg, n.openMux)
	defer second.Close()
	dst, err := parseDestination("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := second.Dial(t.Context(), dst)
	if err == nil {
		defer c.Close() //nolint:errcheck
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, err = c.Read(make([]byte, 1))
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("excess carrier was not rejected", err)
	}
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	type pendingReply struct {
		socket  gonnect.PacketConn
		peer    net.Addr
		payload string
	}
	var pending []pendingReply
	for _, enc := range []string{"native", "packetaddr", "xudp"} {
		packetClient := clientNetwork{credential: id, upstream: &up, udpEnabled: true, packetEncoding: enc, encryption: encrypt}
		udp, err := packetClient.PacketDial(t.Context(), "udp", target.LocalAddr().String())
		if err != nil {
			t.Fatalf("dial with %s: %v", enc, err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
		send(t, udp, target.LocalAddr(), enc)
		peer := receive(t, target, enc)
		pending = append(pending, pendingReply{udp, peer, enc})
	}
	for i := len(pending) - 1; i >= 0; i-- {
		p := pending[i]
		payload := p.payload + " reply"
		send(t, target, p.peer, payload)
		if from := receive(t, p.socket, payload); from.String() != target.LocalAddr().String() {
			t.Fatalf("reply with %s has source %s, want %s", p.payload, from, target.LocalAddr())
		}
	}

	// A keepalive has no network field. Only the next New frame can
	// distinguish an XUDP carrier from a TCP mux carrier.
	carrier, err := n.openMux(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close() //nolint:errcheck
	_ = carrier.SetDeadline(time.Now().Add(time.Second))
	if _, err := carrier.Write([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := writeFrame(carrier, "xudp", packetFrame{
		status: vmess.StatusNew, destination: M.ParseSocksaddr(target.LocalAddr().String()), payload: []byte("after keepalive"),
	}); err != nil {
		t.Fatal(err)
	}
	from := receive(t, target, "after keepalive")
	send(t, target, from, "xudp reply")
	reply, err := readFrame(packetReader(carrier), "xudp")
	if err != nil || string(reply.payload) != "xudp reply" {
		t.Fatalf("XUDP reply after keepalive: %q, %v", reply.payload, err)
	}

	// The TCP stream must still carry data after the packet exchanges.
	_ = tcp.SetReadDeadline(time.Now().Add(time.Second))
	_ = tcpPeer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(tcpPeer, "tcp reply"); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len("tcp reply"))
	if _, err := io.ReadFull(tcp, data); err != nil || string(data) != "tcp reply" {
		t.Fatalf("TCP reply after UDP traffic: %q, %v", data, err)
	}
}

func TestMuxCarrierPreservesFragmentedNewFrame(t *testing.T) {
	const referenceMaxMetadata = 512
	keepalive := make([]byte, 2+referenceMaxMetadata)
	binary.BigEndian.PutUint16(keepalive, referenceMaxMetadata)
	keepalive[4], keepalive[5] = vmess.StatusKeepAlive, vmess.OptionData
	keepalive = append(keepalive, 0, 1, 'x')
	for _, tc := range []struct {
		name    string
		network byte
		tcp     bool
	}{
		{"TCP", vmess.NetworkTCP, true},
		{"XUDP", vmess.NetworkUDP, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var frame bytes.Buffer
			if _, err := writeFrame(&frame, "xudp", packetFrame{
				status: vmess.StatusNew, destination: M.ParseSocksaddr("192.0.2.1:1234"), payload: []byte("first"),
			}); err != nil {
				t.Fatal(err)
			}
			first := frame.Bytes()
			first[6] = tc.network
			input := prefixConn{reader: iotest.OneByteReader(io.MultiReader(bytes.NewReader(keepalive), &frame))}
			rest, tcp, err := muxCarrier(input)
			if err != nil || tcp != tc.tcp {
				t.Fatalf("classified as TCP = %t, want %t: %v", tcp, tc.tcp, err)
			}
			got, err := io.ReadAll(rest)
			if err != nil || !bytes.Equal(got, first) {
				t.Fatalf("buffered stream = %x, want %x: %v", got, first, err)
			}
		})
	}
}

func TestXrayMuxMixedTraffic(t *testing.T) {
	for _, udpFirst := range []bool{false, true} {
		name := "tcp first"
		if udpFirst {
			name = "udp first"
		}
		t.Run(name, func(t *testing.T) {
			proxy := gonnect.NewLoopbackNetwork()
			t.Cleanup(func() { _ = proxy.Close() })
			id := uuid.Must(uuid.NewV4())
			cfg := streammux.Config{Protocol: streammux.Xray, Connections: 1, Streams: 2}
			server := inbound{mux: cfg, muxSlots: make(chan struct{}, 1), proxy: proxy, users: map[uuid.UUID]account{id: {}}, udpEnabled: true}
			client, peer := net.Pipe()
			go server.serve(t.Context(), peer, handshakeTimeout)
			t.Cleanup(func() { _ = client.Close() })
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			carrier := wire.NewConn(client, id, vmess.CommandMux, M.Socksaddr{}, "")

			tcp, err := proxy.Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tcp.Close() })
			udp := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
			openStream := func(id uint16, network byte, address, payload string) {
				t.Helper()
				var buf bytes.Buffer
				if _, err := writeFrame(&buf, "xudp", packetFrame{
					id: id, status: vmess.StatusNew, destination: M.ParseSocksaddr(address), payload: []byte(payload),
				}); err != nil {
					t.Fatal(err)
				}
				buf.Bytes()[6] = network
				if _, err := buf.WriteTo(carrier); err != nil {
					t.Fatal(err)
				}
			}
			openTCP := func() { openStream(1, vmess.NetworkTCP, tcp.Addr().String(), "TCP upload") }
			openUDP := func() { openStream(2, vmess.NetworkUDP, udp.LocalAddr().String(), "UDP upload") }
			if udpFirst {
				openUDP()
				openTCP()
			} else {
				openTCP()
				openUDP()
			}
			src := receive(t, udp, "UDP upload")
			// An address-free Keep still uses the opening destination
			// when the peer pads its metadata.
			keep := []byte{0, 5, 0, 2, vmess.StatusKeep, vmess.OptionData, 0, 0, 1, 'k'}
			if _, err := carrier.Write(keep); err != nil {
				t.Fatal(err)
			}
			receive(t, udp, "k")
			// Xray ignores a Keep without data, even for an unknown substream.
			if _, err := carrier.Write([]byte{0, 4, 0, 3, vmess.StatusKeep, 0}); err != nil {
				t.Fatal(err)
			}
			send(t, udp, src, "UDP reply")
			reader := packetReader(carrier)
			frame, err := readFrame(reader, "xudp")
			if err != nil || frame.id != 2 || string(frame.payload) != "UDP reply" || frame.destination.String() != udp.LocalAddr().String() {
				t.Fatalf("UDP reply = %+v, %v", frame, err)
			}

			accepted := make(chan net.Conn, 1)
			go func() { stream, _ := tcp.Accept(); accepted <- stream }()
			var stream net.Conn
			select {
			case stream = <-accepted:
				if stream == nil {
					t.Fatal("TCP target closed before accept")
				}
			case <-time.After(time.Second):
				t.Fatal("TCP target unavailable")
			}
			defer stream.Close() //nolint:errcheck
			_ = stream.SetDeadline(time.Now().Add(time.Second))
			var data [len("TCP upload")]byte
			if _, err := io.ReadFull(stream, data[:]); err != nil || string(data[:]) != "TCP upload" {
				t.Fatalf("TCP upload = %q, %v", data, err)
			}
			if _, err := io.WriteString(stream, "TCP reply"); err != nil {
				t.Fatal(err)
			}
			frame, err = readFrame(reader, "xudp")
			if err != nil || frame.id != 1 || string(frame.payload) != "TCP reply" {
				t.Fatalf("TCP reply = %+v, %v", frame, err)
			}
		})
	}
}

func TestMuxCarrierRejectsMalformedOpening(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header []byte
	}{
		{"short metadata", []byte{0, 3}},
		{"missing network", []byte{0, 4, 0, 0, vmess.StatusNew, 0}},
		{"unknown network", []byte{0, 5, 0, 0, vmess.StatusNew, 0, 0xff}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := prefixConn{reader: bytes.NewReader(tc.header)}
			if _, _, err := muxCarrier(input); !errors.Is(err, errPacketFrame) {
				t.Fatalf("malformed opening: %v", err)
			}
		})
	}
}

func TestSingMuxUDP(t *testing.T) {
	for _, protocol := range []string{streammux.H2mux, streammux.Smux, streammux.Yamux} {
		t.Run(protocol, func(t *testing.T) {
			proxy := gonnect.NewLoopbackNetwork()
			t.Cleanup(func() { _ = proxy.Close() })
			target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
			target6 := targetSocket(t, proxy, "udp6", "[::1]:0")
			id := uuid.Must(uuid.NewV4())
			cfg := streammux.Config{Protocol: protocol, Connections: 1, Streams: 2}
			listener := cfg
			listener.Protocol = streammux.SingAuto
			server := inbound{
				mux: listener, muxSlots: make(chan struct{}, 1), proxy: packetProxy{proxy},
				users: map[uuid.UUID]account{id: {}}, udpEnabled: true,
			}
			carriers := make(chan net.Conn, 1)
			up := dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				select {
				case carriers <- b:
				default:
					_ = a.Close()
					_ = b.Close()
					return nil, errors.New("unexpected second carrier")
				}
				go server.serve(t.Context(), b, handshakeTimeout)
				return a, nil
			}}
			n := clientNetwork{
				mux: cfg, credential: id, upstream: &up, udpEnabled: true, packetEncoding: "packetaddr",
			}
			if protocol == streammux.H2mux {
				site := httptest.NewTLSServer(nil)
				t.Cleanup(site.Close)
				server.tls = site.TLS
				n.tls = site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				n.tls.ServerName = "example.com"
			}
			n.pool = streammux.NewPool(cfg, n.openMux)
			t.Cleanup(n.pool.Close)
			udp, err := n.PacketDial(t.Context(), "udp4", target.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = udp.Close() })
			if protocol == streammux.H2mux {
				// A deadline on the HTTP/2 stream leaves the TLS carrier usable.
				_ = udp.SetWriteDeadline(time.Now())
				if _, err := udp.Write([]byte("expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("expired stream write = %v", err)
				}
			}
			_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
			send(t, udp, target.LocalAddr(), "fixed")
			sender := receive(t, target, "fixed")
			send(t, target, sender, "reply")
			if source := receive(t, udp, "reply"); source.String() != target.LocalAddr().String() {
				t.Fatalf("reply source %s, want %s", source, target.LocalAddr())
			}

			// An addressed association can send to both families and use the
			// graph resolver for a domain destination.
			addressed, err := n.ListenPacket(t.Context(), "udp", ":0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = addressed.Close() })
			_ = addressed.SetDeadline(time.Now().Add(3 * time.Second))
			_, port, err := net.SplitHostPort(target.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			send(t, addressed, M.ParseSocksaddr(net.JoinHostPort("backend.test", port)), "domain")
			send(t, addressed, target6.LocalAddr(), "IPv6")
			sender4 := receive(t, target, "domain")
			sender6 := receive(t, target6, "IPv6")
			send(t, target6, sender6, "IPv6 reply")
			send(t, target, sender4, "IPv4 reply")
			wantSources := map[string]string{
				"IPv4 reply": target.LocalAddr().String(),
				"IPv6 reply": target6.LocalAddr().String(),
			}
			for range 2 {
				var buf [16]byte
				size, source, err := addressed.ReadFrom(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				payload := string(buf[:size])
				if want := wantSources[payload]; source.String() != want {
					t.Fatalf("reply %q from %s, want %s", payload, source, want)
				}
				delete(wantSources, payload)
			}

			// Carrier loss must release both associations without another read.
			_ = (<-carriers).Close()
			for _, socket := range []gonnect.PacketConn{addressed, udp} {
				select {
				case <-socket.(*packetSocket).done:
				case <-time.After(3 * time.Second):
					t.Fatal("UDP association remained open after carrier loss")
				}
			}
			if count := n.packetCount.Load(); count != 0 {
				t.Fatalf("carrier loss left %d UDP associations open", count)
			}
		})
	}
}

func TestSmuxPacketWriteTimeoutReleasesSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		cfg := streammux.Config{Protocol: streammux.Smux, Connections: 1, Streams: 1}
		n := clientNetwork{udpEnabled: true, mux: cfg}
		n.pool = streammux.NewPool(cfg, func(context.Context) (net.Conn, error) { return raw, nil })
		defer n.pool.Close()

		// Consume the mux preface, SYN, and IPv4 stream request. Stall the
		// first datagram after one byte of its smux header reaches the peer.
		go func() {
			const preface = 2
			const smuxHeader = 8
			const request = 2 + 1 + 4 + 2 // flags and SOCKS address
			_, _ = io.CopyN(io.Discard, peer, preface+2*smuxHeader+request+1)
			time.Sleep(2 * time.Second)
			_, _ = io.Copy(io.Discard, peer)
		}()
		socket, err := n.PacketDial(t.Context(), "udp", "127.0.0.1:53")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close() //nolint:errcheck
		deadline := time.Now().Add(time.Second)
		_ = socket.SetWriteDeadline(deadline)
		if size, err := socket.Write(make([]byte, maxDatagram)); size != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("stalled datagram write = %d, %v", size, err)
		}
		if time.Now().After(deadline) {
			t.Fatal("write deadline waited for smux FIN")
		}
		if _, err := socket.Write([]byte("retry")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("retry after partial frame: %v", err)
		}
		<-socket.(*packetSocket).done
		if n.packetCount.Load() != 0 {
			t.Fatal("timed-out smux datagram retained its association")
		}
	})
}
