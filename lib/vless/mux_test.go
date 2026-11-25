package vless

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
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
			{"muxProtocol": "yamux", "flow": visionFlow}, {"muxProtocol": "xray", "network": "ws"},
		} {
			if _, err := c.withValues(values, true); err == nil {
				t.Fatalf("accepted %v", values)
			}
		}
		for _, protocol := range []string{streammux.Xray, streammux.Yamux, streammux.Smux, streammux.H2mux} {
			next, err := c.withValues(map[string]any{"muxProtocol": protocol, "muxPadding": protocol != streammux.Xray, "muxMaxStreams": 3, "muxMaxConnections": 2}, false)
			if err != nil || c.sameRuntime(next) {
				t.Fatalf("enable %s: %v", protocol, err)
			}
			changed := next
			changed.mux.Padding = !changed.mux.Padding
			if next.sameRuntime(changed) == next.mux.Sing() {
				t.Fatalf("incorrect runtime comparison for %s padding", protocol)
			}
			if uri, err := (shareProfile{config: next}).export(ShareOptions{}); err == nil || !strings.Contains(err.Error(), "muxProtocol") || uri != "" {
				t.Fatalf("exported %s without its mux settings: %v", protocol, err)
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

// XUDP and TCP Mux.Cool share VLESS command 3. The network in the first
// stream frame selects the handler for this carrier.
func TestTCPMuxAlongsideXUDP(t *testing.T) {
	proxy := gonnect.NewLoopbackNetwork()
	defer proxy.Close() //nolint:errcheck
	id := uuid.Must(uuid.NewV4())
	cfg := streammux.Config{Protocol: streammux.Xray, Connections: 1, Streams: 2}
	server := inbound{mux: cfg, muxSlots: make(chan struct{}, 1), proxy: proxy, users: map[uuid.UUID]account{id: {}}, udpEnabled: true}
	up := dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go server.serve(t.Context(), b, handshakeTimeout)
		return a, nil
	}}
	client, _ := wire.NewClient(id.String(), "", nil)
	n := clientNetwork{mux: cfg, credential: id, client: client, upstream: &up}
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
		packetClient := clientNetwork{credential: id, upstream: &up, udpEnabled: true, packetEncoding: enc}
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
	keepalive := []byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0}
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
