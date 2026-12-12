package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

// Both ends have independent, finite readers. Only the normal relay writes
// into each output buffer, and Close can run concurrently with those writes.
type inboundFuzzConn struct {
	net.Conn
	input         io.Reader
	output        bytes.Buffer
	local, remote net.Addr
	writeErr      error
	onRead        func()
	onWrite       func()
	onClose       func()
}

func (c *inboundFuzzConn) Read(p []byte) (int, error) {
	if c.onRead != nil {
		c.onRead()
	}
	return c.input.Read(p)
}
func (c *inboundFuzzConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.output.Write(p)
}
func (c *inboundFuzzConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}
func (*inboundFuzzConn) CloseWrite() error      { return nil }
func (c *inboundFuzzConn) LocalAddr() net.Addr  { return c.local }
func (c *inboundFuzzConn) RemoteAddr() net.Addr { return c.remote }
func (*inboundFuzzConn) SetWriteDeadline(time.Time) error {
	return nil
}
func (*inboundFuzzConn) SetReadDeadline(time.Time) error { return nil }
func (*inboundFuzzConn) SetDeadline(time.Time) error     { return nil }

type inboundFuzzCall struct {
	network, address string
}

type inboundFuzzProxy struct {
	gonnect.RejectNetwork
	target  *inboundFuzzConn
	calls   []inboundFuzzCall
	dialErr error
	onDial  func()
}

func (p *inboundFuzzProxy) Dial(_ context.Context, network, address string) (net.Conn, error) {
	p.calls = append(p.calls, inboundFuzzCall{network, address})
	if p.onDial != nil {
		p.onDial()
	}
	if p.dialErr != nil {
		return nil, p.dialErr
	}
	return p.target, nil
}

func (p *inboundFuzzProxy) PacketDial(_ context.Context, network, address string) (gonnect.PacketConn, error) {
	p.calls = append(p.calls, inboundFuzzCall{network, address})
	return nil, gonnect.ErrUnsupported
}

func (p *inboundFuzzProxy) ListenPacket(_ context.Context, network, address string) (gonnect.PacketConn, error) {
	p.calls = append(p.calls, inboundFuzzCall{network, address})
	return nil, gonnect.ErrUnsupported
}

func FuzzVLESSFallbackSelection(f *testing.F) {
	const probe = "GET /probe?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n"
	f.Add("example.test", "h2", probe, uint8(0))
	f.Add("WWW.EXAMPLE.TEST", "http/1.1", probe, uint8(1))
	f.Add("example.test", "http/1.1", probe, uint8(2))
	f.Add("example.test", "http/1.1", "GET /other HTTP/1.1\r\n", uint8(2))
	f.Add("other.test", "", probe, uint8(3))
	f.Add("other.test", "", "raw payload", uint8(0))
	f.Add("example", "h2", "raw payload", uint8(1))
	f.Add("example.test", "", "raw payload", uint8(0))
	rules := []fallbackRule{
		{Name: "example", Dest: "specific.test:80"},
		{Name: "example.test", ALPN: "h2", Dest: "h2.test:80"},
		{Name: "example.test", ALPN: "http/1.1", Path: "/probe", Dest: "probe.test:80", Xver: 1},
		{Name: "example.test", Dest: "named.test:80", Xver: 2},
		{Path: "/probe", Dest: "default.test:80", Xver: 2},
	}
	table := newFallbackTable(rules)
	reordered := slices.Clone(rules)
	slices.Reverse(reordered)
	reversedTable := newFallbackTable(reordered)
	f.Fuzz(func(t *testing.T, name, alpn, input string, addresses uint8) {
		if len(input)+len(name)+len(alpn) > 4096 {
			return
		}
		payload := []byte(input)
		first := payload[:min(len(payload), 2048)]
		state := tls.ConnectionState{ServerName: name, NegotiatedProtocol: alpn}
		want, matched := table.selectRule(state, first)
		canonical := tls.ConnectionState{ServerName: strings.ToLower(name), NegotiatedProtocol: strings.ToLower(alpn)}
		if got, ok := reversedTable.selectRule(canonical, first); ok != matched || got != want {
			t.Fatal("name casing or rule order changed fallback selection")
		}
		if matched && want.Path != "" && want.Path != fallbackPath(first) {
			t.Fatal("fallback selected a rule for a different path")
		}

		const reply = "fallback reply"
		proxy := &inboundFuzzProxy{target: &inboundFuzzConn{input: bytes.NewReader([]byte(reply))}}
		carrier := &inboundFuzzConn{input: iotest.OneByteReader(bytes.NewReader(payload))}
		switch addresses % 4 {
		case 0:
			carrier.remote = &gonnect.NetAddr{Net: "tcp", Addr: "192.0.2.1:1234"}
			carrier.local = &gonnect.NetAddr{Net: "tcp", Addr: "192.0.2.2:443"}
		case 1:
			carrier.remote = &gonnect.NetAddr{Net: "tcp", Addr: "[fe80::1%eth0]:1234"}
			carrier.local = &gonnect.NetAddr{Net: "tcp", Addr: "[fe80::2%eth0]:443"}
		case 2:
			carrier.remote = &gonnect.NetAddr{Net: "tcp", Addr: "invalid"}
		}
		settings := inbound{fallbacks: table, fallback: proxy}
		settings.serveFallback(t.Context(), t.Context(), carrier, state, first, func() bool { return true })
		if !matched {
			if len(proxy.calls) != 0 || carrier.output.Len() != 0 {
				t.Fatal("unmatched fallback reached a backend")
			}
			return
		}
		header := fallbackProxyHeader(want.Xver, carrier.remote, carrier.local)
		if !slices.Equal(proxy.calls, []inboundFuzzCall{{"tcp", want.Dest}}) ||
			!bytes.Equal(proxy.target.output.Bytes(), append(header, payload...)) ||
			carrier.output.String() != reply {
			t.Fatal("fallback forwarded the wrong destination or payload")
		}
	})
}

func FuzzVLESSFallbackFailures(f *testing.F) {
	for mode := range uint8(9) {
		f.Add(mode, "GET /probe HTTP/1.1\r\n\r\n")
		f.Add(mode, "")
	}
	f.Fuzz(func(t *testing.T, mode uint8, input string) {
		if len(input) > 4096 {
			return
		}
		mode %= 9
		payload := []byte(input)
		const reply = "fallback reply"
		target := &inboundFuzzConn{input: bytes.NewReader([]byte(reply))}
		proxy := &inboundFuzzProxy{target: target}
		carrier := &inboundFuzzConn{
			input:  bytes.NewReader(payload),
			remote: &gonnect.NetAddr{Net: "tcp", Addr: "192.0.2.1:1234"},
			local:  &gonnect.NetAddr{Net: "tcp", Addr: "192.0.2.2:443"},
		}
		settings := inbound{fallbacks: newFallbackTable([]fallbackRule{{Dest: "backend.test:80", Xver: 1}}), fallback: proxy}
		handshake, cancel := context.WithCancel(t.Context())
		defer cancel()
		relayCtx, cancelRelay := context.WithCancel(t.Context())
		defer cancelRelay()
		switch mode {
		case 0:
			settings.fallback = nil
		case 1:
			cancel()
		case 2:
			proxy.dialErr = io.ErrClosedPipe
		case 3:
			proxy.onDial = cancel
		case 4:
			target.writeErr = io.ErrClosedPipe
		case 7:
			closed := make(chan struct{}, 1)
			target.onClose = func() {
				target.writeErr = io.ErrClosedPipe
				select {
				case closed <- struct{}{}:
				default:
				}
			}
			target.onWrite = func() { cancel(); <-closed }
		case 8:
			closed := make(chan struct{}, 1)
			var once sync.Once
			carrier.input = bytes.NewReader(nil)
			target.input = bytes.NewReader(nil)
			target.onClose = func() {
				select {
				case closed <- struct{}{}:
				default:
				}
			}
			carrier.onRead = func() { once.Do(func() { cancelRelay(); <-closed }) }
		}
		releases := 0
		settings.serveFallback(relayCtx, handshake, carrier, tls.ConnectionState{}, payload[:min(len(payload), 2048)], func() bool {
			releases++
			return mode != 5
		})
		wantCalls := 1
		if mode <= 1 {
			wantCalls = 0
		}
		if len(proxy.calls) != wantCalls {
			t.Fatalf("fallback mode %d dialed %d times", mode, len(proxy.calls))
		}
		wantReleases := 0
		if mode == 5 || mode == 6 || mode == 8 {
			wantReleases = 1
		}
		if releases != wantReleases {
			t.Fatalf("fallback mode %d released %d times", mode, releases)
		}
		var wantTarget []byte
		if mode == 5 || mode == 6 || mode == 8 {
			wantTarget = fallbackProxyHeader(1, carrier.remote, carrier.local)
		}
		if mode == 6 {
			wantTarget = append(wantTarget, payload...)
		}
		if !bytes.Equal(target.output.Bytes(), wantTarget) {
			t.Fatalf("fallback mode %d forwarded %q, want %q", mode, target.output.Bytes(), wantTarget)
		}
		wantReply := ""
		if mode == 6 {
			wantReply = reply
		}
		if carrier.output.String() != wantReply {
			t.Fatalf("fallback mode %d returned %q", mode, carrier.output.String())
		}
	})
}

func FuzzVLESSTLSInboundHandshake(f *testing.F) {
	clientWire := &inboundFuzzConn{input: bytes.NewReader(nil)}
	clientTLS := tls.Client(clientWire, &tls.Config{
		ServerName: "relay.test", Rand: bytes.NewReader(bytes.Repeat([]byte{0x42}, 4096)),
	})
	_ = clientTLS.Handshake()
	if clientWire.output.Len() == 0 {
		f.Fatal("could not generate a TLS ClientHello seed")
	}
	for _, seed := range [][]byte{
		nil, []byte("GET / HTTP/1.1\r\n\r\n"),
		{0x16, 0x03, 0x03, 0xff, 0xff},
		bytes.Clone(clientWire.output.Bytes()),
		clientWire.output.Bytes()[:len(clientWire.output.Bytes())-1],
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		for _, input := range []io.Reader{bytes.NewReader(data), iotest.OneByteReader(bytes.NewReader(data))} {
			carrier := &inboundFuzzConn{input: input}
			proxy := &inboundFuzzProxy{}
			settings := inbound{tls: &tls.Config{MinVersion: tls.VersionTLS12}, proxy: proxy}
			settings.serve(t.Context(), carrier, time.Second)
			if len(proxy.calls) != 0 {
				t.Fatal("TLS handshake without a server certificate reached a backend")
			}
		}
	})
}

func FuzzVLESSInboundRequest(f *testing.F) {
	id := uuid.UUID{1, 2, 3}
	routedID := id
	routedID[7] = 42
	dst := M.ParseSocksaddr("192.0.2.1:53")
	const (
		udp uint8 = 1 << iota
		mux
		routed
		unavailable
		expectVision
	)
	for _, seed := range []struct {
		policy  uint8
		request wire.Request
		payload []byte
	}{
		{0, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: dst}, []byte("first payload")},
		{0, wire.Request{UUID: uuid.Nil, Command: vmess.CommandTCP, Destination: dst}, nil},
		{0, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: dst, Flow: wire.FlowVision}, nil},
		{expectVision, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: dst, Flow: wire.FlowVision}, nil},
		{routed, wire.Request{UUID: routedID, Command: vmess.CommandTCP, Destination: dst}, nil},
		{routed | unavailable, wire.Request{UUID: routedID, Command: vmess.CommandTCP, Destination: dst}, nil},
		{0, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr(streammux.SingEndpoint)}, nil},
		{0, wire.Request{UUID: id, Command: vmess.CommandUDP, Destination: dst}, []byte{0, 1, 'u'}},
		{udp, wire.Request{UUID: id, Command: vmess.CommandUDP, Destination: dst}, []byte{0, 1, 'u'}},
		{udp, wire.Request{UUID: id, Command: vmess.CommandUDP, Destination: packetAddrEndpoint}, []byte{0, 8, 1, 192, 0, 2, 1, 0, 53, 'u'}},
		{udp | mux, wire.Request{UUID: id, Command: vmess.CommandMux}, []byte{0, 4, 0, 1, vmess.StatusKeep, 0}},
	} {
		var encoded bytes.Buffer
		if err := wire.WriteRequest(&encoded, seed.request, seed.payload); err != nil {
			f.Fatal(err)
		}
		f.Add(seed.policy, encoded.Bytes())
	}
	var encodedMux bytes.Buffer
	if _, err := writeFrame(&encodedMux, "xudp", packetFrame{status: vmess.StatusNew, destination: dst, payload: []byte("packet")}); err != nil {
		f.Fatal(err)
	}
	var request bytes.Buffer
	if err := wire.WriteRequest(&request, wire.Request{UUID: id, Command: vmess.CommandMux}, encodedMux.Bytes()); err != nil {
		f.Fatal(err)
	}
	f.Add(udp|mux, request.Bytes())
	f.Add(udp, request.Bytes())
	f.Add(udp|mux, []byte{})

	f.Fuzz(func(t *testing.T, policy uint8, data []byte) {
		if len(data) > 4096 {
			return
		}
		flow := ""
		if policy&expectVision != 0 {
			flow = wire.FlowVision
		}
		settings := inbound{
			users:      map[uuid.UUID]account{id: {Flow: flow}},
			udpEnabled: policy&udp != 0,
			vlessRoute: policy&routed != 0,
		}
		if policy&mux != 0 {
			settings.mux.Protocol = streammux.Xray
		}
		if policy&unavailable != 0 {
			settings.routes = map[uint16]links.NetworkCloser{42: nil}
		}
		const reply = "backend reply"
		run := func(input io.Reader) (*inboundFuzzProxy, []byte) {
			carrier := &inboundFuzzConn{input: input}
			proxy := &inboundFuzzProxy{target: &inboundFuzzConn{input: bytes.NewReader([]byte(reply))}}
			settings.proxy = proxy
			settings.serve(t.Context(), carrier, time.Minute)
			return proxy, carrier.output.Bytes()
		}
		direct, response := run(bytes.NewReader(data))
		fragmented, fragmentedResponse := run(iotest.OneByteReader(bytes.NewReader(data)))
		if !slices.Equal(direct.calls, fragmented.calls) || !bytes.Equal(response, fragmentedResponse) ||
			!bytes.Equal(direct.target.output.Bytes(), fragmented.target.output.Bytes()) {
			t.Fatal("fragmentation changed inbound routing or relayed bytes")
		}

		reader := bytes.NewReader(data)
		req, err := readRequest(reader)
		authorized := false
		if err == nil {
			credential := req.UUID
			route := uint16(credential[6])<<8 | uint16(credential[7])
			if settings.vlessRoute {
				credential[6], credential[7] = 0, 0
			}
			authorized = credential == id && req.Flow == flow && flow == "" &&
				(!settings.vlessRoute || route != 42 || policy&unavailable == 0)
		}
		if !authorized || (req.Command != vmess.CommandTCP && !settings.udpEnabled) {
			if len(direct.calls) != 0 || len(response) != 0 {
				t.Fatal("rejected request reached the network or received a response")
			}
			return
		}
		if req.Command != vmess.CommandTCP {
			return
		}
		dst := req.Destination.Unwrap()
		if !validDestination(req.Destination) || dst.String() == streammux.SingEndpoint {
			if len(direct.calls) != 0 || len(response) != 0 {
				t.Fatal("invalid or reserved TCP destination reached the network")
			}
			return
		}
		if !slices.Equal(direct.calls, []inboundFuzzCall{{"tcp", dst.String()}}) ||
			!bytes.Equal(response, append([]byte{wire.Version, 0}, reply...)) ||
			!bytes.Equal(direct.target.output.Bytes(), data[len(data)-reader.Len():]) {
			t.Fatal("the authorized TCP request did not relay the original application data")
		}
	})
}

func FuzzVLESSInboundFallbackRouting(f *testing.F) {
	id := uuid.UUID{1, 2, 3}
	var known bytes.Buffer
	if err := wire.WriteRequest(&known, wire.Request{
		UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("backend.test:443"),
	}, []byte("first payload")); err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		data []byte
		xver uint8
	}{
		{nil, 0}, {[]byte("GET / HTTP/1.1\r\n\r\n"), 0}, {[]byte("invalid TLS"), 1},
		{[]byte{wire.Version}, 2}, {known.Bytes(), 0}, {known.Bytes()[:18], 1},
	} {
		f.Add(seed.data, seed.xver)
	}
	f.Fuzz(func(t *testing.T, data []byte, xver uint8) {
		if len(data) > 4096 {
			return
		}
		const reply = "backend reply"
		run := func(input io.Reader) (*inboundFuzzProxy, []byte) {
			target := &inboundFuzzConn{input: bytes.NewReader([]byte(reply))}
			proxy := &inboundFuzzProxy{target: target}
			carrier := &inboundFuzzConn{
				input:  input,
				remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1234},
				local:  &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 443},
			}
			settings := inbound{
				users:     map[uuid.UUID]account{id: {}},
				fallbacks: newFallbackTable([]fallbackRule{{Dest: "fallback.test:80", Xver: int(xver % 3)}}),
				fallback:  proxy,
				proxy:     proxy,
			}
			settings.serve(t.Context(), carrier, time.Minute)
			return proxy, carrier.output.Bytes()
		}
		direct, response := run(bytes.NewReader(data))
		fragmented, fragmentedResponse := run(iotest.OneByteReader(bytes.NewReader(data)))
		if !slices.Equal(direct.calls, fragmented.calls) || !bytes.Equal(response, fragmentedResponse) ||
			!bytes.Equal(direct.target.output.Bytes(), fragmented.target.output.Bytes()) {
			t.Fatal("fragmentation changed fallback routing, headers, or relayed bytes")
		}
		fallback := len(data) > 0 && (data[0] != wire.Version || len(data) >= 18 && !bytes.Equal(data[1:17], id[:]))
		if fallback {
			if !slices.Equal(direct.calls, []inboundFuzzCall{{"tcp", "fallback.test:80"}}) ||
				string(response) != reply || !bytes.HasSuffix(direct.target.output.Bytes(), data) {
				t.Fatal("unknown client did not reach the fallback with its original bytes")
			}
		} else if len(data) < 18 && len(direct.calls) != 0 {
			t.Fatal("truncated VLESS prefix reached a backend")
		}
	})
}

func FuzzVLESSInboundRawHTTP(f *testing.F) {
	id := uuid.UUID{1, 2, 3}
	var request bytes.Buffer
	if err := wire.WriteRequest(&request, wire.Request{
		UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("backend.test:443"),
	}, []byte("first payload")); err != nil {
		f.Fatal(err)
	}
	const header = "GET /probe HTTP/1.1\r\nHost: relay.test\r\n\r\n"
	valid := append([]byte(header), request.Bytes()...)
	for _, seed := range [][]byte{
		valid, []byte(header), []byte("GET /wrong HTTP/1.1\r\nHost: relay.test\r\n\r\n"),
		[]byte("GET /probe HTTP/1.1\r\nHost: wrong.test\r\n\r\n"),
		[]byte("GET /probe HTTP/1.1\r\nHost: relay.test\r\n"),
		append([]byte(header), request.Bytes()[:18]...),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		const reply = "backend reply"
		run := func(input io.Reader) (*inboundFuzzProxy, []byte) {
			carrier := &inboundFuzzConn{input: input}
			proxy := &inboundFuzzProxy{target: &inboundFuzzConn{input: bytes.NewReader([]byte(reply))}}
			settings := inbound{
				stream: streamtransport.Profile{Network: "raw", HeaderType: "http", Host: "relay.test", Path: "/probe"},
				users:  map[uuid.UUID]account{id: {}},
				proxy:  proxy,
			}
			settings.serve(t.Context(), carrier, time.Minute)
			return proxy, carrier.output.Bytes()
		}
		direct, response := run(bytes.NewReader(data))
		fragmented, fragmentedResponse := run(iotest.OneByteReader(bytes.NewReader(data)))
		if !slices.Equal(direct.calls, fragmented.calls) || !bytes.Equal(response, fragmentedResponse) ||
			!bytes.Equal(direct.target.output.Bytes(), fragmented.target.output.Bytes()) {
			t.Fatal("fragmentation changed RAW HTTP routing or relayed bytes")
		}
		if bytes.Equal(data, valid) && (!slices.Equal(direct.calls, []inboundFuzzCall{{"tcp", "backend.test:443"}}) ||
			!bytes.HasPrefix(response, []byte("HTTP/1.1 200")) || !bytes.Equal(direct.target.output.Bytes(), []byte("first payload"))) {
			t.Fatal("valid RAW HTTP VLESS request did not reach its backend")
		}
	})
}
