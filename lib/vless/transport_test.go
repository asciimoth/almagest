package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

type dialNetwork struct {
	gonnect.RejectNetwork
	dial func(context.Context, string, string) (net.Conn, error)
}

func (n dialNetwork) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return n.dial(ctx, network, address)
}

func TestDialRejectsMismatchedIPFamily(t *testing.T) {
	n := clientNetwork{udpEnabled: true, upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("opened a carrier for an incompatible address")
		return nil, gonnect.ErrUnsupported
	}}}
	for _, network := range []string{"tcp", "udp"} {
		for family, address := range map[string]string{"4": "[::1]:53", "6": "127.0.0.1:53"} {
			if _, err := n.Dial(t.Context(), network+family, address); err == nil {
				t.Errorf("accepted %s%s %s", network, family, address)
			}
		}
	}
}

func TestClientWireDestination(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	client, err := wire.NewClient(id.String(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{"backend.private:1234", "192.0.2.10:443", "[2001:db8::1]:65535"} {
		t.Run(dest, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			n := clientNetwork{client: client, address: "proxy.private:443", upstream: &dialNetwork{dial: func(_ context.Context, network, address string) (net.Conn, error) {
				if network != "tcp" || address != "proxy.private:443" {
					t.Fatalf("unexpected carrier %s %s", network, address)
				}
				return a, nil
			}}}
			got := make(chan *wire.Request, 1)
			go func() { req, _ := wire.ReadRequest(b); got <- req; _, _ = b.Write([]byte{0, 0, 'x', 'y'}) }()
			c, err := n.DialTCP(t.Context(), "tcp", "", dest)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			req := <-got
			if req == nil || req.Destination.String() != dest || req.Command != vmess.CommandTCP || req.UUID != id || req.Flow != "" {
				t.Fatal("incorrect request")
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			var response [1]byte
			if _, err = io.ReadFull(c, response[:]); err != nil || response[0] != 'x' {
				t.Fatal("incorrect response", err)
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			if n, err := c.Read(response[:]); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after close = %d, %v", n, err)
			}
			if _, err = n.Dial(t.Context(), "udp", dest); !errors.Is(err, gonnect.ErrUnsupported) {
				t.Fatal("accepted UDP")
			}
		})
	}
}

func TestClientResumesResponseAfterReadDeadline(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	client, _ := wire.NewClient(uuid.Must(uuid.NewV4()).String(), "", nil)
	n := clientNetwork{client: client, upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}}
	go func() {
		_, _ = wire.ReadRequest(peer)
	}()
	c, err := n.Dial(t.Context(), "tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	// The peer has accepted the request but has no response yet.
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := c.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read waited for the response header: %d, %v", n, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	first := make(chan struct{})
	go func() {
		_, _ = peer.Write([]byte{wire.Version, 2, 0x18})
		close(first)
	}()
	var b [1]byte
	result := make(chan error, 1)
	go func() {
		_, err := c.Read(b[:])
		result <- err
	}()
	select {
	case <-first:
	case <-time.After(time.Second):
		t.Fatal("client did not read partial response")
	}
	_ = c.SetReadDeadline(time.Now())
	if err := <-result; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial header read = %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _, _ = peer.Write([]byte{0x01, 'x', 'y'}) }()
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
		t.Fatalf("read after deadline reset = %q, %v", b, err)
	}
	// Both payload bytes arrived with the end of the response header.
	if err := c.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("buffered read past deadline = %d, %v", n, err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'y' {
		t.Fatalf("buffered read after reset = %q, %v", b, err)
	}
}

func TestResponseHeaderEOF(t *testing.T) {
	header := []byte{wire.Version, 2, 0x18, 0x01}
	for end := 0; end <= len(header); end++ {
		var want error
		switch {
		case end == 0:
			want = io.EOF
		case end < len(header):
			want = io.ErrUnexpectedEOF
		}
		c := &responseConn{reader: bufio.NewReader(bytes.NewReader(header[:end]))}
		if err := wire.ReadResponse(c); !errors.Is(err, want) {
			t.Fatalf("header cut at byte %d: error %v, want %v", end, err, want)
		}
	}
}

func TestResponseHeaderRejectsMalformedAddons(t *testing.T) {
	for _, payload := range [][]byte{{0x18, 0x80}, {0x0a, 0x01, 0xff}} {
		header := append([]byte{wire.Version, byte(len(payload))}, payload...)
		c := &responseConn{reader: bufio.NewReader(bytes.NewReader(header))}
		if err := wire.ReadResponse(c); err == nil {
			t.Fatalf("accepted malformed addons %x", payload)
		}
	}
}

func TestServerChecksBeforeDial(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	dst := M.ParseSocksaddr("private.test:443")
	for _, req := range []wire.Request{
		{UUID: uuid.Must(uuid.NewV4()), Command: vmess.CommandTCP, Destination: dst},
		{UUID: id, Command: vmess.CommandTCP, Destination: dst, Flow: wire.FlowVision},
		{UUID: id, Command: vmess.CommandUDP, Destination: dst}, {UUID: id, Command: vmess.CommandMux},
	} {
		a, b := net.Pipe()
		s := inbound{users: map[uuid.UUID]account{id: {}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("rejected request dialed proxy")
			return nil, errors.New("unexpected dial")
		}}}
		done := make(chan struct{})
		go func() { s.serve(t.Context(), b, time.Second); close(done) }()
		if err := wire.WriteRequest(a, req, nil); err != nil {
			t.Fatal(err)
		}
		_ = a.Close()
		<-done
	}
}

func TestVisionDirectReadRequiresTCP(t *testing.T) {
	header := []byte{visionPaddingDirect, 0, 0, 0, 0}
	for _, allow := range []bool{false, true} {
		p := &visionPeerConn{
			Conn:            prefixConn{reader: bytes.NewReader(header)},
			allowDirectRead: allow,
		}
		var got [5]byte
		n, err := io.ReadFull(p, got[:])
		if allow && (err != nil || !bytes.Equal(got[:], header)) {
			t.Fatalf("TCP direct transfer header: %x, %v", got, err)
		}
		if !allow && (err == nil || n != 0) {
			t.Fatalf("non-TCP direct transfer header returned %d, %v", n, err)
		}
	}
}

func TestVisionTLSVersionOnSharedListener(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	plain, vision := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	for _, tc := range []struct {
		name     string
		version  uint16
		request  wire.Request
		wantDial bool
	}{
		{"plain TLS 1.2", tls.VersionTLS12, wire.Request{UUID: plain}, true},
		{"Vision TLS 1.2", tls.VersionTLS12, wire.Request{UUID: vision, Flow: visionFlow}, false},
		{"Vision TLS 1.3", tls.VersionTLS13, wire.Request{UUID: vision, Flow: visionFlow}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close() //nolint:errcheck
			dialed := false
			s := inbound{tls: serverTLS, users: map[uuid.UUID]account{plain: {}, vision: {Flow: visionFlow}},
				proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
					dialed = true
					return nil, gonnect.ErrUnsupported
				}}}
			done := make(chan struct{})
			go func() { defer close(done); s.serve(t.Context(), b, time.Second) }()
			cfg := clientTLS.Clone()
			cfg.MinVersion, cfg.MaxVersion = tc.version, tc.version
			client := tls.Client(a, cfg)
			_ = client.SetDeadline(time.Now().Add(time.Second))
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			req := tc.request
			req.Command, req.Destination = vmess.CommandTCP, M.ParseSocksaddr("target.test:443")
			if err := wire.WriteRequest(client, req, nil); err != nil {
				t.Fatal(err)
			}
			<-done
			if dialed != tc.wantDial {
				t.Errorf("destination dialed = %v, want %v", dialed, tc.wantDial)
			}
		})
	}
}

func TestServerChecksRawHTTPRouteBeforeDial(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	profile := streamtransport.Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: "/relay"}
	server := inbound{stream: profile, users: map[uuid.UUID]account{id: {}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("request on a different HTTP route dialed the proxy")
		return nil, gonnect.ErrUnsupported
	}}}
	conn, peer := net.Pipe()
	defer conn.Close() //nolint:errcheck
	done := make(chan struct{})
	go func() { defer close(done); server.serve(t.Context(), peer, time.Second) }()
	wireRequest := bytes.NewBufferString("GET /wrong HTTP/1.1\r\nHost: route.test\r\n\r\n")
	if err := wire.WriteRequest(wireRequest, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("private.test:443")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(wireRequest.Bytes()); err != nil {
		t.Fatal(err)
	}
	var response [1]byte
	if _, err := conn.Read(response[:]); err != io.EOF {
		t.Fatalf("response to mismatched route: %v", err)
	}
	<-done
}

func TestHandshakeCancellationAndTimeout(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"tls", "bare", "encrypted"} {
		a, b := net.Pipe()
		ctx, cancel := context.WithCancel(t.Context())
		client, _ := wire.NewClient(uuid.Must(uuid.NewV4()).String(), "", nil)
		n := clientNetwork{client: client, upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return a, nil }}}
		switch mode {
		case "tls":
			n.tls = &tls.Config{ServerName: "test", MinVersion: tls.VersionTLS12}
		case "encrypted":
			n.encryption, err = encryption.NewClient(encMethod + ".random.0rtt." + public)
			if err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() { _, err := n.Dial(ctx, "tcp", "target.test:443"); done <- err }()
		var first [1]byte
		_, err = io.ReadFull(b, first[:])
		if err != nil {
			t.Fatal(err)
		}
		if mode == "tls" && first[0] != 22 {
			t.Fatal("expected TLS ClientHello before credentials")
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s dial after cancellation returned %v", mode, err)
			}
		case <-time.After(time.Second):
			t.Fatal("handshake remained blocked")
		}
		_ = b.Close()
		for _, endEarly := range []bool{false, true} {
			a, b = net.Pipe()
			ctx, cancel = context.WithCancel(t.Context())
			s := inbound{}
			switch mode {
			case "tls":
				s.tls = &tls.Config{MinVersion: tls.VersionTLS12}
			case "encrypted":
				s.decryption, err = encryption.NewServer(encMethod + ".random.60s." + private)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = s.decryption.Close() })
			}
			go func() { s.serve(ctx, b, 30*time.Millisecond); done <- nil }()
			if endEarly {
				cancel()
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("server handshake remained blocked")
			}
			cancel()
			_ = a.Close()
		}
	}
}

func TestClientClosesLateCarrier(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	raw, peer := net.Pipe()
	defer raw.Close()  //nolint:errcheck
	defer peer.Close() //nolint:errcheck
	n := clientNetwork{upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return raw, nil
	}}}
	if _, _, err := n.dialCarrier(ctx, "carrier.test:443", nil, nil, n.hello, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("late carrier returned %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late carrier remained open: %v", err)
	}
}

func TestCanceledResumedDialKeepsTicket(t *testing.T) {
	_, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	client, err := encryption.NewClient(encMethod + ".random.0rtt." + public)
	if err != nil {
		t.Fatal(err)
	}
	// A resumed handshake sends its ticket with the first VLESS request.
	client.PfsKey, client.Ticket = make([]byte, 64), make([]byte, 16)
	client.Expire = time.Now().Add(time.Minute)
	raw, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := clientNetwork{credential: uuid.Must(uuid.NewV4()), flow: visionFlow, encryption: client,
		upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}}
	done := make(chan error, 1)
	go func() { _, err := n.Dial(ctx, "tcp", "target.test:443"); done <- err }()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resumed dial returned %v", err)
	}
	if client.Expire.IsZero() {
		t.Fatal("canceling a local dial discarded the shared ticket")
	}
}

func TestHandshakeDeadlineIncludesResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		id := uuid.Must(uuid.NewV4())
		client, server := net.Pipe()
		defer client.Close() //nolint:errcheck
		target, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		dialed := make(chan struct{})
		service := inbound{users: map[uuid.UUID]account{id: {}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
			close(dialed)
			return target, nil
		}}}
		done := make(chan struct{})
		go func() {
			service.serve(t.Context(), server, handshakeTimeout)
			close(done)
		}()
		req := wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("target.test:443")}
		if err := wire.WriteRequest(client, req, nil); err != nil {
			t.Fatal(err)
		}
		<-dialed
		// net.Pipe blocks the response write until the client reads it.
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("server closed before the handshake deadline")
		default:
		}
		time.Sleep(handshakeTimeout)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("server kept a pending response after its handshake deadline")
		}
	})
}

func TestServerAcceptsPayloadBeforeClientReadsResponse(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	client, server := net.Pipe()
	defer client.Close() //nolint:errcheck
	target, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	service := inbound{users: map[uuid.UUID]account{id: {}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		return target, nil
	}}}
	go service.serve(t.Context(), server, handshakeTimeout)
	_ = client.SetDeadline(time.Now().Add(time.Second))
	req := wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("target.test:443")}
	if err := wire.WriteRequest(client, req, []byte("ping")); err != nil {
		t.Fatalf("write request with initial payload: %v", err)
	}
	if err := wire.ReadResponse(client); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var payload [4]byte
	if _, err := io.ReadFull(peer, payload[:]); err != nil || string(payload[:]) != "ping" {
		t.Fatalf("target received %q, %v", payload, err)
	}
}

// Use the same pools as a node, with inherited download security.
func initTestHTTPPools(t *testing.T, n *clientNetwork) {
	t.Helper()
	if err := n.initTransportPools(n.tls, n.reality); err != nil {
		t.Fatal(err)
	}
	if n.httpPool != nil {
		t.Cleanup(n.httpPool.Close)
	}
	if n.downloadPool != nil {
		t.Cleanup(n.downloadPool.Close)
	}
}

func TestTLSFailureDoesNotSendUUID(t *testing.T) {
	id := uuid.Must(uuid.NewV4())
	client, _ := wire.NewClient(id.String(), "", nil)
	for _, tt := range []struct{ network, encoding, transport string }{
		{"tcp", "native", "raw"}, {"udp", "native", "raw"}, {"udp", "xudp", "raw"},
		{"tcp", "native", "ws"}, {"tcp", "native", "grpc"}, {"tcp", "native", "xhttp"},
	} {
		t.Run(tt.network+"/"+tt.encoding+"/"+tt.transport, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			_ = b.SetDeadline(time.Now().Add(time.Second))
			n := clientNetwork{
				stream: streamtransport.Profile{Network: tt.transport, Host: "http.test", ServiceName: "Graph", Path: "/test", Mode: "stream-one"}, client: client, credential: id, udpEnabled: true, packetEncoding: tt.encoding,
				tls:      &tls.Config{ServerName: "test", MinVersion: tls.VersionTLS12},
				upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return a, nil }},
			}
			initTestHTTPPools(t, &n)
			var received bytes.Buffer
			done := make(chan struct{})
			go func() {
				header := make([]byte, 5)
				_, _ = io.ReadFull(b, header)
				received.Write(header)
				size := int(header[3])<<8 | int(header[4])
				_, _ = io.CopyN(&received, b, int64(size))
				_, _ = b.Write([]byte("error"))
				_, _ = io.Copy(&received, b)
				_ = b.Close()
				close(done)
			}()
			if c, err := n.Dial(t.Context(), tt.network, "target.test:443"); err == nil {
				_ = c.Close()
				t.Fatal("TLS failure accepted")
			}
			<-done
			if received.Len() < 5 || received.Bytes()[0] != 22 {
				t.Fatal("missing TLS handshake")
			}
			if bytes.Contains(received.Bytes(), id[:]) {
				t.Fatal("UUID sent after handshake failure")
			}
		})
	}
}

func TestRelayWriteErrorUnblocksReverseWrite(t *testing.T) {
	src, client := net.Pipe()
	defer src.Close()    //nolint:errcheck
	defer client.Close() //nolint:errcheck
	dst, target := net.Pipe()
	defer dst.Close()    //nolint:errcheck
	defer target.Close() //nolint:errcheck
	done := make(chan struct{})
	go func() {
		copyStream(src, dst)
		close(done)
	}()
	// The reverse copy has read this byte and cannot deliver it to the client.
	if _, err := target.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	_ = dst.SetWriteDeadline(time.Now())
	go func() { _, _ = client.Write([]byte("b")) }()
	copyStream(dst, src)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reverse write survived a terminal relay error")
	}
}

func TestTCPHalfClose(t *testing.T) {
	for _, profile := range []string{"plain", "random", "vision"} {
		t.Run(profile, func(t *testing.T) { testTCPHalfClose(t, profile) })
	}
}

func testTCPHalfClose(t *testing.T, profile string) {
	// Use TCP to exercise FIN in each direction. The target replies only after
	// it has received the client's complete upload and EOF.
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	origin, proxy := listen(), listen()
	id := uuid.Must(uuid.NewV4())
	client, _ := wire.NewClient(id.String(), "", nil)
	direct := &dialNetwork{dial: (&net.Dialer{}).DialContext}
	s := inbound{proxy: direct, users: map[uuid.UUID]account{id: {}}}
	n := clientNetwork{address: proxy.Addr().String(), client: client, upstream: direct}
	switch profile {
	case "vision":
		site := httptest.NewTLSServer(nil)
		t.Cleanup(site.Close)
		s.tls, s.users[id] = site.TLS, account{Flow: visionFlow}
		n.tls = site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		n.tls.ServerName = "example.com"
		n.flow, n.credential = visionFlow, id
	case "random":
		private, public, _, err := encryption.GenX25519("")
		if err != nil {
			t.Fatal(err)
		}
		n.encryption, err = encryption.NewClient(encMethod + ".random.1rtt." + public)
		if err != nil {
			t.Fatal(err)
		}
		s.decryption, err = encryption.NewServer(encMethod + ".random.0s." + private)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.decryption.Close() })
	}
	go func() {
		c, err := proxy.Accept()
		if err == nil {
			s.serve(t.Context(), c, time.Second)
		}
	}()
	allowReply := make(chan struct{})
	go func() {
		c, err := origin.Accept()
		if err != nil {
			return
		}
		defer c.Close() //nolint:errcheck
		data, _ := io.ReadAll(c)
		select {
		case <-allowReply:
		case <-t.Context().Done():
			return
		}
		_, _ = c.Write(append([]byte("reply "), data...))
	}()
	c, err := n.DialTCP(t.Context(), "tcp", "", origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err = c.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	if err = c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Write([]byte("late")); n != 0 || err == nil {
		t.Fatalf("write after CloseWrite = %d, %v", n, err)
	}
	close(allowReply)
	data, err := io.ReadAll(c)
	if err != nil || string(data) != "reply upload" {
		t.Fatalf("reply = %q, %v", data, err)
	}
}

func TestOnlyOrdinaryTLSProfiles(t *testing.T) {
	for _, server := range []bool{true, false} {
		cfg, err := readConfig(nil, server)
		if err != nil || !cfg.tlsEnabled {
			t.Fatal("missing built-in TLS default")
		}
		for _, ext := range []map[string]any{{"flow": wire.FlowVision}, {"security": "reality"}, {"realitySettings": map[string]any{}}} {
			ext["tlsEnabled"] = false
			if _, err = cfg.withValues(ext, false); err == nil {
				t.Fatal("form accepted an unsupported extension")
			}
			if _, err = readConfig(configer.NewMemory(ext), server); err == nil {
				t.Fatal("saved config downgraded an unsupported extension")
			}
		}
	}
}

func TestUnsupportedUserFlow(t *testing.T) {
	row := map[string]any{"id": "phone", "uuidSecret": "phone-key", "flow": "unknown"}
	for _, builtin := range []bool{false, true} {
		values := map[string]any{"tlsEnabled": builtin, "users": []any{row}}
		if _, err := readConfig(configer.NewMemory(values), true); err == nil {
			t.Error("loaded an unsupported user flow")
		}
		values["users"] = []formular.ArrayElementValue{{ID: "phone", Template: "user", Values: row}}
		if _, err := defaults(true).withValues(values, false); err == nil {
			t.Error("accepted an unsupported user flow from the form")
		}
	}
}

func TestServerListenHostWithoutHints(t *testing.T) {
	for _, tc := range []struct{ address, want string }{
		{":8443", "0.0.0.0"},
		{"[::ffff:0.0.0.0]:8443", "0.0.0.0"},
		{"[0:0:0:0:0:0:0:0]:8443", "::"},
		{"[::ffff:192.0.2.1]:8443", "::ffff:192.0.2.1"},
		{"[fe80::1%eth0]:8443", "fe80::1%eth0"},
		{"server.test:8443", "server.test"},
	} {
		n := serverNode{settings: settings{config: config{address: tc.address}}}
		if got := n.selectListenHost(""); got != tc.want {
			t.Errorf("listen host for %q = %q, want %q", tc.address, got, tc.want)
		}
	}
}

func TestLateServerStatusCannotPublishOldListener(t *testing.T) {
	n := serverNode{generation: 2}
	if err := n.OnInbox(pasta.InboxMessage{Payload: serverStatus{generation: 1, ready: true, label: "stale"}}); err != nil || n.ready || n.boundLabel != "" {
		t.Fatal("stale listener published")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	for _, server := range []bool{false, true} {
		for _, builtin := range []bool{false, true} {
			values := map[string]any{"address": "[::1]:8443", "tlsEnabled": builtin, "serverName": "lab.example", "alpn": "example"}
			if server {
				values["users"] = []any{map[string]any{"id": "persisted", "name": "Phone", "uuidSecret": "phone-key"}}
			} else {
				values["uuidSecret"] = "phone-key"
				values["tlsConfig"] = "lab-ca"
			}
			c, err := readConfig(configer.NewMemory(values), server)
			if err != nil {
				t.Fatal(err)
			}
			saved := configer.NewMemory(nil)
			n := settings{config: c}
			if err = n.OnSave(saved); err != nil {
				t.Fatal(err)
			}
			restored, err := readConfig(saved, server)
			if err != nil || !reflect.DeepEqual(c, restored) {
				t.Fatal("lost VLESS settings on restore")
			}
		}
	}
}

func TestServerBoundsAndCancelsPendingHandshakes(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	defer network.Close() //nolint:errcheck
	address := make(chan string, 1)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- (inbound{}).listen(ctx, network, "127.0.0.1:0", func(s string) { address <- s }) }()
	addr := <-address
	dial := func() net.Conn {
		t.Helper()
		c, err := network.Dial(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	for range maxSessions {
		dial()
	}
	overflow := dial()
	_ = overflow.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := overflow.Read(b[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("session above limit remained open", err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("listener exited without an error")
		}
	case <-time.After(time.Second):
		t.Fatal("pending handshakes survived cancellation")
	}
}

func TestSplitDownloadDialCancellation(t *testing.T) {
	up, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	started := make(chan struct{})
	n := clientNetwork{
		stream:  streamtransport.Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/"},
		address: "up.test:443", downloadAddress: "down.test:443",
		upstream: &dialNetwork{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			switch address {
			case "up.test:443":
				return up, nil
			case "down.test:443":
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			default:
				return nil, errors.New("unexpected graph dial")
			}
		}},
	}
	initTestHTTPPools(t, &n)
	// Read the HTTP/2 connection preface and settings. No session has opened.
	drained := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, peer); drained <- err }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := n.Dial(ctx, "tcp", "target.test:443"); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("missing download dial")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not stop")
	}
	select {
	case err := <-drained:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("upload left open after download failure")
	}
}
