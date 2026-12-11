package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFallbackSelection(t *testing.T) {
	table := newFallbackTable([]fallbackRule{
		{Dest: "default"}, {ALPN: "h2", Dest: "h2"}, {Path: "/ws", Dest: "path"}, {Path: "/global", Dest: "global-path"},
		{Name: "example", Dest: "name"}, {Name: "example.com", Dest: "longest"},
		{Name: "example.com", ALPN: "http/1.1", Dest: "alpn"},
		{Name: "example.com", Path: "/ws", Dest: "name-path"},
		{Name: "example.com", ALPN: "http/1.1", Path: "/ws", Dest: "old"},
		{Name: "example.com", ALPN: "http/1.1", Path: "/ws", Dest: "last"},
	})
	for _, tc := range []struct{ name, alpn, path, want string }{
		{"other.test", "", "/", "default"}, {"other.test", "h2", "/", "h2"},
		{"other.test", "", "/ws?query", "path"}, {"example.net", "", "/", "name"},
		{"WWW.EXAMPLE.COM", "", "/", "longest"}, {"example.com", "h2", "/", "longest"},
		{"example.com", "http/1.1", "/", "alpn"}, {"example.com", "h2", "/ws", "name-path"},
		{"example.com", "http/1.1", "/ws?key=value", "last"},
		{"example.com", "http/1.1", "/global", "alpn"}, {"example.com", "h2", "/global", "global-path"},
	} {
		r, ok := table.selectRule(tls.ConnectionState{ServerName: tc.name, NegotiatedProtocol: tc.alpn}, []byte("GET "+tc.path+" HTTP/1.1\r\nHost: test\r\n\r\n"))
		if !ok || r.Dest != tc.want {
			t.Errorf("%+v: got %q, %v", tc, r.Dest, ok)
		}
	}
	for _, first := range []string{"GET /ws", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "GET /ws\r\nHTTP/1.1\r\n\r\n", "GET /" + strings.Repeat("x", 70) + " HTTP/1.1\r\n"} {
		if path := fallbackPath([]byte(first)); path != "" {
			t.Errorf("unexpected path %q", path)
		}
	}
	if _, ok := newFallbackTable([]fallbackRule{{Name: "private.test", Path: "/only", Dest: "service"}}).selectRule(tls.ConnectionState{}, []byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Fatal("matched a missing default")
	}
}

func TestFallbackConfig(t *testing.T) {
	empty := defaults(true)
	restoredEmpty, err := readConfig(configer.NewMemory(empty.values()), true)
	if err != nil || !reflect.DeepEqual(restoredEmpty, empty) {
		t.Fatalf("restoring empty rules changed the default config: %v", err)
	}
	values := map[string]any{"fallbacks": []any{map[string]any{"id": "web", "name": "EXAMPLE.COM", "alpn": "HTTP/1.1", "path": "/ws", "dest": "8080", "xver": 2}}}
	c, err := readConfig(configer.NewMemory(values), true)
	if err != nil {
		t.Fatal(err)
	}
	if c.fallbacks[0].Dest != "127.0.0.1:8080" || c.fallbacks[0].Name != "example.com" {
		t.Fatal(c.fallbacks)
	}
	for _, port := range []any{8080, float64(8080)} {
		rules, err := parseFallbacks([]any{map[string]any{"dest": port}}, true)
		if err != nil || len(rules) != 1 || rules[0].Dest != "127.0.0.1:8080" {
			t.Fatalf("numeric fallback port %v: %v, %v", port, rules, err)
		}
	}
	restored, err := readConfig(configer.NewMemory(c.values()), true)
	if err != nil || !reflect.DeepEqual(restored, c) {
		t.Fatal("restore", err)
	}
	form := map[string]any{"fallbacks": []formular.ArrayElementValue{{ID: "web", Template: "fallback", Values: map[string]any{"name": "example.com", "alpn": "http/1.1", "path": "/ws", "dest": "127.0.0.1:8080", "xver": 2}}}}
	applied, err := c.withValues(form, false)
	if err != nil || !c.sameRuntime(applied) {
		t.Fatal("form", err)
	}
	renamed := c
	renamed.fallbacks = append([]fallbackRule(nil), c.fallbacks...)
	renamed.fallbacks[0].ID = "new-id"
	if !c.sameRuntime(renamed) {
		t.Fatal("row ID change replaces runtime")
	}
	for _, edit := range []map[string]any{
		{"tlsEnabled": false}, {"network": "ws"}, {"network": "quic"}, {"security": "reality"},
		{"decryption": "mlkem768x25519plus.native.0s"}, {"headerType": "http", "host": "relay.test"},
	} {
		if _, err := c.withValues(edit, false); err == nil {
			t.Errorf("accepted incompatible edit %v", edit)
		}
	}
	if _, err := readConfig(configer.NewMemory(values), false); err == nil {
		t.Fatal("accepted client fallbacks")
	}
	for _, row := range []map[string]any{
		{"type": "unix", "dest": "host:80"}, {"type": "udp", "dest": "host:80"},
		{"dest": 0}, {"dest": 65536}, {"dest": 80.5},
		{"dest": "host"}, {"dest": "host:0"}, {"dest": "/tmp/socket"}, {"dest": "/tmp/socket:80"},
		{"dest": "web backend:80"}, {"dest": "user@host:80"}, {"dest": "host:80", "path": "bad"},
		{"dest": "host:80", "xver": 3}, {"dest": "host:80", "name": "a\nb"},
	} {
		if _, err := readConfig(configer.NewMemory(map[string]any{"fallbacks": []any{row}}), true); err == nil {
			t.Errorf("accepted invalid rule %v", row)
		}
	}
}

func TestFallbackRuleLimit(t *testing.T) {
	var rows []formular.ArrayElementValue
	for i := range 65 {
		rows = append(rows, formular.ArrayElementValue{
			ID: fmt.Sprintf("rule-%d", i), Template: "fallback", Values: map[string]any{"dest": "80"},
		})
	}
	if _, err := parseFallbacks(rows[:64], false); err != nil {
		t.Fatal("64 rules:", err)
	}
	if _, err := parseFallbacks(rows, false); err == nil {
		t.Fatal("accepted 65 rules")
	}
}

func TestFallbackProxyHeader(t *testing.T) {
	for _, tc := range []struct {
		source, dest, line string
		family             byte
	}{
		{"192.0.2.1", "192.0.2.2", "PROXY TCP4 192.0.2.1 192.0.2.2 1234 443\r\n", 0x11},
		{"::ffff:192.0.2.1", "192.0.2.2", "PROXY TCP4 192.0.2.1 192.0.2.2 1234 443\r\n", 0x11},
		{"fe80::1%eth0", "fe80::2%eth0", "PROXY TCP6 fe80::1 fe80::2 1234 443\r\n", 0x21},
	} {
		source := netip.MustParseAddr(tc.source)
		dest := netip.MustParseAddr(tc.dest)
		src := &gonnect.NetAddr{Net: "tcp", Addr: net.JoinHostPort(tc.source, "1234")}
		dst := &gonnect.NetAddr{Net: "tcp", Addr: net.JoinHostPort(tc.dest, "443")}
		if got := string(fallbackProxyHeader(1, src, dst)); got != tc.line {
			t.Errorf("v1 header = %q, want %q", got, tc.line)
		}
		body := append(source.Unmap().AsSlice(), dest.Unmap().AsSlice()...)
		body = binary.BigEndian.AppendUint16(body, 1234)
		body = binary.BigEndian.AppendUint16(body, 443)
		want := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, tc.family, 0, byte(len(body)))
		want = append(want, body...)
		if got := fallbackProxyHeader(2, src, dst); !bytes.Equal(got, want) {
			t.Errorf("v2 header = %x, want %x", got, want)
		}
	}
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	if got := fallbackProxyHeader(1, nil, a.LocalAddr()); string(got) != "PROXY UNKNOWN\r\n" {
		t.Fatal(string(got))
	}
	if got := fallbackProxyHeader(2, a.RemoteAddr(), a.LocalAddr()); !bytes.Equal(got[12:], []byte{0x20, 0, 0, 0}) {
		t.Fatal(got)
	}
}

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server.TLS.Clone(), &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"http/1.1"}}
}

func TestFallbackTrafficAndAuthentication(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	serverTLS.NextProtos = []string{"http/1.1"}
	id := uuid.Must(uuid.NewV4())
	var valid bytes.Buffer
	if err := wire.WriteRequest(&valid, wire.Request{UUID: id, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("target.private:80")}, nil); err != nil {
		t.Fatal(err)
	}
	good := append(valid.Bytes(), []byte("payload")...)
	unknown := bytes.Clone(good)
	copy(unknown[1:17], uuid.Nil[:])
	badCommand := bytes.Clone(good)
	badCommand[18] = 255
	withAddons := append(bytes.Clone(good[:17]), 4, 0x12, 0x00, 0x18, 0x01) // Empty seed and unknown varint.
	withAddons = append(withAddons, good[18:]...)
	badAddons := append(bytes.Clone(good[:17]), 1, 255) // Incomplete protobuf tag.
	for _, tc := range []struct {
		name      string
		data      []byte
		split     int // End the first TLS write here, or send all bytes at once.
		wantRoute string
	}{
		{"website", []byte("GET /web HTTP/1.1\r\nHost: example.com\r\n\r\n"), 0, "fallback"},
		{"large-upload", bytes.Repeat([]byte("body"), 2048), 0, "fallback"},
		{"short", []byte("bad"), 0, "fallback"},
		{"unknown-user", unknown, 0, "fallback"},
		{"valid-with-payload", good, 0, "proxy"},
		{"valid-with-unknown-addon", withAddons, 20, "proxy"},
		{"split-after-version", good, 1, "proxy"},
		{"split-after-uuid", good, 17, "proxy"},
		{"known-uuid-complete-prefix", good, 18, "proxy"},
		{"authenticated-unknown-command", badCommand, 0, ""},
		{"authenticated-malformed-addons", badAddons, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fallbackDials, proxyDials atomic.Int32
			expected := tc.data
			if tc.wantRoute == "proxy" {
				expected = []byte("payload")
			}
			delivered := make(chan []byte, 1)
			dial := func(counter *atomic.Int32, want string) *dialNetwork {
				return &dialNetwork{dial: func(_ context.Context, network, address string) (net.Conn, error) {
					counter.Add(1)
					if network != "tcp" || address != want {
						t.Errorf("unexpected dial %s %s", network, address)
					}
					a, b := net.Pipe()
					go func() {
						defer b.Close() //nolint:errcheck
						got := make([]byte, len(expected))
						n, _ := io.ReadFull(b, got)
						delivered <- got[:n]
						_, _ = b.Write([]byte("reply"))
					}()
					return a, nil
				}}
			}
			s := inbound{tls: serverTLS, users: map[uuid.UUID]account{id: {}}, fallbacks: newFallbackTable([]fallbackRule{{Name: "example.com", ALPN: "http/1.1", Dest: "web.private:80"}}), fallback: dial(&fallbackDials, "web.private:80"), proxy: dial(&proxyDials, "target.private:80")}
			raw, peer := net.Pipe()
			done := make(chan struct{})
			// The peer deadline must expire first if rejection stalls.
			go func() { defer close(done); s.serve(t.Context(), raw, time.Minute) }()
			secure := tls.Client(peer, clientTLS)
			defer peer.Close() //nolint:errcheck
			_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
			if err := secure.HandshakeContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			data := tc.data
			if tc.split > 0 {
				if _, err := secure.Write(data[:tc.split]); err != nil {
					t.Fatal(err)
				}
				data = data[tc.split:]
			}
			if _, err := secure.Write(data); err != nil {
				t.Fatal(err)
			}
			if tc.wantRoute != "" {
				wantReply := []byte("reply")
				if tc.wantRoute == "proxy" {
					wantReply = append([]byte{wire.Version, 0}, wantReply...)
				}
				response := make([]byte, len(wantReply))
				if _, err := io.ReadFull(secure, response); err != nil || !bytes.Equal(response, wantReply) {
					t.Fatal("response", response, err)
				}
				if got := <-delivered; !bytes.Equal(got, expected) {
					t.Fatalf("backend payload mismatch (got %d bytes, want %d)", len(got), len(expected))
				}
			} else {
				var b [1]byte
				var timeout net.Error
				if n, err := secure.Read(b[:]); n != 0 || err == nil {
					t.Fatal("malformed authenticated request accepted")
				} else if errors.As(err, &timeout) && timeout.Timeout() {
					t.Fatal("malformed authenticated request left the connection open")
				}
			}
			_ = peer.Close()
			<-done
			for route, count := range map[string]int32{"fallback": fallbackDials.Load(), "proxy": proxyDials.Load()} {
				var want int32
				if route == tc.wantRoute {
					want = 1
				}
				if count != want {
					t.Errorf("%s dials = %d, want %d", route, count, want)
				}
			}
		})
	}
}

func TestFallbackCancellation(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	for _, phase := range []string{"handshake", "first-read", "dial", "relay"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reached := make(chan struct{})
			var targetPeer net.Conn
			s := inbound{tls: serverTLS, fallbacks: newFallbackTable([]fallbackRule{{Dest: "web.private:80"}}), fallback: &dialNetwork{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				if phase == "dial" {
					close(reached)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				a, b := net.Pipe()
				targetPeer = b
				close(reached)
				return a, nil
			}}}
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			done := make(chan struct{})
			go func() { defer close(done); s.serve(ctx, a, time.Second) }()
			if phase != "handshake" {
				secure := tls.Client(b, clientTLS)
				if err := secure.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				if phase != "first-read" {
					const request = "GET / HTTP/1.1\r\n\r\n"
					if _, err := secure.Write([]byte(request)); err != nil {
						t.Fatal(err)
					}
					select {
					case <-reached:
					case <-time.After(time.Second):
						t.Fatal("fallback dial did not start")
					}
					if phase == "relay" {
						defer targetPeer.Close() //nolint:errcheck
						_ = targetPeer.SetReadDeadline(time.Now().Add(time.Second))
						buf := make([]byte, len(request))
						if _, err := io.ReadFull(targetPeer, buf); err != nil || string(buf) != request {
							t.Fatalf("relay did not reach backend: %q, %v", buf, err)
						}
					}
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("shutdown blocked in " + phase)
			}
		})
	}
}

func TestFallbackClosesLateBackendBeforeWritingProxyHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		target, backend := net.Pipe()
		defer backend.Close() //nolint:errcheck
		probe := &fallbackHeaderProbe{Conn: target}
		carrier, peer := net.Pipe()
		defer carrier.Close() //nolint:errcheck
		defer peer.Close()    //nolint:errcheck
		s := inbound{
			fallbacks: newFallbackTable([]fallbackRule{{Dest: "web.private:80", Xver: 1}}),
			fallback: &dialNetwork{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return probe, nil
			}},
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		s.serveFallback(t.Context(), ctx, carrier, tls.ConnectionState{}, nil, func() bool { return false })
		if probe.wrote {
			t.Fatal("wrote a PROXY header after fallback setup expired")
		}
		if _, err := backend.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late backend remained open: %v", err)
		}
	})
}

type fallbackHeaderProbe struct {
	net.Conn
	wrote bool
}

func (c *fallbackHeaderProbe) Write(data []byte) (int, error) {
	c.wrote = true
	return c.Conn.Write(data)
}

func TestFallbackProxyHeaderTimeout(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	synctest.Test(t, func(t *testing.T) {
		target, backend := net.Pipe()
		defer backend.Close() //nolint:errcheck
		s := inbound{
			tls: serverTLS, fallbacks: newFallbackTable([]fallbackRule{{Dest: "web.private:80", Xver: 1}}),
			fallback: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return target, nil }},
		}
		raw, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		done := make(chan struct{})
		go func() { defer close(done); s.serve(t.Context(), raw, time.Second) }()
		if _, err := tls.Client(peer, clientTLS).Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var first [1]byte
		if _, err := io.ReadFull(backend, first[:]); err != nil || first[0] != 'P' {
			t.Fatal("missing PROXY header", first, err)
		}
		// The backend has accepted only the first byte of the header.
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("incomplete PROXY header held the session past its setup timeout")
		}
	})
}

func TestFallbackHalfClose(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- "accept failed"
			return
		}
		defer conn.Close() //nolint:errcheck
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		first := make([]byte, 5)
		if _, err := io.ReadFull(conn, first); err != nil {
			received <- "first read failed"
			return
		}
		_, _ = conn.Write([]byte("reply"))
		_ = conn.(*net.TCPConn).CloseWrite()
		tail, _ := io.ReadAll(conn)
		received <- string(first) + string(tail)
	}()
	s := inbound{tls: serverTLS, fallbacks: newFallbackTable([]fallbackRule{{Dest: listener.Addr().String()}}), fallback: &dialNetwork{dial: new(net.Dialer).DialContext}}
	a, b := net.Pipe()
	defer b.Close() //nolint:errcheck
	done := make(chan struct{})
	go func() { defer close(done); s.serve(t.Context(), a, time.Second) }()
	secure := tls.Client(b, clientTLS)
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	if err := secure.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := secure.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(secure)
	if err != nil || string(reply) != "reply" {
		t.Fatal("reply", string(reply), err)
	}
	// EOF in the download must leave the upload open.
	if _, err := secure.Write([]byte("tail")); err != nil {
		t.Fatal("upload after EOF", err)
	}
	if err := secure.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got := <-received; got != "hellotail" {
		t.Fatalf("upload cut short: %q", got)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not stop after both half-closes")
	}
}
