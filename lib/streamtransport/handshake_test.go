package streamtransport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/encoding/protowire"
)

type handshakeResponseWriter struct {
	http.ResponseWriter
	deadline     time.Time
	flushErr     error
	flushBounded bool
}

func (w *handshakeResponseWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func (w *handshakeResponseWriter) FlushError() error {
	w.flushBounded = !w.deadline.IsZero()
	return w.flushErr
}

func TestHandshakeFlushClearsWriteDeadline(t *testing.T) {
	for _, writeErr := range []error{nil, os.ErrDeadlineExceeded} {
		w := &handshakeResponseWriter{flushErr: writeErr}
		if err := flushHandshake(http.NewResponseController(w), time.Second); !errors.Is(err, writeErr) {
			t.Fatalf("flush returned %v, want %v", err, writeErr)
		}
		if !w.flushBounded || !w.deadline.IsZero() {
			t.Fatal("write deadline did not cover only the handshake")
		}
	}
}

func TestWebSocketEarlyData(t *testing.T) {
	for _, header := range []string{"", "X-Early", "Sec-WebSocket-Protocol", "User-Agent", "Accept-Encoding"} {
		for _, size := range []int{0, 32, 33} {
			t.Run(fmt.Sprintf("%s/%d", header, size), func(t *testing.T) {
				p := Profile{Network: "ws", Host: "route.test", Path: "/socket%2F?route=a%2fb+cd", MaxEarlyData: 32, EarlyDataHeaderName: header, Headers: "X-Client: first\nX-Client: second"}
				first := bytes.Repeat([]byte{0xfb}, size)
				want := append(bytes.Clone(first), []byte("tail")...)
				endpoint, _ := p.endpoint()
				handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(_ context.Context, c net.Conn) {
					got := make([]byte, len(want))
					if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
						t.Errorf("stream = %x, %v", got, err)
						return
					}
					_, _ = c.Write([]byte("ok"))
				})
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.Join(r.Header.Values("X-Client"), ",") != "first,second" || r.Host != p.Host || r.URL.RawQuery != endpoint.RawQuery {
						t.Error("wrong request fields")
					}
					value := r.Header.Get(header)
					if header == "" {
						value = strings.TrimPrefix(r.URL.EscapedPath(), endpoint.EscapedPath())
					}
					if value != base64.RawURLEncoding.EncodeToString(first[:min(32, size)]) {
						t.Error("incorrect early bytes")
					}
					handler.ServeHTTP(w, r)
				}))
				defer server.Close()
				raw, err := net.Dial("tcp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				c, err := p.Client(t.Context(), raw)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close() //nolint:errcheck
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				for _, data := range [][]byte{first, []byte("tail")} {
					if n, err := c.Write(data); err != nil || n != len(data) {
						t.Fatalf("write = %d, %v", n, err)
					}
				}
				var reply [2]byte
				if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatal("reply", err)
				}
			})
		}
	}
}

// Wait until the peer has the early bytes. At this point the first Write
// is blocked reading the upgrade response.
func TestWebSocketEarlyWriteDeadline(t *testing.T) {
	p := Profile{Network: "ws", Host: "route.test", Path: "/socket", MaxEarlyData: 32}
	client, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	c, err := p.Client(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	done := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("first"))
		done <- err
	}()
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first write returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write deadline did not interrupt the pending upgrade")
	}
}

func TestWebSocketEarlyReadDeadlineReset(t *testing.T) {
	p := Profile{Network: "ws", Host: "route.test", Path: "/socket", MaxEarlyData: 32}
	endpoint, _ := p.endpoint()
	seen, release := make(chan struct{}), make(chan struct{})
	handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(_ context.Context, c net.Conn) {
		_, _ = io.WriteString(c, "ok")
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(seen)
		<-release
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	raw, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.Client(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	done := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 2))
		done <- err
	}()
	select {
	case <-seen:
	case <-time.After(time.Second):
		t.Fatal("first read did not send the upgrade")
	}
	_ = c.SetWriteDeadline(time.Now())
	writeDone := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("late"))
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write during upgrade returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write blocked behind the pending read")
	}
	_ = c.SetReadDeadline(time.Now())
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first read returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("read deadline did not interrupt the pending upgrade")
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resume()
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("read after reset = %q, %v", reply, err)
	}
}

func TestHTTP1Handshake(t *testing.T) {
	for _, network := range []string{"httpupgrade", "http"} {
		for _, valid := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", network, valid), func(t *testing.T) {
				p := Profile{Network: network, Method: "PATCH", Path: "/rpc%2Fv1?z=%2B&a=1+2", Host: "route.test", Headers: "X-Test: graph"}
				c, s := net.Pipe()
				defer s.Close() //nolint:errcheck
				go func() {
					defer s.Close() //nolint:errcheck
					req, err := http.ReadRequest(bufio.NewReader(s))
					if err != nil {
						t.Error(err)
						return
					}
					if req.Method != p.httpMethod() || req.Host != p.Host || req.RequestURI != p.Path || req.Header.Get("X-Test") != "graph" {
						t.Error("incorrect HTTP request")
					}
					response := "HTTP/1.1 200 OK\r\n"
					if network == "httpupgrade" {
						if !upgradeHeaders(req.Header) {
							t.Error("missing upgrade request")
						}
						response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
						if valid {
							response += "Upgrade: websocket\r\n"
						}
					} else if !valid {
						response = "HTTP/1.1 404 Not Found\r\n"
					}
					_, _ = io.WriteString(s, "HTTP/1.1 103 Early Hints\r\n\r\n"+response+"\r\nfirst bytes")
				}()
				conn, err := p.Client(t.Context(), c)
				if !valid {
					if err == nil {
						_ = conn.Close()
						t.Fatal("accepted invalid response")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close() //nolint:errcheck
				data, err := io.ReadAll(conn)
				if err != nil || string(data) != "first bytes" {
					t.Fatalf("got %q, %v", data, err)
				}
			})
		}
	}
}

func TestHTTP1HandshakeCancellation(t *testing.T) {
	for _, network := range []string{"http", "httpupgrade"} {
		t.Run(network, func(t *testing.T) {
			client, peer := net.Pipe()
			defer peer.Close() //nolint:errcheck
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p := Profile{Network: network, Host: "route.test", Path: "/rpc"}
			done := make(chan error, 1)
			go func() {
				_, err := p.Client(ctx, client)
				done <- err
			}()
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled handshake returned %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation did not stop the handshake")
			}
		})
	}
}

func TestMultiHunkMessages(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789"), 13000)
	var wire bytes.Buffer
	if n, err := (hunkWriter{&wire, true}).Write(payload); err != nil || n != len(payload) {
		t.Fatal(n, err)
	}
	var counts []int
	for framed := wire.Bytes(); len(framed) > 0; {
		n := int(binary.BigEndian.Uint32(framed[1:5]))
		msg := framed[5 : 5+n]
		framed = framed[5+n:]
		fields := 0
		for len(msg) > 0 {
			num, typ, size := protowire.ConsumeField(msg)
			if num != 1 || typ != protowire.BytesType || size < 1 {
				t.Fatal("invalid MultiHunk field")
			}
			fields++
			msg = msg[size:]
		}
		counts = append(counts, fields)
	}
	if len(counts) != 2 || counts[0] != 8 || counts[1] < 2 {
		t.Fatal("hunks per message", counts)
	}
	got, err := io.ReadAll(&hunkReader{source: &wire, multi: true})
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("decoded bytes differ", err)
	}
}

func TestV2RayHTTP2Request(t *testing.T) {
	p := Profile{Network: "http", HTTP2: true, Host: "authority.test", Method: "PATCH", Path: "/channel", Headers: "X-Test: first\nX-Test: second"}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "PATCH" || r.ProtoMajor != 2 || r.Host != "authority.test" || r.URL.Path != "/channel" || strings.Join(r.Header.Values("X-Test"), ",") != "first,second" {
			t.Error("incorrect HTTP/2 request")
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(body)
	}))
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	defer server.Close()
	raw, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.Client(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = io.WriteString(c, "request"); err != nil {
		t.Fatal(err)
	}
	if err = c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "request" {
		t.Fatalf("response = %q, %v", reply, err)
	}
}

func TestWebSocketEarlyDataRejected(t *testing.T) {
	p := Profile{Network: "ws", Path: "/graph/", Host: "route.test", MaxEarlyData: 3}
	endpoint, _ := p.endpoint()
	handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(context.Context, net.Conn) { t.Error("accepted invalid handshake") })
	for _, suffix := range []string{"AAAAAA", "A!"} {
		req := httptest.NewRequest("GET", "http://route.test/graph/"+suffix, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", suffix, w.Code)
		}
	}
}

func TestWebSocketEarlyDataSubprotocol(t *testing.T) {
	p := Profile{Network: "ws", Path: "/graph", Host: "route.test", MaxEarlyData: 32, EarlyDataHeaderName: "Sec-WebSocket-Protocol"}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	early := []byte("first VLESS bytes")
	token := base64.RawURLEncoding.EncodeToString(early)
	server := httptest.NewServer(p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(_ context.Context, c net.Conn) {
		data := make([]byte, len(early))
		if _, err := io.ReadFull(c, data); err != nil || !bytes.Equal(data, early) {
			t.Errorf("early data = %q, %v", data, err)
		}
	}))
	defer server.Close()
	c, _, err := websocket.Dial(t.Context(), server.URL+p.Path, &websocket.DialOptions{Host: p.Host, Subprotocols: []string{token}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow() //nolint:errcheck
	if got := c.Subprotocol(); got != token {
		t.Fatalf("selected subprotocol = %q, want %q", got, token)
	}
}

func TestHTTPHandshakeProfiles(t *testing.T) {
	p := Profile{Network: "ws", Host: "route.test", Path: "/", Headers: "X-B: keep\nx-a: one\nX-A: two", MaxEarlyData: 16384, EarlyDataHeaderName: "x-early"}
	q := p
	q.EarlyDataHeaderName = "X-EARLY"
	q.Headers = "X-A: one\nx-a: two\nx-b: keep"
	if err := p.Validate(); err != nil || q.Active() != p.Active() {
		t.Fatal("equivalent profiles differ", err)
	}
	for _, headers := range []string{"X-B: ok\ninvalid", "Transfer-Encoding: chunked", "X-Early: duplicate", "X-Tab: embedded\rvalue"} {
		q.Headers = headers
		if q.Validate() == nil {
			t.Errorf("accepted %q", headers)
		}
	}
	q = p
	q.MaxEarlyData++
	if q.Validate() == nil {
		t.Fatal("accepted oversized early data limit")
	}
	p = Profile{Network: "grpc", Host: "route.test", ServiceName: "/group/service/One|Many"}
	for _, tc := range []struct{ mode, path string }{{"gun", "/group/service/One"}, {"multi", "/group/service/Many"}} {
		p.GRPCMode = tc.mode
		if endpoint, err := p.endpoint(); err != nil || endpoint.EscapedPath() != tc.path {
			t.Fatal(tc.mode, endpoint, err)
		}
	}
}

func TestHTTPHeaderValidation(t *testing.T) {
	p := Profile{Network: "http", Host: "route.test", Path: "/", HTTP2: true}
	for _, headers := range []string{
		"Keep-Alive: timeout=5", "proxy-connection: keep-alive", "TE: gzip",
		"User-Agent: first\nuser-agent: second", "X-Test: \vvalue",
	} {
		p.Headers = headers
		if p.Validate() == nil {
			t.Errorf("accepted %q", headers)
		}
	}
	p.Headers = "TE: trailers\r\nX-Test: \tfirst\r\nX-Test: second"
	h, err := p.requestHeaders()
	if err != nil || strings.Join(h.Values("X-Test"), ",") != "first,second" {
		t.Fatal("valid HTTP/2 headers", h, err)
	}
}

func TestHTTPUpgradeRejectsInvalidRequests(t *testing.T) {
	p := Profile{Network: "httpupgrade", Host: "route.test", Path: "/rpc"}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(context.Context, net.Conn) {
		t.Error("accepted invalid upgrade")
	})
	for _, minor := range []int{0, 1} {
		req := httptest.NewRequest(http.MethodGet, "http://route.test/rpc", nil)
		req.ProtoMinor = minor
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		if minor == 1 {
			req.Header.Add("Upgrade", "another-protocol")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("HTTP/1.%d: got status %d", minor, w.Code)
		}
	}
}

func TestHTTPUpgradeKeyAndBufferedPayload(t *testing.T) {
	p := Profile{Network: "httpupgrade", Host: "route.test", Path: "/rpc%2fpart?k=%2B"}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(p.handler(t.Context(), endpoint, make(chan struct{}, 2), time.Second, func(_ context.Context, conn net.Conn) {
		var buf [7]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "request" {
			t.Errorf("first request = %q, %v", buf, err)
			return
		}
		_, _ = io.WriteString(conn, "reply")
	}))
	defer server.Close()
	key := base64.StdEncoding.EncodeToString([]byte("the sample nonce"))
	for _, tc := range []struct {
		key, accept, path string
		status            int
	}{
		{"", "", p.Path, 101},
		{"Sec-WebSocket-Key: " + key + "\r\n", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", p.Path, 101},
		{"Sec-WebSocket-Key: invalid\r\n", "", p.Path, 404},
		{"", "", "/rpc%2fpart?k=wrong", 404},
	} {
		conn, err := new(net.Dialer).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		req := "GET " + tc.path + " HTTP/1.1\r\nHost: route.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" + tc.key + "\r\n"
		if tc.status == 101 {
			req += "request"
		}
		if _, err = io.WriteString(conn, req); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status || resp.Header.Get("Sec-WebSocket-Accept") != tc.accept {
			t.Fatalf("upgrade response = %s, %v", resp.Status, resp.Header)
		}
		if tc.status == 101 {
			data, err := io.ReadAll(reader)
			if err != nil || string(data) != "reply" {
				t.Fatalf("first reply = %q, %v", data, err)
			}
		}
	}
}

func TestGRPCRouteEscaping(t *testing.T) {
	for _, tc := range []struct{ name, mode, want string }{
		{"", "gun", "//Tun"}, {"", "multi", "//TunMulti"},
		{"/Run?", "gun", "//Run%3F"},
		{"graph/雪", "gun", "/graph%2F%E9%9B%AA/Tun"},
		{"/graph/雪/One?|Many %", "multi", "/graph/%E9%9B%AA/Many%20%25"},
	} {
		p := Profile{Network: "grpc", Host: "route.test", ServiceName: tc.name, GRPCMode: tc.mode}
		u, err := p.endpoint()
		if err != nil || u.RequestURI() != tc.want {
			t.Fatalf("gRPC destination %v, %v, want %s", u, err, tc.want)
		}
	}
}

func TestGRPCListenerRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, service, mode, gun, multi, unknown string
	}{
		{"empty service", "", "multi", "//Tun", "//TunMulti", "//Unknown"},
		{"escaped methods", "/graph/雪/One?|Many %", "gun", "/graph/%E9%9B%AA/One%3F", "/graph/%E9%9B%AA/Many%20%25", "/graph/%E9%9B%AA/Unknown"},
		{"single method", "/graph/Single", "multi", "", "/graph/Single", "/graph/Tun"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{Network: "grpc", Host: "route.test", ServiceName: tc.service, GRPCMode: tc.mode}
			endpoint, err := p.endpoint()
			if err != nil {
				t.Fatal(err)
			}
			body := bytes.Repeat([]byte("grpc"), 4096)
			handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(_ context.Context, conn net.Conn) {
				if _, err := io.Copy(conn, conn); err != nil {
					t.Error(err)
				}
			})
			for _, route := range []struct {
				path, contentType string
				multi             bool
				code              int
			}{
				{tc.gun, "application/grpc", false, http.StatusOK},
				{tc.multi, "application/grpc+proto", true, http.StatusOK},
				{tc.multi, "application/grpc+json", true, http.StatusUnsupportedMediaType},
				{tc.unknown, "application/grpc", false, http.StatusNotFound},
			} {
				if route.path == "" {
					continue
				}
				var wire bytes.Buffer
				if _, err := (hunkWriter{&wire, route.multi}).Write(body); err != nil {
					t.Fatal(err)
				}
				want := bytes.Clone(wire.Bytes())
				r := httptest.NewRequest(http.MethodPost, "http://route.test"+route.path, &wire)
				r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
				r.Header.Set("Content-Type", route.contentType)
				ctx := context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{})
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r.WithContext(ctx))
				if w.Code != route.code {
					t.Errorf("%s: status %d, want %d", route.path, w.Code, route.code)
				} else if w.Code == http.StatusOK {
					if w.Header().Get("Content-Type") != route.contentType || !bytes.Equal(w.Body.Bytes(), want) {
						t.Errorf("%s: unexpected media type, framing or payload in %d-byte response", route.path, w.Body.Len())
					}
				}
			}
		})
	}
}

func TestGRPCListenerActiveProfile(t *testing.T) {
	p := Profile{Network: "grpc", Host: "route.test", ServiceName: "/graph/One|Many"}
	next := p
	next.GRPCMode = "multi"
	if p.ActiveListener() != next.ActiveListener() || p.Active() == next.Active() {
		t.Fatal("mode must select the client route only")
	}
	next.ServiceName = "/graph/One|Batch"
	if p.ActiveListener() == next.ActiveListener() {
		t.Fatal("listener profile ignored the second route")
	}
	p.ServiceName, next.ServiceName = "/graph/Single", "/graph/Single"
	if p.ActiveListener() == next.ActiveListener() {
		t.Fatal("listener profile ignored framing for a single method")
	}
	p.ServiceName, next.ServiceName = "graph", "/graph/Tun|TunMulti"
	if p.ActiveListener() != next.ActiveListener() {
		t.Fatal("equivalent listener routes have different profiles")
	}
}

func TestHTTPVersionMismatch(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		p := Profile{Network: "http", Host: "route.test", Path: "/rpc", HTTP2: http2}
		endpoint, err := p.endpoint()
		if err != nil {
			t.Fatal(err)
		}
		handler := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(context.Context, net.Conn) {
			t.Error("accepted wrong HTTP version")
		})
		req := httptest.NewRequest(http.MethodPut, "http://route.test/rpc", nil)
		if !p.HTTP2 {
			req.ProtoMajor, req.ProtoMinor = 2, 0
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Errorf("HTTP2=%t, request HTTP/%d: status %d", p.HTTP2, req.ProtoMajor, w.Code)
		}
	}
}
