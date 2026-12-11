package streamtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
)

func newTestPool(t *testing.T, profile Profile, download bool, dial func(context.Context) (net.Conn, error)) *Pool {
	t.Helper()
	pool, err := NewPool(profile, download, dial)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestXmuxRejectsInvalidProfile(t *testing.T) {
	for _, profile := range []Profile{
		{Network: "raw"},
		{Network: "xhttp", Mode: "stream-one", Path: "/", Host: "bad/host"},
		{Network: "xhttp", Mode: "stream-one", Path: "/", Host: "peer.test", Xmux: Xmux{Concurrency: LimitRange{2, 1}}},
	} {
		if _, err := NewPool(profile, false, func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }); err == nil {
			t.Fatal("accepted invalid pool profile", profile)
		}
	}
	p := Profile{Network: "xhttp", Mode: "stream-one", Path: "/", Host: "peer.test"}
	dial := func(context.Context) (net.Conn, error) {
		t.Error("dialed a carrier for an invalid pool combination")
		return nil, net.ErrClosed
	}
	up := newTestPool(t, p, false, dial)
	defer up.Close()
	p.Mode = "stream-up"
	down := newTestPool(t, p, true, dial)
	defer down.Close()
	if _, err := up.Open(t.Context(), down); err == nil {
		t.Fatal("stream-one accepted a separate download pool")
	}
	p.DownloadALPN = "h3"
	mixed := newTestPool(t, p, false, dial)
	defer mixed.Close()
	for _, wrong := range []*Pool{nil, down} {
		if _, err := mixed.Open(t.Context(), wrong); err == nil {
			t.Fatal("mixed profile accepted an HTTP/2 download carrier")
		}
	}
}

func TestXmuxRequestAndSessionLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   string
		limits Xmux
		want   int
	}{
		{"concurrent sessions", "stream-one", Xmux{Concurrency: LimitRange{2, 2}}, 2},
		{"connection count", "stream-one", Xmux{Connections: LimitRange{2, 2}}, 2},
		{"reuse count", "stream-one", Xmux{Reuse: LimitRange{2, 2}}, 2},
		{"numbered requests", "packet-up", Xmux{Requests: LimitRange{2, 2}}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{Network: "xhttp", Host: "peer.test", Path: "/test", Mode: tc.mode, Xmux: tc.limits}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close() //nolint:errcheck
			counts := map[string]int{}
			var mu sync.Mutex
			endpoint, _ := p.endpoint()
			handler := p.handler(t.Context(), endpoint, make(chan struct{}, 16), time.Second, func(_ context.Context, c net.Conn) {
				defer c.Close() //nolint:errcheck
				_, _ = io.Copy(c, c)
			})
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				counts[r.RemoteAddr]++
				mu.Unlock()
				handler.ServeHTTP(w, r)
			})}
			go func() { _ = server.Serve(l) }()
			defer server.Close() //nolint:errcheck
			pool := newTestPool(t, p, false, func(ctx context.Context) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
			})
			defer pool.Close()
			var streams []net.Conn
			for range 3 {
				c, err := pool.Open(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close() //nolint:errcheck
				streams = append(streams, c)
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = c.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, err = io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
					t.Fatalf("echo %q: %v", b, err)
				}
			}
			mu.Lock()
			if len(counts) != tc.want {
				t.Errorf("requests per connection %v, want %d connections", counts, tc.want)
			}
			for _, n := range counts {
				if tc.limits.Requests.Max > 0 && n > tc.limits.Requests.Max {
					t.Errorf("%d requests exceeded limit", n)
				}
			}
			mu.Unlock()
			pool.Close()
			if _, err = pool.Open(t.Context(), nil); !errors.Is(err, net.ErrClosed) {
				t.Fatal("reused closed pool", err)
			}
			for _, c := range streams {
				if _, err = c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("stream survived pool closure", err)
				}
			}
		})
	}
}

func TestXmuxSeparateDownloadPool(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "stream-up", Path: "/", Host: "peer.test", Xmux: Xmux{Concurrency: LimitRange{2, 2}}}
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()
	for _, tc := range []struct {
		name     string
		download bool
		want     int
	}{{"upload", false, 1}, {"download", true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			dials := 0
			pool := newTestPool(t, p, tc.download, func(ctx context.Context) (net.Conn, error) {
				dials++
				return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
			})
			defer pool.Close()
			for range 2 {
				l, err := pool.lease(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close() //nolint:errcheck
			}
			if dials != tc.want {
				t.Fatalf("opened %d connections for two sessions, want %d", dials, tc.want)
			}
		})
	}
}

func TestXHTTP1SplitPool(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		uploadH1 bool
		download string
		useTLS   bool
	}{
		{"HTTP1 packet-up", "packet-up", true, "", false},
		{"HTTP1 upload", "packet-up", true, "h2", false},
		{"HTTP1 download", "packet-up", false, "http/1.1", false},
		{"HTTP1 stream-up", "stream-up", true, "", false},
		{"HTTP1 download with TLS", "stream-up", false, "http/1.1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{Network: "xhttp", Mode: tc.mode, Host: "peer.test", Path: "/test", HTTP1: tc.uploadH1, DownloadALPN: tc.download}
			p.MaxPostBytes, p.MinPostIntervalMS = 2, 1
			p.Xmux.Concurrency = LimitRange{4, 4}
			finished := make(chan struct{}, 2)
			endpoint, err := p.endpoint()
			if err != nil {
				t.Fatal(err)
			}
			handle := func(_ context.Context, c net.Conn) {
				_, _ = io.Copy(c, c)
				finished <- struct{}{}
			}
			var address string
			var clientTLS *tls.Config
			if tc.useTLS {
				cert := httptest.NewTLSServer(nil)
				defer cert.Close()
				clientTLS = cert.Client().Transport.(*http.Transport).TLSClientConfig
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				address = listener.Addr().String()
				ctx, stop := context.WithCancel(t.Context())
				done := make(chan error, 1)
				go func() { done <- p.Serve(ctx, listener, cert.TLS, 16, time.Second, handle) }()
				defer func() {
					stop()
					if err := <-done; !errors.Is(err, http.ErrServerClosed) {
						t.Error(err)
					}
				}()
			} else {
				handler := p.handler(t.Context(), endpoint, make(chan struct{}, 16), time.Second, handle)
				peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.mode == "packet-up" && r.Method == http.MethodPost && r.ProtoMajor == 1 {
						w.Header().Set("Connection", "close")
					}
					handler.ServeHTTP(w, r)
				}))
				peer.Config.Protocols = p.tcpProtocols(false)
				peer.Start()
				defer peer.Close()
				address = peer.Listener.Addr().String()
			}
			dial := func(alpn string) func(context.Context) (net.Conn, error) {
				return func(ctx context.Context) (net.Conn, error) {
					if clientTLS == nil {
						return new(net.Dialer).DialContext(ctx, "tcp", address)
					}
					cfg := clientTLS.Clone()
					cfg.NextProtos = []string{alpn}
					cfg.VerifyConnection = func(state tls.ConnectionState) error {
						if state.NegotiatedProtocol != alpn {
							return errors.New("peer did not negotiate " + alpn)
						}
						return nil
					}
					return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", address)
				}
			}
			up := newTestPool(t, p, false, dial(p.ALPN()))
			defer up.Close()
			var down *Pool
			if tc.download != "" {
				down = newTestPool(t, p, true, dial(tc.download))
				defer down.Close()
			}
			for range 2 {
				c, err := up.Open(t.Context(), down)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close() //nolint:errcheck
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				for _, want := range []string{"abcdef", "ghijkl"} {
					written := make(chan error, 1)
					go func() {
						_, err := io.WriteString(c, want)
						written <- err
					}()
					got := make([]byte, len(want))
					if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
						t.Fatalf("echo %q: %v", got, err)
					}
					if err := <-written; err != nil {
						t.Fatal(err)
					}
				}
				_ = c.Close()
			}
			for range 2 {
				select {
				case <-finished:
				case <-time.After(3 * time.Second):
					t.Fatal("download remained active after closing the stream")
				}
			}
		})
	}
}

// A waiter calls Done when it starts waiting for the current pool dial.
type poolWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *poolWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestXmuxDownloadAuthenticationFailure(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "stream-up", Host: "up.test", Path: "/", Xmux: Xmux{Concurrency: LimitRange{2, 2}}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("HTTP request before download authentication") }))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	closed := make(chan struct{}, 2)
	var connections atomic.Int32
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	defer server.Close()
	up := newTestPool(t, p, false, func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
	})
	defer up.Close()
	authErr := errors.New("download certificate mismatch")
	started, finish := make(chan struct{}), make(chan struct{})
	down := newTestPool(t, p, true, func(ctx context.Context) (net.Conn, error) {
		close(started)
		select {
		case <-finish:
			return nil, authErr
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	defer down.Close()
	first := make(chan error, 1)
	go func() {
		_, err := up.Open(t.Context(), down)
		first <- err
	}()
	<-started
	// Both sessions reserve the same upload while the first download dials.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiter := &poolWaitContext{Context: ctx, waiting: make(chan struct{})}
	second := make(chan error, 1)
	go func() {
		_, err := up.Open(waiter, down)
		second <- err
	}()
	select {
	case <-waiter.waiting:
	case <-time.After(time.Second):
		t.Fatal("second session did not wait for the download")
	}
	cancel()
	if err := <-second; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting for download returned %v", err)
	}
	close(finish)
	if err := <-first; !errors.Is(err, authErr) {
		t.Fatalf("open returned %v", err)
	}
	select {
	case <-closed:
		if n := connections.Load(); n != 1 {
			t.Fatalf("expected a shared upload carrier, got %d", n)
		}
	case <-time.After(time.Second):
		t.Fatal("upload carrier survived authentication failure")
	}
}

func TestXmuxStalledDial(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()

	started := make(chan struct{})
	first := true
	p := Profile{Network: "xhttp", Mode: "stream-one", Host: "peer.test", Path: "/"}
	pool := newTestPool(t, p, false, func(ctx context.Context) (net.Conn, error) {
		if first {
			first = false
			return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
		}
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	defer pool.Close()
	active, err := pool.lease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stalled := make(chan error, 1)
	go func() {
		_, err := pool.lease(t.Context())
		stalled <- err
	}()
	<-started
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	waiting := make(chan error, 1)
	go func() {
		_, err := pool.lease(ctx)
		waiting <- err
	}()
	select {
	case err := <-waiting:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting lease outlived its deadline")
	}
	waiter := &poolWaitContext{Context: t.Context(), waiting: make(chan struct{})}
	go func() {
		l, err := pool.lease(waiter)
		if err == nil {
			_ = l.Close()
		}
		waiting <- err
	}()
	select {
	case <-waiter.waiting:
	case <-time.After(time.Second):
		t.Fatal("lease did not wait for capacity")
	}
	released := make(chan struct{})
	go func() {
		_ = active.Close()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("stalled dial prevented lease release")
	}
	select {
	case err := <-waiting:
		if err != nil {
			t.Fatalf("reusing released carrier: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("idle carrier unavailable while another dial stalled")
	}
	pool.Close()
	if err := <-stalled; !errors.Is(err, context.Canceled) {
		t.Fatalf("stalled dial returned %v", err)
	}
}

func TestXmuxCarrierLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := Profile{Network: "xhttp", Host: "peer.test", Path: "/", Mode: "stream-one",
			Xmux: Xmux{Concurrency: LimitRange{1, 1}, Lifetime: LimitRange{2, 2}}}
		var closed []chan struct{}
		pool := newTestPool(t, p, false, func(context.Context) (net.Conn, error) {
			c, peer := net.Pipe()
			done := make(chan struct{})
			closed = append(closed, done)
			go func() {
				_, _ = io.Copy(io.Discard, peer)
				_ = peer.Close()
				close(done)
			}()
			return c, nil
		})
		defer pool.Close()
		open := func() *lease {
			l, err := pool.lease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		active, idle := open(), open()
		_ = idle.Close()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		select {
		case <-closed[1]:
		default:
			t.Fatal("expired idle carrier is still open")
		}
		select {
		case <-closed[0]:
			t.Fatal("expiry interrupted an active session")
		default:
		}
		next := open()
		if len(closed) != 3 {
			t.Fatal("a new session reused an expired carrier")
		}
		_ = active.Close()
		synctest.Wait()
		select {
		case <-closed[0]:
		default:
			t.Fatal("expired active carrier survived its last session")
		}
		_ = next.Close()
	})
}

func TestXmuxKeepAlive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		seconds  int
		delay    time.Duration
		wantPing bool
	}{
		{"default", 0, 45 * time.Second, true},
		{"configured", 7, 7 * time.Second, true},
		{"disabled", -1, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gotPing := make(chan struct{}, 1)
				p := Profile{Network: "xhttp", Host: "peer.test", Path: "/", Mode: "stream-one", Xmux: Xmux{KeepAlive: tc.seconds}}
				pool := newTestPool(t, p, false, func(context.Context) (net.Conn, error) {
					client, peer := net.Pipe()
					go func() {
						defer peer.Close() //nolint:errcheck
						if _, err := io.CopyN(io.Discard, peer, int64(len(http2.ClientPreface))); err != nil {
							return
						}
						f := http2.NewFramer(peer, peer)
						for {
							frame, err := f.ReadFrame()
							if err != nil {
								return
							}
							if _, ok := frame.(*http2.PingFrame); ok {
								gotPing <- struct{}{}
								return
							}
						}
					}()
					return client, nil
				})
				defer pool.Close()
				l, err := pool.lease(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close() //nolint:errcheck
				time.Sleep(tc.delay - time.Nanosecond)
				synctest.Wait()
				select {
				case <-gotPing:
					t.Fatal("early keepalive ping")
				default:
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if (len(gotPing) != 0) != tc.wantPing {
					t.Fatalf("got %d keepalive pings after %v", len(gotPing), tc.delay)
				}
			})
		})
	}
}

// An HTTP/2 peer can drain a carrier for an existing long download. The
// connection stays open after GOAWAY, but cannot accept another stream.
func TestXmuxDrainingPeer(t *testing.T) {
	finish := make(chan struct{})
	serve := func() *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-finish:
				_, _ = io.WriteString(w, "done")
			case <-r.Context().Done():
			}
		}))
		s.Config.Protocols = new(http.Protocols)
		s.Config.Protocols.SetUnencryptedHTTP2(true)
		s.Start()
		return s
	}
	first, second := serve(), serve()
	defer first.Close()
	defer second.Close()
	p := Profile{Network: "xhttp", Host: "peer.test", Path: "/", Mode: "stream-one", Xmux: Xmux{Connections: LimitRange{1, 1}}}
	address := first.Listener.Addr().String()
	pool := newTestPool(t, p, false, func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", address)
	})
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	active, err := pool.lease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close() //nolint:errcheck
	response, err := active.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close() //nolint:errcheck
	go func() { _ = first.Config.Shutdown(ctx) }()
	for active.entry.cc.Available() > 0 {
		select {
		case <-ctx.Done():
			t.Fatal("peer did not begin draining")
		case <-time.After(time.Millisecond):
		}
	}
	address = second.Listener.Addr().String()
	// A request racing GOAWAY can fail once. Subsequent requests must be
	// able to dial again while the first response remains open.
	for range 2 {
		l, err := pool.lease(ctx)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := l.RoundTrip(req.Clone(ctx))
		_ = l.Close()
		if err == nil {
			_ = resp.Body.Close()
			close(finish)
			last, err := io.ReadAll(response.Body)
			if err != nil || string(last) != "done" {
				t.Fatalf("existing response interrupted: %q, %v", last, err)
			}
			return
		}
	}
	t.Fatal("pool kept selecting a draining carrier")
}
