package streamtransport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/sagernet/sing/common/pipe"
)

type latePacketListener struct {
	gonnect.Network
	cancel context.CancelFunc
	socket gonnect.PacketConn
}

func (n latePacketListener) ListenPacket(context.Context, string, string) (gonnect.PacketConn, error) {
	n.cancel()
	return n.socket, nil
}

func TestPacketCarriersSkipCanceledSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	const address = "127.0.0.1:0"
	// Any attempted packet bind would call a method on the embedded nil Network.
	route := struct{ gonnect.Network }{}
	client, err := (Profile{}).NewV2RayQUICClientWithTLS(route, address, func(context.Context) (*tls.Config, error) {
		t.Error("resolved TLS on a canceled dial")
		return nil, context.Canceled
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if _, err := client.Open(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("QUIC Open returned %v", err)
	}
	cfg := &tls.Config{}
	h3 := Profile{Network: "xhttp", Mode: "stream-one", Host: "test.example", Path: "/", HTTP3: true}
	for _, serve := range []func() error{
		func() error { return ServeV2RayQUIC(ctx, route, address, cfg, 1, time.Second, nil, nil) },
		func() error { return h3.ServeHTTP3(ctx, route, address, cfg, 1, time.Second, nil, nil) },
		func() error { return (Profile{}).ServeMKCP(ctx, route, address, 1, nil, nil) },
	} {
		if err := serve(); !errors.Is(err, context.Canceled) {
			t.Fatalf("serve returned %v", err)
		}
	}
}

func TestQUICRejectsIncompatibleTLSBeforeOpeningSockets(t *testing.T) {
	ctx := t.Context()
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12}
	route := &countedPacketRoute{Network: new(gonnect.RejectNetwork)}
	profile := Profile{Network: "xhttp", Mode: "stream-one", Host: "test.example", Path: "/", HTTP3: true}
	const address = "127.0.0.1:0"
	check := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "TLS 1.3") {
			t.Fatalf("TLS 1.2 policy returned %v", err)
		}
	}
	client, err := NewV2RayQUICClient(route, address, cfg)
	if client != nil {
		t.Cleanup(client.Close)
	}
	check(err)
	pool, err := NewHTTP3Pool(profile, false, route, address, cfg)
	if pool != nil {
		t.Cleanup(pool.Close)
	}
	check(err)

	resolve := func(context.Context) (*tls.Config, error) { return cfg, nil }
	client, err = (Profile{}).NewV2RayQUICClientWithTLS(route, address, resolve)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	_, err = client.Open(ctx)
	check(err)
	pool, err = NewHTTP3PoolWithTLS(profile, false, route, address, resolve)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	_, err = pool.Open(ctx, nil)
	check(err)
	if n := route.packets.Load(); n != 0 {
		t.Fatalf("opened %d packet sockets with an incompatible TLS policy", n)
	}

	check(ServeV2RayQUIC(ctx, route, address, cfg, 1, time.Second, nil, nil))
	check(profile.ServeHTTP3(ctx, route, address, cfg, 1, time.Second, nil, nil))
}

func TestQUICServersCloseLatePacketListener(t *testing.T) {
	for _, profile := range []Profile{
		{Network: "quic"},
		{Network: "xhttp", Mode: "stream-one", Host: "test.example", Path: "/relay", HTTP3: true},
		{Network: "xhttp", Mode: "stream-up", Host: "test.example", Path: "/relay", HTTP3: true, DownloadALPN: "h2"},
	} {
		t.Run(profile.Network+"/"+profile.Mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			network := new(gonnect.NativeNetwork)
			socket, err := network.ListenPacket(ctx, "udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = socket.Close() })
			route := latePacketListener{cancel: cancel, socket: socket}
			serve := profile.ServeHTTP3
			if profile.Network == "quic" {
				serve = profile.ServeV2RayQUIC
			}
			err = serve(ctx, route, "127.0.0.1:0", &tls.Config{}, 1, time.Second, func(net.Addr) {
				t.Error("published a canceled listener")
			}, func(context.Context, net.Conn) {
				t.Error("handled a stream on a canceled listener")
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("serve returned %v", err)
			}
			if err := socket.Close(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("late packet socket was left open: %v", err)
			}
		})
	}
}

func startQUICPair(t *testing.T, parent context.Context, route gonnect.Network, handle func(context.Context, net.Conn)) *V2RayQUICClient {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	cert := httptest.NewTLSServer(nil)
	t.Cleanup(cert.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeV2RayQUIC(ctx, route, "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates}, 4, time.Second, func(a net.Addr) { ready <- a }, handle)
	}()
	var address string
	select {
	case a := <-ready:
		address = a.String()
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("QUIC listener did not start")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("QUIC server did not release its streams")
		}
	})
	client, err := NewV2RayQUICClient(route, address, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestV2RayQUICStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	peers := make(chan *quicStream, 4)
	route := &countedPacketRoute{Network: gonnect.NewLoopbackNetwork()}
	client := startQUICPair(t, t.Context(), route, func(_ context.Context, c net.Conn) {
		peers <- c.(*quicStream)
		_, _ = io.Copy(c, c)
	})
	open := func() net.Conn {
		t.Helper()
		c, err := client.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	echo := func(c net.Conn, data string) {
		t.Helper()
		if _, err := io.WriteString(c, data); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(data))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != data {
			t.Fatalf("echo = %q, %v", b, err)
		}
	}
	first, second := open(), open()
	echo(first, "first")
	echo(second, "second")
	peer := <-peers
	var limitErr *quic.StreamLimitReachedError
	if _, err := peer.conn.OpenStream(); !errors.As(err, &limitErr) {
		t.Fatalf("server-initiated bidirectional stream: %v", err)
	}
	if _, err := peer.conn.OpenUniStream(); !errors.As(err, &limitErr) {
		t.Fatalf("server-initiated unidirectional stream: %v", err)
	}
	if route.packets.Load() != 1 {
		t.Fatal("streams did not reuse the carrier")
	}
	// A blocked stream read must wake when the caller closes that stream.
	read := make(chan error, 1)
	go func() {
		_, err := first.Read(make([]byte, 1))
		read <- err
	}()
	_ = first.Close()
	var streamErr *quic.StreamError
	if err := <-read; !errors.As(err, &streamErr) || streamErr.Remote {
		t.Fatalf("stream close: %v", err)
	}
	echo(second, "still open")
	_ = peer.conn.CloseWithError(1, "peer shutdown")
	var peerErr *quic.ApplicationError
	if _, err := second.Read(make([]byte, 1)); !errors.As(err, &peerErr) || !peerErr.Remote || peerErr.ErrorCode != 1 {
		t.Fatalf("carrier loss: %v", err)
	}
	_ = second.Close()
	fresh := open()
	defer fresh.Close() //nolint:errcheck
	echo(fresh, "new carrier")
	if route.packets.Load() != 2 {
		t.Fatal("expected a fresh graph packet dial")
	}
}

// The peer waits for FIN before replying. Pause the receiver until the sender
// fills the flow-control window so CloseWrite must interrupt the writer.
func TestV2RayQUICBlockedHalfClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	firstByte := make(chan struct{})
	drain := make(chan struct{})
	received := make(chan int64, 1)
	client := startQUICPair(t, t.Context(), gonnect.NewLoopbackNetwork(), func(_ context.Context, c net.Conn) {
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		close(firstByte)
		select {
		case <-drain:
		case <-ctx.Done():
			return
		}
		n, err := io.Copy(io.Discard, c)
		if err == nil {
			received <- n + 1
			_, _ = io.WriteString(c, "reply")
		}
	})
	c, err := client.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	type result struct {
		n   int
		err error
	}
	written := make(chan result, 1)
	go func() {
		n, err := c.Write(make([]byte, 2<<20))
		written <- result{n, err}
	}()
	select {
	case <-firstByte:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	closed := make(chan error, 1)
	go func() { closed <- c.(*quicStream).CloseWrite() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("CloseWrite did not interrupt the blocked writer")
	}
	close(drain)
	r := <-written
	if r.n == 0 || r.err == nil {
		t.Fatalf("blocked Write returned %d, %v", r.n, r.err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	reply, err := io.ReadAll(c)
	if err != nil || string(reply) != "reply" {
		t.Fatalf("read after CloseWrite = %q, %v", reply, err)
	}
	if n := <-received; n != int64(r.n) {
		t.Fatalf("peer read %d of %d written bytes", n, r.n)
	}
}

func TestV2RayQUICRejectsWrongCertificate(t *testing.T) {
	route := gonnect.NewLoopbackNetwork()
	client := startQUICPair(t, t.Context(), route, func(context.Context, net.Conn) {
		t.Error("stream reached the handler after certificate verification failed")
	})
	baseTLS, err := client.configureTLS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig := baseTLS.Clone()
	tlsConfig.ServerName = "wrong.invalid"
	untrusted, err := NewV2RayQUICClient(route, client.address, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer untrusted.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var mismatch x509.HostnameError
	if _, err := untrusted.Open(ctx); !errors.As(err, &mismatch) {
		t.Fatalf("expected a certificate name mismatch, got %v", err)
	}
}

func TestV2RayQUICRejectsHTTP3(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	route := gonnect.NewLoopbackNetwork()
	p := Profile{Network: "xhttp", Mode: "stream-one", HTTP3: true, Host: "example.com", Path: "/"}
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- p.ServeHTTP3(ctx, route, "127.0.0.1:0", cert.TLS, 4, time.Second, func(a net.Addr) { ready <- a }, func(context.Context, net.Conn) { t.Error("VLESS bytes reached HTTP/3 handler") })
	}()
	var address string
	select {
	case a := <-ready:
		address = a.String()
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("HTTP/3 shutdown: %v", err)
		}
	}()
	client, err := NewV2RayQUICClient(route, address, &tls.Config{RootCAs: roots, ServerName: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// The HTTP/3 server needs to open a control stream. It closes the
	// carrier when the client advertises no unidirectional streams.
	// The close can reach the client at any point after the handshake.
	var response [2]byte
	c, err := client.Open(ctx)
	if err == nil {
		defer c.Close() //nolint:errcheck
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		// VLESS version, UUID, empty addons, TCP command, port and IPv4 address.
		request := append(make([]byte, 17), 0, 1, 0, 80, 1, 127, 0, 0, 1)
		if _, err = c.Write(request); err == nil {
			_, err = io.ReadFull(c, response[:])
		}
	}
	var peerErr *quic.ApplicationError
	if !errors.As(err, &peerErr) || !peerErr.Remote || peerErr.ErrorCode != quic.ApplicationErrorCode(http3.ErrCodeNoError) {
		t.Fatalf("HTTP/3 peer response: %x, %v", response, err)
	}
}

// Stall one direction of the graph route until the socket closes or times out.
type stalledPacketRoute struct {
	gonnect.Network
	server                 bool
	stall, writing, closed chan struct{}
	unblock                func()
}

func (r *stalledPacketRoute) wrap(socket gonnect.PacketConn, err error) (gonnect.PacketConn, error) {
	if err != nil {
		return nil, err
	}
	return &stalledPacketSocket{
		PacketConn: socket, route: r, writeDeadline: pipe.MakeDeadline(),
		notify: sync.OnceFunc(func() { close(r.writing) }),
	}, nil
}

func (r *stalledPacketRoute) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	socket, err := r.Network.PacketDial(ctx, network, address)
	if r.server {
		return socket, err
	}
	return r.wrap(socket, err)
}

func (r *stalledPacketRoute) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	socket, err := r.Network.ListenPacket(ctx, network, address)
	if !r.server {
		return socket, err
	}
	return r.wrap(socket, err)
}

type stalledPacketSocket struct {
	gonnect.PacketConn
	route         *stalledPacketRoute
	notify        func()
	writeDeadline pipe.Deadline
}

func (s *stalledPacketSocket) Write(b []byte) (int, error) {
	return s.WriteTo(b, s.RemoteAddr())
}

func (s *stalledPacketSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-s.route.stall:
		s.notify()
		select {
		case <-s.route.closed:
			return 0, net.ErrClosed
		case <-s.writeDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	default:
		return s.PacketConn.WriteTo(b, addr)
	}
}

func (s *stalledPacketSocket) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return s.PacketConn.SetWriteDeadline(t)
}

func (s *stalledPacketSocket) Close() error {
	s.route.unblock()
	return s.PacketConn.Close()
}

func TestV2RayQUICCloseWithBlockedPacketWrite(t *testing.T) {
	for _, stage := range []string{"handshake", "client stream", "server stream"} {
		t.Run(stage, func(t *testing.T) {
			route := &stalledPacketRoute{Network: gonnect.NewLoopbackNetwork(), server: stage == "server stream",
				stall: make(chan struct{}), writing: make(chan struct{}), closed: make(chan struct{}),
			}
			route.unblock = sync.OnceFunc(func() { close(route.closed) })
			defer route.unblock() // Release the test socket if an assertion fails.
			ctx, stopServer := context.WithCancel(t.Context())
			defer stopServer()
			client := startQUICPair(t, ctx, route, func(_ context.Context, c net.Conn) { _, _ = io.Copy(c, c) })
			handshake := make(chan error, 1)
			if stage == "handshake" {
				close(route.stall)
				go func() {
					_, err := client.Open(ctx)
					handshake <- err
				}()
			} else {
				stream, err := client.Open(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := io.WriteString(stream, "a"); err != nil {
					t.Fatal(err)
				}
				var echo [1]byte
				if _, err := io.ReadFull(stream, echo[:]); err != nil || echo[0] != 'a' {
					t.Fatalf("initial echo: %q, %v", echo, err)
				}
				close(route.stall)
				if _, err := io.WriteString(stream, "b"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-route.writing:
			case <-time.After(3 * time.Second):
				t.Fatal("QUIC packet write did not start")
			}
			if route.server {
				stopServer()
			} else {
				go client.Close()
			}
			select {
			case <-route.closed:
			case <-time.After(3 * time.Second):
				t.Fatal("shutdown left a packet write blocked")
			}
			if stage == "handshake" {
				select {
				case err := <-handshake:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("canceled handshake: %v", err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("handshake did not return after shutdown")
				}
			}
		})
	}
}
