package streamtransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type countedPacketRoute struct {
	gonnect.Network
	packets atomic.Int32
}

func (r *countedPacketRoute) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	r.packets.Add(1)
	return r.Network.PacketDial(ctx, network, address)
}

func TestHTTP3Graph(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up", "packet-up", "packet-up-header", "mixed", "http1-download", "http1-upload"} {
		t.Run(mode, func(t *testing.T) {
			p := Profile{Network: "xhttp", Mode: mode, HTTP3: true, Host: "example.com", Path: "/test"}
			switch mode {
			case "packet-up-header":
				p.Mode = "packet-up"
				p.XHTTP = XHTTPLayout{Method: "GET", Session: "header", Sequence: "query", Data: "header"}
			case "mixed":
				p.Mode, p.DownloadALPN = "stream-up", "h2"
			case "http1-download":
				p.Mode, p.DownloadALPN = "packet-up", "http/1.1"
			case "http1-upload":
				p.Mode, p.DownloadALPN = "packet-up", "h3"
				p.HTTP1, p.HTTP3 = true, false
			}
			cert := httptest.NewTLSServer(nil)
			defer cert.Close()
			roots := x509.NewCertPool()
			roots.AddCert(cert.Certificate())
			cfg := &tls.Config{ServerName: "example.com", RootCAs: roots}
			route := &countedPacketRoute{Network: new(gonnect.NativeNetwork)}
			if mode == "stream-up" {
				// A pending loopback read only wakes when the graph socket closes.
				route.Network = gonnect.NewLoopbackNetwork()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			serverCtx, stopServer := context.WithCancel(ctx)
			defer stopServer()
			ready := make(chan net.Addr, 1)
			done := make(chan error, 1)
			go func() {
				done <- p.ServeHTTP3(serverCtx, route, "127.0.0.1:0", cert.TLS, 8, time.Second, func(a net.Addr) { ready <- a }, func(_ context.Context, c net.Conn) { _, _ = io.Copy(c, c) })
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
			newRoutePool := func(down bool, cfg *tls.Config) (*Pool, error) {
				alpn := p.ALPN()
				if down {
					alpn = p.downloadProfile().ALPN()
				}
				cfg = cfg.Clone()
				cfg.NextProtos = []string{alpn}
				cfg.VerifyConnection = func(cs tls.ConnectionState) error {
					if cs.NegotiatedProtocol != alpn {
						return errors.New("peer did not negotiate " + alpn)
					}
					return nil
				}
				if alpn == "h3" {
					return NewHTTP3Pool(p, down, route, address, cfg)
				}
				return NewPool(p, down, func(ctx context.Context) (net.Conn, error) {
					return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", address)
				})
			}
			pool, err := newRoutePool(false, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			var down *Pool
			if p.DownloadALPN != "" {
				down, err = newRoutePool(true, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer down.Close()
			}
			c, err := pool.Open(ctx, down)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			payload := bytes.Repeat([]byte("graph"), 8192)
			if _, err = c.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(payload, got) {
				t.Fatalf("echo: %v", err)
			}
			if route.packets.Load() != 1 {
				t.Fatalf("packet dials: %d", route.packets.Load())
			}
			wrong := cfg.Clone()
			wrong.ServerName = "wrong.invalid"
			rejected, err := newRoutePool(false, wrong)
			if err != nil {
				t.Fatal(err)
			}
			defer rejected.Close()
			var wrongName x509.HostnameError
			if _, err = rejected.Open(ctx, down); !errors.As(err, &wrongName) {
				t.Fatalf("expected certificate name mismatch, got %v", err)
			}
			uploadDone := make(chan struct{})
			go func() {
				for {
					if _, err := c.Write(payload); err != nil {
						close(uploadDone)
						return
					}
				}
			}()
			stopServer()
			select {
			case <-uploadDone:
			case <-time.After(3 * time.Second):
				t.Fatal("upload survived peer shutdown")
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("active server did not stop")
			}

			replacement, err := route.ListenPacket(t.Context(), "udp", address)
			if err != nil {
				t.Fatal(err)
			}
			_ = replacement.Close()
		})
	}
}

// This graph accepts TCP calls and rejects packet dials with a distinct error.
type tcpOnlyRoute struct {
	gonnect.NativeNetwork
	packetError error
	tcpDials    int
}

func (r *tcpOnlyRoute) PacketDial(context.Context, string, string) (gonnect.PacketConn, error) {
	return nil, r.packetError
}
func (r *tcpOnlyRoute) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	r.tcpDials++
	return r.NativeNetwork.Dial(ctx, network, address)
}

func TestHTTP3RejectedGraph(t *testing.T) {
	route := &tcpOnlyRoute{packetError: errors.New("graph rejects UDP")}
	pool, err := NewHTTP3Pool(Profile{Network: "xhttp", Mode: "stream-one", HTTP3: true, Host: "test", Path: "/"}, false, route, "127.0.0.1:443", &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = pool.Open(t.Context(), nil); !errors.Is(err, route.packetError) || route.tcpDials != 0 {
		t.Fatalf("packet dial: %v", err)
	}
}

func TestHTTP3Limits(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	cfg := &tls.Config{RootCAs: roots, ServerName: "example.com"}
	route := new(gonnect.NativeNetwork)
	p := Profile{Network: "xhttp", Mode: "stream-one", HTTP3: true, Path: "/", Host: "example.com"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	go func() {
		done <- p.ServeHTTP3(ctx, route, "127.0.0.1:0", cert.TLS, 1, time.Second, func(addr net.Addr) { ready <- addr }, func(context.Context, net.Conn) { close(entered); <-release })
	}()
	var address string
	select {
	case addr := <-ready:
		address = addr.String()
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		close(release)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server kept running after cancellation")
		}
	}()
	pool, err := NewHTTP3Pool(p, false, route, address, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	lease, err := pool.lease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close() //nolint:errcheck
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	setDefaultXHTTPTestPadding(request)
	active, err := lease.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Body.Close() //nolint:errcheck
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	refused, err := lease.RoundTrip(request.Clone(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Body.Close() //nolint:errcheck
	if refused.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("request limit: %d", refused.StatusCode)
	}
	other, err := pool.lease(ctx)
	if err == nil {
		_ = other.Close()
		t.Fatal("second QUIC handshake succeeded at capacity")
	}
	if !errors.Is(err, &quic.TransportError{Remote: true, ErrorCode: quic.ConnectionRefused}) {
		t.Fatalf("expected the peer to refuse the connection, got %v", err)
	}
}

// Observe the graph socket itself. A closed QUIC connection can still have
// an idle UDP socket and a transport reader waiting on it.
type observedPacketRoute struct {
	gonnect.NativeNetwork
	closed chan struct{}
}

func (r *observedPacketRoute) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	socket, err := r.NativeNetwork.PacketDial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return gonnect.PacketConnWithCallbacks(socket, &gonnect.Callbacks{BeforeClose: func() { close(r.closed) }}), nil
}

func TestHTTP3IdleCarrierClosesWithPeer(t *testing.T) {
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	cfg := cert.TLS.Clone()
	cfg.NextProtos = []string{"h3"}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	p := Profile{Network: "xhttp", Mode: "stream-one", HTTP3: true, Host: "example.com", Path: "/"}
	route := &observedPacketRoute{closed: make(chan struct{})}
	pool, err := NewHTTP3Pool(p, false, route, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: p.Host})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lease, err := pool.lease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = lease.Close()
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = peer.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	select {
	case <-route.closed:
	case <-ctx.Done():
		t.Fatal("idle packet socket remained open after the peer closed")
	}
}

type mixedSetupRoute struct {
	gonnect.Network
	address     string
	firstUDP    gonnect.PacketConn
	collideOnce bool
	tcpAttempts int
}

func (r *mixedSetupRoute) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	r.address = address
	r.tcpAttempts++
	if r.collideOnce && r.tcpAttempts == 1 {
		return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
	}
	return r.Network.Listen(ctx, network, address)
}

func (r *mixedSetupRoute) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	c, err := r.Network.ListenPacket(ctx, network, address)
	if r.firstUDP == nil {
		r.firstUDP = c
	}
	return c, err
}

func TestMixedListenerRetriesEphemeralPort(t *testing.T) {
	route := &mixedSetupRoute{Network: gonnect.NewLoopbackNetwork(), collideOnce: true}
	udp, tcp, err := listenHTTP3Sockets(t.Context(), route, "0.0.0.0:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close() //nolint:errcheck
	defer tcp.Close() //nolint:errcheck
	if route.tcpAttempts != 2 || udp.LocalAddr().String() != tcp.Addr().String() {
		t.Fatalf("mixed listeners after %d TCP attempts: UDP %s, TCP %s", route.tcpAttempts, udp.LocalAddr(), tcp.Addr())
	}
	_, port, err := net.SplitHostPort(udp.LocalAddr().String())
	if want := net.JoinHostPort("0.0.0.0", port); err != nil || route.address != want {
		t.Fatalf("TCP bind address = %q, want %q (UDP address error: %v)", route.address, want, err)
	}
	// The discarded UDP socket must release its port even before shutdown.
	first, err := route.Network.ListenPacket(t.Context(), "udp", route.firstUDP.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
}

func TestMixedListenerSetupFailure(t *testing.T) {
	route := &mixedSetupRoute{Network: gonnect.NewLoopbackNetwork()}
	p := Profile{Network: "xhttp", Mode: "stream-up", Host: "example.com", Path: "/", DownloadALPN: "h3"}
	var ready atomic.Bool
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	// With no certificate, ServeTLS fails before it takes ownership of the TCP listener.
	err := p.ServeHTTP3(ctx, route, "127.0.0.1:0", &tls.Config{}, 1, time.Second,
		func(net.Addr) { ready.Store(true) }, nil)
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the TCP listener setup error, got %v", err)
	}
	if ready.Load() || route.address == "" {
		t.Fatal("expected TCP setup to fail before publishing readiness")
	}
	replacement, err := route.Network.Listen(ctx, "tcp", route.address)
	if err != nil {
		t.Fatalf("could not replace TCP listener: %v", err)
	}
	_ = replacement.Close()
}
