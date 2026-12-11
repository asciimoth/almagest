package streamtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type h3Client struct {
	*http3.ClientConn
	carrier *quicCarrier
}

func (c *h3Client) Err() error { return c.Context().Err() }
func (c *h3Client) Available() int {
	// quic-go does not expose the remaining stream IDs after GOAWAY.
	// Retire this carrier after a request error and let open responses drain.
	return 0
}
func (c *h3Client) Close() error {
	return c.carrier.close(quic.ApplicationErrorCode(http3.ErrCodeNoError))
}

// NewHTTP3Pool opens QUIC connections through the graph for one XHTTP leg.
func NewHTTP3Pool(p Profile, download bool, network gonnect.Network, address string, cfg *tls.Config) (*Pool, error) {
	if network == nil {
		return nil, errors.New("HTTP/3 requires a graph network")
	}
	if cfg == nil {
		return nil, errors.New("HTTP/3 requires TLS")
	}
	if err := requireQUICVersion(cfg); err != nil {
		return nil, err
	}
	cfg = cfg.Clone()
	return NewHTTP3PoolWithTLS(p, download, network, address, func(context.Context) (*tls.Config, error) { return cfg, nil })
}

// NewHTTP3PoolWithTLS gets a TLS configuration for each new carrier.
func NewHTTP3PoolWithTLS(p Profile, download bool, network gonnect.Network, address string, configureTLS func(context.Context) (*tls.Config, error)) (*Pool, error) {
	if network == nil {
		return nil, errors.New("HTTP/3 requires a graph network")
	}
	if configureTLS == nil {
		return nil, errors.New("HTTP/3 requires TLS")
	}
	pool, err := newPool(p, download)
	if err != nil {
		return nil, err
	}
	if !pool.profile.HTTP3 {
		pool.Close()
		return nil, errors.New("select h3 for this packet route")
	}
	pool.dial = func(ctx context.Context) (carrierClient, net.Conn, error) {
		cfg, err := configureTLS(ctx)
		if err != nil {
			return nil, nil, err
		}
		if cfg == nil {
			return nil, nil, errors.New("HTTP/3 requires TLS")
		}
		cfg = cfg.Clone()
		cfg.NextProtos = []string{"h3"}
		period := pool.profile.Xmux.KeepAlive
		if period == 0 {
			period = 45
		}
		quicCfg := &quic.Config{MaxIncomingStreams: -1} // HTTP/3 requests use client-initiated streams.
		if period > 0 {
			quicCfg.KeepAlivePeriod = time.Duration(period) * time.Second
		}
		carrier, err := dialQUIC(ctx, network, address, cfg, quicCfg, quicPacketCodec{})
		if err != nil {
			return nil, nil, err
		}
		cc := new(http3.Transport).NewClientConn(carrier.Conn)
		return &h3Client{cc, carrier}, carrier.socket, nil
	}
	return pool, nil
}

// Both listeners of a mixed profile charge the same connection limit.
type mixedListener struct {
	net.Listener
	slots chan struct{}
}

func (l mixedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &mixedConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			_ = conn.Close()
		}
	}
}

type mixedConn struct {
	net.Conn
	release func()
}

func (c *mixedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// ServeHTTP3 binds both legs before it publishes the listening address.
// Mixed profiles share the handler's split session table and request limit.
func (p Profile) ServeHTTP3(ctx context.Context, network gonnect.Network, address string, cfg *tls.Config, limit int, timeout time.Duration, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	if !p.UsesHTTP3() {
		return errors.New("select h3 for at least one XHTTP leg")
	}
	if cfg == nil {
		return errors.New("HTTP/3 requires TLS")
	}
	if network == nil || limit <= 0 {
		return errors.New("HTTP/3 requires a graph network and a positive session limit")
	}
	if err := requireQUICVersion(cfg); err != nil {
		return err
	}
	if err := p.Validate(); err != nil {
		return err
	}
	endpoint, err := p.endpoint()
	if err != nil {
		return err
	}
	mixed := p.Split() && p.HTTP3 != p.downloadProfile().HTTP3
	socket, tcp, err := listenHTTP3Sockets(ctx, network, address, mixed)
	if err != nil {
		return err
	}
	if tcp != nil {
		defer tcp.Close() //nolint:errcheck
	}
	if err := ctx.Err(); err != nil {
		_ = socket.Close()
		return err
	}
	tls3 := cfg.Clone()
	tls3.NextProtos = []string{"h3"}
	carriers := make(chan struct{}, limit)
	transport := limitedQUICTransport(socket, carriers)
	// Some graph sockets only check deadlines when a read starts. Close the
	// socket before waiting for the transport reader to exit.
	closeSocket := sync.OnceFunc(func() { _ = socket.Close() })
	defer func() {
		closeSocket()
		_ = transport.Close()
	}()
	listener, err := transport.Listen(tls3, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	var workers sync.WaitGroup
	requests := make(chan struct{}, limit)
	defer func() {
		timer := time.AfterFunc(quicCloseGrace, closeSocket)
		defer timer.Stop()
		cancel(nil)
		_ = listener.Close()
		workers.Wait()
		for range limit {
			requests <- struct{}{}
		}
	}()
	handler := p.handler(ctx, endpoint, requests, timeout, handle)
	srv := &http3.Server{Handler: handler, MaxHeaderBytes: 32 << 10, IdleTimeout: time.Minute}
	if tcp != nil {
		tcpTLS := cfg.Clone()
		tcpALPN := p.ALPN()
		if p.HTTP3 {
			tcpALPN = p.downloadProfile().ALPN()
		}
		tcpTLS.NextProtos = []string{tcpALPN}
		tcpServer := &http.Server{
			// Serve calls BaseContext once, after TLS setup and listener registration.
			BaseContext: func(net.Listener) context.Context {
				if ready != nil && ctx.Err() == nil {
					ready(socket.LocalAddr())
				}
				return ctx
			},
			Protocols: p.tcpProtocols(true), TLSConfig: tcpTLS, Handler: handler,
			ReadHeaderTimeout: timeout, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		}
		workers.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = tcpServer.Close() })
			defer stop()
			err := tcpServer.ServeTLS(mixedListener{tcp, carriers}, "", "")
			cancel(err)
			_ = tcpServer.Close()
		})
	} else if ready != nil && ctx.Err() == nil {
		ready(socket.LocalAddr())
	}
	for {
		c, err := listener.Accept(ctx)
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return err
		}
		workers.Go(func() {
			closeConn := func() { _ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "") }
			stop := context.AfterFunc(ctx, closeConn)
			defer stop()
			_ = srv.ServeQUICConn(c)
			closeConn()
		})
	}
}

func listenHTTP3Sockets(ctx context.Context, network gonnect.Network, address string, mixed bool) (gonnect.PacketConn, net.Listener, error) {
	host, port, _ := net.SplitHostPort(address)
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		socket, err := network.ListenPacket(ctx, "udp", address)
		if err != nil || !mixed {
			return socket, nil, err
		}
		if err := ctx.Err(); err != nil {
			_ = socket.Close()
			return nil, nil, err
		}
		tcpAddress := address
		if port == "0" {
			tcpAddress = socket.LocalAddr().String()
			// Share the allocated port while keeping a wildcard TCP bind.
			if host == "" || net.ParseIP(host).IsUnspecified() {
				_, boundPort, err := net.SplitHostPort(tcpAddress)
				if err != nil {
					_ = socket.Close()
					return nil, nil, err
				}
				tcpAddress = net.JoinHostPort(host, boundPort)
			}
		}
		tcp, err := network.Listen(ctx, "tcp", tcpAddress)
		if err == nil {
			return socket, tcp, nil
		}
		_ = socket.Close()
		// UDP and TCP allocate ephemeral ports separately. Try another UDP
		// port when the selected one cannot also be bound on TCP.
		if port != "0" || attempt == 8 || ctx.Err() != nil {
			return nil, nil, err
		}
	}
}
