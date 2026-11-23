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

// PacketDial returns a connected socket. QUIC uses the PacketConn methods.
type connectedPacket struct{ net.Conn }

func (p connectedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}
func (p connectedPacket) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

type h3Client struct {
	*http3.ClientConn
	closeTransport func()
}

func (c *h3Client) Err() error { return c.Context().Err() }
func (c *h3Client) Available() int {
	// quic-go does not expose the remaining stream IDs after GOAWAY.
	// Retire this carrier after a request error and let open responses drain.
	return 0
}
func (c *h3Client) Close() error {
	err := c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	c.closeTransport()
	return err
}

// NewHTTP3Pool opens QUIC connections through the graph for one XHTTP leg.
func NewHTTP3Pool(p Profile, download bool, network gonnect.Network, address string, cfg *tls.Config) (*Pool, error) {
	if network == nil {
		return nil, errors.New("HTTP/3 requires a graph network")
	}
	if cfg == nil {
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
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"h3"}
	pool.dial = func(ctx context.Context) (carrierClient, net.Conn, error) {
		socket, err := network.PacketDial(ctx, "udp", address)
		if err != nil {
			return nil, nil, err
		}
		transport := &quic.Transport{Conn: connectedPacket{socket}}
		period := pool.profile.Xmux.KeepAlive
		if period == 0 {
			period = 45
		}
		quicCfg := &quic.Config{MaxIncomingStreams: -1} // HTTP/3 requests use client-initiated streams.
		if period > 0 {
			quicCfg.KeepAlivePeriod = time.Duration(period) * time.Second
		}
		closeTransport := sync.OnceFunc(func() {
			_ = socket.Close()
			_ = transport.Close()
		})
		conn, err := transport.Dial(ctx, socket.RemoteAddr(), cfg, quicCfg)
		if err != nil {
			closeTransport()
			return nil, nil, err
		}
		cc := new(http3.Transport).NewClientConn(conn)
		context.AfterFunc(conn.Context(), closeTransport)
		return &h3Client{cc, closeTransport}, socket, nil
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
	if err := p.Validate(); err != nil {
		return err
	}
	endpoint, err := p.endpoint()
	if err != nil {
		return err
	}
	socket, err := network.ListenPacket(ctx, "udp", address)
	if err != nil {
		return err
	}
	tls3 := cfg.Clone()
	tls3.NextProtos = []string{"h3"}
	// Reserve capacity before TLS starts, including handshakes that never
	// reach Accept. QUIC cancels connCtx when setup fails or the peer closes.
	carriers := make(chan struct{}, limit)
	transport := &quic.Transport{
		Conn: socket,
		ConnContext: func(connCtx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			select {
			case carriers <- struct{}{}:
				context.AfterFunc(connCtx, func() { <-carriers })
				return connCtx, nil
			default:
				return nil, errors.New("XHTTP connection limit reached")
			}
		},
	}
	// Some graph sockets only check deadlines when a read starts. Close the
	// socket before waiting for the transport reader to exit.
	defer func() {
		_ = socket.Close()
		_ = transport.Close()
	}()
	listener, err := transport.Listen(tls3, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		return err
	}
	defer listener.Close() //nolint:errcheck
	ctx, cancel := context.WithCancelCause(ctx)
	var workers sync.WaitGroup
	requests := make(chan struct{}, limit)
	defer func() {
		cancel(nil)
		workers.Wait()
		for range limit {
			requests <- struct{}{}
		}
	}()
	handler := p.handler(ctx, endpoint, requests, handle)
	srv := &http3.Server{Handler: handler, MaxHeaderBytes: 32 << 10, IdleTimeout: time.Minute}
	if p.Split() && p.HTTP3 != p.downloadProfile().HTTP3 {
		tcpAddress := address
		if _, port, _ := net.SplitHostPort(address); port == "0" {
			tcpAddress = socket.LocalAddr().String()
		}
		tcp, err := network.Listen(ctx, "tcp", tcpAddress)
		if err != nil {
			return err
		}
		cfg2 := cfg.Clone()
		cfg2.NextProtos = []string{"h2"}
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		h2 := &http.Server{
			// Serve calls BaseContext once, after TLS setup and listener registration.
			BaseContext: func(net.Listener) context.Context {
				ready(socket.LocalAddr())
				return ctx
			},
			Protocols: protocols, TLSConfig: cfg2, Handler: handler,
			ReadHeaderTimeout: timeout, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		}
		workers.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = h2.Close() })
			defer stop()
			defer tcp.Close() //nolint:errcheck
			err := h2.ServeTLS(mixedListener{tcp, carriers}, "", "")
			cancel(err)
			_ = h2.Close()
		})
	} else {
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
