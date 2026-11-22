// Package obfs4 provides TCP transport nodes for obfs4.
package obfs4

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/almagest/lib/obfs4/internal/ntor"
	"github.com/asciimoth/gonnect"
)

// One server owns the replay filter for all listeners of this identity.
type transport struct {
	client *bridgeClient
	server *bridgeServer
}

type network struct {
	gonnect.RejectNetwork
	transport
	upstream gonnect.Network
}

func tcp(network string) bool { return network == "tcp" || network == "tcp4" || network == "tcp6" }

// DialClient dials an obfs4 peer and completes the client handshake.
func DialClient(ctx context.Context, certificate string, iatMode int, dial func() (net.Conn, error)) (net.Conn, error) {
	t, err := (config{cert: certificate, iat: iatMode}).buildClient()
	if err != nil {
		return nil, err
	}
	stream, err := t.dial(ctx, dial)
	if err != nil {
		return nil, err
	}
	return stream, nil
}

func (n *network) Dial(ctx context.Context, proto, address string) (net.Conn, error) {
	if n.client == nil || !tcp(proto) {
		return nil, gonnect.ErrUnsupported
	}
	wrapped, err := n.dial(ctx, func() (net.Conn, error) { return n.upstream.Dial(ctx, proto, address) })
	if err != nil {
		return nil, err
	}
	return wrapped, nil
}

func (n *network) DialTCP(ctx context.Context, proto, local, address string) (gonnect.TCPConn, error) {
	if n.client == nil || !tcp(proto) {
		return nil, gonnect.ErrUnsupported
	}
	var raw gonnect.TCPConn
	wrapped, err := n.dial(ctx, func() (net.Conn, error) {
		var err error
		raw, err = n.upstream.DialTCP(ctx, proto, local, address)
		return raw, err
	})
	if err != nil {
		return nil, err
	}
	return &tcpConn{TCPConn: raw, stream: wrapped}, nil
}

func (t transport) dial(ctx context.Context, dial func() (net.Conn, error)) (*conn, error) {
	// Prepare an ephemeral key before connecting, as required by obfs4.
	session, err := ntor.NewKeypair(true)
	if err != nil {
		return nil, err
	}
	raw, err := dial()
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	stream, err := t.client.wrapConn(raw, session)
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return &conn{Conn: raw, handshake: func() (net.Conn, error) { return stream, nil }}, nil
}

func (n *network) Listen(ctx context.Context, proto, address string) (net.Listener, error) {
	if n.server == nil || !tcp(proto) {
		return nil, gonnect.ErrUnsupported
	}
	listener, err := n.upstream.Listen(ctx, proto, address)
	if err != nil {
		return nil, err
	}
	return &listenerConn{listener, n.server}, nil
}

func (n *network) ListenTCP(ctx context.Context, proto, address string) (gonnect.TCPListener, error) {
	if n.server == nil || !tcp(proto) {
		return nil, gonnect.ErrUnsupported
	}
	listener, err := n.upstream.ListenTCP(ctx, proto, address)
	if err != nil {
		return nil, err
	}
	return &tcpListener{listener, n.server}, nil
}

type listenerConn struct {
	net.Listener
	server *bridgeServer
}

func (l *listenerConn) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return serverConn(c, l.server), nil
}

type tcpListener struct {
	gonnect.TCPListener
	server *bridgeServer
}

func (l *tcpListener) Accept() (net.Conn, error) { return l.AcceptTCP() }
func (l *tcpListener) AcceptTCP() (gonnect.TCPConn, error) {
	c, err := l.TCPListener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return &tcpConn{c, serverConn(c, l.server)}, nil
}

// Run the handshake on the first I/O so a slow peer cannot block Accept.
func serverConn(raw net.Conn, server *bridgeServer) *conn {
	socket := &serverSocket{Conn: raw}
	return &conn{Conn: socket, handshake: sync.OnceValues(func() (net.Conn, error) {
		stream, err := server.wrapConn(socket)
		if err != nil {
			_ = socket.Close()
		}
		return stream, err
	})}
}

// Server I/O uses the earlier of the service deadline and the handshake deadline.
// A handshake timeout must interrupt I/O while leaving the socket available
// for the delayed close.
type serverSocket struct {
	net.Conn
	mu                     sync.Mutex
	handshake, read, write time.Time
}

func (c *serverSocket) limit(t time.Time) time.Time {
	if !c.handshake.IsZero() && (t.IsZero() || c.handshake.Before(t)) {
		return c.handshake
	}
	return t
}

func (c *serverSocket) applyDeadlines() error {
	if err := c.Conn.SetReadDeadline(c.limit(c.read)); err != nil {
		return err
	}
	return c.Conn.SetWriteDeadline(c.limit(c.write))
}

func (c *serverSocket) setHandshakeDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handshake = t
	return c.applyDeadlines()
}

func (c *serverSocket) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read, c.write = t, t
	return c.applyDeadlines()
}

func (c *serverSocket) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.read = t
	return c.Conn.SetReadDeadline(c.limit(t))
}

func (c *serverSocket) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.write = t
	return c.Conn.SetWriteDeadline(c.limit(t))
}

type conn struct {
	net.Conn
	handshake       func() (net.Conn, error)
	readMu, writeMu sync.Mutex
}

func (c *conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	stream, err := c.handshake()
	if err != nil {
		return 0, err
	}
	return stream.Read(p)
}

func (c *conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	stream, err := c.handshake()
	if err != nil {
		return 0, err
	}
	n, err := stream.Write(p)
	// A failed write can advance the frame encoder beyond the last byte sent.
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

// Delegate socket options to TCP. Route all payload I/O through obfs4.
type tcpConn struct {
	gonnect.TCPConn
	stream *conn
}

func (c *tcpConn) Read(p []byte) (int, error)          { return c.stream.Read(p) }
func (c *tcpConn) Write(p []byte) (int, error)         { return c.stream.Write(p) }
func (c *tcpConn) WriteTo(w io.Writer) (int64, error)  { return io.Copy(w, c.stream) }
func (c *tcpConn) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.stream, r) }

func (c *tcpConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *tcpConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *tcpConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// Both socket directions must stay open until the handshake completes.
func (c *tcpConn) CloseRead() error {
	if _, err := c.stream.handshake(); err != nil {
		return err
	}
	return c.TCPConn.CloseRead()
}

func (c *tcpConn) CloseWrite() error {
	if _, err := c.stream.handshake(); err != nil {
		return err
	}
	return c.TCPConn.CloseWrite()
}
