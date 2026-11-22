package vless

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

const handshakeTimeout = 10 * time.Second

type clientNetwork struct {
	gonnect.RejectNetwork
	upstream   gonnect.Network
	address    string
	tls        *tls.Config
	credential uuid.UUID
	client     *wire.Client
}

func (n *clientNetwork) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, gonnect.ErrUnsupported
	}
	if err := validateAddress(address, false); err != nil {
		return nil, err
	}
	dst := M.ParseSocksaddr(address)
	if !dst.IsValid() || len(dst.Fqdn) > 255 || dst.Addr.Zone() != "" {
		return nil, errors.New("invalid VLESS destination")
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := n.upstream.Dial(ctx, "tcp", n.address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	stream := raw
	if n.tls != nil {
		conn := tls.Client(raw, n.tls)
		if err = conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		stream = conn
	}
	response := &responseConn{Conn: stream, reader: bufio.NewReaderSize(stream, 2+255)}
	conn, err := n.client.DialConn(response, dst)
	if !stop() || ctx.Err() != nil {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &tcpStream{Conn: conn, transport: stream}, nil
}

func (n *clientNetwork) DialTCP(ctx context.Context, network, laddr, raddr string) (gonnect.TCPConn, error) {
	if laddr != "" {
		return nil, gonnect.ErrUnsupported
	}
	conn, err := n.Dial(ctx, network, raddr)
	if err != nil {
		return nil, err
	}
	return conn.(*tcpStream), nil
}

// The upstream decoder restarts the response header after a read error. Keep
// its two fixed bytes and length-prefixed addons together across deadlines.
type responseConn struct {
	net.Conn
	reader      *bufio.Reader
	headerReady bool
}

func (c *responseConn) Read(p []byte) (int, error) {
	if !c.headerReady {
		version, err := c.reader.Peek(1)
		if err != nil {
			return 0, err
		}
		if version[0] != wire.Version {
			return 0, errors.New("invalid VLESS response version")
		}
		header, err := c.reader.Peek(2)
		if err != nil {
			return 0, err
		}
		if _, err := c.reader.Peek(2 + int(header[1])); err != nil {
			return 0, err
		}
		c.headerReady = true
	}
	return c.reader.Read(p)
}

// sing's first Read consumes the VLESS response header. Serialize concurrent
// readers and route half-close to the layer that owns the TLS session.
type tcpStream struct {
	net.Conn
	transport net.Conn
	readMu    sync.Mutex
}

func (c *tcpStream) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.Conn.Read(p)
}

func (c *tcpStream) CloseWrite() error { return closeWrite(c.transport) }

func (c *tcpStream) CloseRead() error {
	if v, ok := c.transport.(interface{ CloseRead() error }); ok {
		return v.CloseRead()
	}
	return gonnect.ErrUnsupported
}

func (c *tcpStream) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

func (c *tcpStream) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, struct{ io.Reader }{c}) }

func (*tcpStream) SetKeepAlive(bool) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetKeepAliveConfig(net.KeepAliveConfig) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetKeepAlivePeriod(time.Duration) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetLinger(int) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetNoDelay(bool) error { return gonnect.ErrUnsupported }

func closeWrite(c net.Conn) error {
	if v, ok := c.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return gonnect.ErrUnsupported
}

type inbound struct {
	tls   *tls.Config
	users map[uuid.UUID]bool
	proxy gonnect.Network
}

func (s inbound) serve(ctx context.Context, raw net.Conn, timeout time.Duration) {
	defer raw.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	handshake, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	expire := context.AfterFunc(handshake, func() { _ = raw.Close() })
	defer expire()
	conn := raw
	if s.tls != nil {
		secure := tls.Server(raw, s.tls)
		if secure.HandshakeContext(handshake) != nil {
			return
		}
		conn = secure
	}
	// Use the upstream decoder directly: Service.NewConnection would dispatch Mux
	// internally before our handler could enforce the outer TCP-only command.
	req, err := wire.ReadRequest(conn)
	if err != nil || req.Command != vmess.CommandTCP || req.Flow != "" || !s.users[req.UUID] || !req.Destination.IsValid() || req.Destination.Port == 0 {
		return
	}
	if handshake.Err() != nil {
		return
	}
	target, err := s.proxy.Dial(handshake, "tcp", req.Destination.String())
	if err != nil {
		return
	}
	defer target.Close() //nolint:errcheck
	closeTarget := context.AfterFunc(ctx, func() { _ = target.Close() })
	defer closeTarget()
	// A client can send its header and first payload in one blocking write.
	// Read the upload while writing the response, even on unbuffered streams.
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(target, conn)
	}()
	if _, err = conn.Write([]byte{wire.Version, 0}); err == nil && expire() && handshake.Err() == nil {
		cancel()
		copyStream(conn, target)
	} else {
		_ = raw.Close()
		_ = target.Close()
	}
	<-done
}

func copyStream(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err != nil {
		// Either direction can be blocked in Write when the other one fails.
		_ = src.Close()
		_ = dst.Close()
		return
	}
	if closeWrite(dst) != nil {
		_ = dst.Close()
	}
}
