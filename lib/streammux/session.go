// Package streammux carries independent streams over a shared stream.
package streammux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/smux"
)

const (
	Xray         = "xray"
	H2mux        = "h2mux"
	Smux         = "smux"
	Yamux        = "yamux"
	SingAuto     = "sing-auto"
	SingEndpoint = "sp.mux.sing-box.arpa:444"
	idleTimeout  = time.Minute
	setupTimeout = 10 * time.Second
)

type Config struct {
	Protocol             string
	Padding              bool
	Connections, Streams int
}

func (c Config) Enabled() bool { return c.Protocol != "" && c.Protocol != "none" }

func (c Config) Sing() bool {
	return c.Protocol == Yamux || c.Protocol == Smux || c.Protocol == H2mux || c.Protocol == SingAuto
}

func (c Config) Validate() error {
	if c.Protocol != "none" && c.Protocol != Xray && !c.Sing() {
		return errors.New("select none, xray, h2mux, smux, yamux, or sing-auto for muxProtocol")
	}
	if c.Connections < 1 || c.Connections > 256 || c.Streams < 1 || c.Streams > 64 {
		return errors.New("mux limits must be 1–256 connections and 1–64 streams per connection")
	}
	return nil
}

type streamFlags uint16

const (
	streamTCP          streamFlags = 0
	streamUDP          streamFlags = 1
	streamUDPAddressed streamFlags = 3
)

type session interface {
	open(context.Context, M.Socksaddr, streamFlags) (net.Conn, error)
	accept() (net.Conn, M.Socksaddr, error)
	Close() error
	IsClosed() bool
	CloseChan() <-chan struct{}
}

func (c Config) start(conn net.Conn, server bool) (session, error) {
	wireLimit := c.Streams
	if server {
		// Allow one stream to wait while the preceding destination handles FIN.
		// Serve applies the configured limit before it dials a destination.
		wireLimit++
	}
	if c.Protocol == Xray {
		return (&xraySession{server: server}).start(conn, wireLimit), nil
	}
	conn, protocol, err := c.singCarrier(conn, server)
	if err != nil {
		return nil, err
	}
	if protocol == H2mux {
		return newH2Session(conn, server, wireLimit)
	}
	if protocol == Smux {
		return newSmuxSession(conn, server)
	}
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.MaxIncomingStreams = uint32(wireLimit)
	cfg.MaxStreamWindowSize = cfg.InitialStreamWindowSize
	start := yamux.Server
	if !server {
		start = yamux.Client
		cfg.MaxIncomingStreams = 0
	}
	s, err := start(conn, cfg, nil)
	if err != nil {
		return nil, err
	}
	return &singSession{s}, nil
}

type singSession struct{ *yamux.Session }

func (s *singSession) accept() (net.Conn, M.Socksaddr, error) {
	c, err := s.AcceptStream()
	return c, M.Socksaddr{}, err
}

func (s *singSession) open(ctx context.Context, dst M.Socksaddr, flags streamFlags) (net.Conn, error) {
	c, err := s.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return openSing(ctx, dst, flags, c, c.Reset)
}

func openSing(ctx context.Context, dst M.Socksaddr, flags streamFlags, c net.Conn, reset func() error) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		_ = reset()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = reset() })
	var header bytes.Buffer
	header.Write(binary.BigEndian.AppendUint16(nil, uint16(flags)))
	err := M.SocksaddrSerializer.WriteAddrPort(&header, dst)
	if err == nil {
		_, err = c.Write(header.Bytes())
	}
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = reset()
		return nil, err
	}
	return &singStream{Conn: c}, nil
}

// A peer may wait for application data before it sends the stream status.
type singStream struct {
	net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	ready   bool
	err     error
}

func (c *singStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if !c.ready {
		if c.err != nil {
			return 0, c.err
		}
		var status [1]byte
		if _, err := io.ReadFull(c.Conn, status[:]); err != nil {
			return 0, streamError(err)
		}
		if status[0] != 0 {
			c.err = errors.New("sing mux destination rejected")
			return 0, c.err
		}
		c.ready = true
	}
	n, err := c.Conn.Read(p)
	return n, streamError(err)
}

func (c *singStream) Write(p []byte) (int, error) {
	// Yamux checks the send window before it deducts a frame's size.
	// Serialize writers so two frames cannot consume the same credit.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.Conn.Write(p)
	return n, streamError(err)
}

func streamError(err error) error {
	if errors.Is(err, yamux.ErrTimeout) || errors.Is(err, smux.ErrTimeout) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (c *singStream) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}
func (c *singStream) CloseRead() error {
	if r, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return r.CloseRead()
	}
	return errors.ErrUnsupported
}
