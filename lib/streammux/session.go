// Package streammux carries independent TCP connections over a shared stream.
package streammux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	Xray         = "xray"
	Yamux        = "yamux"
	SingEndpoint = "sp.mux.sing-box.arpa:444"
	idleTimeout  = time.Minute
	setupTimeout = 10 * time.Second
)

type Config struct {
	Protocol             string
	Connections, Streams int
}

func (c Config) Enabled() bool { return c.Protocol != "" && c.Protocol != "none" }

func (c Config) Validate() error {
	if c.Protocol != "none" && c.Protocol != Xray && c.Protocol != Yamux {
		return errors.New("select none, xray, or yamux for muxProtocol")
	}
	if c.Connections < 1 || c.Connections > 256 || c.Streams < 1 || c.Streams > 64 {
		return errors.New("mux limits must be 1–256 connections and 1–64 streams per connection")
	}
	return nil
}

type session interface {
	open(context.Context, M.Socksaddr) (net.Conn, error)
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
	if c.Protocol != Yamux {
		return nil, errors.New("unsupported mux protocol")
	}
	// sing-mux version 0, protocol 1. Version 1 adds a padding flag.
	if server {
		var h [2]byte
		if _, err := io.ReadFull(conn, h[:]); err != nil {
			return nil, err
		}
		if h[0] > 1 || h[1] != 1 {
			return nil, errors.New("unsupported sing mux protocol")
		}
		if h[0] == 1 {
			if _, err := io.ReadFull(conn, h[:1]); err != nil {
				return nil, err
			}
			if h[0] != 0 {
				return nil, errors.New("unsupported sing mux padding")
			}
		}
	} else if _, err := conn.Write([]byte{0, 1}); err != nil {
		return nil, err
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

func (s *singSession) open(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	c, err := s.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Reset() })
	var header bytes.Buffer
	header.Write([]byte{0, 0}) // TCP flags
	err = M.SocksaddrSerializer.WriteAddrPort(&header, dst)
	if err == nil {
		_, err = c.Write(header.Bytes())
	}
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		_ = c.Reset()
		return nil, err
	}
	return &singStream{Stream: c}, nil
}

// A peer may wait for application data before it sends the stream status.
type singStream struct {
	*yamux.Stream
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
		if _, err := io.ReadFull(c.Stream, status[:]); err != nil {
			return 0, streamError(err)
		}
		if status[0] != 0 {
			c.err = errors.New("sing mux destination rejected")
			return 0, c.err
		}
		c.ready = true
	}
	n, err := c.Stream.Read(p)
	return n, streamError(err)
}

func (c *singStream) Write(p []byte) (int, error) {
	// Yamux checks the send window before it deducts a frame's size.
	// Serialize writers so two frames cannot consume the same credit.
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.Stream.Write(p)
	return n, streamError(err)
}

func streamError(err error) error {
	if errors.Is(err, yamux.ErrTimeout) {
		return os.ErrDeadlineExceeded
	}
	return err
}
