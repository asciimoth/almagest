package streammux

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	mux "github.com/sagernet/sing-mux"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/smux"
)

var singProtocols = [...]string{
	mux.ProtocolSmux:  Smux,
	mux.ProtocolYAMux: Yamux,
	mux.ProtocolH2Mux: H2mux,
}

func (c Config) singCarrier(conn net.Conn, server bool) (net.Conn, string, error) {
	protocol, padded := c.Protocol, c.Padding
	if server {
		req, err := mux.ReadRequest(conn)
		if err != nil {
			return nil, "", err
		}
		if int(req.Protocol) >= len(singProtocols) || (c.Padding && !req.Padding) {
			return nil, "", errors.New("incompatible sing mux carrier")
		}
		protocol = singProtocols[req.Protocol]
		if c.Protocol != SingAuto && c.Protocol != protocol {
			return nil, "", errors.New("incompatible sing mux carrier")
		}
		padded = req.Padding
	} else {
		id := slices.Index(singProtocols[:], protocol)
		if id < 0 {
			return nil, "", errors.New("unsupported mux protocol")
		}
		req := mux.Request{Protocol: byte(id), Padding: padded}
		if padded {
			req.Version = mux.Version1
		}
		header := mux.EncodeRequest(req, nil)
		if padded {
			// EncodeRequest reserves padding in a pooled buffer without clearing it.
			const paddedHeaderSize = 5 // version, protocol, flag, and uint16 length
			clear(header.Bytes()[paddedHeaderSize:])
		}
		_, err := conn.Write(header.Bytes())
		header.Release()
		if err != nil {
			return nil, "", err
		}
	}
	if padded {
		conn = &paddedConn{Conn: conn}
	}
	return conn, protocol, nil
}

// Sing-box frames the first sixteen records independently in each direction.
type paddedConn struct {
	net.Conn
	reads, writes, remaining, skip int
}

func (c *paddedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for c.remaining == 0 {
		if c.skip > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(c.skip)); err != nil {
				return 0, err
			}
			c.skip = 0
		}
		if c.reads == 16 {
			return c.Conn.Read(p)
		}
		var h [4]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		c.remaining = int(binary.BigEndian.Uint16(h[:2]))
		c.skip = int(binary.BigEndian.Uint16(h[2:]))
		c.reads++
	}
	n, err := c.Conn.Read(p[:min(len(p), c.remaining)])
	c.remaining -= n
	return n, err
}

func (c *paddedConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 && c.writes < 16 {
		size := min(len(p), 65535)
		pad := 256 + rand.IntN(512)
		record := make([]byte, 4+size+pad)
		binary.BigEndian.PutUint16(record, uint16(size))
		binary.BigEndian.PutUint16(record[2:], uint16(pad))
		copy(record[4:], p[:size])
		if _, err := c.Conn.Write(record); err != nil {
			return total, err
		}
		total += size
		p = p[size:]
		c.writes++
	}
	if len(p) == 0 {
		return total, nil
	}
	n, err := c.Conn.Write(p)
	return total + n, err
}

type smuxSession struct {
	*smux.Session
	opening chan struct{}
}

// Smux reports transport errors through its I/O calls. Close the session
// on a transport error so idle UDP substreams can also observe carrier loss.
type smuxCarrier struct {
	net.Conn
	failed chan struct{}
	fail   sync.Once
}

func (c *smuxCarrier) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.fail.Do(func() { close(c.failed) })
	}
	return n, err
}

func (c *smuxCarrier) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.fail.Do(func() { close(c.failed) })
	}
	return n, err
}

func newSmuxSession(conn net.Conn, server bool) (session, error) {
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true
	start := smux.Client
	if server {
		start = smux.Server
	}
	carrier := &smuxCarrier{Conn: conn, failed: make(chan struct{})}
	s, err := start(carrier, cfg)
	if err != nil {
		return nil, err
	}
	go func() {
		select {
		case <-carrier.failed:
			_ = s.Close()
		case <-s.CloseChan():
		}
	}()
	if !server {
		// AcceptStream also reports protocol errors that do not cause an
		// underlying I/O error. Only the client can open streams.
		go func() {
			_, _ = s.AcceptStream()
			_ = s.Close()
		}()
	}
	return &smuxSession{s, make(chan struct{}, 1)}, nil
}

func (s *smuxSession) open(ctx context.Context, dst M.Socksaddr, flags streamFlags) (net.Conn, error) {
	// OpenStream uses a fixed control-frame timeout. Allow callers to cancel
	// sooner and bound the number of pending opens on a stalled carrier.
	select {
	case s.opening <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	type result struct {
		stream net.Conn
		err    error
	}
	opened := make(chan result)
	go func() {
		defer func() { <-s.opening }()
		c, err := s.OpenStream()
		var stream net.Conn
		if err == nil {
			// A blocked smux write only checks the deadline set before it starts.
			_ = c.SetWriteDeadline(time.Now().Add(setupTimeout))
			stream, err = openSing(ctx, dst, flags, c, c.Close)
			_ = c.SetWriteDeadline(time.Time{})
		}
		select {
		case opened <- result{stream, err}:
		case <-ctx.Done():
			if stream != nil {
				_ = stream.Close()
			}
		}
	}()
	select {
	case r := <-opened:
		return r.stream, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *smuxSession) accept() (net.Conn, M.Socksaddr, error) {
	c, err := s.AcceptStream()
	return c, M.Socksaddr{}, err
}
