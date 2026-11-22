package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/transport/vless/vision"
	"github.com/sagernet/sing/common/bufio/deadline"
)

// The backend's TLS detector is mutable in both directions. Give the reader
// and writer separate state so blocking uploads cannot stall downloads.
type visionStream struct {
	net.Conn
	reader, writer *vision.Conn
	secure, raw    net.Conn
	writeMu        sync.Mutex
}

func newVisionStream(protocol, secure net.Conn, id uuid.UUID) (*visionStream, error) {
	carrier, ok := secure.(interface{ NetConn() net.Conn })
	if !ok {
		return nil, errors.New("use a node-owned TLS connection for Vision")
	}
	r, err := vision.NewConn(&visionPeerConn{Conn: protocol, prefix: id[:]}, secure, id)
	if err != nil {
		return nil, err
	}
	w, err := vision.NewConn(protocol, secure, id)
	if err != nil {
		return nil, err
	}
	return &visionStream{Conn: protocol, reader: r, writer: w, secure: secure, raw: carrier.NetConn()}, nil
}

// The Vision decoder logs the received UUID on a mismatch. Check the prefix
// before the decoder sees it so a peer credential cannot enter a log or error.
type visionPeerConn struct {
	net.Conn
	prefix    []byte
	header    [5]byte
	pending   []byte
	bodyLeft  int
	started   bool
	lastFrame bool
	err       error
}

func (c *visionPeerConn) Read(p []byte) (int, error) {
	if c.err != nil || len(p) == 0 {
		return 0, c.err
	}
	if len(c.prefix) > 0 {
		n, err := c.Conn.Read(p[:min(len(p), len(c.prefix))])
		if !bytes.Equal(p[:n], c.prefix[:n]) {
			c.err = errors.New("incorrect Vision user")
			return 0, c.err
		}
		c.prefix = c.prefix[n:]
		return n, err
	}
	for len(c.pending) == 0 && c.bodyLeft == 0 {
		if c.lastFrame {
			return c.Conn.Read(p)
		}
		if _, c.err = io.ReadFull(c.Conn, c.header[:]); c.err != nil {
			return 0, c.err
		}
		content := int(binary.BigEndian.Uint16(c.header[1:3]))
		padding := int(binary.BigEndian.Uint16(c.header[3:5]))
		c.lastFrame = c.header[0] != 0 // Only Continue has another frame header.
		if c.started && content == 0 && !c.lastFrame {
			// The backend recurses for each empty Continue frame. Consume
			// these here without reading ahead across a direct-mode switch.
			if _, c.err = io.CopyN(io.Discard, c.Conn, int64(padding)); c.err != nil {
				return 0, c.err
			}
			continue
		}
		// Keep the first header with its UUID, even on a padding-only stream.
		c.started = true
		c.pending = c.header[:]
		c.bodyLeft = content + padding
	}
	if len(c.pending) != 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	n, err := c.Conn.Read(p[:min(len(p), c.bodyLeft)])
	c.bodyLeft -= n
	return n, err
}

func (c *visionStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.reader.Read(p)
	// A ServerHello in the other direction can enable direct writes. If an
	// upload is already blocked, it can continue using padded records.
	if n > 0 && c.writeMu.TryLock() {
		c.writer.FilterTLS(p[:n])
		c.writeMu.Unlock()
	}
	return n, err
}

func (c *visionStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for written < len(p) && c.writer.WriterPossiblyReplaceable() {
		// Keep each padded frame below the backend's 8 KiB split threshold.
		// It extends the supplied buffer for padding without clearing it.
		n := min(8192-vision.PaddingHeaderLen-1, len(p)-written)
		front := c.writer.FrontHeadroom()
		frame := buf.NewSize(front + n + c.writer.RearHeadroom())
		frame.Resize(front, 0)
		copy(frame.Extend(n), p[written:written+n])
		clear(frame.FreeBytes())
		if err := c.writer.WriteBuffer(frame); err != nil {
			// The encoder has already advanced past this frame.
			_ = c.raw.Close()
			return written, err
		}
		written += n
	}
	if written == len(p) {
		return written, nil
	}
	n, err := c.writer.Write(p[written:])
	return written + n, err
}

func (c *visionStream) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writer.WriterReplaceable() {
		return closeWrite(c.raw)
	}
	return closeWrite(c.secure)
}

func (c *visionStream) Close() error { return c.raw.Close() }

// A client can reset a read deadline partway through a Vision header. Keep
// the decoder running until the rest of that frame arrives or the stream closes.
type visionClientConn struct{ net.Conn }

func (c *visionStream) clientConn() visionClientConn {
	return visionClientConn{deadline.NewConn(c)}
}

func (c visionClientConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
