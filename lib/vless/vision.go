package vless

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	"github.com/metacubex/mihomo/transport/vless/vision"
	"github.com/xtls/reality"
)

// The backend's TLS detector is mutable in both directions. Give the reader
// and writer separate state so blocking uploads cannot stall downloads.
type visionStream struct {
	net.Conn
	reader, writer       *vision.Conn
	secure, directCloser net.Conn
	randomWriter         *visionXORWriter
	writeMu              sync.Mutex
	writeClosed          bool
}

func newVisionStream(protocol, secure net.Conn, id uuid.UUID) (*visionStream, error) {
	// An ordinary TLS listener can also serve users with an empty flow,
	// so enforce the Vision version requirement on the negotiated stream.
	if conn, ok := secure.(*tls.Conn); ok && conn.ConnectionState().Version != tls.VersionTLS13 {
		return nil, errors.New("raw TLS requires TLS 1.3 for Vision")
	}
	v := &visionStream{Conn: protocol, secure: secure}
	descriptor := secure
	switch carrier := secure.(type) {
	case *encryptedStream:
		// Direct mode removes the encryption records. CommonConn retains
		// any buffered input and selects the stream below those records,
		// including HTTP framing, outer TLS and optional XOR processing.
		descriptor = carrier.CommonConn
		// Local close and half-close still belong to the encryption layer.
		// It owns the resumption ticket until the first peer response.
		v.directCloser = carrier
		if xor, ok := carrier.Conn.(*encryption.XorConn); ok {
			v.randomWriter = &visionXORWriter{Conn: xor.Conn, xor: xor}
			xor.Conn = v.randomWriter
		}
	case interface{ NetConn() net.Conn }:
		v.directCloser = carrier.NetConn()
	default:
		return nil, errors.New("use TLS or VLESS Encryption for Vision")
	}
	if signed, ok := secure.(*reality.Conn); ok {
		var err error
		descriptor, err = signedVisionCarrier(signed)
		if err != nil {
			return nil, err
		}
	}
	var err error
	v.reader, err = vision.NewConn(&visionPeerConn{Conn: protocol, prefix: id[:]}, descriptor, id)
	if err != nil {
		return nil, err
	}
	v.writer, err = vision.NewConn(protocol, descriptor, id)
	if err != nil {
		return nil, err
	}
	return v, nil
}

// Mihomo accepts its CommonConn as a raw carrier descriptor for Vision.
// Reads after the direct-mode switch must first drain both TLS buffers,
// in the same order as Mihomo uses for its built-in TLS backends. Keep
// encrypted I/O on the real connection until the switch.
func signedVisionCarrier(conn *reality.Conn) (net.Conn, error) {
	fields := reflect.ValueOf(conn).Elem()
	input, rawInput := fields.FieldByName("input"), fields.FieldByName("rawInput")
	if !input.IsValid() || input.Type() != reflect.TypeFor[bytes.Reader]() ||
		!rawInput.IsValid() || rawInput.Type() != reflect.TypeFor[bytes.Buffer]() {
		return nil, errors.New("unsupported REALITY connection buffers for Vision")
	}
	raw := conn.NetConn()
	reader := io.MultiReader((*bytes.Reader)(input.Addr().UnsafePointer()), (*bytes.Buffer)(rawInput.Addr().UnsafePointer()), raw)
	return &encryption.CommonConn{Conn: prefixConn{Conn: raw, reader: reader}}, nil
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
	if c.writeClosed {
		return 0, net.ErrClosed
	}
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
			_ = c.Close()
			return written, err
		}
		written += n
	}
	if written == len(p) {
		return written, nil
	}
	remaining := p[written:]
	if c.randomWriter != nil && c.writer.WriterReplaceable() {
		n, err := c.randomWriter.writeDirect(remaining)
		return written + n, err
	}
	n, err := c.writer.Write(remaining)
	return written + n, err
}

// XorConn changes the caller's buffer and drops the byte count on a write
// error. Capture the count below XOR, where it still refers to the direct
// payload. Vision serializes all writes on this carrier.
type visionXORWriter struct {
	net.Conn
	xor *encryption.XorConn
	n   int
}

func (w *visionXORWriter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	w.n = n
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

func (w *visionXORWriter) CloseWrite() error { return closeWrite(w.Conn) }

func (w *visionXORWriter) writeDirect(p []byte) (int, error) {
	scratch := make([]byte, min(len(p), 32*1024))
	written := 0
	for written < len(p) {
		size := copy(scratch, p[written:])
		_, err := w.xor.Write(scratch[:size])
		written += w.n
		if err != nil {
			// The XOR stream advanced through the whole buffer. A retry
			// would corrupt the next TLS record.
			_ = w.Close()
			return written, err
		}
	}
	return written, nil
}

func (c *visionStream) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	carrier := c.secure
	if c.writer.WriterReplaceable() {
		carrier = c.directCloser
	}
	if err := closeWrite(carrier); err != nil {
		return err
	}
	c.writeClosed = true
	return nil
}

func (c *visionStream) Close() error { return c.directCloser.Close() }
