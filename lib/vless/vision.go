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

const (
	visionPaddingContinue = 0
	visionPaddingEnd      = 1
	visionPaddingDirect   = 2
	visionInitialFrames   = 8
)

type visionStream struct {
	net.Conn
	reader        *vision.Conn
	secure, abort net.Conn
	writeMu       sync.Mutex
	writeUUID     []byte
	paddingFrames int
	longPadding   bool
	writeClosed   bool
}

func newVisionStream(protocol, secure net.Conn, id uuid.UUID, allowDirectRead bool) (*visionStream, error) {
	// An ordinary TLS listener can also serve users with an empty flow,
	// so enforce the Vision version requirement on the negotiated stream.
	if conn, ok := secure.(*tls.Conn); ok && conn.ConnectionState().Version != tls.VersionTLS13 {
		return nil, errors.New("raw TLS requires TLS 1.3 for Vision")
	}
	v := &visionStream{Conn: protocol, secure: secure, writeUUID: id[:], paddingFrames: visionInitialFrames}
	descriptor := secure
	switch carrier := secure.(type) {
	case *encryptedStream:
		// A peer's direct transfer removes the encryption records. CommonConn retains
		// any buffered input and selects the stream below those records,
		// including HTTP framing, outer TLS and optional XOR processing.
		descriptor = carrier.CommonConn
		// Local close and half-close still belong to the encryption layer.
		// It owns the resumption ticket until the first peer response.
		v.abort = carrier
	case interface{ NetConn() net.Conn }:
		v.abort = carrier.NetConn()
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
	v.reader, err = vision.NewConn(&visionPeerConn{Conn: protocol, prefix: id[:], allowDirectRead: allowDirectRead}, descriptor, id)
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
	prefix          []byte
	header          [5]byte
	pending         []byte
	bodyLeft        int
	started         bool
	lastFrame       bool
	allowDirectRead bool
	err             error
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
		if c.header[0] == visionPaddingDirect && !c.allowDirectRead {
			c.err = errors.New("direct Vision transfer requires a TCP stream")
			return 0, c.err
		}
		content := int(binary.BigEndian.Uint16(c.header[1:3]))
		padding := int(binary.BigEndian.Uint16(c.header[3:5]))
		c.lastFrame = c.header[0] != visionPaddingContinue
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
	return c.reader.Read(p)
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
	// Vision payload is opaque. A TLS-looking prefix cannot prove that the
	// rest of the stream is encrypted, so end padding on the protected carrier.
	written := 0
	for written < len(p) && c.paddingFrames > 0 {
		n := min(8192-vision.PaddingHeaderLen-1, len(p)-written)
		chunk := p[written : written+n]
		if len(chunk) >= 2 && chunk[0] == 0x16 && chunk[1] == 0x03 {
			c.longPadding = true
		}
		frame := buf.NewSize(vision.PaddingHeaderLen + max(n, 1400))
		frame.Resize(vision.PaddingHeaderLen, 0)
		copy(frame.Extend(n), chunk)
		clear(frame.FreeBytes())
		c.paddingFrames--
		command := byte(visionPaddingContinue)
		if c.paddingFrames == 0 {
			command = visionPaddingEnd
		}
		vision.ApplyPadding(frame, command, &c.writeUUID, c.longPadding)
		size := frame.Len()
		count, err := c.Conn.Write(frame.Bytes())
		frame.Release()
		if err != nil || count != size {
			_ = c.Close()
			if err == nil {
				err = io.ErrShortWrite
			}
			return written, err
		}
		written += n
	}
	if written == len(p) {
		return written, nil
	}
	n, err := c.Conn.Write(p[written:])
	return written + n, err
}

func (c *visionStream) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := closeWrite(c.secure); err != nil {
		return err
	}
	c.writeClosed = true
	return nil
}

func (c *visionStream) Close() error { return c.abort.Close() }
