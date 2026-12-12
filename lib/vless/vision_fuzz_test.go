package vless

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	"github.com/metacubex/mihomo/transport/vless/vision"
)

type visionFuzzWriter struct {
	net.Conn
	output         bytes.Buffer
	writes         int
	failCall       int
	short          bool
	closed         bool
	halfClose      bool
	failCloseWrite bool
}

func (c *visionFuzzWriter) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failCall {
		if c.short {
			return len(p) - 1, nil
		}
		return 0, io.ErrClosedPipe
	}
	return c.output.Write(p)
}
func (c *visionFuzzWriter) Close() error { c.closed = true; return nil }
func (c *visionFuzzWriter) CloseWrite() error {
	if c.failCloseWrite {
		return io.ErrClosedPipe
	}
	c.halfClose = true
	return nil
}

func FuzzVLESSVisionRoundTrip(f *testing.F) {
	const maxChunk = 8192 - vision.PaddingHeaderLen - 1
	f.Add([]byte{}, uint16(0), uint16(0))
	f.Add([]byte("first padded write"), uint16(0), uint16(0))
	f.Add([]byte{0x16, 0x03, 0x03, 0, 0}, uint16(5), uint16(0))
	f.Add([]byte{'x'}, uint16(1), uint16(visionInitialFrames+1))
	f.Add([]byte{'x'}, uint16(0), uint16(maxChunk*visionInitialFrames+1))

	f.Fuzz(func(t *testing.T, payload []byte, stride, minSize uint16) {
		if len(payload) > 1<<16 {
			return
		}
		payload = repeatFuzzPayload(payload, int(minSize))
		id := uuid.UUID{1, 2, 3}
		writer := new(visionFuzzWriter)
		// Use the same Vision carrier descriptor as the VLESS Encryption
		// path, with an in-memory stream carrying the Vision frames.
		secure := &encryptedStream{CommonConn: &encryption.CommonConn{Conn: writer}}
		tx, err := newVisionStream(writer, secure, id, false)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := tx.Write(nil); n != 0 || err != nil || writer.output.Len() != 0 {
			t.Fatalf("empty Vision write emitted %d wire bytes: %v", writer.output.Len(), err)
		}
		step := int(stride)
		if step == 0 {
			step = len(payload)
		}
		for offset := 0; offset < len(payload); offset += step {
			chunk := payload[offset:min(offset+step, len(payload))]
			if n, err := tx.Write(chunk); err != nil || n != len(chunk) {
				t.Fatalf("Vision write = %d, %v, want %d bytes", n, err, len(chunk))
			}
		}

		carrier := prefixConn{reader: iotest.OneByteReader(&writer.output)}
		secure = &encryptedStream{CommonConn: &encryption.CommonConn{Conn: carrier}}
		rx, err := newVisionStream(carrier, secure, id, false)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := rx.Read(nil); n != 0 || err != nil {
			t.Fatalf("empty Vision read = %d, %v", n, err)
		}
		got, err := io.ReadAll(rx)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Vision stream decoded %d of %d application bytes: %v", len(got), len(payload), err)
		}
	})
}

func FuzzVLESSVisionWriteFailures(f *testing.F) {
	for mode := uint8(0); mode < 5; mode++ {
		f.Add(mode, []byte("payload"))
	}
	f.Fuzz(func(t *testing.T, mode uint8, payload []byte) {
		if len(payload) == 0 || len(payload) > 4096 {
			return
		}
		mode %= 5
		writer := new(visionFuzzWriter)
		if mode == 0 || mode == 1 {
			writer.failCall, writer.short = 1, mode == 0
		} else if mode == 2 {
			writer.failCall = visionInitialFrames + 1
			payload = repeatFuzzPayload(payload, (8192-vision.PaddingHeaderLen-1)*visionInitialFrames+1)
		} else if mode == 4 {
			writer.failCloseWrite = true
		}
		secure := &encryptedStream{CommonConn: &encryption.CommonConn{Conn: writer}}
		stream, err := newVisionStream(writer, secure, uuid.UUID{1, 2, 3}, false)
		if err != nil {
			t.Fatal(err)
		}
		if mode == 3 {
			if err := stream.CloseWrite(); err != nil || !writer.halfClose {
				t.Fatalf("Vision half-close = %v", err)
			}
			if _, err := stream.Write(payload); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after Vision half-close = %v", err)
			}
			return
		}
		if mode == 4 {
			if err := stream.CloseWrite(); !errors.Is(err, io.ErrClosedPipe) || writer.halfClose {
				t.Fatalf("rejected Vision half-close = %v", err)
			}
			if n, err := stream.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("write after rejected Vision half-close = %d, %v", n, err)
			}
			return
		}
		n, err := stream.Write(payload)
		if err == nil || n < 0 || n >= len(payload) {
			t.Fatalf("failed Vision write accepted %d of %d bytes: %v", n, len(payload), err)
		}
		if mode <= 1 && !writer.closed {
			t.Fatal("failed padded Vision write retained the carrier")
		}
	})
}
