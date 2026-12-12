package vless

import (
	"bytes"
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
	output bytes.Buffer
}

func (c *visionFuzzWriter) Write(p []byte) (int, error) { return c.output.Write(p) }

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
		got, err := io.ReadAll(rx)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("Vision stream decoded %d of %d application bytes: %v", len(got), len(payload), err)
		}
	})
}
