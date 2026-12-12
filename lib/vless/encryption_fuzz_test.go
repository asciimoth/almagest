package vless

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"

	"github.com/metacubex/mihomo/transport/vless/encryption"
)

type recordFuzzCarrier struct {
	net.Conn
	wire      bytes.Buffer
	remaining int
	closed    bool
}

func (c *recordFuzzCarrier) Write(p []byte) (int, error) {
	n, _ := c.wire.Write(p[:min(len(p), c.remaining)])
	c.remaining -= n
	if n < len(p) {
		return n, io.ErrClosedPipe
	}
	return n, nil
}

func (c *recordFuzzCarrier) Close() error {
	c.closed = true
	return nil
}

func (c *recordFuzzCarrier) CloseWrite() error { return c.Close() }

func FuzzVLESSEncryptedRecords(f *testing.F) {
	const recordSize = 8192
	const overhead = 5 + 16 // Record header and authentication tag.
	f.Add([]byte{}, uint16(0), uint16(0), false, false)
	f.Add([]byte("payload"), uint16(0), uint16(0), true, false)
	f.Add([]byte{'x'}, uint16(recordSize+1), uint16(0), false, false)
	f.Add([]byte{'x'}, uint16(recordSize), uint16(0), false, false)
	f.Add([]byte{'x'}, uint16(recordSize+1), uint16(0), false, true)
	f.Add([]byte{'x'}, uint16(recordSize+1), uint16(recordSize+overhead), true, true)
	f.Add([]byte{'x'}, uint16(recordSize+1), uint16(recordSize+overhead+6), false, true)

	f.Fuzz(func(t *testing.T, payload []byte, minSize, cut uint16, aes, fail bool) {
		const maxPayload = 4 * recordSize
		if len(payload) > maxPayload {
			return
		}
		payload = repeatFuzzPayload(payload, int(minSize)%(maxPayload+1))
		wireSize := len(payload) + overhead*((len(payload)+recordSize-1)/recordSize)
		limit, want := wireSize, len(payload)
		fail = fail && wireSize > 0
		if fail {
			limit = int(cut) % wireSize
			want = limit / (recordSize + overhead) * recordSize
		}
		carrier := &recordFuzzCarrier{remaining: limit}
		key := make([]byte, 32)
		tx := &encryptedStream{CommonConn: &encryption.CommonConn{
			Conn: carrier, AEAD: encryption.NewAEAD(nil, key, aes),
		}}
		n, err := tx.Write(payload)
		if n != want || carrier.wire.Len() != limit || carrier.closed != fail ||
			(fail && !errors.Is(err, io.ErrClosedPipe)) || (!fail && err != nil) {
			t.Fatalf("encrypted write = %d, %v, wire size %d, closed %t; want %d bytes, wire size %d, closed %t",
				n, err, carrier.wire.Len(), carrier.closed, want, limit, fail)
		}
		if !fail {
			if err := tx.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if n, err := tx.Write([]byte("after FIN")); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("encrypted write after FIN = %d, %v", n, err)
			}
		}

		rx := &encryptedStream{CommonConn: &encryption.CommonConn{
			Conn:     prefixConn{reader: iotest.HalfReader(&carrier.wire)},
			PeerAEAD: encryption.NewAEAD(nil, key, aes),
		}}
		got, err := io.ReadAll(rx)
		if !bytes.Equal(got, payload[:want]) || (err != nil && (!fail || !errors.Is(err, io.ErrUnexpectedEOF))) {
			t.Fatalf("encrypted peer read %d bytes, %v, want %d bytes of plaintext", len(got), err, want)
		}
	})
}
