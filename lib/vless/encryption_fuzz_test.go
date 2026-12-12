package vless

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"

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

func FuzzVLESSEncryptedRecordAuthentication(f *testing.F) {
	f.Add([]byte("query"), uint16(0), uint8(0), false, false, true)
	f.Add([]byte("query"), uint16(20), uint8(0), true, true, true)
	f.Add([]byte("query"), uint16(0), uint8(1), false, true, true)
	f.Add([]byte("query"), uint16(6), uint8(2), true, false, false)
	f.Add([]byte{}, uint16(0), uint8(2), false, false, true)
	f.Add([]byte{}, uint16(4), uint8(2), false, false, true)

	f.Fuzz(func(t *testing.T, payload []byte, offset uint16, mode uint8, aes, withPrefix, currentTicket bool) {
		const headerSize = 5
		if len(payload) > 4096 {
			return
		}
		if len(payload) == 0 {
			payload = []byte{0}
		}
		key := make([]byte, 32)
		carrier := &recordFuzzCarrier{remaining: 8192}
		tx := &encryptedStream{CommonConn: &encryption.CommonConn{
			Conn: carrier, AEAD: encryption.NewAEAD(nil, key, aes),
		}}
		var prefix []byte
		if withPrefix {
			prefix = []byte("authenticated record")
			if n, err := tx.Write(prefix); n != len(prefix) || err != nil {
				t.Fatalf("write prefix = %d, %v", n, err)
			}
		}
		start := carrier.wire.Len()
		if n, err := tx.Write(payload); n != len(payload) || err != nil {
			t.Fatalf("write payload = %d, %v", n, err)
		}
		data := carrier.wire.Bytes()
		record := data[start:]
		switch mode % 3 {
		case 0: // Change one ciphertext or authentication tag byte.
			record[headerSize+int(offset)%(len(record)-headerSize)] ^= 1
		case 1:
			record[int(offset)%3] = 0
		case 2: // Keep at least one byte so a cut record differs from clean EOF.
			data = data[:start+1+int(offset)%(len(record)-1)]
		}

		expire := time.Unix(2_000_000_000, 0)
		client := &encryption.ClientInstance{PfsKey: key, Expire: expire}
		if !currentTicket {
			client.PfsKey = []byte("newer ticket")
		}
		rx := &encryptedStream{CommonConn: &encryption.CommonConn{
			Conn:      prefixConn{reader: iotest.OneByteReader(bytes.NewReader(data))},
			UnitedKey: key, PeerAEAD: encryption.NewAEAD(nil, key, aes),
		}}
		rx.pendingTicket.Store(client)
		got := make([]byte, len(prefix))
		if _, err := io.ReadFull(rx, got); err != nil || !bytes.Equal(got, prefix) {
			t.Fatalf("read before damaged record = %q, %v, want %q", got, err, prefix)
		}
		n, err := rx.Read(make([]byte, len(payload)))
		if n != 0 || err == nil {
			t.Fatalf("damaged record returned %d plaintext bytes, %v", n, err)
		}
		if mode%3 == 1 && !errors.Is(err, encryption.ErrInvalidHeader) {
			t.Fatalf("malformed record header returned %v", err)
		}
		if mode%3 == 2 && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Fatalf("truncated record returned %v", err)
		}
		wantExpiry := expire
		if currentTicket && !withPrefix {
			wantExpiry = time.Time{}
		}
		if !client.Expire.Equal(wantExpiry) || rx.pendingTicket.Load() != nil {
			t.Fatal("record failure changed the wrong ticket or left the failed stream pending")
		}
	})
}
