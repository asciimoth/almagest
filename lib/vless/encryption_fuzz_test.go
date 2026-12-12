package vless

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	wire "github.com/sagernet/sing-vmess/vless"
)

func FuzzVLESSPeerEncryptionKeys(f *testing.F) {
	const profile = encMethod + ".random.15-30s.100-35-35"
	private := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	seed := base64.RawURLEncoding.EncodeToString(make([]byte, mlkem.SeedSize))
	for _, tc := range []struct{ settings, keys string }{
		{profile, private},
		{profile, seed},
		{profile, private + "." + seed},
		{encMethod + ".native.0s", private},
		{encMethod + ".xorpub.65535s", private},
		{encMethod + ".random.30-15s", private},
		{profile, ""},
		{profile, private + ".invalid"},
		{"invalid", private},
	} {
		f.Add(tc.settings, tc.keys)
	}
	f.Fuzz(func(t *testing.T, settings, keys string) {
		if len(settings)+len(keys) > 4096 {
			return
		}
		peer, err := peerEncryption(settings, keys)
		if err != nil {
			return
		}
		fields := strings.Split(peer, ".")
		original := strings.Split(settings, ".")
		privateKeys := strings.Split(keys, ".")
		if len(fields) != 3+len(privateKeys) || fields[0] != encMethod || fields[1] != original[1] {
			t.Fatalf("exported peer encryption profile has wrong framing: %q", peer)
		}
		if fields[2] != "0rtt" && fields[2] != "1rtt" {
			t.Fatalf("exported invalid session mode: %q", fields[2])
		}
		for i, key := range privateKeys {
			raw, err := encryptionKey(key, mlkem.SeedSize)
			if err != nil {
				t.Fatal("accepted invalid private key")
			}
			public, err := base64.RawURLEncoding.Strict().DecodeString(fields[i+3])
			if err != nil {
				t.Fatalf("exported invalid public key: %v", err)
			}
			if len(raw) == mlkem.SeedSize {
				private, err := mlkem.NewDecapsulationKey768(raw)
				if err != nil || !bytes.Equal(public, private.EncapsulationKey().Bytes()) {
					t.Fatal("ML-KEM public key does not match its private seed")
				}
			} else {
				private, err := ecdh.X25519().NewPrivateKey(raw)
				if err != nil || !bytes.Equal(public, private.PublicKey().Bytes()) {
					t.Fatal("X25519 public key does not match its private key")
				}
			}
		}
		if _, err := (config{encryption: peer}).encryptionClient(); err != nil {
			t.Fatalf("exported peer profile cannot be used by client: %v", err)
		}
	})
}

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

type helloFuzzReader struct {
	data io.Reader
	err  error
}

func (r *helloFuzzReader) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if errors.Is(err, io.EOF) && r.err != nil {
		err, r.err = r.err, nil
	}
	return n, err
}

func FuzzVLESSEncryptionHelloBuffer(f *testing.F) {
	const helloLimit = maxPaddingLength + 4096
	f.Add([]byte{}, uint32(0), uint16(0), uint16(0), uint8(0), false)
	f.Add([]byte("hello and payload"), uint32(0), uint16(5), uint16(0), uint8(1), true)
	f.Add([]byte("hello and payload"), uint32(0), uint16(5), uint16(3), uint8(2), false)
	f.Add([]byte("over limit"), uint32(helloLimit+10), uint16(32), uint16(10), uint8(3), true)
	f.Add([]byte("at limit"), uint32(helloLimit), uint16(0), uint16(0), uint8(0), false)

	f.Fuzz(func(t *testing.T, payload []byte, minSize uint32, finishAt, padding uint16, fragment uint8, fail bool) {
		if len(payload) > 4096 {
			return
		}
		payload = repeatFuzzPayload(payload, int(minSize%uint32(helloLimit+4097)))
		var input io.Reader = bytes.NewReader(payload)
		switch fragment % 4 {
		case 1:
			input = iotest.OneByteReader(input)
		case 2:
			input = iotest.HalfReader(input)
		case 3:
			input = iotest.DataErrReader(input)
		}
		source := &helloFuzzReader{data: input}
		if fail {
			source.err = io.ErrUnexpectedEOF
		}
		carrier := &inboundFuzzConn{input: source}
		conn := newEncryptionHelloConn(carrier, 0)
		if n, err := conn.Read(nil); n != 0 || err != nil {
			t.Fatalf("zero-length read = %d, %v", n, err)
		}
		prefix := make([]byte, int(finishAt)%(len(payload)+1))
		if _, err := io.ReadFull(conn, prefix); err != nil || !bytes.Equal(prefix, payload[:len(prefix)]) {
			t.Fatalf("hello prefix = %d bytes, %v", len(prefix), err)
		}
		conn.finish(int(padding))
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(conn)
		if !bytes.Equal(rest, payload[len(prefix):]) || (fail && !errors.Is(err, io.ErrUnexpectedEOF)) || (!fail && err != nil) {
			t.Fatalf("read after hello = %d bytes, %v, want %d bytes", len(rest), err, len(payload)-len(prefix))
		}
		var last [1]byte
		if n, err := conn.Read(last[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("read after draining carrier = %d, %v, want EOF", n, err)
		}
	})
}

func FuzzVLESSEncryptedHandshakeRoundTrip(f *testing.F) {
	for mode := range uint8(6) {
		f.Add(mode, "upload", "download", uint16(0))
	}
	f.Add(uint8(0), "", "", uint16(0))
	f.Add(uint8(2), "upload", "", uint16(0))
	f.Add(uint8(5), "x", "y", uint16(16385))

	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		f.Fatal(err)
	}
	seed, kem, _, err := encryption.GenMLKEM768("")
	if err != nil {
		f.Fatal(err)
	}
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	f.Cleanup(func() { w.Close() })
	id, err := w.AddNode(&pasta.BasicNode{}, NodeTypeVlessServer, "server")
	if err != nil {
		f.Fatal(err)
	}
	user := uuid.UUID{1, 2, 3}
	protocol, err := wire.NewClient(user.String(), "", nil)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, mode uint8, request, response string, size uint16) {
		if len(request)+len(response) > 4096 {
			return
		}
		modes := [3]string{"native", "xorpub", "random"}
		method := encMethod + "." + modes[mode%3]
		clientKeys, serverKeys := public, private
		if mode&1 != 0 {
			clientKeys += "." + kem
			serverKeys += "." + seed
		}
		const padding = ".100-35-35"
		client := config{encryption: method + ".1rtt" + padding + "." + clientKeys}
		tx, err := client.encryptionClient()
		if err != nil {
			t.Fatal(err)
		}
		listener := config{decryption: method + ".0s" + padding, decryptionSecret: "private"}
		base := nodekit.Base{W: w, ID: id, Runtime: encryptionTestRuntime{secrets: encryptionTestSecrets{privateKey: serverKeys}}}
		w.Lock()
		rx, keys, err := listener.decryptionServer(&base)
		w.Unlock()
		if err != nil || keys != serverKeys || rx == nil {
			t.Fatalf("server encryption settings did not resolve the configured key sequence: %v", err)
		}
		defer rx.Close() //nolint:errcheck

		up := repeatFuzzPayload([]byte(request), int(size)%32769)
		down := repeatFuzzPayload([]byte(response), int(size)%32769)
		target, origin := net.Pipe()
		proxy := &dialNetwork{dial: func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "backend.test:80" {
				return nil, errors.New("unexpected encryption test destination")
			}
			return target, nil
		}}
		server := inbound{decryption: rx, users: map[uuid.UUID]account{user: {}}, proxy: proxy}
		raw, peer := net.Pipe()
		deadline := time.Now().Add(3 * time.Second)
		_ = raw.SetDeadline(deadline)
		_ = peer.SetDeadline(deadline)
		_ = origin.SetDeadline(deadline)
		backend := make(chan error, 1)
		go func() {
			defer origin.Close() //nolint:errcheck
			got := make([]byte, len(up))
			if _, err := io.ReadFull(origin, got); err != nil {
				backend <- err
				return
			}
			if !bytes.Equal(got, up) {
				backend <- errors.New("VLESS backend received different upload bytes")
				return
			}
			_, err := origin.Write(down)
			backend <- err
		}()
		done := make(chan struct{})
		go func() {
			defer close(done)
			server.serve(t.Context(), peer, 3*time.Second)
		}()
		defer func() {
			_ = raw.Close()
			_ = target.Close()
			<-done
		}()

		network := clientNetwork{client: protocol, encryption: tx, upstream: &dialNetwork{
			dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil },
		}}
		conn, err := network.Dial(t.Context(), "tcp", "backend.test:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck
		if n, err := conn.Write(up); n != len(up) || err != nil {
			t.Fatalf("encrypted upload = %d, %v, want %d bytes", n, err, len(up))
		}
		got := make([]byte, len(down))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, down) {
			t.Fatalf("encrypted download did not match %d response bytes: %v", len(down), err)
		}
		if err := <-backend; err != nil {
			t.Fatal(err)
		}
	})
}
