package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

const encPrefix = encMethod + ".native.1rtt."

func TestEncryptedReadResumesPartialRecord(t *testing.T) {
	client, relay := net.Pipe()
	sender, capture := net.Pipe()
	for _, c := range []net.Conn{client, relay, sender, capture} {
		t.Cleanup(func() { _ = c.Close() })
	}
	key := make([]byte, 32)
	tx := &encryption.CommonConn{Conn: sender, AEAD: encryption.NewAEAD(nil, key, false)}
	rx := withReadDeadline(&encryptedStream{CommonConn: &encryption.CommonConn{Conn: client, PeerAEAD: encryption.NewAEAD(nil, key, false)}})
	// Capture one complete record, then deliver its first two bytes separately.
	go func() { _, _ = tx.Write([]byte("reply")); _ = sender.Close() }()
	record, err := io.ReadAll(capture)
	if err != nil || len(record) <= 2 {
		t.Fatal("missing record", err)
	}
	read := make(chan error, 1)
	var got [5]byte
	go func() { _, err := io.ReadFull(rx, got[:]); read <- err }()
	if err := relay.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := relay.Write(record[:2]); err != nil {
		t.Fatal(err)
	}
	if err := rx.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial record: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not interrupt the read")
	}
	if err := rx.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = relay.Write(record[2:]) }()
	if _, err := io.ReadFull(rx, got[:]); err != nil || string(got[:]) != "reply" {
		t.Fatalf("resumed read = %q, %v", got, err)
	}
}

func TestEncryptedWriteCountsCompleteRecords(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	key := make([]byte, 32)
	tx := &encryptedStream{CommonConn: &encryption.CommonConn{Conn: a, AEAD: encryption.NewAEAD(nil, key, false)}}
	rx := &encryption.CommonConn{Conn: b, PeerAEAD: encryption.NewAEAD(nil, key, false)}
	received := make(chan int, 1)
	go func() {
		data := make([]byte, 32<<10)
		n, _ := rx.Read(data)
		_ = b.Close()
		received <- n
	}()
	data := make([]byte, 32<<10)
	n, err := tx.Write(data)
	if got := <-received; err == nil || n != got || n == 0 || n >= len(data) {
		t.Fatalf("write = %d, %v; peer received %d bytes", n, err, got)
	}
}

// Only the upload is used in this test, so closing the pipe models its FIN.
type uploadPipe struct{ net.Conn }

func (p uploadPipe) CloseWrite() error { return p.Close() }

func TestEncryptedHalfCloseFinishesPendingWrite(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()  //nolint:errcheck
	defer peer.Close() //nolint:errcheck
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	key := make([]byte, 32)
	stream := &encryptedStream{CommonConn: &encryption.CommonConn{
		Conn: uploadPipe{raw}, AEAD: encryption.NewAEAD(nil, key, false),
	}}
	written := make(chan error, 1)
	go func() { _, err := stream.Write(make([]byte, 8193)); written <- err }()
	// Reading only the first header keeps the multi-record write in progress.
	var header [5]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- stream.CloseWrite() }()
	remaining, err := io.ReadAll(peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal("half-close interrupted the upload", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	// Each record adds a five-byte header and a 16-byte authentication tag.
	if len(header)+len(remaining) != 8193+2*(5+16) {
		t.Fatal("incomplete encrypted records before EOF")
	}
}

func TestFailedResumedWritePreservesNewerTicket(t *testing.T) {
	for _, current := range []bool{true, false} {
		raw, peer := net.Pipe()
		_ = peer.Close()
		key := make([]byte, 32)
		client := &encryption.ClientInstance{PfsKey: key, Expire: time.Now().Add(time.Hour)}
		stream := &encryptedStream{CommonConn: &encryption.CommonConn{
			Conn: raw, UnitedKey: append([]byte(nil), key...), AEAD: encryption.NewAEAD(nil, key, false),
		}}
		stream.pendingTicket.Store(client)
		if !current {
			// Another connection finished a full handshake before this write.
			client.PfsKey = []byte("replacement")
		}
		if _, err := stream.Write([]byte("request")); err == nil {
			t.Fatal("write to closed peer succeeded")
		}
		if client.Expire.IsZero() != current {
			t.Fatalf("ticket invalidation did not match the failed connection (current=%t)", current)
		}
	}
}

func TestReverseHandshakeDiscardsTicketAfterTruncatedRecord(t *testing.T) {
	_, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	raw, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	defer raw.Close()  //nolint:errcheck
	client := &clientNetwork{
		upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }},
		flow:     visionFlow,
	}
	client.encryption, err = encryption.NewClient(encMethod + ".native.0rtt." + public)
	if err != nil {
		t.Fatal(err)
	}
	ticket := client.encryption
	ticket.PfsKey = make([]byte, 64)
	ticket.Ticket = make([]byte, 16)
	ticket.Expire = time.Now().Add(time.Minute)
	peerDone := make(chan error, 1)
	go func() {
		defer peer.Close() //nolint:errcheck
		// Consume the resumed hello, including the encrypted ticket, and
		// the request record bundled with it.
		_, err := io.CopyN(io.Discard, peer, int64(16+ticket.RelaysLength+18+32))
		var header [5]byte
		if err == nil {
			_, err = io.ReadFull(peer, header[:])
		}
		if err == nil {
			var size int
			size, err = encryption.DecodeHeader(header[:])
			if err == nil {
				_, err = io.CopyN(io.Discard, peer, int64(size))
			}
		}
		if err == nil {
			// Send the server IV and a valid header, then close before
			// sending the authenticated record.
			var response [16 + 5]byte
			encryption.EncodeHeader(response[16:], 17)
			_, err = peer.Write(response[:])
		}
		peerDone <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if conn, err := client.openReverse(ctx); err == nil {
		_ = conn.Close()
		t.Fatal("reverse handshake accepted a truncated encrypted response")
	}
	if err := <-peerDone; err != nil {
		t.Fatal(err)
	}
	if !ticket.Expire.IsZero() {
		t.Fatal("reverse handshake kept an unconfirmed ticket")
	}
}

func TestClosingResumedStreamKeepsTicket(t *testing.T) {
	for _, flow := range []string{"none", "vision"} {
		t.Run(flow, func(t *testing.T) {
			raw, peer := net.Pipe()
			defer peer.Close() //nolint:errcheck
			client := &encryption.ClientInstance{PfsKey: make([]byte, 64), Expire: time.Now().Add(time.Minute)}
			stream := &encryptedStream{CommonConn: &encryption.CommonConn{Conn: raw, UnitedKey: client.PfsKey}}
			stream.pendingTicket.Store(client)
			var conn net.Conn = stream
			if flow == "vision" {
				var err error
				conn, err = newVisionStream(stream, stream, uuid.Must(uuid.NewV4()), true)
				if err != nil {
					t.Fatal(err)
				}
			}
			read := make(chan error, 1)
			go func() {
				var reply [1]byte
				_, err := conn.Read(reply[:])
				read <- err
			}()
			// Deliver one byte of the peer confirmation so the read is in progress.
			if _, err := peer.Write([]byte{0}); err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-read; err == nil {
				t.Fatal("read succeeded after local close")
			}
			if client.Expire.IsZero() {
				t.Fatal("closing a local stream discarded the shared ticket")
			}
		})
	}
}

func TestEncryptionBounds(t *testing.T) {
	for _, profile := range []string{
		"native.65536s", "native.4-3s", "native.-1s", "native.10", "native.0rtt",
		"native.0s.99-35-40", "native.0s.100-34-35", "native.0s.100-36-35",
		"native.0s.101-35-35", "native.0s.100-35-65554", "native.0s.100-35-65553.0-0-1.1-0-1",
		"native.0s.100-35-35.100-0-1", "native.0s.100-35-35.100-0-1001.0-0-0",
		"native.0s.100-35-35-35", "native.0s.", "unknown.10s",
	} {
		c := defaults(true)
		c.decryption = encMethod + "." + profile
		if err := c.validateProfile(); err == nil {
			t.Errorf("accepted server profile %q", profile)
		}
	}
	c := defaults(true)
	c.decryption = encMethod + ".random.1-65535s.100-35-65553.100-0-1000.100-0-0"
	if err := c.validateProfile(); err != nil {
		t.Fatal(err)
	}
	seed, public, _, err := encryption.GenMLKEM768("")
	if err != nil {
		t.Fatal(err)
	}
	client := defaults(false)
	client.encryption = encPrefix + public
	for _, encrypted := range []config{client, c} {
		if err := encrypted.validateProfile(); err != nil {
			t.Fatal(err)
		}
		encrypted.udpEnabled = true
		if err := encrypted.validateProfile(); err != nil {
			t.Errorf("rejected raw UDP with VLESS Encryption (server=%v): %v", encrypted.server, err)
		}
	}
	c.decryption = encMethod + ".native.0s." + seed
	if err := c.validateProfile(); err == nil || strings.Contains(err.Error(), seed) {
		t.Fatal("inline server key accepted or disclosed")
	}
	c = defaults(false)
	for _, tc := range []struct{ name, profile string }{
		{"seed alone", encPrefix + seed},
		{"seed first", encPrefix + seed + "." + public},
		{"seed last", encPrefix + public + "." + seed},
		{"empty final key", encPrefix + public + "."},
		{"empty middle key", encPrefix + public + ".." + public},
		{"padding after key", encPrefix + public + ".100-35-35"},
		{"padding without key", encPrefix + "100-35-35"},
		{"server lifetime", encMethod + ".xorpub.0s." + public},
		// A full-size ML-KEM key with an invalid encoded coefficient.
		{"invalid final ML-KEM key", encPrefix + public + ".____" + public[4:]},
	} {
		c.encryption = tc.profile
		if err := c.validateProfile(); err == nil {
			t.Errorf("%s: accepted invalid client profile", tc.name)
		} else if strings.Contains(err.Error(), seed) || strings.Contains(err.Error(), public) {
			t.Errorf("%s: validation error disclosed key material", tc.name)
		}
	}
}

type encryptionTestRuntime struct {
	nodekit.Runtime
	secrets storage.SecretsStorage
}

func (r encryptionTestRuntime) SecretsStorage() storage.SecretsStorage { return r.secrets }

type encryptionTestSecrets struct {
	storage.SecretsStorage
	privateKey string
}

func (s encryptionTestSecrets) GetSecret(key, node string) (storage.Secret, error) {
	if key != "private" || node != "server" {
		return storage.Secret{}, storage.ErrSecretAccessDenied
	}
	return storage.Secret{Value: s.privateKey}, nil
}

func TestEncryptionPaddingProbabilities(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	const padding = "100-64-65.0-50-50.0-220-220.99-100-100.1-40-40"
	clientConfig := defaults(false)
	clientConfig.encryption = encPrefix + padding + "." + public
	client, err := clientConfig.encryptionClient()
	if err != nil {
		t.Fatal(err)
	}

	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	t.Cleanup(func() { w.Close() })
	id, err := w.AddNode(&pasta.BasicNode{}, NodeTypeVlessServer, "server")
	if err != nil {
		t.Fatal(err)
	}
	base := nodekit.Base{W: w, ID: id, Runtime: encryptionTestRuntime{secrets: encryptionTestSecrets{privateKey: private}}}
	serverConfig := defaults(true)
	serverConfig.decryption = encMethod + ".native.0s." + padding
	serverConfig.decryptionSecret = "private"
	w.Lock()
	server, _, err := serverConfig.decryptionServer(&base)
	w.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	for _, endpoint := range []struct {
		name            string
		lengths, delays [][3]int
	}{
		{"client", client.PaddingLens, client.PaddingGaps},
		{"server", server.PaddingLens, server.PaddingGaps},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			if want := [][3]int{{99, 64, 65}, {-1, 220, 220}, {0, 40, 40}}; !slices.Equal(endpoint.lengths, want) {
				t.Fatalf("length thresholds = %v, want %v", endpoint.lengths, want)
			}
			if want := [][3]int{{-1, 50, 50}, {98, 100, 100}}; !slices.Equal(endpoint.delays, want) {
				t.Fatalf("delay thresholds = %v, want %v", endpoint.delays, want)
			}
			length, fragments, delays := encryption.CreatPadding(endpoint.lengths[:2], endpoint.delays[:1])
			if length != 64 || !slices.Equal(fragments, []int{64, 0}) || !slices.Equal(delays, []time.Duration{0}) {
				t.Errorf("sampled %d bytes in fragments %v with delays %v", length, fragments, delays)
			}
		})
	}
}

func TestEncryptedPacketWriteTimeoutReleasesSlot(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := encryption.NewServer(encMethod + ".native.0s." + private)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dec.Close() })
	id := uuid.Must(uuid.NewV4())
	server := inbound{decryption: dec, users: map[uuid.UUID]account{id: {}}, udpEnabled: true, proxy: &packetProxyProbe{}}
	client, raw, peer := packetPipe(t, "native")
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.serve(t.Context(), peer, handshakeTimeout)
	}()
	t.Cleanup(func() { _ = raw.Close(); <-done })
	client.credential = id
	client.encryption, err = encryption.NewClient(encPrefix + public)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := client.PacketDial(t.Context(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close() //nolint:errcheck
	if err := socket.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, err := socket.Write([]byte("packet")); n != 0 || !isTimeout(err) {
		t.Fatalf("expired encrypted write = %d, %v", n, err)
	}
	if n := client.packetCount.Load(); n != 0 {
		t.Fatalf("closed encrypted carrier still holds %d packet slots", n)
	}
}

// A resumed handshake buffers its ticket until the first application write.
// Check that the backend actually uses this path and returns to a full exchange
// when the ticket expires.
func TestEncryptionTicketLifecycle(t *testing.T) {
	seed, public, _, err := encryption.GenMLKEM768("")
	if err != nil {
		t.Fatal(err)
	}
	private, x25519, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	privateKeys := seed + "." + private
	profile := encMethod + ".random.60-90s.100-35-35"
	peer, err := peerEncryption(profile, privateKeys)
	if err != nil || peer != encMethod+".random.0rtt."+public+"."+x25519 {
		t.Fatal("incorrect client profile", err)
	}
	c := defaults(false)
	c.encryption = peer
	client, err := c.encryptionClient()
	if err != nil {
		t.Fatal(err)
	}
	server, err := encryption.NewServer(profile + "." + privateKeys)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close() //nolint:errcheck
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	exchange := func(resumed, rejected bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		result := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				defer conn.Close() //nolint:errcheck
				_ = conn.SetDeadline(deadline)
				var stream *encryption.CommonConn
				stream, err = server.Handshake(conn, nil)
				if err == nil {
					var data [1]byte
					_, err = io.ReadFull(stream, data[:])
					if err == nil {
						_, err = stream.Write(data[:])
					}
				}
			}
			result <- err
		}()
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close() //nolint:errcheck
		_ = conn.SetDeadline(deadline)
		stream, err := newEncryptedClientStream(conn, client)
		if err == nil {
			if (stream.PreWrite != nil) != resumed {
				t.Fatalf("expected resumed=%t", resumed)
			}
			// The transport tracks the resumed ticket until a response
			// authenticates. A TCP reset can interrupt the rejection record.
			stream.pendingTicket.Store(stream.Client)
			_, err = stream.Write([]byte{42})
			var response [1]byte
			if err == nil {
				_, err = io.ReadFull(stream, response[:])
			}
			if err == nil && response[0] != 42 {
				t.Fatal("invalid echo")
			}
		}
		if serverErr := <-result; (err != nil) != rejected || (serverErr != nil) != rejected {
			t.Fatalf("client %v, server %v, expected rejection=%t", err, serverErr, rejected)
		}
	}
	beforeHandshake := time.Now()
	exchange(false, false)
	if client.Expire.Before(beforeHandshake.Add(60*time.Second)) || client.Expire.After(time.Now().Add(90*time.Second)) {
		t.Fatal("ticket expiration outside the configured 60-90 second range")
	}
	exchange(true, false)
	client.Expire = time.Now().Add(-time.Second)
	exchange(false, false)
	server.RWLock.Lock()
	clear(server.Sessions)
	server.RWLock.Unlock()
	exchange(true, true)
	exchange(false, false)
	c.encryption = strings.Replace(peer, ".random.", ".native.", 1)
	client, err = c.encryptionClient()
	if err != nil {
		t.Fatal(err)
	}
	exchange(false, true)
}

// Both endpoints write their padded hello before reading all of the peer's
// hello. Exercise each Almagest role against an unbuffered peer separately.
func TestEncryptionHandshakeOnUnbufferedCarrier(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	// A long relay sequence must fit in addition to the largest padded hello.
	for range 4 {
		seed, kem, _, err := encryption.GenMLKEM768("")
		if err != nil {
			t.Fatal(err)
		}
		private += "." + seed
		public += "." + kem
	}
	id := uuid.Must(uuid.NewV4())
	const padding = ".100-35-35.100-1-1.100-65518-65518."
	client, err := encryption.NewClient(encMethod + ".random.1rtt" + padding + public)
	if err != nil {
		t.Fatal(err)
	}
	server, err := encryption.NewServer(encMethod + ".random.0s" + padding + private)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close() //nolint:errcheck
	protocol, _ := wire.NewClient(id.String(), "", nil)
	// Exceed the full hello size to check the handoff to direct carrier reads.
	payload := bytes.Repeat([]byte("unbuffered carrier"), 8192)
	pipe := func(t *testing.T) (net.Conn, net.Conn) {
		t.Helper()
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		_ = b.SetDeadline(time.Now().Add(3 * time.Second))
		return a, b
	}
	checkReply := func(t *testing.T, c net.Conn) {
		t.Helper()
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, payload) {
			t.Fatal("incomplete reply", err)
		}
	}

	t.Run("client", func(t *testing.T) {
		raw, peer := pipe(t)
		done := make(chan error, 1)
		go func() {
			stream, err := server.Handshake(peer, nil)
			if err == nil {
				_, err = wire.ReadRequest(stream)
			}
			if err == nil {
				_, err = stream.Write(append([]byte{wire.Version, 0}, payload...))
			}
			done <- err
		}()
		n := clientNetwork{client: protocol, encryption: client, upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }}}
		c, err := n.Dial(t.Context(), "tcp", "echo.test:80")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close() //nolint:errcheck
		checkReply(t, c)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("server", func(t *testing.T) {
		raw, peer := pipe(t)
		target, origin := pipe(t)
		s := inbound{decryption: server, users: map[uuid.UUID]account{id: {}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return target, nil }}}
		done := make(chan struct{})
		go func() { defer close(done); s.serve(t.Context(), raw, 3*time.Second) }()
		go func() { _, _ = origin.Write(payload); _ = origin.Close() }()
		stream, err := client.Handshake(peer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := protocol.DialConn(stream, M.ParseSocksaddr("echo.test:80"))
		if err != nil {
			t.Fatal(err)
		}
		checkReply(t, c)
		_ = c.Close()
		<-done
	})
}

func TestEncryptedVisionRejectsBeforeDial(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	seed, kem, _, err := encryption.GenMLKEM768("")
	if err != nil {
		t.Fatal(err)
	}
	_, other, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	server, err := encryption.NewServer(encMethod + ".native.0s." + private + "." + seed)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close() //nolint:errcheck
	id := uuid.Must(uuid.NewV4())
	for _, tc := range []struct{ name, key, flow string }{
		{"missing key", public, visionFlow},
		{"incorrect key", other + "." + kem, visionFlow},
		{"reordered keys", kem + "." + public, visionFlow},
		{"incorrect flow", public + "." + kem, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := gonnect.NewLoopbackNetwork()
			t.Cleanup(func() { _ = transport.Close() })
			s := inbound{
				decryption: server, users: map[uuid.UUID]account{id: {Flow: visionFlow}},
				stream: streamtransport.Profile{Network: "xhttp", Host: "carrier.test", Path: "/stream", Mode: "stream-one"},
				proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
					t.Error("rejected request reached the destination")
					return nil, gonnect.ErrUnsupported
				}},
			}
			client := startTestClient(t, transport, s, id, nil)
			client.flow = tc.flow
			cfg := defaults(false)
			cfg.encryption = encPrefix + tc.key
			client.encryption, err = cfg.encryptionClient()
			if err != nil {
				t.Fatal(err)
			}
			conn, err := client.Dial(t.Context(), "tcp", "target.test:443")
			if err == nil {
				defer conn.Close() //nolint:errcheck
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, err = conn.Read(make([]byte, 1))
			}
			if err == nil || isTimeout(err) {
				t.Fatal("expected peer rejection", err)
			}
		})
	}
}

func TestEncryptedVisionKeepsCarrierProtection(t *testing.T) {
	private, public, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	server, err := encryption.NewServer(encMethod + ".random.60s." + private)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		data, err := io.ReadAll(req.Body)
		if err == nil {
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(site.Close)
	for _, profile := range []streamtransport.Profile{
		{Network: "grpc", Host: "carrier.test", ServiceName: "Tunnel"},
		{Network: "xhttp", Host: "carrier.test", Path: "/stream", Mode: "stream-up"},
		{Network: "xhttp", Host: "carrier.test", Path: "/stream", Mode: "packet-up", MaxPostBytes: 4096, MinPostIntervalMS: 1},
	} {
		t.Run(profile.Network+"/"+profile.Mode, func(t *testing.T) {
			id := uuid.Must(uuid.NewV4())
			transport := gonnect.DefaultNetwork(nil)
			client := startTestClient(t, transport, inbound{
				decryption: server, users: map[uuid.UUID]account{id: {Flow: visionFlow}},
				stream: profile,
				proxy:  transport,
			}, id, nil)
			client.flow = visionFlow
			client.encryption, err = encryption.NewClient(encMethod + ".random.0rtt." + public)
			if err != nil {
				t.Fatal(err)
			}
			data := bytes.Repeat([]byte("inner TLS payload"), 32768)
			for dial := range 2 {
				conn, err := client.Dial(t.Context(), "tcp", site.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				v := conn.(*tcpStream).transport.(*visionStream)
				resumed := v.secure.(*encryptedStream).pendingTicket.Load() != nil
				if resumed != (dial == 1) {
					t.Fatalf("dial %d: resumed = %t", dial, resumed)
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				conf := site.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
				conf.ServerName = "example.com"
				inner := tls.Client(conn, conf)
				req := httptest.NewRequest("POST", "/", bytes.NewReader(data))
				if err := req.Write(inner); err != nil {
					t.Fatal(err)
				}
				// End the upload while the echo response is still unread.
				if err := conn.(*tcpStream).CloseWrite(); profile.Mode == "packet-up" {
					// Numbered POSTs have no end-of-upload marker.
					if !errors.Is(err, errors.ErrUnsupported) {
						t.Fatalf("packet-up half-close returned %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				} else if n, err := conn.Write([]byte("closed")); n != 0 || !errors.Is(err, net.ErrClosed) {
					t.Fatalf("write after half-close returned %d, %v", n, err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(inner), req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || !bytes.Equal(got, data) {
					t.Fatal("incomplete inner TLS echo", err)
				}
				if v.reader.ReaderReplaceable() || v.paddingFrames != 0 {
					t.Fatal("Vision did not finish padding on the encrypted carrier")
				}
				_ = conn.Close()
			}
		})
	}
}
