package vless

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
)

func TestSecureProfileEditsAndRestore(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []bool{false, true} {
		for _, security := range []string{"", "reality"} {
			fields := map[string]any{"security": security, "serverName": "relay.test", "shortId": "af"}
			if server {
				fields["users"] = []any{map[string]any{"id": "device", "uuidSecret": "user", "flow": visionFlow}}
				fields["privateKeySecret"] = "server-key"
				fields["realityTarget"] = "handshake.test:443"
			} else {
				fields["flow"] = visionFlow
				fields["publicKey"] = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
			}
			cfg, err := readConfig(configer.NewMemory(fields), server)
			if err != nil {
				t.Fatal(err)
			}
			saved := configer.NewMemory(nil)
			node := settings{config: cfg}
			if err := node.OnSave(saved); err != nil {
				t.Fatal(err)
			}
			restored, err := readConfig(saved, server)
			if err != nil || !cfg.sameRuntime(restored) {
				t.Fatal("profile did not survive restore", err)
			}
			if !server && security == "" {
				policy, _, err := restored.tlsSettings(&nodekit.Base{})
				if err != nil || policy.MinVersion != tls.VersionTLS13 || policy.MaxVersion != tls.VersionTLS13 {
					t.Fatal("Vision client must negotiate TLS 1.3", err)
				}
			}
			if _, err = cfg.withValues(map[string]any{"tlsEnabled": false}, false); err == nil {
				t.Fatal("disabled TLS on active profile")
			}
			ext := defaults(server)
			ext.tlsEnabled = false
			if _, err = ext.withValues(fields, true); err == nil {
				t.Fatal("enabled profile on external TLS")
			}
			invalid := maps.Clone(fields)
			invalid["tlsEnabled"] = false
			if _, err = readConfig(configer.NewMemory(invalid), server); err == nil {
				t.Fatal("loaded external TLS profile")
			}
			if _, err = cfg.withValues(map[string]any{"udpEnabled": true}, false); (err == nil) != server {
				t.Fatal("incorrect UDP validation for a Vision profile", err)
			}
			cfg, err = cfg.withValues(map[string]any{"udpEnabled": true, "packetEncoding": "xudp"}, false)
			if err != nil {
				t.Fatal("rejected Vision with XUDP", err)
			}
			if server {
				cfg.users[0].Flow = visionUDP443
				if err = cfg.validateProfile(); err == nil {
					t.Fatal("accepted client-only flow on a server row")
				}
			} else {
				cfg.flow = visionUDP443
				if err := cfg.validateProfile(); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestReverseRoleValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []map[string]any
	}{
		{"unknown role", []map[string]any{{"id": "one", "reverseRole": "unknown"}}},
		{"non-string role", []map[string]any{{"id": "one", "reverseRole": true}}},
		{"untagged bridges", []map[string]any{{"id": "one", "reverseRole": "bridge"}, {"id": "two", "reverseRole": "bridge"}}},
		{"non-string tag", []map[string]any{{"id": "one", "reverseRole": "bridge", "reverseTag": true}}},
		{"tag on forward user", []map[string]any{{"id": "one", "reverseTag": "west"}}},
		{"access with flow", []map[string]any{{"id": "one", "reverseRole": "access", "flow": visionFlow}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readConfig(configer.NewMemory(map[string]any{"users": tc.rows}), true); err == nil {
				t.Fatal("restored an invalid reverse role configuration")
			}
			rows, err := storedRows(tc.rows)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := defaults(true).withValues(map[string]any{"users": rows}, false); err == nil {
				t.Fatal("accepted an invalid reverse role edit")
			}
		})
	}
}

func TestVisionRejectsHiddenTLS(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	if _, err := newVisionStream(a, struct{ net.Conn }{tls.Client(a, &tls.Config{})}, uuid.Nil, true); err == nil {
		t.Fatal("accepted hidden TLS connection")
	}
}

func TestVisionUDP443RuntimeChange(t *testing.T) {
	for _, udp := range []bool{false, true} {
		c := defaults(false)
		c.flow, c.udpEnabled, c.packetEncoding = visionFlow, udp, "xudp"
		next, err := c.withValues(map[string]any{"flow": visionUDP443}, false)
		if err != nil {
			t.Fatal(err)
		}
		wantSame := !udp
		if c.sameRuntime(next) != wantSame || next.sameRuntime(c) != wantSame {
			t.Errorf("changing the UDP/443 policy with udpEnabled=%v: want sameRuntime=%v", udp, wantSame)
		}
		saved := configer.NewMemory(nil)
		node := settings{config: next}
		if err := node.OnSave(saved); err != nil {
			t.Fatal(err)
		}
		restored, err := readConfig(saved, false)
		if err != nil || restored.flow != visionUDP443 || restored.udpEnabled != udp || restored.packetEncoding != "xudp" {
			t.Fatalf("UDP/443 settings did not survive restore (udpEnabled=%v): %v", udp, err)
		}
	}
}

func TestRealityServerName(t *testing.T) {
	cfg := defaults(true)
	cfg.security, cfg.target, cfg.privateKeySecret = "reality", "backend.test:443", "server-key"
	for _, name := range []string{"Relay.Example", "xn--bcher-kva.example"} {
		cfg.serverName = name
		if err := cfg.validateProfile(); err != nil {
			t.Errorf("valid SNI %q: %v", name, err)
		}
	}
	for _, name := range []string{"", "127.0.0.1", "relay.test.", "relay..test", strings.Repeat("a", 64) + ".test", strings.Repeat("abc.", 63) + "test"} {
		cfg.serverName = name
		if err := cfg.validateProfile(); err == nil {
			t.Errorf("accepted invalid SNI %q", name)
		}
	}
}

// Return a dialed client and its TLS peer after the VLESS request header.
func visionClientPeer(t *testing.T, flow string) (net.Conn, *tls.Conn, uuid.UUID) {
	t.Helper()
	site := httptest.NewTLSServer(nil)
	t.Cleanup(site.Close)
	raw, peer := net.Pipe()
	t.Cleanup(func() { _ = raw.Close(); _ = peer.Close() })
	id := uuid.Must(uuid.NewV4())
	client := clientNetwork{
		flow: flow, credential: id,
		tls:      site.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
		upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }},
	}
	client.tls.ServerName = "example.com"
	secure := tls.Server(peer, site.TLS)
	header := make(chan error, 1)
	go func() {
		req, err := wire.ReadRequest(secure)
		if err == nil && req.Flow != visionFlow {
			err = errors.New("incorrect Vision flow on the wire")
		}
		header <- err
	}()
	conn, err := client.Dial(t.Context(), "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := <-header; err != nil {
		t.Fatal(err)
	}
	return conn, secure, id
}

func readFirstVisionFrame(t *testing.T, peer net.Conn, id uuid.UUID) (content, padding []byte) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var header [21]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header[:16], id[:]) {
		t.Fatal("wrong user in initial Vision frame")
	}
	size := int(binary.BigEndian.Uint16(header[17:19]))
	body := make([]byte, size+int(binary.BigEndian.Uint16(header[19:])))
	if _, err := io.ReadFull(peer, body); err != nil {
		t.Fatal(err)
	}
	return body[:size], body[size:]
}

func TestVisionClearsFramePadding(t *testing.T) {
	conn, peer, id := visionClientPeer(t, visionUDP443)
	// The first six bytes of an inner ClientHello select nonempty TLS padding.
	prefix := []byte{22, 3, 1, 0, 100, 1}
	done := make(chan error, 1)
	go func() { _, err := conn.Write(prefix); done <- err }()
	payload, padding := readFirstVisionFrame(t, peer, id)
	if err := <-done; err != nil || !bytes.Equal(payload, prefix) {
		t.Fatal("incomplete ClientHello prefix", err)
	}
	if len(padding) == 0 || !bytes.Equal(padding, make([]byte, len(padding))) {
		t.Fatal("expected cleared frame padding")
	}
}

func TestVisionRejectsWrongPeerWithoutReportingUUID(t *testing.T) {
	conn, peer, id := visionClientPeer(t, visionFlow)
	wrong := id
	wrong[15] ^= 1
	go func() {
		_, _ = peer.Write(append([]byte{wire.Version, 0}, wrong[:8]...))
		_, _ = peer.Write(append(wrong[8:], 1, 0, 1, 0, 0, 'x'))
	}()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	n, err := conn.Read(b[:])
	if n != 0 || err == nil || err.Error() != "incorrect Vision user" {
		t.Fatal("expected a credential-free error for the incorrect peer UUID")
	}
	if n, next := conn.Read(b[:]); n != 0 || next != err {
		t.Fatal("decoder could resume after a wrong UUID")
	}
}

func TestVisionReaderSkipsPaddingOnlyContinueFrames(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()  //nolint:errcheck
	defer peer.Close() //nolint:errcheck
	_ = raw.SetReadDeadline(time.Now().Add(time.Second))
	id := uuid.Must(uuid.NewV4())
	reader := &visionPeerConn{Conn: raw, prefix: id[:]}
	// The empty End frame still switches the decoder to unframed data.
	end := []byte{1, 0, 0, 0, 1, 0, 'z'}
	dataFrame := []byte{0, 0, 1, 0, 1, 'x', 0}
	first := []byte{0, 0, 0, 0, 0}
	go func() {
		_, _ = peer.Write(id[:])
		for _, frame := range [][]byte{first, {0, 0, 0, 0, 2, 0, 0}, first, dataFrame, end} {
			_, _ = peer.Write(frame[:2])
			_, _ = peer.Write(frame[2:])
		}
		_ = peer.Close()
	}()
	// Read one byte at a time to exercise partial headers and frame bodies.
	got, err := io.ReadAll(iotest.OneByteReader(reader))
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Join([][]byte{id[:], first, dataFrame, end}, nil)
	if !bytes.Equal(got, want) {
		t.Fatal("padding filter changed the user, payload, or end of the stream")
	}
}

func TestVisionInterruptedWriteCountsCompleteFrames(t *testing.T) {
	conn, peer, id := visionClientPeer(t, visionFlow)
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		n   int
		err error
	}
	data := bytes.Repeat([]byte("upload"), 32*1024)
	done := make(chan result, 1)
	go func() {
		n, err := conn.Write(data)
		done <- result{n, err}
	}()
	body, _ := readFirstVisionFrame(t, peer, id)
	size := len(body)
	if size == 0 || size >= len(data) || !bytes.Equal(body, data[:size]) {
		t.Fatal("expected the first part of the upload")
	}
	if err := peer.NetConn().Close(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err == nil || got.n != size {
		t.Fatalf("interrupted write = %d, %v; peer received %d payload bytes", got.n, got.err, size)
	}
}

func TestVisionResumesPartialHeaderAfterDeadline(t *testing.T) {
	conn, peer, id := visionClientPeer(t, visionFlow)
	first := make(chan error, 1)
	go func() {
		// Split the first Vision header after its UUID.
		_, err := peer.Write(append([]byte{wire.Version, 0}, id[:]...))
		first <- err
	}()
	var b [1]byte
	read := make(chan error, 1)
	go func() { _, err := conn.Read(b[:]); read <- err }()
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("client did not read the first TLS record")
	}
	if err := conn.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial header read = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not interrupt the read")
	}
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = peer.Write([]byte{1, 0, 1, 0, 0, 'x'}) }()
	if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 'x' {
		t.Fatalf("read after deadline reset = %q, %v", b, err)
	}
}

// A normal TLS service can receive the fallback ClientHello. It must never
// receive a UUID or an application byte when the REALITY proof is incorrect.
func TestRealityAuthentication(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := realityProfile{
		privateKey: key.Bytes(), serverName: "relay.test", target: "target.private:443",
		realityPolicy: realityPolicy{
			names: map[string]bool{"relay.test": true}, ids: map[[8]byte]bool{{1}: true},
			minVersion: []byte{1, 8, 4}, maxVersion: []byte{1, 8, 4},
		},
	}
	for name, preset := range realityFingerprints {
		for _, tc := range []struct {
			name  string
			id    byte
			key   *ecdh.PublicKey
			valid bool
		}{
			{"match", 1, key.PublicKey(), true}, {"wrong-key", 1, other.PublicKey(), false}, {"wrong-id", 2, key.PublicKey(), false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				proxy := dialNetwork{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					if address != server.target || network != "tcp" {
						return nil, errors.New("unexpected graph dial")
					}
					return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
				}}
				a, b := net.Pipe()
				defer a.Close() //nolint:errcheck
				done := make(chan error, 1)
				go func() {
					defer b.Close() //nolint:errcheck
					c, err := server.server(ctx, b, &proxy)
					if err == nil {
						var first [1]byte
						_, err = io.ReadFull(c, first[:])
						if err == nil && first[0] != 42 {
							err = errors.New("wrong first byte")
						}
					}
					done <- err
				}()
				client := realityProfile{serverName: server.serverName, shortID: [8]byte{tc.id}, publicKey: tc.key, fingerprint: preset.hello}
				c, err := client.client(ctx, a)
				if (err == nil) != tc.valid {
					t.Errorf("handshake = %v, want success %v", err, tc.valid)
				}
				if err == nil {
					_ = c.SetDeadline(time.Now().Add(time.Second))
					_, err = c.Write([]byte{42})
					if err != nil {
						t.Error(err)
					}
				}
				_ = a.Close()
				select {
				case err = <-done:
					if (err == nil) != tc.valid {
						t.Errorf("server result %v", err)
					}
				case <-ctx.Done():
					t.Fatal("server retained a failed session")
				}
			})
		}
	}
}

func TestRealityHandshakeCancellation(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, preset := range realityFingerprints {
		t.Run(name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close() //nolint:errcheck
			defer peer.Close()   //nolint:errcheck
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				p := realityProfile{serverName: "relay.test", publicKey: key.PublicKey(), fingerprint: preset.hello}
				_, err := p.client(ctx, client)
				done <- err
			}()
			// Wait for the ClientHello before cancelling the blocked handshake.
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var first [1]byte
			if _, err := io.ReadFull(peer, first[:]); err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("handshake returned %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("handshake did not stop")
			}
		})
	}
}

func TestVisionFullDuplex(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	id := uuid.Must(uuid.NewV4())
	server := inbound{tls: site.TLS, users: map[uuid.UUID]account{id: {Flow: visionFlow}}, proxy: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close() //nolint:errcheck
			_, _ = io.Copy(b, b)
		}()
		return a, nil
	}}}
	done := make(chan struct{})
	client := clientNetwork{flow: visionFlow, credential: id, tls: site.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer close(done); server.serve(t.Context(), b, time.Second) }()
		return a, nil
	}}}
	client.tls.ServerName = "example.com"
	conn, err := client.Dial(t.Context(), "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	data := bytes.Repeat([]byte("duplex"), 1<<15)
	sent := make(chan error, 1)
	go func() { _, err := conn.Write(data); sent <- err }()
	received := make([]byte, len(data))
	if _, err = io.ReadFull(conn, received); err != nil || !bytes.Equal(data, received) {
		t.Fatal("incomplete echo", err)
	}
	if err = <-sent; err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server retained closed connection")
	}
}

func TestStreamTLSVerification(t *testing.T) {
	// The test server's certificate is absent from the client's root pool.
	for _, transport := range []string{"ws", "grpc", "xhttp", "encrypted"} {
		t.Run(transport, func(t *testing.T) {
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("received HTTP before certificate verification") }))
			peer.EnableHTTP2 = true
			peer.StartTLS()
			defer peer.Close()
			n := clientNetwork{address: peer.Listener.Addr().String(), tls: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool(), ServerName: "example.com"}, upstream: &dialNetwork{dial: new(net.Dialer).DialContext}}
			if transport == "encrypted" {
				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				cfg := defaults(false)
				cfg.encryption = encPrefix + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
				n.encryption, err = cfg.encryptionClient()
				if err != nil {
					t.Fatal(err)
				}
			} else {
				n.stream = streamtransport.Profile{Network: transport, Host: "example.com", Path: "/path", ServiceName: "Tunnel", Mode: "stream-one"}
				n.tls.NextProtos = []string{n.stream.ALPN()}
			}
			initTestHTTPPools(t, &n)
			c, err := n.Dial(t.Context(), "tcp", "example.test:443")
			if c != nil {
				_ = c.Close()
			}
			var untrusted x509.UnknownAuthorityError
			if !errors.As(err, &untrusted) {
				t.Fatalf("expected untrusted CA, got %v", err)
			}
		})
	}
}

func TestSplitDownloadFailureAfterUploadTLS(t *testing.T) {
	peer := httptest.NewUnstartedServer(nil)
	peer.EnableHTTP2 = true
	peer.StartTLS()
	defer peer.Close()
	clientTLS := peer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	clientTLS.ServerName = "example.com"
	clientTLS.NextProtos = []string{"h2"}
	synctest.Test(t, func(t *testing.T) {
		up, remote := net.Pipe()
		defer remote.Close() //nolint:errcheck
		// Consume HTTP/2 setup frames until the failed download closes the carrier.
		drained := make(chan error, 1)
		go func() { _, err := io.Copy(io.Discard, tls.Server(remote, peer.TLS)); drained <- err }()
		refused := errors.New("download connection refused")
		var failedAt time.Time
		n := clientNetwork{
			tls: clientTLS, address: "up.test:443", downloadAddress: "down.test:443",
			stream: streamtransport.Profile{Network: "xhttp", Mode: "stream-up", Host: "relay.test", Path: "/"},
			upstream: &dialNetwork{dial: func(_ context.Context, _, address string) (net.Conn, error) {
				if address == "up.test:443" {
					return up, nil
				}
				failedAt = time.Now()
				return nil, refused
			}},
		}
		initTestHTTPPools(t, &n)
		_, err := n.Dial(t.Context(), "tcp", "target.test:443")
		if !errors.Is(err, refused) || time.Since(failedAt) != 0 {
			t.Fatalf("failed split dial returned %v after %v", err, time.Since(failedAt))
		}
		if err := <-drained; err != nil {
			t.Fatal(err)
		}
	})
}

func TestStreamConfigRestoreAndRestrictions(t *testing.T) {
	for _, server := range []bool{true, false} {
		for _, network := range []string{"ws", "grpc", "http", "httpupgrade", "xhttp", "stream-up", "packet-up"} {
			for _, builtin := range []bool{true, false} {
				fields := map[string]any{"udpEnabled": true, "network": network, "host": "relay.test", "path": "/relay", "serviceName": "Graph", "xhttpMode": "stream-one", "tlsEnabled": builtin}
				if network == "http" || network == "httpupgrade" {
					if !server {
						fields["requestHeaders"] = "X-Test: graph\u00a0"
					}
					if network == "http" {
						fields["httpMethod"] = "PATCH"
					}
				}
				if network == "packet-up" || network == "stream-up" {
					fields["network"] = "xhttp"
					fields["xhttpMode"] = network
					fields["downloadHost"] = "down.example"
					fields["downloadPath"] = "/down"
					if !server {
						fields["downloadAddress"] = "down.example:443"
					}
					if network == "packet-up" {
						fields["scMaxEachPostBytes"] = 512
					}
				}
				cfg, err := readConfig(configer.NewMemory(fields), server)
				if err != nil {
					t.Fatal(err)
				}
				if headers, ok := fields["requestHeaders"]; ok && cfg.stream.Headers != headers {
					t.Fatalf("changed request header value: %q", cfg.stream.Headers)
				}
				explicit, err := cfg.withValues(map[string]any{"alpn": cfg.runtimeStream().ALPN()}, false)
				if err != nil || !cfg.sameRuntime(explicit) {
					t.Fatal("explicit transport ALPN would replace active streams", err)
				}
				saved := configer.NewMemory(nil)
				if err := (&settings{config: cfg}).OnSave(saved); err != nil {
					t.Fatal(err)
				}
				restored, err := readConfig(saved, server)
				if err != nil || !cfg.sameRuntime(restored) {
					t.Fatal("lost transport on restore", err)
				}
				invalidEdits := []map[string]any{{"network": ""}, {"security": "reality"}, {"flow": visionFlow}}
				if network == "http" || network == "httpupgrade" {
					invalidEdits = append(invalidEdits, map[string]any{network + "Settings": map[string]any{"path": "/other"}})
				}
				for _, bad := range invalidEdits {
					if _, err := cfg.withValues(bad, false); err == nil {
						t.Fatal("accepted incompatible profile edit", bad)
					}
					invalid := maps.Clone(fields)
					maps.Copy(invalid, bad)
					if _, err := readConfig(configer.NewMemory(invalid), server); err == nil {
						t.Fatal("accepted incompatible stored profile", bad)
					}
				}
			}
		}
	}
}

func TestEquivalentSplitDownloadRoute(t *testing.T) {
	for _, server := range []bool{false, true} {
		c := defaults(server)
		c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
		c.stream.Host, c.stream.Path = "relay.test", "/up"
		next := c
		next.stream.DownloadHost, next.stream.DownloadPath = "RELAY.test", "/up/"
		// Only the client opens a second carrier for an explicit download route.
		if c.sameRuntime(next) != server || next.sameRuntime(c) != server {
			t.Errorf("explicit download route with server=%v: sameRuntime = %v", server, c.sameRuntime(next))
		}
	}
}

func TestAutoModeEquivalentEdits(t *testing.T) {
	for _, tc := range []struct {
		name, security, download, mode string
	}{
		{"ordinary TLS", "", "", "packet-up"},
		{"REALITY", "reality", "", "stream-one"},
		{"split REALITY", "reality", "download.test:443", "stream-up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := defaults(false)
			c.stream.Network, c.stream.Host, c.stream.Mode = "xhttp", "relay.test", "auto"
			c.security, c.downloadAddress = tc.security, tc.download
			c.serverName = "relay.test"
			c.publicKey = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			if err := c.validateProfile(); err != nil {
				t.Fatal(err)
			}
			next := c
			next.stream.Mode = tc.mode
			if !c.sameRuntime(next) {
				t.Fatal("selecting the current mode would close active sessions")
			}
			next = c
			next.stream.MaxPostBytes = 4096
			if c.sameRuntime(next) != (tc.mode != "packet-up") {
				t.Fatalf("incorrect runtime comparison for a POST limit in %s", tc.mode)
			}
		})
	}
	server := defaults(true)
	server.stream.Network, server.stream.Host, server.stream.Mode = "xhttp", "relay.test", "auto"
	next := server
	next.stream.Mode = "packet-up"
	if server.sameRuntime(next) {
		t.Fatal("server must apply a change to its accepted modes")
	}
}

func TestDownloadRealityEquivalentEdits(t *testing.T) {
	c, err := defaults(false).withValues(map[string]any{
		"network": "xhttp", "host": "relay.test", "xhttpMode": "stream-up",
		"downloadSecurity": "reality", "downloadServerName": "download.test",
		"downloadPublicKey": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"downloadShortID":   "ab",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, value string
		equivalent bool
	}{
		{"downloadShortID", "AB00", true},
		{"downloadFingerprint", "chrome120", true},
		{"downloadShortID", "ab01", false},
		{"downloadFingerprint", "safari16", false},
	} {
		next, err := c.withValues(map[string]any{tc.key: tc.value}, false)
		if err != nil || c.sameRuntime(next) != tc.equivalent {
			t.Errorf("%s=%q: equivalent = %t, error = %v", tc.key, tc.value, c.sameRuntime(next), err)
		}
	}
}

func TestMKCPSeedAffectsOnlyMKCPRuntime(t *testing.T) {
	for _, network := range []string{"kcp", "raw", "ws", "grpc", "httpupgrade", "http", "xhttp", "quic"} {
		t.Run(network, func(t *testing.T) {
			c, err := defaults(false).withValues(map[string]any{
				"network": network, "tlsEnabled": network != "kcp", "mkcpSeed": "seed", "host": "vless.test",
			}, false)
			if err != nil {
				t.Fatal(err)
			}
			next, err := c.withValues(map[string]any{"mkcpSeed": "next"}, false)
			if err != nil {
				t.Fatal(err)
			}
			if same := c.sameRuntime(next); same != (network != "kcp") {
				t.Fatalf("same runtime after seed change = %v", same)
			}
			if next.values()["mkcpSeed"] != "next" {
				t.Fatal("seed was not retained")
			}
		})
	}
}

func TestXDriveUnsupported(t *testing.T) {
	for _, fields := range []map[string]any{
		{"network": "xdrive", "muxProtocol": "xray"},
		{"xdriveSettings": map[string]any{"service": "local"}},
	} {
		for _, server := range []bool{false, true} {
			if _, err := readConfig(configer.NewMemory(fields), server); !errors.Is(err, errXDriveUnsupported) {
				t.Errorf("restore %v, server=%t: got %v", fields, server, err)
			}
			if _, err := defaults(server).withValues(fields, false); !errors.Is(err, errXDriveUnsupported) {
				t.Errorf("edit %v, server=%t: got %v", fields, server, err)
			}
		}
	}
	if _, err := parseShare(shareBase + "type=xdrive"); !errors.Is(err, errXDriveUnsupported) {
		t.Errorf("XDRIVE share link: got %v", err)
	}
}

func TestMKCPRejectsNativePeerSettings(t *testing.T) {
	for _, key := range []string{"kcpSettings", "mkcpSettings", "finalmask"} {
		t.Run(key, func(t *testing.T) {
			fields := map[string]any{
				"network": "kcp", "tlsEnabled": false, "mkcpSeed": "seed", key: map[string]any{},
			}
			for _, server := range []bool{false, true} {
				if _, err := readConfig(configer.NewMemory(fields), server); err == nil || !strings.Contains(err.Error(), key) {
					t.Errorf("restored mKCP profile, server = %v: expected an error for %s, got %v", server, key, err)
				}
				if _, err := defaults(server).withValues(fields, false); err == nil || !strings.Contains(err.Error(), key) {
					t.Errorf("mKCP profile edit, server = %v: expected an error for %s, got %v", server, key, err)
				}
			}
		})
	}
}

func TestV2RayQUICProfile(t *testing.T) {
	for _, server := range []bool{false, true} {
		raw := defaults(server)
		c := raw
		c.stream.Network = "quic"
		if err := c.validateProfile(); err != nil {
			t.Fatal(err)
		}
		if c.sameRuntime(raw) {
			t.Fatal("changing QUIC to raw must replace the graph transport")
		}
		explicit := c
		explicit.alpn = "h3"
		explicit.stream.Path = "/unused"
		if !c.sameRuntime(explicit) {
			t.Fatal("equivalent QUIC settings would close active streams")
		}
		udp, err := c.withValues(map[string]any{"udpEnabled": true}, false)
		if err != nil || c.sameRuntime(udp) {
			t.Fatal("enabling UDP on QUIC", err)
		}
		restored, err := readConfig(configer.NewMemory(udp.values()), server)
		if err != nil || !udp.sameRuntime(restored) {
			t.Fatal("restoring QUIC UDP", err)
		}
		flow := map[string]any{"flow": visionFlow}
		reverse := map[string]any{"reverseEnabled": true, "uuidSecret": "bridge-key"}
		encryption := map[string]any{"encryption": encPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
		if server {
			flow = map[string]any{"users": []formular.ArrayElementValue{{ID: "one", Values: map[string]any{"flow": visionFlow}}}}
			reverse = map[string]any{"users": []formular.ArrayElementValue{{ID: "one", Values: map[string]any{"reverseRole": roleBridge}}}}
			encryption = map[string]any{"decryption": encMethod + ".native.0s"}
		}
		for _, tc := range []struct {
			fields map[string]any
			want   string
		}{
			{map[string]any{"tlsEnabled": false}, "V2Ray QUIC requires"},
			{map[string]any{"security": "reality"}, "V2Ray QUIC requires"},
			{encryption, "V2Ray QUIC requires"},
			{map[string]any{"muxProtocol": "yamux"}, "mux requires raw"},
			{reverse, "reverse requires raw"},
			{flow, "unsupported VLESS flow"},
		} {
			if _, err := c.withValues(tc.fields, false); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("QUIC edit %v: want %q, got %v", tc.fields, tc.want, err)
			}
		}
		// Reject an unknown packet cipher in the V2Fly object.
		fields := map[string]any{"network": "quic", "quicSettings": map[string]any{"security": "unsupported"}}
		if _, err := readConfig(configer.NewMemory(fields), server); err == nil || !strings.Contains(err.Error(), "QUIC packet security") {
			t.Errorf("restored unsupported QUIC settings: %v", err)
		}
	}
}

func TestAdditionalPeerProfileLimits(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	reality := map[string]any{
		"security": "reality", "serverName": "vless.test", "shortId": "01",
		"publicKey": publicKey,
	}
	menuValues := func(t *testing.T, fields map[string]any) map[string]any {
		t.Helper()
		users, ok := fields["users"]
		if !ok {
			return fields
		}
		rows, err := storedRows(users)
		if err != nil {
			t.Fatal(err)
		}
		values := maps.Clone(fields)
		values["users"] = rows
		return values
	}
	for _, server := range []bool{false, true} {
		role := "client"
		encryptionField := "encryption"
		encryption := encPrefix + publicKey
		reverse := map[string]any{"reverseEnabled": true, "uuidSecret": "bridge-key"}
		realityFields := maps.Clone(reality)
		if server {
			role = "server"
			encryptionField = "decryption"
			encryption = "mlkem768x25519plus.native.0s"
			reverse = map[string]any{"users": []map[string]any{{"id": "user", "uuidSecret": "bridge-key", "reverseRole": roleBridge}}}
			delete(realityFields, "publicKey")
			realityFields["privateKeySecret"] = "reality-key"
			realityFields["realityTarget"] = "127.0.0.1:443"
		}
		check := func(name string, fields, feature map[string]any, message string) {
			t.Run(role+"/"+name, func(t *testing.T) {
				checkResult := func(step string, err error) {
					t.Helper()
					if message == "" {
						if err != nil {
							t.Fatalf("%s: %v", step, err)
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), message) {
						t.Fatalf("%s: got %v, want %q", step, err, message)
					}
				}
				checkEdit := func(order string, base, edit map[string]any) {
					t.Helper()
					cfg, err := readConfig(configer.NewMemory(base), server)
					if err != nil {
						t.Fatalf("%s base profile: %v", order, err)
					}
					_, err = cfg.withValues(menuValues(t, edit), false)
					checkResult(order+" edit", err)
				}
				checkEdit("feature first", feature, fields)
				checkEdit("feature second", fields, feature)
				stored := maps.Clone(fields)
				maps.Copy(stored, feature)
				_, err := readConfig(configer.NewMemory(stored), server)
				checkResult("restore", err)
			})
		}
		xrayMux := map[string]any{"muxProtocol": "xray"}
		for _, network := range []string{"ws", "grpc", "xhttp", "reality"} {
			carrier := map[string]any{"network": network, "host": "vless.test"}
			if network == "reality" {
				carrier = realityFields
			}
			singMuxError := ""
			if network == "xhttp" || network == "reality" {
				singMuxError = "sing-box mux requires raw, WebSocket, or gRPC"
			}
			check("sing-box mux/"+network, carrier, map[string]any{"muxProtocol": "yamux"}, singMuxError)
			check("Xray mux/"+network, carrier, xrayMux, "")
			check("reverse/"+network, reverse, carrier, "")
			if network != "reality" {
				cleartext := maps.Clone(carrier)
				cleartext["tlsEnabled"] = false
				check("reverse/cleartext "+network, reverse, cleartext, "reverse requires raw TCP")
			}
		}
		for _, tc := range []struct{ alpn, mode string }{
			{"http/1.1", "stream-up"},
			{"h2", "stream-up"},
			{"h3", "stream-one"},
		} {
			xhttp := map[string]any{"network": "xhttp", "host": "vless.test", "alpn": tc.alpn, "xhttpMode": tc.mode}
			check("Xray mux/XHTTP "+tc.alpn+" "+tc.mode, xhttp, xrayMux, "muxProtocol xray requires")
			check("reverse/XHTTP "+tc.alpn+" "+tc.mode, xhttp, reverse, "reverse requires raw TCP")
		}
		visionReality := maps.Clone(realityFields)
		if server {
			visionReality["users"] = []map[string]any{{"id": "user", "uuidSecret": "vision-key", "flow": visionFlow}}
		} else {
			visionReality["flow"] = visionFlow
		}
		check("Xray mux/REALITY with Vision", visionReality, xrayMux, "mux requires empty flow")
		reverseVision := maps.Clone(reverse)
		if server {
			reverseVision["users"] = []map[string]any{
				{"id": "bridge", "uuidSecret": "bridge-key", "reverseRole": roleBridge, "flow": visionFlow},
				{"id": "access", "uuidSecret": "access-key", "reverseRole": roleAccess, "flow": visionFlow},
			}
		} else {
			reverseVision["flow"] = visionFlow
		}
		encryptedRaw := map[string]any{encryptionField: encryption, "tlsEnabled": false}
		if server {
			encryptedRaw["decryptionSecret"] = "encryption-key"
		}
		check("encrypted RAW mux", encryptedRaw, xrayMux, "")
		check("encrypted RAW mux and UDP", encryptedRaw, map[string]any{"muxProtocol": "xray", "udpEnabled": true}, "")
		check("encrypted RAW sing mux", encryptedRaw, map[string]any{"muxProtocol": "yamux"},
			"mux with VLESS Encryption requires Xray mux")
		check("mKCP UDP", map[string]any{"network": "kcp", "tlsEnabled": false}, map[string]any{"udpEnabled": true}, "")
		check("mKCP encryption", map[string]any{"network": "kcp", "tlsEnabled": false}, encryptedRaw, "mKCP requires")
		encryptedConfig, err := readConfig(configer.NewMemory(encryptedRaw), server)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := encryptedConfig.withValues(menuValues(t, reverseVision), false); err != nil {
			t.Fatalf("enable reverse Vision with VLESS Encryption: %v", err)
		}
		_, err = readConfig(configer.NewMemory(reverseVision), server)
		if err == nil || !strings.Contains(err.Error(), "reverse Vision requires VLESS Encryption") {
			t.Errorf("reverse Vision without VLESS Encryption: %v", err)
		}
		maps.Copy(reverseVision, encryptedRaw)
		if _, err := readConfig(configer.NewMemory(reverseVision), server); err != nil {
			t.Fatalf("restore reverse Vision with VLESS Encryption: %v", err)
		}
		for _, network := range []string{"ws", "grpc", "xhttp", "raw"} {
			encrypted := map[string]any{encryptionField: encryption, "network": network, "host": "vless.test"}
			if server {
				encrypted["decryptionSecret"] = "encryption-key"
			}
			if network == "raw" {
				encrypted["headerType"] = "http"
			}
			udpError := ""
			if network != "ws" {
				udpError = "UDP with VLESS Encryption requires WebSocket or raw TCP without an HTTP header"
			}
			check("encrypted UDP/"+network, encrypted, map[string]any{"udpEnabled": true}, udpError)
			check("encrypted mux/"+network, encrypted, xrayMux, "mux with VLESS Encryption requires Xray mux")
		}
	}
	for _, encoding := range []string{"native", "xudp", "packetaddr"} {
		t.Run("client/REALITY UDP/"+encoding, func(t *testing.T) {
			fields := maps.Clone(reality)
			fields["udpEnabled"] = true
			fields["packetEncoding"] = encoding
			for _, flow := range []string{"", visionFlow, visionUDP443} {
				fields["flow"] = flow
				want := encoding == "xudp" || encoding == "native" && flow == ""
				if _, err := readConfig(configer.NewMemory(fields), false); (err == nil) != want {
					t.Errorf("restore flow %q: got %v, want success %t", flow, err, want)
				}
				if _, err := defaults(false).withValues(fields, false); (err == nil) != want {
					t.Errorf("edit flow %q: got %v, want success %t", flow, err, want)
				}
			}
		})
	}
	t.Run("server/multiple bridges", func(t *testing.T) {
		users := []map[string]any{
			{"id": "first", "uuidSecret": "first-key", "reverseRole": roleBridge},
			{"id": "second", "uuidSecret": "second-key", "reverseRole": roleAccess},
		}
		values := map[string]any{"users": users}
		cfg, err := readConfig(configer.NewMemory(values), true)
		if err != nil {
			t.Fatalf("one bridge and one access user: %v", err)
		}
		users[1]["reverseRole"] = roleBridge
		users = append(users, map[string]any{"id": "access", "uuidSecret": "access-key", "reverseRole": roleAccess})
		values["users"] = users
		for _, tc := range []struct {
			first, second, access, message string
		}{
			{"", "", "", "reverse bridge tags must be unique"},
			{"west", "west", "west", "reverse bridge tags must be unique"},
			{"west", "", "west", "each bridge needs a reverse tag"},
			{"west", "east", "", "each access user needs a reverse tag"},
			{"west", "east", "north", ""},
			{"west", "east", "east", ""},
		} {
			users[0]["reverseTag"], users[1]["reverseTag"], users[2]["reverseTag"] = tc.first, tc.second, tc.access
			edited, editErr := cfg.withValues(menuValues(t, values), false)
			restored, restoreErr := readConfig(configer.NewMemory(values), true)
			if tc.message == "" {
				if editErr != nil || restoreErr != nil || !edited.sameRuntime(restored) {
					t.Fatalf("valid multiple-bridge routes: edit %v, restore %v", editErr, restoreErr)
				}
				saved, err := readConfig(configer.NewMemory(edited.values()), true)
				if err != nil || !saved.sameRuntime(edited) {
					t.Fatalf("saved reverse tags changed on reload: %v", err)
				}
				continue
			}
			if editErr == nil || !strings.Contains(editErr.Error(), tc.message) {
				t.Errorf("editing profile: got %v, want %q", editErr, tc.message)
			}
			if restoreErr == nil || !strings.Contains(restoreErr.Error(), tc.message) {
				t.Errorf("restoring profile: got %v, want %q", restoreErr, tc.message)
			}
		}
	})
}
