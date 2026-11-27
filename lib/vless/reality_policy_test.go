package vless

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	utls "github.com/metacubex/utls"
)

func TestRealityClientVersionCipherPreference(t *testing.T) {
	for name, fingerprint := range realityFingerprints {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer func() {
				_ = client.Close()
				_ = server.Close()
			}()
			conn := utls.UClient(client, &utls.Config{ServerName: "reality.test"}, fingerprint.hello)
			if err := conn.BuildHandshakeState(); err != nil {
				t.Fatal(err)
			}
			suites := conn.HandshakeState.Hello.CipherSuites
			// 1.8.3 skips GREASE and chooses the cipher family from the first known suite.
			i := slices.IndexFunc(suites, func(id uint16) bool {
				return id&0x0f0f != 0x0a0a || byte(id>>8) != byte(id)
			})
			if i < 0 || suites[i] != utls.TLS_AES_128_GCM_SHA256 {
				t.Fatalf("REALITY 1.8.3 fingerprint must prefer AES-GCM, got suites %x", suites)
			}
		})
	}
}

func TestRealityListenerPolicy(t *testing.T) {
	c, err := defaults(true).withValues(map[string]any{"security": "reality", "realityTarget": "target.test:443", "serverName": "one.test", "shortId": "aa"}, true)
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := c.withValues(map[string]any{"serverNames": []string{"one.test"}, "shortIds": []any{"AA00"}}, true)
	if err != nil || !c.sameRuntime(migrated) {
		t.Fatalf("scalar migration: %v", err)
	}
	fields := map[string]any{"serverNames": "one.test\ntwo.test", "shortIds": "aa\n\"\"", "minClientVer": "1.0", "maxClientVer": "2", "maxTimeDiff": 500}
	list, err := c.withValues(fields, false)
	if err != nil {
		t.Fatal(err)
	}
	saved := configer.NewMemory(nil)
	node := settings{config: list}
	if err = node.OnSave(saved); err != nil {
		t.Fatal(err)
	}
	restored, err := readConfig(saved, true)
	if err != nil || !restored.sameRuntime(list) {
		t.Fatalf("restore: %v", err)
	}
	reordered, err := list.withValues(map[string]any{"serverNames": []any{"two.test", "one.test"}, "shortIds": []any{"", "AA0000"}, "minClientVer": "1.0.0"}, true)
	if err != nil || !list.sameRuntime(reordered) || c.sameRuntime(list) {
		t.Fatalf("effective selections: %v", err)
	}
	for _, invalid := range []map[string]any{
		{"shortIds": []string(nil)}, {"serverNames": []string(nil)},
		{"shortIds": []any{}}, {"shortIds": []any{false}}, {"shortIds": "a"}, {"serverNames": []any{}}, {"serverNames": []any{"one.test", "*"}},
		{"minClientVer": "256"}, {"maxClientVer": "1.2.3.4"}, {"minClientVer": "3"}, {"maxClientVer": "1."}, {"maxTimeDiff": -1}, {"mldsa65Seed": "raw"},
	} {
		if _, err := list.withValues(invalid, true); err == nil {
			t.Errorf("accepted %v", invalid)
		}
	}
}

func TestRealityHandshakeBoundaries(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	server := realityProfile{privateKey: key.Bytes(), realityPolicy: realityPolicy{
		names: map[string]bool{"relay.test": true}, ids: map[[8]byte]bool{{}: true},
		minVersion: []byte{1, 2, 255}, maxVersion: []byte{1, 3, 1}, maxTimeDiff: time.Second,
	}}
	client := realityProfile{publicKey: key.PublicKey(), serverName: "relay.test", fingerprint: realityFingerprints["chrome120"].hello}
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name    string
		version [3]byte
		clock   time.Duration
		limit   time.Duration
		ok      bool
	}{
		{"lower version and past clock boundary", [3]byte{1, 2, 255}, -time.Second, time.Second, true},
		{"upper version and future clock boundary", [3]byte{1, 3, 1}, time.Second, time.Second, true},
		{"below version", [3]byte{1, 2, 254}, 0, time.Second, false},
		{"above version", [3]byte{1, 3, 2}, 0, time.Second, false},
		{"one millisecond too early", [3]byte{1, 3}, -time.Second, 999 * time.Millisecond, false},
		{"one millisecond too late", [3]byte{1, 3}, time.Second, 999 * time.Millisecond, false},
		{"disabled clock check", [3]byte{1, 3}, 24 * time.Hour, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			a, b := net.Pipe()
			defer a.Close() //nolint:errcheck
			cfg := server.serverConfig()
			cfg.Time = func() time.Time { return now }
			cfg.MaxTimeDiff = tc.limit
			cfg.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", site.Listener.Addr().String())
			}
			done := make(chan error, 1)
			go func() {
				defer b.Close() //nolint:errcheck
				_, err := utls.RealityServer(ctx, b, cfg)
				done <- err
			}()
			_, err := client.clientHello(ctx, a, tc.version, now.Add(tc.clock))
			if (err == nil) != tc.ok {
				t.Errorf("client handshake: %v", err)
			}
			_ = a.Close()
			select {
			case err := <-done:
				if (err == nil) != tc.ok {
					t.Errorf("server handshake: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("server retained handshake")
			}
		})
	}
}

func TestRealityKeyEncoding(t *testing.T) {
	verify, _ := mldsa65.NewKeyFromSeed(&[32]byte{7})
	encoding := base64.RawURLEncoding
	fields := map[string]any{
		"security": "reality", "serverName": "relay.test",
		"publicKey":     encoding.EncodeToString(make([]byte, 32)),
		"mldsa65Verify": encoding.EncodeToString(verify.Bytes()),
	}
	client, err := defaults(false).withValues(fields, true)
	if err != nil {
		t.Fatal(err)
	}
	for field, key := range map[string]string{"publicKey": client.publicKey, "mldsa65Verify": client.verifyKey} {
		for reason, invalid := range map[string]string{
			"line break": key[:4] + "\r\n" + key[4:],
			"padding":    key + "=",
			"truncated":  key[:len(key)-1],
		} {
			if _, err := client.withValues(map[string]any{field: invalid}, false); err == nil {
				t.Errorf("%s accepted a key with %s", field, reason)
			}
		}
	}
}

func TestRealityCertificateVerification(t *testing.T) {
	pub, private := mldsa65.NewKeyFromSeed(&[32]byte{7})
	hello, reply := []byte("client hello"), []byte("server hello")
	authKey := []byte("test session key")
	edKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	mac := hmac.New(sha512.New, authKey)
	mac.Write(edKey)
	cert := &x509.Certificate{PublicKey: edKey, Signature: mac.Sum(nil)}
	p := realityProfile{verifyKey: pub}
	if p.verifyCertificate(cert, authKey, hello, reply) {
		t.Fatal("accepted a certificate without the required signature")
	}
	mac.Write(hello)
	mac.Write(reply)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(private, mac.Sum(nil), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	cert.Extensions = []pkix.Extension{{Value: sig}}
	if !p.verifyCertificate(cert, authKey, hello, reply) {
		t.Fatal("rejected both valid proofs")
	}
	if p.verifyCertificate(cert, authKey, reply, hello) {
		t.Fatal("accepted a signature for a different handshake")
	}
	cert.Signature[0] ^= 1
	if p.verifyCertificate(cert, authKey, hello, reply) {
		t.Fatal("signature bypassed X25519 authentication")
	}
}

func TestRealityDownloadVerificationKey(t *testing.T) {
	upload, _ := mldsa65.NewKeyFromSeed(&[32]byte{1})
	download, _ := mldsa65.NewKeyFromSeed(&[32]byte{2})
	q := base64.RawURLEncoding
	c, err := defaults(false).withValues(map[string]any{
		"security": "reality", "serverName": "up.test", "publicKey": q.EncodeToString(make([]byte, 32)),
		"mldsa65Verify": q.EncodeToString(upload.Bytes()), "network": "xhttp", "xhttpMode": "stream-up", "host": "up.test",
		"downloadAddress": "down.test:443",
	}, true)
	if err != nil || c.downloadProfile().verifyKey != c.verifyKey {
		t.Fatal("download did not inherit upload key", err)
	}
	next, err := c.withValues(map[string]any{"downloadSecurity": "reality", "downloadServerName": "down.test", "downloadPublicKey": c.publicKey}, false)
	if err != nil || next.downloadProfile().verifyKey != "" {
		t.Fatal("explicit download inherited upload key", err)
	}
	if _, err := next.withValues(map[string]any{"downloadMldsa65Verify": "invalid"}, false); err == nil {
		t.Fatal("accepted an invalid download key")
	}
	signed, err := next.withValues(map[string]any{"downloadMldsa65Verify": q.EncodeToString(download.Bytes())}, false)
	if err != nil || next.sameRuntime(signed) {
		t.Fatal("download key rotation did not replace runtime", err)
	}
	restored, err := parseShare(shareBase + signed.shareQuery().Encode())
	if err != nil || restored.verifyKey != c.verifyKey || restored.downloadProfile().verifyKey != signed.downloadVerifyKey {
		t.Fatal("share lost a verification key", err)
	}
}
