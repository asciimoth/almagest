package vless

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
)

func TestRawClientNegotiatedProfiles(t *testing.T) {
	const id = "c6bfe381-924f-4b3b-96b1-140084e8249a"
	upstream := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	t.Cleanup(func() { _ = upstream.Close() })
	create := func(options RawClientOptions) *clientNetwork {
		t.Helper()
		bind, err := PrepareRawClient(id, options)
		if err != nil {
			t.Fatal(err)
		}
		client, err := bind(upstream)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		network := client.(*gonnect.DetachedNetwork).GetWrapped().(*clientNetwork)
		if network.upstream != upstream || !network.udpEnabled ||
			network.packetEncoding != "xudp" || network.credential.String() != id {
			t.Fatal("wrong carrier, packet mode or identity")
		}
		return network
	}
	// Real gateway profiles can omit the short ID and server name even on
	// an IP endpoint. Keep the endpoint fallback local to negotiated clients.
	opts := RawClientOptions{Address: "192.0.2.2:443", Security: "reality", Fingerprint: "firefox", Flow: visionFlow,
		PublicKey: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}
	client := create(opts)
	if client.tls != nil || client.reality == nil || client.reality.serverName != "192.0.2.2" ||
		client.reality.fingerprint != realityFingerprints["firefox120"].hello || client.flow != visionFlow {
		t.Fatal("missing REALITY settings")
	}
	opts.ServerName, opts.ShortID = "relay.example", "01ab"
	client = create(opts)
	if client.reality.serverName != opts.ServerName || client.reality.shortID != [8]byte{1, 0xab} {
		t.Fatal("explicit REALITY settings lost")
	}
	client = create(RawClientOptions{
		Address: "relay.example:443", Security: "tls", ALPN: []string{"h2", "http/1.1"},
		Flow: visionFlow, PinnedPeerCertSHA256: strings.Repeat("00", 32),
	})
	if client.tls == nil || client.tls.VerifyConnection == nil || client.tls.MinVersion != tls.VersionTLS13 ||
		!slices.Equal(client.tls.NextProtos, []string{"h2", "http/1.1"}) {
		t.Fatal("missing TLS settings")
	}
	for _, opts := range []RawClientOptions{
		{Security: "unknown"},
		{Security: "reality"},
		{Security: "tls", ServerName: "https://relay.example"},
		{Security: "tls", ALPN: []string{"h2", ""}},
		{Security: "tls", ALPN: []string{"h2,http/1.1"}},
		{Security: "tls", PinnedPeerCertSHA256: "invalid"},
		{Flow: visionFlow},
		{Encryption: "unknown"},
	} {
		opts.Address = "relay.example:443"
		if _, err := PrepareRawClient(id, opts); err == nil || strings.Contains(err.Error(), id) {
			t.Fatal("invalid outbound accepted or UUID disclosed")
		}
	}
	bind, err := PrepareRawClient(id, RawClientOptions{Address: "relay.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := bind(upstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Close(); err != nil || links.NetworkIsReady(plain) || !links.NetworkIsReady(upstream) {
		t.Fatal("closing a client must leave the carrier available")
	}
	for _, unavailable := range []links.NetworkCloser{nil, plain} {
		if _, err := bind(unavailable); err == nil {
			t.Fatal("bound VLESS to an unavailable carrier")
		}
	}
}

// Some Amnezia profiles omit both the server name and the short ID.
// Require a real REALITY exchange with no SNI before reading the Vision
// header. Merely constructing the client cannot detect an incompatible hello.
func TestRawClientRealityWithoutSNI(t *testing.T) {
	site := httptest.NewTLSServer(nil)
	defer site.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "192.0.2.2:443"
	const destination = "example.test:443"
	id := uuid.Must(uuid.NewV4())
	bind, err := PrepareRawClient(id.String(), RawClientOptions{
		Address: endpoint, Security: "reality", Flow: visionFlow, Fingerprint: "firefox",
		PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close(); _ = peer.Close() }()
	upstream := gonnect.DetachNetwork(&dialNetwork{dial: func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != endpoint {
			return nil, errors.New("unexpected REALITY dial")
		}
		return raw, nil
	}}, nil, nil)
	defer func() { _ = upstream.Close() }()
	client, err := bind(upstream)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	server := realityProfile{
		privateKey: key.Bytes(), target: site.Listener.Addr().String(),
		realityPolicy: realityPolicy{names: map[string]bool{"": true}, ids: map[[8]byte]bool{{}: true}},
	}
	done := make(chan error, 1)
	go func() {
		defer func() { _ = peer.Close() }()
		conn, err := server.server(ctx, peer, &dialNetwork{dial: (&net.Dialer{}).DialContext})
		if err == nil {
			var req *wire.Request
			req, err = wire.ReadRequest(conn)
			if err == nil && (req.UUID != id || req.Flow != visionFlow || req.Destination.String() != destination) {
				err = errors.New("incorrect VLESS request")
			}
		}
		done <- err
	}()
	conn, err := client.Dial(ctx, "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
