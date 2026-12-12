package vless

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	gonnectdns "github.com/asciimoth/gonnect/dns"
	"golang.org/x/crypto/cryptobyte"
)

func TestECHInnerCertificate(t *testing.T) {
	key := newECHTestKey(t)
	list, err := echShareList([]tls.EncryptedClientHelloKey{key})
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeECHConfigList(list)
	if err != nil {
		t.Fatal(err)
	}
	route := &echPacketRoute{packetDial: func(context.Context, string, string) (gonnect.PacketConn, error) {
		return echTestUDP(t, "config.test.", record, 10), nil
	}}
	bootstrap := newECHTestDNS(t, func(req *gonnectdns.Message) (*gonnectdns.Message, error) {
		return echBootstrapTestAnswer(t, req, "bootstrap.test.", record, 10), nil
	})
	negotiated := make(chan tls.ConnectionState, 1)
	site := httptest.NewUnstartedServer(nil)
	site.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key},
		VerifyConnection: func(state tls.ConnectionState) error {
			if err := requireECH(state); err != nil {
				return err
			}
			negotiated <- state
			return nil
		},
	}
	site.StartTLS()
	t.Cleanup(site.Close)
	leaf := site.Certificate()
	inner := leaf.DNSNames[0]
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	base := &nodekit.Base{Runtime: downloadTLSRuntime{store: downloadTestPolicy{
		configFor: func(name string) tls.Config { return tls.Config{RootCAs: roots, ServerName: name} },
	}}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dial := func(c config) (tls.ConnectionState, error) {
		cfg, _, err := c.tlsSettings(base)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		discovery, err := newECHDiscovery(nil, c.echConfigList, c.tlsServerName(), bootstrap)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		cfg, err = discovery.tlsConfig(ctx, route, cfg)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		dialer := tls.Dialer{Config: cfg}
		conn, err := dialer.DialContext(ctx, "tcp", site.Listener.Addr().String())
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close() //nolint:errcheck
		return conn.(*tls.Conn).ConnectionState(), nil
	}
	c := defaults(false)
	c.serverName = inner + "."
	var state tls.ConnectionState
	for _, test := range []struct{ name, setting string }{
		{"static ECH", list},
		{"resolver URL", "config.test+udp://resolver.test"},
		{"Bootstrap DNS", "bootstrap.test+bootstrap-dns"},
	} {
		c.echConfigList = test.setting
		client, err := dial(c)
		if err != nil || !client.ECHAccepted || client.ServerName != inner {
			t.Fatalf("%s: client negotiated ECH=%t with name %q: %v", test.name, client.ECHAccepted, client.ServerName, err)
		}
		select {
		case state = <-negotiated:
			if !state.ECHAccepted || state.ServerName != inner {
				t.Fatalf("%s: listener negotiated ECH=%t with name %q", test.name, state.ECHAccepted, state.ServerName)
			}
		case <-ctx.Done():
			t.Fatalf("%s: listener did not verify ECH during the handshake", test.name)
		}
	}
	c.echConfigList = list
	c.serverName = "wrong.test"
	c.certPins = fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	if _, err := dial(c); !errors.As(err, new(x509.HostnameError)) {
		t.Fatalf("expected the inner hostname check to reject the pinned leaf, got %v", err)
	}

	c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
	c.downloadSecurity, c.downloadServerName = "tls", inner
	c.downloadCertPins = c.certPins
	cfg, _, err := c.downloadTLSSettings(base)
	if err != nil {
		t.Fatal(err)
	}
	state.PeerCertificates = []*x509.Certificate{leaf}
	if err := cfg.VerifyConnection(state); err != nil {
		t.Fatalf("download TLS rejected the negotiated inner name: %v", err)
	}
	state.ServerName = "outer.test"
	if err := cfg.VerifyConnection(state); err == nil {
		t.Fatal("the download pin check hid the negotiated server name")
	}
}

func newECHTestKey(t testing.TB) tls.EncryptedClientHelloKey {
	t.Helper()
	kem := hpke.DHKEM(ecdh.X25519())
	key, err := kem.DeriveKeyPair(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	private, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var wire cryptobyte.Builder
	wire.AddUint16(echVersion)
	wire.AddUint16LengthPrefixed(func(body *cryptobyte.Builder) {
		body.AddUint8(1)
		body.AddUint16(kem.ID())
		body.AddUint16LengthPrefixed(func(public *cryptobyte.Builder) { public.AddBytes(key.PublicKey().Bytes()) })
		body.AddUint16(4)
		body.AddUint16(hpke.HKDFSHA256().ID())
		body.AddUint16(hpke.AES128GCM().ID())
		body.AddUint8(0)
		body.AddUint8LengthPrefixed(func(name *cryptobyte.Builder) { name.AddBytes([]byte("outer.test")) })
		body.AddUint16(0)
	})
	wireBytes, err := wire.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return tls.EncryptedClientHelloKey{Config: wireBytes, PrivateKey: private}
}
