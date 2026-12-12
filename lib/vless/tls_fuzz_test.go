package vless

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type tlsSettingsFuzzPolicy struct{ downloadTestPolicy }

func (p tlsSettingsFuzzPolicy) GetClientConfig(_, _ string) (tls.Config, error) {
	return p.configFor(""), nil
}

type rejectingTLSFuzzPolicy struct{ tlsSettingsFuzzPolicy }

type pinnedTLSFuzzPolicy struct{ tlsSettingsFuzzPolicy }

func (pinnedTLSFuzzPolicy) VerifyPinnedPeer(tls.ConnectionState) error { return nil }

func (p rejectingTLSFuzzPolicy) GetClientConfigForServer(_, _, name string) (tls.Config, error) {
	if name == "reject.test" {
		return tls.Config{}, errors.New("test TLS policy rejected the peer")
	}
	return p.configFor(name), nil
}

func FuzzVLESSShareTLSIdentity(f *testing.F) {
	const pin = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	for _, seed := range []struct {
		mode        uint8
		pins, names string
	}{
		{0, "", ""}, {0, pin, ""}, {1, pin, "relay.test"},
		{0, "", "relay.test, alt.test"}, {2, "", "alt.test"},
		{4, pin, "relay.test"}, {8, "", "reject.test"},
		{0, "invalid", "relay.test"}, {1, pin, ""}, {93, pin, " "},
	} {
		f.Add(seed.mode, seed.pins, seed.names)
	}
	f.Fuzz(func(t *testing.T, mode uint8, pins, names string) {
		if len(pins)+len(names) > 4096 {
			return
		}
		c := defaults(false)
		c.certPins, c.verifyNames = pins, names
		if mode&2 != 0 {
			c.echConfigList = "bootstrap-dns"
		}
		if mode&4 != 0 {
			c.tlsConfig = "named"
		}
		policy := downloadTestPolicy{configFor: func(name string) tls.Config { return tls.Config{ServerName: name} }}
		var store storage.TlsConfigStorage = tlsSettingsFuzzPolicy{policy}
		if mode&1 != 0 {
			store = pinnedTLSFuzzPolicy{tlsSettingsFuzzPolicy{policy}}
		} else if mode&8 != 0 {
			store = rejectingTLSFuzzPolicy{tlsSettingsFuzzPolicy{policy}}
		}
		base := &nodekit.Base{Runtime: downloadTLSRuntime{store: store}}
		cfg := &tls.Config{ServerName: "relay.test"}
		err := c.applyShareTLSIdentity(base, cfg)
		if pins == "invalid" && err == nil {
			t.Fatal("accepted invalid certificate pins")
		}
		if mode == 8 && pins == "" && names == "reject.test" && err == nil {
			t.Fatal("accepted a rejected certificate policy")
		}
		if err == nil && (pins != "" || names != "") && (cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify) {
			t.Fatal("certificate identity settings did not install a verifier")
		}
	})
}

func FuzzVLESSDownloadTLSSettings(f *testing.F) {
	const pin = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	for _, seed := range []struct {
		mode             uint8
		pins, names, sni string
	}{
		{0, "", "", "down.test"},
		{1, pin, "", "down.test"},
		{2, "invalid", "", "down.test"},
		{3, "", "one.test,two.test", "down.test"},
		{4, "", "reject.test", "down.test"},
		{5, "", "one.test", "reject.test"},
		{6, pin, "down.test", "down.test"},
		{7, "", "", "down.test"},
	} {
		f.Add(seed.mode, seed.pins, seed.names, seed.sni)
	}
	f.Fuzz(func(t *testing.T, mode uint8, pins, names, sni string) {
		if len(pins)+len(names)+len(sni) > 4096 {
			return
		}
		c := defaults(false)
		c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
		c.downloadAddress, c.downloadSecurity, c.downloadServerName = "down.test:443", "tls", sni
		c.downloadCertPins, c.downloadVerifyNames = pins, names
		if mode%8 == 6 {
			c.downloadECHConfigList = echBootstrapDNS
		}
		if mode%8 == 7 {
			c.downloadSecurity = "none"
		}
		base := &nodekit.Base{Runtime: downloadTLSRuntime{store: rejectingTLSFuzzPolicy{
			tlsSettingsFuzzPolicy{downloadTestPolicy{configFor: func(name string) tls.Config {
				return tls.Config{ServerName: name}
			}}},
		}}}
		cfg, _, err := c.downloadTLSSettings(base)
		if err != nil {
			return
		}
		if c.downloadSecurity == "none" {
			if cfg != nil {
				t.Fatal("cleartext download returned TLS settings")
			}
			return
		}
		if cfg == nil || (pins != "" || names != "") && cfg.VerifyConnection == nil {
			t.Fatal("download TLS omitted its certificate verification policy")
		}
	})
}

func FuzzVLESSTLSSettings(f *testing.F) {
	key := newECHTestKey(f)
	list, err := echShareList([]tls.EncryptedClientHelloKey{key})
	if err != nil {
		f.Fatal(err)
	}
	const pin = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	for _, seed := range []struct {
		mode, policy             uint8
		name, alpn, pins, verify string
	}{
		{0, 0, "relay.test", "h2,http/1.1", "", ""},
		{0, 0, "", "", pin, "relay.test"},
		{1, 0, "relay.test", "", "", ""},
		{2, 0, "relay.test", "h3", "", ""},
		{3, 0, "relay.test", "", "", ""},
		{4, 0, "relay.test.", "", "", ""},
		{4, 1, "relay.test", "", "", ""},
		{5, 0, "relay.test", "", "", ""},
		{6, 0, "relay.test", "", "invalid", "relay.test"},
		{6, 2, "relay.test", "", "", ""},
		{1, 4, "relay.test", "", "", ""},
		{2, 0, "0", "0", "", " "},
		{7, 0, "relay.test", "", "", ""},
	} {
		f.Add(seed.mode, seed.policy, seed.name, seed.alpn, seed.pins, seed.verify)
	}
	f.Fuzz(func(t *testing.T, mode, policy uint8, name, alpn, pins, verify string) {
		if len(name)+len(alpn)+len(pins)+len(verify) > 4096 {
			return
		}
		c := defaults(false)
		c.address = "relay.test:443"
		c.serverName, c.alpn = name, nodekit.NormalizeListText(alpn)
		c.certPins, c.verifyNames = pins, verify
		switch mode % 8 {
		case 1:
			c.stream.Network = "quic"
		case 2:
			c.stream.Network, c.alpn = "xhttp", "h3"
		case 3:
			c.flow = visionFlow
		case 4:
			c.echConfigList = list
		case 5:
			c.echConfigList = "invalid"
		case 6:
			c.tlsFingerprint = "chrome"
		case 7:
			c.tlsEnabled = false
		}
		base := &nodekit.Base{Runtime: downloadTLSRuntime{store: tlsSettingsFuzzPolicy{downloadTestPolicy{configFor: func(serverName string) tls.Config {
			var suites []uint16
			if policy&2 != 0 {
				suites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
			}
			var maxVersion uint16
			if policy&4 != 0 {
				maxVersion = tls.VersionTLS12
			}
			return tls.Config{ServerName: serverName, InsecureSkipVerify: policy&1 != 0,
				CipherSuites: suites, MaxVersion: maxVersion} //nolint:gosec
		}}}}}
		cfg, _, err := c.tlsSettings(base)
		if err != nil {
			return
		}
		if !c.tlsEnabled {
			if cfg != nil {
				t.Fatal("disabled TLS returned an active configuration")
			}
			return
		}
		if cfg == nil {
			t.Fatal("enabled TLS returned no configuration")
		}
		if mode%8 >= 1 && mode%8 <= 5 &&
			(cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13) {
			t.Fatal("transport requiring TLS 1.3 received a different protocol range")
		}
		if c.echConfigList != "" && cfg.VerifyConnection == nil {
			t.Fatal("ECH configuration did not require ECH acceptance")
		}
	})
}

func FuzzVLESSPeerCertificateVerification(f *testing.F) {
	const name = "relay.example"
	const (
		noPin uint8 = iota
		leafPin
		issuerPin
		rootPin
		unknownPin
	)
	const (
		trustPins uint8 = 1 << iota
		leafIdentity
		omitIssuer
		omitRoot
		omitChain
		rejectPeer
		rejectConnection
		expired
	)
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	newCert := func(serial int64, parent *x509.Certificate, signer ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(serial)}, ed25519.SeedSize))
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: fmt.Sprintf("test certificate %d", serial)},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
		}
		if serial == 3 {
			template.DNSNames = []string{name}
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			template.IsCA, template.BasicConstraintsValid = true, true
			template.KeyUsage = x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
		if err != nil {
			f.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			f.Fatal(err)
		}
		return cert, key
	}
	root, rootKey := newCert(1, nil, nil)
	issuer, issuerKey := newCert(2, root, rootKey)
	leaf, _ := newCert(3, issuer, issuerKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	digests := [5][sha256.Size]byte{noPin: {}, leafPin: sha256.Sum256(leaf.Raw),
		issuerPin: sha256.Sum256(issuer.Raw), rootPin: sha256.Sum256(root.Raw), unknownPin: sha256.Sum256([]byte("unrelated"))}

	f.Add(name, noPin, uint8(0))
	f.Add(name, rootPin, omitRoot)
	f.Add(name, rootPin, trustPins|omitRoot)
	f.Add(name, issuerPin, trustPins)
	f.Add("wrong.example", leafPin, trustPins|leafIdentity|omitIssuer|omitRoot)
	f.Add("wrong.example", leafPin, trustPins)
	f.Add(name, unknownPin, uint8(0))
	f.Add(name, noPin, omitChain)
	f.Add(name, noPin, omitIssuer)
	f.Add(name, leafPin, rejectPeer)
	f.Add(name, leafPin, rejectConnection)
	f.Add(name, noPin, expired)

	f.Fuzz(func(t *testing.T, serverName string, pin, flags uint8) {
		if len(serverName) > 512 {
			return
		}
		pin %= uint8(len(digests))
		pinnedRoots := flags&trustPins != 0
		certs := []*x509.Certificate{leaf}
		if flags&omitIssuer == 0 {
			certs = append(certs, issuer)
		}
		if flags&omitRoot == 0 {
			certs = append(certs, root)
		}
		if flags&omitChain != 0 {
			certs = nil
		}
		clock := now
		if flags&expired != 0 {
			clock = now.Add(2 * time.Hour)
		}
		pins := make(map[[sha256.Size]byte]bool)
		if pin != noPin {
			pins[digests[pin]] = true
		}
		pathAllowed := flags&omitIssuer == 0 && pin != unknownPin
		if pinnedRoots {
			pathAllowed = pin == leafPin || flags&omitIssuer == 0 &&
				(pin == issuerPin || pin == rootPin && flags&omitRoot == 0)
		}
		nameAllowed := serverName == "" || leaf.VerifyHostname(serverName) == nil ||
			pinnedRoots && pin == leafPin && flags&leafIdentity != 0
		chainAllowed := flags&(omitChain|expired) == 0 && pathAllowed && nameAllowed

		peerCalled, connectionCalled := false, false
		policy := &tls.Config{
			ServerName: serverName, RootCAs: roots, Time: func() time.Time { return clock },
			VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
				peerCalled = true
				if len(raw) != len(certs) || len(chains) == 0 {
					t.Fatal("TLS policy received incomplete chain data")
				}
				for i, cert := range certs {
					if !bytes.Equal(raw[i], cert.Raw) {
						t.Fatal("TLS policy received unexpected peer bytes")
					}
				}
				if flags&rejectPeer != 0 {
					return fmt.Errorf("peer rejected by policy")
				}
				return nil
			},
			VerifyConnection: func(state tls.ConnectionState) error {
				connectionCalled = true
				if !peerCalled || state.ServerName != serverName || !slices.Equal(state.PeerCertificates, certs) ||
					len(state.VerifiedChains) == 0 || state.VerifiedChains[0][0] != leaf {
					t.Fatal("TLS policy received unexpected verification state")
				}
				if pin != noPin && !slices.ContainsFunc(state.VerifiedChains[0], func(cert *x509.Certificate) bool {
					return sha256.Sum256(cert.Raw) == digests[pin]
				}) {
					t.Fatal("verified chain does not contain the configured pin")
				}
				if flags&rejectConnection != 0 {
					return fmt.Errorf("connection rejected by policy")
				}
				return nil
			},
		}
		cfg := policy.Clone()
		peerCertificateVerification{
			policies: []*tls.Config{policy}, pins: pins, trustPins: pinnedRoots, leafPinIdentity: flags&leafIdentity != 0,
		}.apply(cfg)
		if !cfg.InsecureSkipVerify || cfg.VerifyPeerCertificate != nil {
			t.Fatal("custom verifier did not replace default verification")
		}
		err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: certs})
		wantConnection := chainAllowed && flags&rejectPeer == 0
		wantOK := wantConnection && flags&rejectConnection == 0
		if peerCalled != chainAllowed || connectionCalled != wantConnection || (err == nil) != wantOK {
			t.Fatalf("peer verification = %v, callbacks = (%t, %t), want success %t, callbacks (%t, %t)",
				err, peerCalled, connectionCalled, wantOK, chainAllowed, wantConnection)
		}
	})
}

func FuzzVLESSECHPeerIdentity(f *testing.F) {
	const (
		accepted uint8 = 1 << iota
		noCert
		usePolicy
		reject
	)
	const inner = "relay.example"
	f.Add(inner, inner, uint8(0))
	f.Add("outer.example", inner, accepted)
	f.Add(inner, inner, accepted|noCert)
	f.Add(inner, "outer.example", accepted|usePolicy)
	f.Add("Relay.Example.", inner, accepted|usePolicy)
	f.Add(inner, inner, accepted|usePolicy|reject)
	f.Add(inner, inner, accepted)

	f.Fuzz(func(t *testing.T, negotiated, certName string, flags uint8) {
		if len(negotiated)+len(certName) > 1024 {
			return
		}
		cfg := &tls.Config{ServerName: inner}
		state := tls.ConnectionState{ServerName: negotiated, ECHAccepted: flags&accepted != 0}
		cert := &x509.Certificate{DNSNames: []string{certName}}
		if flags&noCert == 0 {
			state.PeerCertificates = []*x509.Certificate{cert}
		}
		called := false
		if flags&usePolicy != 0 {
			cfg.VerifyConnection = func(got tls.ConnectionState) error {
				called = true
				if got.ServerName != state.ServerName || !got.ECHAccepted || !slices.Equal(got.PeerCertificates, state.PeerCertificates) {
					t.Fatal("TLS policy received different peer identity")
				}
				if flags&reject != 0 {
					return fmt.Errorf("ECH peer rejected by policy")
				}
				return nil
			}
		}
		requireClientECH(cfg)
		err := cfg.VerifyConnection(state)
		authorized := state.ECHAccepted && sameECHName(negotiated, inner) && len(state.PeerCertificates) != 0 &&
			cert.VerifyHostname(inner) == nil
		wantCall := authorized && flags&usePolicy != 0
		wantOK := authorized && (!wantCall || flags&reject == 0)
		if (err == nil) != wantOK || called != wantCall {
			t.Fatalf("ECH verification = %v, policy called = %t, want success %t, policy called %t", err, called, wantOK, wantCall)
		}
	})
}

func FuzzVLESSRealityPeerCertificate(f *testing.F) {
	const (
		validSigned uint8 = iota
		validUnsigned
		wrongKeyType
		wrongAuthKey
		missingProof
		missingHello
		differentTranscript
		damagedProof
		numModes
	)
	for mode := range numModes {
		f.Add(mode, []byte("client hello"), []byte("server hello"), uint16(0))
	}
	f.Add(validSigned, []byte{}, []byte("server hello"), uint16(0))
	f.Add(validSigned, []byte("client hello"), []byte{}, uint16(0))

	public, private := mldsa65.NewKeyFromSeed(&[mldsa65.SeedSize]byte{7})
	edKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	authKey := []byte("synthetic REALITY session key")

	f.Fuzz(func(t *testing.T, mode uint8, clientHello, serverHello []byte, offset uint16) {
		if len(clientHello)+len(serverHello) > 4096 {
			return
		}
		mode %= numModes
		profile := realityProfile{verifyKey: public}
		mac := hmac.New(sha512.New, authKey)
		mac.Write(edKey)
		cert := &x509.Certificate{PublicKey: edKey, Signature: mac.Sum(nil)}
		if mode != validUnsigned && mode != missingProof {
			mac.Write(clientHello)
			mac.Write(serverHello)
			proof := make([]byte, mldsa65.SignatureSize)
			if err := mldsa65.SignTo(private, mac.Sum(nil), nil, false, proof); err != nil {
				t.Fatal(err)
			}
			if mode == damagedProof {
				proof[int(offset)%len(proof)] ^= 1
			}
			cert.Extensions = []pkix.Extension{{Value: proof}}
		}
		sessionKey := authKey
		switch mode {
		case validUnsigned:
			profile.verifyKey = nil
		case wrongKeyType:
			cert.PublicKey = []byte(edKey)
		case wrongAuthKey:
			sessionKey = []byte("different test session key")
		case missingHello:
			serverHello = nil
		case differentTranscript:
			serverHello = append(bytes.Clone(serverHello), 0)
		}
		want := mode == validUnsigned || mode == validSigned && len(clientHello) != 0 && len(serverHello) != 0
		if got := profile.verifyCertificate(cert, sessionKey, clientHello, serverHello); got != want {
			t.Fatalf("REALITY certificate verification in mode %d = %t, want %t", mode, got, want)
		}
	})
}
