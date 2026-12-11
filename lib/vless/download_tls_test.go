package vless

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

func TestXHTTPSplitRequestSchemes(t *testing.T) {
	for _, uploadTLS := range []bool{false, true} {
		t.Run(fmt.Sprintf("upload TLS %t", uploadTLS), func(t *testing.T) {
			referrers := make(chan string, 2)
			uploaded := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				referrers <- r.Method + " " + r.Header.Get("Referer")
				if r.Method == http.MethodPost {
					if data, err := io.ReadAll(r.Body); err != nil || string(data) != "upload" {
						t.Errorf("upload = %q, %v", data, err)
					}
					close(uploaded)
					return
				}
				select {
				case <-uploaded:
					_, _ = io.WriteString(w, "download")
				case <-r.Context().Done():
				}
			})
			peer := func(secure bool) (string, *tls.Config) {
				s := httptest.NewUnstartedServer(handler)
				t.Cleanup(s.Close)
				if secure {
					s.EnableHTTP2 = true
					s.StartTLS()
					cfg := s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
					cfg.ServerName = "127.0.0.1"
					cfg.NextProtos = []string{"h2"}
					return s.Listener.Addr().String(), cfg
				}
				s.Config.Protocols = new(http.Protocols)
				s.Config.Protocols.SetUnencryptedHTTP2(true)
				s.Start()
				return s.Listener.Addr().String(), nil
			}
			up, upTLS := peer(uploadTLS)
			down, downTLS := peer(!uploadTLS)
			dialer := new(net.Dialer)
			n := &clientNetwork{
				stream: streamtransport.Profile{
					Network: "xhttp", Mode: "stream-up", Host: "upload.test", Path: "/up",
					DownloadHost: "download.test", DownloadPath: "/down",
				},
				address: up, downloadAddress: down, tls: upTLS, upstream: &dialNetwork{dial: dialer.DialContext},
			}
			if err := n.initTransportPools(downTLS, nil); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(n.httpPool.Close)
			t.Cleanup(n.downloadPool.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			stream, abort, err := n.openTransport(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer abort()
			_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(stream, "upload"); err != nil {
				t.Fatal(err)
			}
			if err := closeWrite(stream); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(stream); err != nil || string(data) != "download" {
				t.Fatalf("download = %q, %v", data, err)
			}
			upScheme, downScheme := "http", "https"
			if uploadTLS {
				upScheme, downScheme = downScheme, upScheme
			}
			got := []string{<-referrers, <-referrers}
			slices.Sort(got)
			want := []string{"GET " + downScheme + "://download.test/down/?x_padding=", "POST " + upScheme + "://upload.test/up/?x_padding="}
			for i, prefix := range want {
				if !strings.HasPrefix(got[i], prefix) {
					t.Errorf("request Referer %q does not start with %q", got[i], prefix)
				}
			}
		})
	}
}

type downloadTLSRuntime struct {
	nodekit.Runtime
	store storage.TlsConfigStorage
}

func (r downloadTLSRuntime) TlsConfigStorage() storage.TlsConfigStorage { return r.store }

type downloadTestPolicy struct {
	storage.TlsConfigStorage
	configFor func(string) tls.Config
}

func (p downloadTestPolicy) GetClientConfigForServer(_, _, name string) (tls.Config, error) {
	return p.configFor(name), nil
}

type pinnedTestPolicy struct {
	downloadTestPolicy
	verify func(tls.ConnectionState) error
}

func (p pinnedTestPolicy) VerifyPinnedPeer(state tls.ConnectionState) error { return p.verify(state) }

type missingNamedPolicy struct{ storage.TlsConfigStorage }

func (missingNamedPolicy) GetClientConfigForServer(name, _, _ string) (tls.Config, error) {
	if name == nodekit.DefaultTLSConfigName {
		return tls.Config{}, nil
	}
	return tls.Config{}, storage.ErrTlsConfigNotFound
}

func TestVLESSRejectsMissingNamedTLSPolicy(t *testing.T) {
	base := &nodekit.Base{Runtime: downloadTLSRuntime{store: missingNamedPolicy{}}}
	c := defaults(false)
	if cfg, _, err := c.tlsSettings(base); err != nil || cfg == nil {
		t.Fatalf("default policy unavailable: %v", err)
	}
	c.tlsConfig = "required-policy"
	if cfg, _, err := c.tlsSettings(base); err == nil || cfg != nil {
		t.Fatalf("missing upload policy returned TLS config: %v", err)
	}
	c.tlsConfig = ""
	c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
	c.downloadSecurity, c.downloadTLSConfig = "tls", "required-policy"
	c.downloadAddress = "download.test:443"
	if cfg, _, err := c.downloadTLSSettings(base); err == nil || cfg != nil {
		t.Fatalf("missing download policy returned TLS config: %v", err)
	}
}

func TestDownloadTLSVerification(t *testing.T) {
	site := httptest.NewUnstartedServer(nil)
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	cert := site.Certificate()
	identity := cert.DNSNames[0]
	pin := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
	for _, tc := range []struct {
		name, names, pin    string
		trust, allow, valid bool
	}{
		{"alternate name", "wrong.test," + identity, pin, true, true, true},
		{"wrong name", "wrong.test", pin, true, true, false},
		{"wrong pin", identity, fmt.Sprintf("%064x", 0), true, true, false},
		{"untrusted root", identity, pin, false, true, false},
		{"policy rejects certificate", identity, pin, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots := x509.NewCertPool()
			if tc.trust {
				roots.AddCert(cert)
			}
			checked := false
			store := downloadTestPolicy{configFor: func(name string) tls.Config {
				if name != identity {
					return tls.Config{RootCAs: roots}
				}
				return tls.Config{RootCAs: roots, VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
					checked = true
					if !tc.allow || len(raw) == 0 || !bytes.Equal(raw[0], cert.Raw) || len(chains) == 0 {
						return errors.New("certificate rejected by download policy")
					}
					return nil
				}}
			}}
			c := defaults(false)
			c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
			c.downloadSecurity, c.downloadServerName = "tls", "sni.test"
			c.downloadVerifyNames, c.downloadCertPins = tc.names, tc.pin
			cfg, _, err := c.downloadTLSSettings(&nodekit.Base{Runtime: downloadTLSRuntime{store: store}})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", site.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close() //nolint:errcheck
			conn := tls.Client(raw, cfg)
			err = conn.HandshakeContext(t.Context())
			if (err == nil) != tc.valid || tc.valid && (!checked || conn.ConnectionState().ServerName != c.downloadServerName) {
				t.Fatalf("handshake error %v, policy checked %t, SNI %q", err, checked, conn.ConnectionState().ServerName)
			}
		})
	}
}

func TestShareTLSIdentityHandshake(t *testing.T) {
	site := httptest.NewUnstartedServer(nil)
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	cert := site.Certificate()
	pin := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
	name := cert.DNSNames[0]
	for _, tc := range []struct {
		label, names, pin       string
		trust, protected, valid bool
	}{
		{"private leaf pin", "", pin, false, false, true},
		{"pinned leaf with alternate name", "wrong.test," + name, pin, false, false, true},
		{"wrong name despite matching pin", "wrong.test", pin, false, false, false},
		{"wrong pin despite trusted name", name, strings.Repeat("00", 32), true, false, false},
		{"name uses the workspace roots", name, "", true, false, true},
		{"name with an untrusted certificate", name, "", false, false, false},
		{"protected verification rejects a matching pin", name, pin, false, true, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			roots := x509.NewCertPool()
			if tc.trust {
				roots.AddCert(cert)
			}
			policy := downloadTestPolicy{configFor: func(string) tls.Config { return tls.Config{RootCAs: roots} }}
			var store storage.TlsConfigStorage = policy
			checked := false
			if tc.protected {
				store = pinnedTestPolicy{downloadTestPolicy: policy, verify: func(state tls.ConnectionState) error {
					checked = len(state.VerifiedChains) != 0 && state.VerifiedChains[0][0].Equal(cert)
					return errors.New("protected TLS verification rejected the certificate")
				}}
			}
			c := defaults(false)
			c.serverName, c.alpn, c.tlsFingerprint = "front.test", "h2", "chrome"
			c.certPins, c.verifyNames = tc.pin, tc.names
			cfg, _, err := c.tlsSettings(&nodekit.Base{Runtime: downloadTLSRuntime{store: store}})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", site.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close() //nolint:errcheck
			conn, err := fingerprintHandshake(t.Context(), raw, cfg, c.clientHello())
			if (err == nil) != tc.valid || tc.protected && !checked {
				t.Fatalf("TLS handshake error = %v, want success %t", err, tc.valid)
			}
			if err == nil {
				if state := conn.ConnectionState(); state.NegotiatedProtocol != "h2" || state.ServerName != c.serverName {
					t.Fatalf("negotiated %q with SNI %q", state.NegotiatedProtocol, state.ServerName)
				}
			}
		})
	}
}

func TestShareTLSFingerprintVersions(t *testing.T) {
	site := httptest.NewUnstartedServer(nil)
	site.StartTLS()
	defer site.Close()
	cert := site.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, tc := range []struct {
		fp       string
		min, max uint16
		want     uint16
	}{
		{"chrome", tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS12},
		{"chrome", tls.VersionTLS13, 0, tls.VersionTLS13},
		{"android", 0, 0, tls.VersionTLS12},
		{"android", tls.VersionTLS13, 0, 0},
	} {
		t.Run(fmt.Sprintf("%s/%x-%x", tc.fp, tc.min, tc.max), func(t *testing.T) {
			cfg := &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], MinVersion: tc.min, MaxVersion: tc.max}
			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", site.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close() //nolint:errcheck
			conn, err := fingerprintHandshake(t.Context(), raw, cfg, tlsFingerprints[tc.fp])
			if (err == nil) != (tc.want != 0) || err == nil && conn.ConnectionState().Version != tc.want {
				t.Fatalf("TLS handshake error = %v, want version 0x%x", err, tc.want)
			}
		})
	}
}

func TestShareTLSFingerprintNegotiatesHTTP2(t *testing.T) {
	site := httptest.NewUnstartedServer(nil)
	site.EnableHTTP2 = true
	site.StartTLS()
	defer site.Close()
	cert := site.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg := &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], NextProtos: []string{"h2"}}
	names := slices.Sorted(maps.Keys(tlsFingerprints))
	for _, preset := range realityFingerprints {
		names = append(names, preset.shareName)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			profile := defaults(false)
			profile.tlsFingerprint = name
			hello := profile.clientHello()
			if hello.Client == "" {
				t.Fatal("did not select a ClientHello preset")
			}
			raw, err := new(net.Dialer).DialContext(t.Context(), "tcp", site.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close() //nolint:errcheck
			conn, err := fingerprintHandshake(t.Context(), raw, cfg, hello)
			if err != nil {
				t.Fatal(err)
			}
			if protocol := conn.ConnectionState().NegotiatedProtocol; protocol != "h2" {
				t.Fatalf("negotiated %q, want h2", protocol)
			}
		})
	}
}

func TestInheritedDownloadTLSWithSeparateALPN(t *testing.T) {
	c := defaults(false)
	c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
	c.alpn, c.stream.DownloadALPN = "h3", "h2"
	c.serverName = "relay.test"
	c.downloadVerifyNames, c.downloadCertPins = "old.test", "inactive pin"
	store := downloadTestPolicy{configFor: func(string) tls.Config { return tls.Config{} }}
	cfg, _, err := c.downloadTLSSettings(&nodekit.Base{Runtime: downloadTLSRuntime{store: store}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.InsecureSkipVerify || cfg.ServerName != c.serverName || !slices.Equal(cfg.NextProtos, []string{"h2"}) {
		t.Fatal("download did not inherit the upload TLS policy with its own ALPN")
	}
}

func TestHTTP3RequiresTLS13OnItsOwnLeg(t *testing.T) {
	for _, test := range []struct {
		name, upload, download, security string
	}{
		{"upload", "h3", "h2", ""},
		{"inherited download", "h2", "h3", ""},
		{"independent download", "h2", "h3", "tls"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := defaults(false)
			c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
			c.alpn, c.stream.DownloadALPN, c.downloadSecurity = test.upload, test.download, test.security
			c.serverName, c.downloadServerName = "upload.test", "download.test"
			if !c.hasSeparateDownloadSecurity() {
				t.Fatal("profile did not select a separate download configuration")
			}
			for _, maxVersion := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				store := downloadTestPolicy{configFor: func(string) tls.Config {
					return tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: maxVersion}
				}}
				base := &nodekit.Base{Runtime: downloadTLSRuntime{store: store}}
				check := func(alpn string, cfg *tls.Config, err error) {
					t.Helper()
					if alpn == "h3" && maxVersion == tls.VersionTLS12 {
						if err == nil || !strings.Contains(err.Error(), "TLS 1.3 for HTTP/3") {
							t.Fatalf("HTTP/3 accepted the TLS 1.2 policy: %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					want := uint16(tls.VersionTLS12)
					if alpn == "h3" {
						want = tls.VersionTLS13
					}
					if cfg.MinVersion != want || cfg.MaxVersion != maxVersion || !slices.Equal(cfg.NextProtos, []string{alpn}) {
						t.Fatalf("%s TLS settings = min %x, max %x, ALPN %v", alpn, cfg.MinVersion, cfg.MaxVersion, cfg.NextProtos)
					}
				}
				up, _, err := c.tlsSettings(base)
				check(test.upload, up, err)
				down, _, err := c.downloadTLSSettings(base)
				check(test.download, down, err)
			}
		})
	}
}

func TestIndependentDownloadPolicyEdits(t *testing.T) {
	c, err := defaults(false).withValues(map[string]any{
		"network": "xhttp", "host": "relay.test", "xhttpMode": "auto",
		"tlsEnabled": false, "alpn": "http/1.1",
		"downloadSecurity": "tls", "downloadTLSConfig": "private",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	n := settings{config: c}
	var markedUnavailable bool
	for _, item := range n.block().Items {
		if item.ID == "downloadTLSConfig" {
			markedUnavailable = item.Status == formular.StatusError && item.Value == "private"
		}
	}
	if !markedUnavailable {
		t.Fatal("missing download policy selection was lost or did not show an error")
	}
	if !n.changed(storage.TlsConfigChanged{NamePrev: "private", NameNew: "renamed"}) || n.config.downloadTLSConfig != "renamed" {
		t.Fatal("active download policy did not follow its rename")
	}
	saved := configer.NewMemory(nil)
	if err := n.OnSave(saved); err != nil {
		t.Fatal(err)
	}
	restored, err := readConfig(saved, false)
	if err != nil || !n.config.sameRuntime(restored) {
		t.Fatal("lost download security settings on restore", err)
	}
	n.config.downloadSecurity = ""
	if n.changed(storage.TlsConfigChanged{NamePrev: "renamed", NameNew: "inactive"}) || n.config.downloadTLSConfig != "inactive" {
		t.Fatal("inactive policy rename must update the selector without rebuilding")
	}
	next, err := c.withValues(map[string]any{"downloadTLSConfig": "default"}, false)
	if err != nil || next.downloadTLSConfig != "" {
		t.Fatal("form did not normalize the default download policy", err)
	}
}

func TestDownloadPinEdits(t *testing.T) {
	c := defaults(false)
	c.stream.Network, c.stream.Mode, c.stream.Host = "xhttp", "stream-up", "relay.test"
	c.downloadSecurity = "tls"
	a, b := strings.Repeat("ab", sha256.Size), strings.Repeat("01", sha256.Size)
	c.downloadCertPins = a + "," + b
	next := c
	next.downloadCertPins = b + ", " + strings.TrimSuffix(strings.Repeat("AB:", sha256.Size), ":")
	if !c.sameRuntime(next) {
		t.Fatal("changing pin order and formatting would close live sessions")
	}
	next.downloadCertPins = a
	if c.sameRuntime(next) {
		t.Fatal("removing a trusted pin must replace live sessions")
	}
}
