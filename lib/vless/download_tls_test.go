package vless

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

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
	var warned bool
	for _, item := range n.block().Items {
		if item.ID == "downloadTLSConfig" {
			warned = item.Status == formular.StatusWarn && item.Value == "private"
		}
	}
	if !warned {
		t.Fatal("missing download policy selection was lost or lacked a warning")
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
