package tornodes

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

func TestWebTunnelBridgeArguments(t *testing.T) {
	for _, tc := range []struct {
		name, url, addr, version string
		want                     map[string]string
	}{
		{"numeric URL", "https://192.0.2.1/abc", "", "", map[string]string{"url": "https://192.0.2.1/abc"}},
		{"IPv6", "https://[2001:db8::2]/abc", "", "", map[string]string{"url": "https://[2001:db8::2]/abc", "addr": "[2001:db8::2]:443"}},
		{"IPv6 port", "https://[2001:db8::2]:8443/abc", "", "", map[string]string{"url": "https://[2001:db8::2]:8443/abc", "addr": "[2001:db8::2]:8443"}},
		{"TLS hostname", "https://example.org/a%20b", "[2001:db8::2]:8443", "0.0.7", map[string]string{"url": "https://example.org/a%20b", "addr": "[2001:db8::2]:8443", "ver": "0.0.7"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := TorDriverBridge{WebTunnelURL: tc.url, WebTunnelAddr: tc.addr, WebTunnelVersion: tc.version}
			if err := b.validateWebTunnel(); err != nil {
				t.Fatal(err)
			}
			if got := b.webTunnelArgs(); !maps.Equal(got, tc.want) {
				t.Fatalf("arguments = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWebTunnelRejectsInvalidArguments(t *testing.T) {
	for _, tc := range []struct{ name, url, addr, version string }{
		{"missing URL", "", "", ""},
		{"missing server IP", "https://bridge.example/path", "", ""},
		{"cleartext", "http://192.0.2.1/path", "", ""},
		{"userinfo", "https://user@192.0.2.1/", "", ""},
		{"query", "https://192.0.2.1/?q=1", "", ""},
		{"fragment", "https://192.0.2.1/#path", "", ""},
		{"empty URL port", "https://192.0.2.1:/path", "", ""},
		{"unbracketed IPv6", "https://2001:db8::1:443/path", "", ""},
		{"bracketed hostname", "https://[site.invalid]/path", "192.0.2.1:443", ""},
		{"scoped URL", "https://[fe80::1%25eth0]/path", "192.0.2.1:443", ""},
		{"zero URL port", "https://192.0.2.1:0/", "", ""},
		{"invalid URL port", "https://192.0.2.1:65536/", "", ""},
		{"missing addr port", "https://site.invalid/", "192.0.2.1", ""},
		{"zero addr port", "https://site.invalid/", "192.0.2.1:0", ""},
		{"unspecified addr", "https://site.invalid/", "[::]:443", ""},
		{"hostname addr", "https://site.invalid/", "site.invalid:443", ""},
		{"unsafe URL", "https://192.0.2.1/a b", "", ""},
		{"unsafe version", "https://192.0.2.1/", "", "v\n1"},
		{"escaped argument size", "https://192.0.2.1/" + strings.Repeat(";", 245), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := TorDriverDaemonConfig{UseBridges: true, Bridges: []TorDriverBridge{{
				Transport: "webtunnel", Address: "[2001:db8::1]:443", WebTunnelURL: tc.url, WebTunnelAddr: tc.addr, WebTunnelVersion: tc.version,
			}}}
			if err := validateTorDriverDaemonConfig(d); err == nil {
				t.Fatal("invalid WebTunnel configuration accepted")
			}
		})
	}
}

func TestWebTunnelBridgeArgumentLimit(t *testing.T) {
	b := TorDriverBridge{WebTunnelURL: "https://192.0.2.1/path;", WebTunnelVersion: "1"}
	// The escaped semicolon takes two bytes in the SOCKS5 credentials.
	const encoded = `url=https://192.0.2.1/path\;;ver=1`
	b.WebTunnelURL += strings.Repeat("x", 510-len(encoded))
	if err := b.validateWebTunnel(); err != nil {
		t.Fatalf("510-byte arguments: %v", err)
	}
	b.WebTunnelURL += "x"
	if err := b.validateWebTunnel(); err == nil {
		t.Fatal("accepted 511-byte arguments")
	}
}

func TestTorDriverMixedBridgeMethods(t *testing.T) {
	web := TorDriverBridge{Transport: "webtunnel", Address: "[2001:db8::1]:443", WebTunnelURL: "https://192.0.2.1/a"}
	second := web
	second.Address, second.WebTunnelURL = "[2001:db8::2]:443", "https://192.0.2.2/b"
	obfs := TorDriverBridge{Transport: "obfs4", Address: "192.0.2.3:443", Fingerprint: strings.Repeat("A", 40), Obfs4Certificate: base64.RawStdEncoding.EncodeToString(make([]byte, 52))}
	plain := TorDriverBridge{Address: "192.0.2.4:9001"}
	cfg := TorDriverConfig{Driver: TorDriverDaemonConfig{UseBridges: true, EnableObfs4: true, Bridges: []TorDriverBridge{web, obfs, second, plain}}}
	if err := validateTorDriverConfig(cfg); err != nil {
		t.Fatal(err)
	}
	got := cfg.torConfig()
	if len(got.Transports) != 2 || got.Transports[0].Kind != "webtunnel" || got.Transports[0].Program != "webtunnel" || got.Transports[0].Dial != nil ||
		got.Transports[1].Kind != "obfs4" || got.Transports[1].Program != "" || got.Transports[1].Dial == nil {
		t.Fatalf("mixed transport registrations = %+v", got.Transports)
	}
	if !maps.Equal(got.Bridges[0].Args, web.webTunnelArgs()) || !maps.Equal(got.Bridges[2].Args, second.webTunnelArgs()) || got.Bridges[3].Transport != "" || got.Bridges[3].Args != nil {
		t.Fatalf("mixed bridge arguments = %+v", got.Bridges)
	}
	cfg.Driver.Bridges = []TorDriverBridge{plain}
	if len(cfg.torConfig().Transports) != 0 {
		t.Fatal("plain bridge requested a transport")
	}
	for _, b := range []TorDriverBridge{plain, obfs} {
		b.WebTunnelURL = web.WebTunnelURL
		cfg.Driver.Bridges = []TorDriverBridge{b}
		if err := validateTorDriverConfig(cfg); err == nil {
			t.Fatal("WebTunnel URL accepted on another method")
		}
	}
}

func TestWebTunnelMenuAndRestore(t *testing.T) {
	cfg := defaultTorDriverConfig()
	values := map[string]any{"address": "[2001:db8::2]:443", "fingerprint": strings.Repeat("A", 40),
		"webTunnelURL": "https://example.org/bridge", "webTunnelAddr": "192.0.2.2:443", "webTunnelVersion": "0.0.7"}
	form := map[string]any{torFieldUseBridges: true, torFieldEnableObfs4: false, torFieldBridges: []formular.ArrayElementValue{{ID: "b", Template: "webtunnel", Values: values}}}
	if err := applyTorBridges(&cfg, form); err != nil {
		t.Fatal(err)
	}
	node := &torDriverNode{config: cfg}
	store := configer.NewMemory(nil)
	if err := node.OnSave(store); err != nil {
		t.Fatal(err)
	}
	restored, err := (TorDriverClass{}).NewNode(store)
	if err != nil {
		t.Fatal(err)
	}
	elements := restored.(*torDriverNode).bridgesBlock().Items[2].Elements
	if len(elements) != 1 || elements[0].Template != "webtunnel" {
		t.Fatalf("restored bridge menu = %+v", elements)
	}
	got := make(map[string]any)
	for _, field := range elements[0].Items {
		got[field.ID] = field.Value
	}
	if !maps.Equal(got, values) {
		t.Fatalf("restored menu values = %v, want %v", got, values)
	}
	values["program"] = "/tmp/custom"
	if err := applyTorBridges(&cfg, form); err == nil {
		t.Fatal("menu accepted a workspace-selected program")
	}
}
