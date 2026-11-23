package vless

import (
	"net/url"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/nodekit"
)

const shareBase = "vless://00112233-4455-4677-8899-aabbccddeeff@[2001:db8::1]:8443?"

func TestShareProfileRoundTrip(t *testing.T) {
	for _, query := range []string{
		"type=tcp&security=tls&sni=server.example&alpn=h2%2Chttp%2F1.1",
		"type=ws&security=tls&path=%2Fwith%20space&host=ws.example",
		"type=grpc&authority=grpc.example&serviceName=Graph&mode=gun",
		"type=xhttp&mode=stream-one&path=%2Fgraph&host=http.example",
		"type=tcp&security=tls&flow=xtls-rprx-vision",
		"type=tcp&security=tls&flow=xtls-rprx-vision-udp443",
		"type=tcp&security=reality&fp=hellochrome_120&sni=s.example&sid=07&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"encryption=" + encPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		t.Run(query, func(t *testing.T) {
			p, err := parseShare(shareBase + query + "#Lab%20%2F%20%E2%98%83")
			if err != nil {
				t.Fatal(err)
			}
			if p.address != "[2001:db8::1]:8443" || p.shareLabel != "Lab / ☃" {
				t.Fatal("endpoint or label changed")
			}
			o := ShareOptions{}
			if !p.tlsEnabled {
				o.Security = "none"
			}
			link, err := p.export(o)
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(link)
			if err != nil || !next.sameRuntime(p.config) || next.flow != p.flow || next.id != p.id || next.shareLabel != p.shareLabel {
				t.Fatal("profile changed on export", err)
			}
		})
	}
}

func TestShareProfileRejectsUnsupportedFields(t *testing.T) {
	for _, tc := range []struct{ query, field string }{
		{"flow=other", "flow"}, {"type=kcp", "network"}, {"encryption=other", "encryption"},
		{"security=tls&allowInsecure=1", "allowInsecure"}, {"security=tls&security=none", "security"},
		{"type=ws&mode=multi", "mode"}, {"type=tcp&host=unused", "host"}, {"security=reality&fp=chrome&alpn=h2", "alpn"},
		{"security=tls&fp=random", "fp"}, {"type=xhttp", "mode"},
		{"security=tls&sni=relay.example:443", "sni"},
		{"security=tls&sni=relay%00.example", "sni"}, {"security=tls&sni=relay%5Cname", "sni"},
	} {
		_, err := parseShare(shareBase + tc.query)
		if err == nil || !strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "00112233") {
			t.Errorf("%s: expected an error for %s, got %v", tc.query, tc.field, err)
		}
	}
}

func TestShareExternalTLS(t *testing.T) {
	p, err := parseShare(shareBase + "security=tls&sni=public.example&alpn=h2")
	if err != nil {
		t.Fatal(err)
	}
	c, preview, err := p.preview("127.0.0.1:9999")
	if err != nil || c.tlsEnabled || c.address != "127.0.0.1:9999" || !strings.Contains(preview, "public.example") || strings.Contains(preview, p.id.String()) {
		t.Fatal("invalid preview", err)
	}
	c.alpn, c.serverName = "inactive", "inactive"
	p.config = c
	for _, o := range []ShareOptions{{}, {Security: "tls"}, {Security: "tls", Endpoint: "public:443"}} {
		if _, err := p.export(o); err == nil {
			t.Fatal("accepted incomplete external settings")
		}
	}
	link, err := p.export(ShareOptions{Security: "tls", Endpoint: "external.example:443", SNI: "new.example", ALPN: "h2"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil || u.Host != "external.example:443" || u.Query().Get("sni") != "new.example" || strings.Contains(link, "inactive") {
		t.Fatal("export used wrong external endpoint fields")
	}
	for _, q := range []string{"security=tls&flow=xtls-rprx-vision", "security=reality&fp=chrome&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		p, err = parseShare(shareBase + q)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = p.preview("local:443"); err == nil {
			t.Fatal("accepted external mode with direct TLS")
		}
	}
}

func TestShareDefaultHTTPHost(t *testing.T) {
	for _, tc := range []struct{ endpoint, query, want string }{
		{"[2001:db8::1]:8443", "type=ws", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "type=xhttp&mode=stream-one", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "type=grpc&serviceName=Graph", "[2001:db8::1]:8443"},
		{"192.0.2.1:8443", "type=grpc&serviceName=Graph", "192.0.2.1:8443"},
		{"relay.example:8443", "type=grpc&serviceName=Graph", "relay.example"},
	} {
		p, err := parseShare(strings.Replace(shareBase, "[2001:db8::1]:8443", tc.endpoint, 1) + tc.query)
		if err != nil || p.stream.Host != tc.want {
			t.Errorf("%s, %s: HTTP host = %q, want %q, err = %v", tc.endpoint, tc.query, p.stream.Host, tc.want, err)
		}
	}
}

func TestShareHTTPAuthorityWithSNI(t *testing.T) {
	for _, tc := range []struct{ transport, field string }{
		{"type=ws", "host"},
		{"type=grpc&serviceName=Graph", "authority"},
		{"type=xhttp&mode=stream-one", "host"},
	} {
		for _, host := range []string{"", "route.example:8443"} {
			raw := shareBase + tc.transport + "&security=tls&sni=tls.example"
			want := "tls.example"
			if host != "" {
				raw += "&" + tc.field + "=" + host
				want = host
			}
			p, err := parseShare(raw)
			if err != nil || p.stream.Host != want {
				t.Errorf("%s: HTTP authority = %q, want %q, err = %v", tc.transport, p.stream.Host, want, err)
			}
		}
	}
}

func TestShareEndpointOverridePreservesTLSIdentity(t *testing.T) {
	p, err := parseShare(shareBase + "security=tls")
	if err != nil {
		t.Fatal(err)
	}
	link, err := p.export(ShareOptions{Endpoint: "forwarder.example:9443"})
	if err != nil {
		t.Fatal(err)
	}
	imported, err := parseShare(link)
	if err != nil || imported.address != "forwarder.example:9443" || imported.serverName != "2001:db8::1" {
		t.Fatalf("endpoint = %q, server name = %q, err = %v", imported.address, imported.serverName, err)
	}
}

func TestScopedIPv6EndpointIdentity(t *testing.T) {
	const endpoint = "[fe80::1%eth0]:8443"
	for _, tc := range []struct{ query, authority string }{
		{"type=tcp", ""},
		{"type=ws", "[fe80::1]"},
		{"type=xhttp&mode=stream-one", "[fe80::1]"},
		{"type=grpc&serviceName=Graph", "[fe80::1]:8443"},
	} {
		t.Run(tc.query, func(t *testing.T) {
			link := strings.Replace(shareBase, "[2001:db8::1]", "[fe80::1%25eth0]", 1)
			p, err := parseShare(link + tc.query + "&security=tls")
			if err != nil {
				t.Fatal(err)
			}
			cfg, _, err := p.tlsSettings(&nodekit.Base{})
			if err != nil {
				t.Fatal(err)
			}
			if p.address != endpoint || cfg.ServerName != "fe80::1" || p.stream.Host != tc.authority {
				t.Fatalf("dial address = %q, certificate name = %q, HTTP authority = %q", p.address, cfg.ServerName, p.stream.Host)
			}
			exported, err := p.export(ShareOptions{Endpoint: "forwarder.example:9443"})
			if err != nil {
				t.Fatal(err)
			}
			forwarded, err := parseShare(exported)
			if err != nil || forwarded.serverName != cfg.ServerName || forwarded.stream.Host != tc.authority {
				t.Fatalf("exported certificate name = %q, HTTP authority = %q, err = %v", forwarded.serverName, forwarded.stream.Host, err)
			}
		})
	}
}

func TestShareRejectsUnrepresentableExternalSNI(t *testing.T) {
	p, err := parseShare(shareBase + "security=none")
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.export(ShareOptions{Endpoint: "forwarder.example:443", Security: "tls", SNI: "bad name"})
	if err == nil || !strings.Contains(err.Error(), "sni") {
		t.Fatalf("export error = %v", err)
	}
}

func TestShareEndpointValidation(t *testing.T) {
	if _, err := parseShare(strings.Replace(shareBase, "[2001:db8::1]", "relay%FF.example", 1)); err == nil {
		t.Error("accepted an endpoint that cannot be saved as UTF-8")
	}
	p, err := parseShare(shareBase + "security=tls")
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"vpn.example/path:443", "user@vpn.example:443", `vpn\relay:443`, "relay\x00:443", "relay\u00a0name:443"} {
		if _, err := p.export(ShareOptions{Endpoint: endpoint}); err == nil || !strings.Contains(err.Error(), "endpoint") {
			t.Errorf("export accepted invalid endpoint %q or omitted the field in its error: %v", endpoint, err)
		}
		if _, _, err := p.preview(endpoint); err == nil || !strings.Contains(err.Error(), "localEndpoint") {
			t.Errorf("preview accepted invalid local endpoint %q or omitted the field in its error: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"relay:443", "bücher.example:443", "[fe80::1%eth0]:443"} {
		link, err := p.export(ShareOptions{Endpoint: endpoint})
		if err != nil {
			t.Fatal(err)
		}
		next, err := parseShare(link)
		if err != nil || next.address != endpoint {
			t.Errorf("endpoint %q did not round-trip: got %q, error %v", endpoint, next.address, err)
		}
	}
}
