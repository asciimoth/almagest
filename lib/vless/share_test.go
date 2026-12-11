package vless

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/metacubex/mihomo/transport/vless/encryption"
)

const shareBase = "vless://00112233-4455-4677-8899-aabbccddeeff@[2001:db8::1]:8443?"

func TestShareProfileRoundTrip(t *testing.T) {
	for _, query := range []string{
		"type=tcp&security=tls&sni=server.example&alpn=h2%2Chttp%2F1.1",
		"type=tcp&headerType=http&security=tls&sni=server.example",
		"type=raw&headerType=http&host=relay.test%3A8080&path=%2Fgraph%252Fpart%3Fq%3D%252F",
		"type=ws&security=tls&path=%2Fwith%20space&host=ws.example",
		"type=grpc&authority=grpc.example&serviceName=Graph&mode=gun",
		"type=xhttp&mode=stream-one&path=%2Fgraph&host=http.example",
		"type=xhttp&mode=stream-one&security=none&alpn=http%2F1.1",
		"type=xhttp&mode=stream-one&security=tls&alpn=http%2F1.1",
		"type=grpc&mode=multi&serviceName=%2Fgraph%2Frpc%2FBatch",
		"type=grpc&mode=multi&serviceName=%2Fgraph%2Frpc%2FPipe%7CBatch",
		"type=http&security=tls&host=relay.test&path=%2Fgraph",
		"type=ws&path=%2Fgraph%3Fed%3D128",
		"type=ws&path=%2Fgraph%3Fed%3D128%26",
		"type=ws&path=%2Fgraph&ed=128&eh=X-Early",
		"type=httpupgrade&host=relay.test&path=%2Fgraph",
		"type=h2&host=relay.test&path=%2Fgraph",
		"type=http&alpn=h2&method=PATCH",
		"type=websocket&ed=12&eh=",
		"type=tcp&udpEnabled=false&packetEncoding=xudp",
		"type=tcp&udpEnabled=true&packetEncoding=packetaddr",
		"type=tcp&security=tls&flow=xtls-rprx-vision-udp443&packetEncoding=xudp",
		"type=tcp&muxProtocol=xray&udpEnabled=true&packetEncoding=xudp",
		"type=tcp&reverseEnabled=true",
		"type=httpupgrade&host=relay.test&path=%2Fgraph%252Fpart%3Fa%3D%252f%26b%3Dplus%2Bsign",
		"type=ws&path=%2Fgraph%252Fsocket%3Fa%3D%252b%26ed%3D26%26b%3Dyes",
		"type=grpc&serviceName=",
		"type=grpc&serviceName=graph%2F%E9%9B%AA",
		"type=grpc&serviceName=%2FRun%3F",
		"type=grpc&serviceName=%20graph%20",
		"security=tls&fp=chrome&pcs=&vcn=&ech=",
		"security=tls&fp=firefox&vcn=one.test%2Ctwo.test&pcs=" + strings.Repeat("ab", 32),
		"security=reality&fp=chrome&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&spx=%2Ffallback%3Fq%3D%252F",
		"type=http&method=PATCH&host=relay.test&path=%2Fgraph",
		"type=xhttp",
		"type=xhttp&mode=auto",
		"type=quic&security=tls&sni=server.example",
		"type=xhttp&mode=stream-up",
		"type=xhttp&mode=packet-up&security=none&alpn=http%2F1.1",
		"type=xhttp&mode=packet-up&security=none&alpn=http%2F1.1&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":80,"security":"none","xhttpSettings":{"path":"/read"}}}`),
		"type=xhttp&mode=stream-up&security=tls&alpn=http%2F1.1",
		"type=xhttp&mode=stream-up&security=tls&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"tls","tlsSettings":{"alpn":["http/1.1"]}}}`),
		"type=splithttp&mode=stream-up&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"splithttp","address":"down.test","port":80,"alpn":"h2","splithttpSettings":{"path":"/read"}}}`),
		"type=xhttp&mode=stream-up&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"reality","realitySettings":{"serverName":"r.test","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","fingerprint":"chrome"}}}`),
		"type=xhttp&security=tls&sni=up.test&extra=" + url.QueryEscape(`{"xmux":{"maxConcurrency":"2-4","hMaxRequestTimes":10},"downloadSettings":{"address":"down.test","port":443,"network":"xhttp","security":"reality","realitySettings":{"serverName":"r.test","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","fingerprint":"chrome","shortId":"01"}}}`),
		"type=xhttp&mode=auto&security=reality&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=r.test&extra=" + url.QueryEscape(`{"downloadSettings":{"address":"down.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"tls.test","verifyPeerCertByName":"down.test","pinnedPeerCertSha256":"0000000000000000000000000000000000000000000000000000000000000000"}}}`),
		"type=xhttp&mode=packet-up&security=tls&sni=peer.example&extra=" + url.QueryEscape(`{"scMaxEachPostBytes":8192,"scMinPostsIntervalMs":5,"downloadSettings":{"network":"xhttp","address":"download.example","port":8443,"security":"tls","tlsSettings":{"serverName":"peer.example","alpn":["h2"]},"xhttpSettings":{"host":"down.example","path":"/read"}}}`),
		"type=tcp&security=tls&flow=xtls-rprx-vision",
		"type=tcp&security=tls&flow=xtls-rprx-vision-udp443",
		"type=tcp&security=reality&fp=hellochrome_120&sni=s.example&sid=07&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"type=grpc&serviceName=Graph&security=tls&flow=xtls-rprx-vision&encryption=" + encPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"encryption=" + encPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	} {
		t.Run(query, func(t *testing.T) {
			p, err := parseShare(shareBase + query + "#Lab%20%2F%20%E2%98%83")
			if err != nil {
				t.Fatal(err)
			}
			if query == "type=xhttp" && p.stream.Mode != "auto" {
				t.Fatalf("omitted XHTTP mode selected %q", p.stream.Mode)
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

func TestShareRawHTTPSettings(t *testing.T) {
	p, err := parseShare(shareBase + "type=tcp&headerType=http&host=peer.test&path=/old")
	if err != nil {
		t.Fatal(err)
	}
	values := p.values()
	values["httpMethod"], values["requestHeaders"] = "PATCH", "X-WebSocket: saved"
	old, err := defaults(false).withValues(values, true)
	if err != nil || !old.sameRuntime(p.config) {
		t.Fatalf("saved RAW profile uses inactive HTTP fields: %v", err)
	}
	listed, err := old.withValues(map[string]any{"rawHttpPaths": "/new\n/new"}, false)
	if err != nil {
		t.Fatal(err)
	}
	o := ShareOptions{Security: "none"}
	link, err := (shareProfile{config: listed, id: p.id}).export(o)
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseShare(link)
	if err != nil || next.stream.Path != "/new" || !next.sameRuntime(listed) {
		t.Fatalf("single RAW path from list changed on export: %v", err)
	}
	custom, err := listed.withValues(map[string]any{
		"rawHttpMethod": "PUT", "rawHttpRequestHeaders": "X-Raw: private-value", "rawHttpPaths": "/one\n/two",
		"rawHttpResponseHeaders": "X-Raw-Reply: private-value", "rawHttpStatus": 201,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := defaults(false).withValues(custom.values(), true)
	if err != nil || !reloaded.sameRuntime(custom) || reloaded.sameRuntime(listed) {
		t.Fatalf("saved RAW method or headers changed: %v", err)
	}
	link, err = (shareProfile{config: reloaded, id: p.id}).export(o)
	if err != nil {
		t.Fatal(err)
	}
	next, err = parseShare(link)
	if err != nil || !next.sameRuntime(custom) {
		t.Fatalf("custom RAW settings changed on reimport: %v", err)
	}
	_, preview, err := next.preview("")
	if err != nil || !strings.Contains(preview, "rawHttpStatus: 201") || strings.Contains(preview, "private-value") {
		t.Fatalf("preview did not show the RAW settings without the header values: %v", err)
	}
}

func TestShareXHTTPVersionAndPostRanges(t *testing.T) {
	base := shareBase + "type=xhttp&mode=packet-up&security=none"
	p, err := parseShare(base + "&extra=" + url.QueryEscape(`{"scMaxEachPostBytes":"768-1024","scMinPostsIntervalMs":"5-15"}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.effectiveALPN() != "http/1.1" || p.stream.PostBytesRange != (streamtransport.LimitRange{Min: 768, Max: 1024}) ||
		p.stream.PostIntervalMSRange != (streamtransport.LimitRange{Min: 5, Max: 15}) {
		t.Fatalf("unexpected imported transport %+v", p.stream)
	}
	saved, err := defaults(false).withValues(p.values(), true)
	if err != nil || !saved.sameRuntime(p.config) {
		t.Fatalf("saved profile changed: %v", err)
	}
	for _, extra := range []string{
		`{"scMaxEachPostBytes":"0-768"}`, `{"scMaxEachPostBytes":"768-1000001"}`,
		`{"scMinPostsIntervalMs":"5-60001"}`, `{"scMinPostsIntervalMs":"5-x"}`,
	} {
		if _, err := parseShare(base + "&extra=" + url.QueryEscape(extra)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	defaultLimits, err := parseShare(base)
	if err != nil {
		t.Fatal(err)
	}
	nullLimits, err := parseShare(base + "&extra=" + url.QueryEscape(`{"scMaxEachPostBytes":null,"scMinPostsIntervalMs":null}`))
	if err != nil || !nullLimits.sameRuntime(defaultLimits.config) {
		t.Fatalf("null limits should use defaults: %v", err)
	}
	old, err := defaults(false).withValues(map[string]any{
		"network": "xhttp", "xhttpMode": "packet-up", "tlsEnabled": false, "host": "peer.test",
		"scMaxEachPostBytes": 768, "scMinPostsIntervalMs": 5,
	}, true)
	if err != nil || old.effectiveALPN() != "h2" {
		t.Fatalf("saved cleartext profile should use HTTP/2: %v", err)
	}
	link, err := (shareProfile{config: old, id: p.id}).export(ShareOptions{Security: "none"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseShare(link)
	if err != nil || !next.sameRuntime(old) {
		t.Fatalf("HTTP/2 and scalar limits changed on export: %v", err)
	}
	inactive, err := old.withValues(map[string]any{"xhttpMode": "stream-one", "scMaxEachPostBytes": -1}, true)
	if err != nil || inactive.values()["scMaxEachPostBytes"] != -1 {
		t.Fatalf("saved inactive POST limit was lost: %v", err)
	}
	if _, err := inactive.withValues(map[string]any{"xhttpMode": "packet-up"}, false); err == nil {
		t.Fatal("accepted invalid POST limit in packet-up mode")
	}
}

func TestShareECH(t *testing.T) {
	// One X25519 configuration for outer.test with SHA-256 and AES-128-GCM.
	const list = "AD3+DQA5AQAgACCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOagAEAAEAAQAKb3V0ZXIudGVzdAAA"
	const separateList = "AD3+DQA5AgAgACCFIPAJiTCnVHSLfdy0PvdaDb86DSY4GvTrpKmOqptOagAEAAEAAQAKb3V0ZXIudGVzdAAA"
	tlsLink := shareBase + "security=tls&sni=inner.test&fp=chrome"
	link := tlsLink + "&ech=" + url.QueryEscape(list)
	download := func(fields string) string {
		return "&type=xhttp&mode=stream-up&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"tls","tlsSettings":{"serverName":"down.test"`+fields+`}}}`)
	}
	for _, carrier := range []struct{ name, uri, upload, download string }{
		{"raw", link + "&type=tcp", list, ""},
		{"inherited XHTTP ECH list", link + download(""), list, list},
		{"separate XHTTP ECH lists", link + download(`,"echConfigList":"`+separateList+`"`), list, separateList},
		{"XHTTP download-only ECH", tlsLink + download(`,"echConfigList":"`+separateList+`"`), "", separateList},
	} {
		t.Run(carrier.name, func(t *testing.T) {
			p, err := parseShare(carrier.uri)
			if err != nil {
				t.Fatal(err)
			}
			if p.echConfigList != carrier.upload || carrier.upload != "" && (p.clientHello().Client != "" || p.shareQuery().Get("fp") != "unsafe") {
				t.Fatal("ECH import did not select native TLS")
			}
			saved, err := defaults(false).withValues(p.values(), true)
			if err != nil || !saved.sameRuntime(p.config) {
				t.Fatal("ECH profile changed after a config save", err)
			}
			if carrier.download != "" {
				cfg, _, err := saved.downloadTLSSettings(&nodekit.Base{})
				if err != nil {
					t.Fatal(err)
				}
				if saved.downloadProfile().clientHello().Client != "" || cfg.MinVersion != tls.VersionTLS13 ||
					cfg.ServerName != "down.test" || base64.StdEncoding.EncodeToString(cfg.EncryptedClientHelloConfigList) != carrier.download {
					t.Fatal("XHTTP download did not select its ECH configuration")
				}
			}
			if _, _, err := p.preview("forwarder.test:443"); err == nil {
				t.Fatal("ECH import accepted an external TLS endpoint")
			}
			exported, err := p.export(ShareOptions{})
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(exported)
			if err != nil || !next.sameRuntime(p.config) {
				t.Fatal("ECH profile changed on export", err)
			}
		})
	}
	if _, err := parseShare(link + "&vcn=outer.test"); err == nil {
		t.Fatal("ECH import accepted the outer name for certificate verification")
	}
}

func TestShareRealityFingerprint(t *testing.T) {
	for _, tc := range []struct{ name, alias, pinned string }{
		{"chrome120", "chrome", "hellochrome_120"},
		{"edge85", "edge", "helloedge_85"},
		{"firefox120", "firefox", "hellofirefox_120"},
		{"ios14", "ios", "helloios_14"},
		{"safari16", "safari", "hellosafari_16_0"},
	} {
		for _, fp := range []string{tc.alias, tc.pinned} {
			t.Run(fp, func(t *testing.T) {
				p, err := parseShare(shareBase + "security=reality&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=" + fp)
				if err != nil {
					t.Fatal(err)
				}
				if p.fingerprint != tc.name || p.shareQuery().Get("fp") != tc.pinned {
					t.Fatalf("imported %q, exported %q", p.fingerprint, p.shareQuery().Get("fp"))
				}
			})
		}
	}
}

func TestShareProfileRejectsUnsupportedFields(t *testing.T) {
	for _, tc := range []struct{ query, field string }{
		{"type=xhttp&mode=packet-up&extra=" + url.QueryEscape(`{"xmux":{"maxConcurrency":-8}}`), "extra"},
		{"type=xhttp&mode=stream-up&security=tls&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"2001:db8::1","port":443,"security":"tls","tlsSettings":{"alpn":["http/1.0"]}}}`), "extra"},
		{"type=xhttp&mode=stream-up&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.example","port":80,"security":"none","xhttpSettings":{"path":"/trimmed "}}}`), "path"},
		{"type=xhttp&extra=" + url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"tls","tlsSettings":{"serverName":"bad name"},"xhttpSettings":{"host":"down.test"}}}`), "server name"},
		{"type=ws&security=tls&flow=xtls-rprx-vision", "flow"},
		{"type=ws&ed=26&path=%2Fgraph%3Fed%3D25", "ed"}, {"type=ws&eh=X-Early", "ed"},
		{"type=ws&ed=26&eh=Connection", "header"}, {"type=ws&ed=16385", "16384"},
		{"type=ws&requestHeaders=Connection%3A%20close", "header"}, {"type=grpc&requestHeaders=X-Test%3A%20test", "requestHeaders"},
		{"type=tcp&rawHttpStatus=201", "rawHttpStatus"}, {"type=tcp&headerType=http&rawHttpStatus=999", "status"},
		{"type=h2&alpn=http%2F1.1", "alpn"}, {"udpEnabled=maybe", "udpEnabled"}, {"packetEncoding=bad", "packet encoding"},
		{"muxProtocol=xray&muxMaxStreams=100", "mux limits"}, {"type=quic&security=tls&muxProtocol=xray", "muxProtocol"},
		{"reverseEnabled=true&packetEncoding=xudp", "reverse"}, {"reverseEnabled=true&muxProtocol=xray", "reverse"},
		{"type=http&security=tls&method=HEAD", "method"}, {"type=http&security=tls&method=CONNECT", "method"},
		{"flow=other", "flow"}, {"type=kcp", "seed"}, {"encryption=other", "encryption"},
		{"security=tls&allowInsecure=1", "allowInsecure"}, {"security=tls&security=none", "security"},
		{"type=ws&mode=multi", "mode"}, {"type=tcp&host=unused", "host"}, {"security=reality&fp=chrome&alpn=h2", "alpn"},
		{"type=ws&headerType=http", "headerType"}, {"type=tcp&headerType=other", "headerType"},
		{"type=tcp&headerType=http&security=tls&flow=xtls-rprx-vision", "flow"},
		{"security=tls&fp=random", "fp"}, {"security=reality&fp=random", "fp"}, {"type=xhttp&mode=bad", "mode"},
		{"security=tls&fp=", "fp"}, {"security=tls&pcs=bad", "pcs"}, {"security=tls&vcn=bad%20name", "vcn"},
		{"security=tls&ech=required", "ech"}, {"type=grpc&serviceName=GraphTunnel&mode=guna", "mode"},
		{"security=reality&fp=chrome&spx=relative", "spx"},
		{"security=tls&sni=relay.example:443", "sni"},
		{"security=tls&sni=relay%00.example", "sni"}, {"security=tls&sni=relay%5Cname", "sni"},
	} {
		_, err := parseShare(shareBase + tc.query)
		if err == nil || !strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "00112233") {
			t.Errorf("%s: expected an error for %s, got %v", tc.query, tc.field, err)
		}
	}
}

func TestShareOptionalTLSFields(t *testing.T) {
	base, err := parseShare(shareBase + "security=tls")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseShare(shareBase + "security=tls&fp=Chrome&pcs=&vcn=&ech=")
	if err != nil || !base.sameRuntime(p.config) || p.clientHello().Client == "" {
		t.Fatalf("explicit defaults changed the TLS profile: %v", err)
	}
	for _, query := range []string{"fp=firefox", "pcs=" + strings.Repeat("ab", 32), "vcn=other.test"} {
		p, err := parseShare(shareBase + "security=tls&" + query)
		if err != nil || p.sameRuntime(base.config) {
			t.Fatalf("%s did not affect TLS: %v", query, err)
		}
		if _, _, err := p.preview("local.test:443"); err == nil {
			t.Fatalf("%s accepted without built-in TLS", query)
		}
	}
	for _, spx := range []string{"", "/", "/fallback?x=%2B"} {
		p, err := parseShare(shareBase + "security=reality&fp=chrome&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&spx=" + url.QueryEscape(spx))
		if err != nil || (spx != "" && spx != "/" && p.shareQuery().Get("spx") != spx) {
			t.Fatalf("spx=%q did not round trip: %v", spx, err)
		}
	}
}

func TestShareTLSSettingsSurviveSave(t *testing.T) {
	for _, query := range []string{
		"type=tcp&headerType=http&security=tls&host=relay.test&path=%2Fgraph%3Froute%3D1",
		"type=grpc&serviceName=%20graph%20&security=tls&fp=firefox&vcn=alternate.test&pcs=" + strings.Repeat("ab", 32),
		"security=reality&fp=chrome&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&spx=%2Ffallback%3Fq%3D%252F",
	} {
		profile, err := parseShare(shareBase + query)
		if err != nil {
			t.Fatal(err)
		}
		saved := configer.NewMemory(nil)
		node := settings{config: profile.config}
		if err := node.OnSave(saved); err != nil {
			t.Fatal(err)
		}
		restored, err := readConfig(saved, false)
		if err != nil {
			t.Fatal(err)
		}
		if !profile.sameRuntime(restored) || restored.shareQuery().Encode() != profile.shareQuery().Encode() {
			t.Fatal("saving and restoring the node changed its share profile")
		}
	}
}

func TestShareExternalTLS(t *testing.T) {
	p, err := parseShare(shareBase + "security=tls&sni=public.example&alpn=h2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.export(ShareOptions{Security: "reality"}); err == nil {
		t.Fatal("exported a TLS profile for an explicit REALITY selection")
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
	for _, q := range []string{"security=tls&type=quic", "security=tls&flow=xtls-rprx-vision", "security=reality&fp=chrome&sni=s.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		p, err = parseShare(shareBase + q)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = p.preview("local:443"); err == nil {
			t.Fatal("accepted external mode with direct TLS")
		}
	}
}

func TestShareExportRejectsReservedWebSocketQuery(t *testing.T) {
	p, err := parseShare(shareBase + "type=ws&security=tls")
	if err != nil {
		t.Fatal(err)
	}
	for _, earlyBytes := range []int{0, 128} {
		p.stream.Path = "/graph?route=primary&%65d=64"
		p.stream.MaxEarlyData = earlyBytes
		p.stream.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
		if _, err := p.export(ShareOptions{}); err == nil || !strings.Contains(err.Error(), "ed") {
			t.Fatalf("export with %d early bytes and a reserved query field returned %v", earlyBytes, err)
		}
	}
}

func TestEncryptedVisionShareExternalTLS(t *testing.T) {
	_, x25519, _, err := encryption.GenX25519("")
	if err != nil {
		t.Fatal(err)
	}
	_, kem, _, err := encryption.GenMLKEM768("")
	if err != nil {
		t.Fatal(err)
	}
	keys := encPrefix + x25519 + "." + kem
	p, err := parseShare(shareBase + "security=tls&type=grpc&serviceName=Graph&authority=relay.test&flow=" + visionFlow + "&encryption=" + keys)
	if err != nil {
		t.Fatal(err)
	}
	local := "127.0.0.1:8443"
	c, _, err := p.preview(local)
	if err != nil || c.address != local || c.tlsEnabled {
		t.Fatal("failed to move TLS to the local forwarder", err)
	}
	link, err := (shareProfile{config: c, id: p.id}).export(ShareOptions{
		Endpoint: p.address, Security: "tls", SNI: "public.example", ALPN: "h2",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseShare(link)
	if err != nil || !got.tlsEnabled || got.address != p.address || got.serverName != "public.example" ||
		got.flow != p.flow || got.encryption != keys || got.stream != p.stream || got.id != p.id {
		t.Fatal("external TLS round trip changed the encrypted Vision profile", err)
	}
}

func TestShareDefaultHTTPHost(t *testing.T) {
	const grpcReality = "type=grpc&security=reality&sni=sni.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct{ endpoint, query, want string }{
		{"[2001:db8::1]:8443", "type=ws", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "type=xhttp&mode=stream-one", "[2001:db8::1]"},
		{"[2001:db8::1]:8443", "type=grpc&serviceName=Graph", "[2001:db8::1]:8443"},
		{"192.0.2.1:8443", "type=grpc&serviceName=Graph", "192.0.2.1:8443"},
		{"relay.example:8443", "type=grpc&serviceName=Graph", "relay.example"},
		{"[2001:db8::1]:8443", grpcReality + "&fp=chrome", "[2001:db8::1]:8443"},
		{"[fe80::1%25eth0]:8443", grpcReality + "&fp=chrome", "[fe80::1]:8443"},
		{"relay.example:8443", grpcReality + "&fp=chrome", "relay.example:8443"},
		{"relay.example:8443", grpcReality + "&fp=hellochrome_120&authority=rpc.example", "rpc.example"},
	} {
		p, err := parseShare(strings.Replace(shareBase, "[2001:db8::1]:8443", tc.endpoint, 1) + tc.query)
		if err != nil || p.stream.Host != tc.want {
			t.Errorf("%s, %s: HTTP host = %q, want %q, err = %v", tc.endpoint, tc.query, p.stream.Host, tc.want, err)
		}
	}
}

func TestShareGRPCRealityFingerprint(t *testing.T) {
	const profile = shareBase + "type=grpc&security=reality&sni=relay.example&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp="
	if _, err := parseShare(profile); err == nil {
		t.Error("accepted an empty REALITY fingerprint")
	}
	for _, tc := range []struct{ input, name, pinned string }{
		{"chrome", "chrome133", "hellochrome_133"},
		{"chrome&support-x25519mlkem768=false", "chrome120", "hellochrome_120"},
		{"hellochrome_133", "chrome133", "hellochrome_133"},
		{"hellochrome_120", "chrome120", "hellochrome_120"},
	} {
		p, err := parseShare(profile + tc.input)
		if err != nil || p.fingerprint != tc.name || p.shareQuery().Get("fp") != tc.pinned {
			t.Errorf("%s: fingerprint = %q, err = %v", tc.input, p.fingerprint, err)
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

func TestShareSplitDownloadDefaults(t *testing.T) {
	for _, tc := range []struct{ download, address, host, alpn string }{
		{`{"network":"xhttp","address":"2001:db8::1","port":8443,"security":"tls"}`, "[2001:db8::1]:8443", "[2001:db8::1]", "h2"},
		{`{"network":"xhttp","address":"fe80::1%eth0","port":8443,"security":"none"}`, "[fe80::1%eth0]:8443", "[fe80::1]", "http/1.1"},
	} {
		extra := url.QueryEscape(`{"downloadSettings":` + tc.download + `}`)
		p, err := parseShare(shareBase + "type=xhttp&mode=stream-up&security=tls&extra=" + extra)
		if err != nil {
			t.Fatal(err)
		}
		if p.downloadAddress != tc.address || p.stream.DownloadHost != tc.host || p.stream.DownloadPath != "/" || p.downloadProfile().effectiveALPN() != tc.alpn {
			t.Fatalf("download defaults: address=%q host=%q path=%q ALPN=%q", p.downloadAddress, p.stream.DownloadHost, p.stream.DownloadPath, p.downloadProfile().effectiveALPN())
		}
		link, err := p.export(ShareOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if next, err := parseShare(link); err != nil || !next.sameRuntime(p.config) {
			t.Fatalf("export changed the split profile: %v", err)
		}
		if tc.alpn == "http/1.1" {
			p.stream.DownloadALPN = "h2"
			link, err := p.export(ShareOptions{})
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(link)
			if err != nil || !next.sameRuntime(p.config) || next.downloadProfile().effectiveALPN() != "h2" {
				t.Fatalf("export changed the cleartext HTTP/2 download: %v", err)
			}
		}
	}
}

func TestShareSplitDownloadRequiresUnambiguousSecurity(t *testing.T) {
	for _, fields := range []string{
		``,
		`,"security":""`,
		`,"security":"tls","Security":"none"`,
		`,"security":"tls","tlsSettings":{"serverName":"first.test","serverName":"second.test"}`,
	} {
		extra := url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443` + fields + `}}`)
		if _, err := parseShare(shareBase + "type=xhttp&mode=stream-up&security=tls&extra=" + extra); err == nil {
			t.Errorf("accepted ambiguous download protection: %s", fields)
		}
	}
}

func TestShareSplitEndpointOverride(t *testing.T) {
	const local = "127.0.0.1:9443"
	const public = "public.example:443"
	p, err := parseShare(shareBase + "type=xhttp&security=tls&mode=stream-up&sni=tls.example")
	if err != nil {
		t.Fatal(err)
	}
	p.downloadAddress = p.address
	p.stream.DownloadPath = "/download"
	c, _, err := p.preview(local)
	if err != nil || c.tlsEnabled || c.address != local || c.downloadAddress != local {
		t.Fatalf("import with a shared TLS forwarder: %v", err)
	}
	link, err := (shareProfile{config: c, id: p.id}).export(ShareOptions{Endpoint: public, Security: "tls", SNI: "tls.example"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseShare(link)
	if err != nil || next.address != public || next.downloadAddress != public || next.stream.DownloadPath != "/download" {
		t.Fatalf("export with a shared TLS forwarder: %v", err)
	}

	p.downloadAddress = "other.example:443"
	if _, _, err := p.preview(local); err == nil {
		t.Fatal("accepted one forwarder for two remote endpoints")
	}
	c.downloadAddress = "127.0.0.1:9444"
	if _, err := (shareProfile{config: c, id: p.id}).export(ShareOptions{Endpoint: public, Security: "tls", SNI: "tls.example"}); err == nil {
		t.Fatal("exported a local download address as a public TLS endpoint")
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

func TestShareDownloadTLSPolicy(t *testing.T) {
	p, err := parseShare(shareBase + "type=xhttp&mode=stream-up&security=tls")
	if err != nil {
		t.Fatal(err)
	}
	p.downloadSecurity = "tls"
	p.downloadTLSConfig = "private-roots"
	if _, err := p.export(ShareOptions{}); err == nil || !strings.Contains(err.Error(), "downloadTLSConfig") {
		t.Fatalf("export with named download policy returned %v", err)
	}

	p.downloadTLSConfig = ""
	link, err := p.export(ShareOptions{Endpoint: "forwarder.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseShare(link)
	if err != nil || next.downloadServerName != "2001:db8::1" || next.downloadAddress != "forwarder.example:443" {
		t.Fatalf("moved download address %q and identity %q: %v", next.downloadAddress, next.downloadServerName, err)
	}

	p.downloadSecurity = ""
	p.stream.DownloadPath = "/receive"
	p.downloadCertPins = "inactive"
	link, err = p.export(ShareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next, err = parseShare(link)
	if err != nil || next.downloadCertPins != "" {
		t.Fatalf("inherited security exported pins %q: %v", next.downloadCertPins, err)
	}
	if got := next.downloadProfile().clientHello(); got != p.clientHello() {
		t.Fatalf("changed the inherited TLS fingerprint to %v", got)
	}
	p.certPins, p.verifyNames = strings.Repeat("aa", 32), "vless.test"
	link, err = p.export(ShareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next, err = parseShare(link)
	if err != nil || next.downloadSecurity != "" || next.downloadProfile().certPins != p.certPins || next.downloadProfile().verifyNames != p.verifyNames {
		t.Fatalf("changed the inherited TLS identity on reimport: %v", err)
	}
}

func TestShareSplitHTTPVersions(t *testing.T) {
	for _, pair := range [][2]string{{"h3", "h2"}, {"h2", "h3"}, {"h3", "h3"}, {"http/1.1", "h2"}, {"h2", "http/1.1"}} {
		t.Run(pair[0]+"-"+pair[1], func(t *testing.T) {
			extra := url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"down.example","port":443,"security":"tls","tlsSettings":{"alpn":["` + pair[1] + `"]}}}`)
			uri := shareBase + "type=xhttp&mode=stream-up&security=tls&alpn=" + pair[0] + "&extra=" + extra
			for range 2 {
				p, err := parseShare(uri)
				if err != nil {
					t.Fatal(err)
				}
				if p.effectiveALPN() != pair[0] || p.stream.DownloadALPN != pair[1] || p.downloadProfile().effectiveALPN() != pair[1] {
					t.Fatal("changed split HTTP versions")
				}
				uri, err = p.export(ShareOptions{})
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestShareXHTTPDownloadDefaultALPNWithInheritedIdentity(t *testing.T) {
	pins := strings.Repeat("ab", 32)
	extra := url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"up.test","port":443,"security":"tls","tlsSettings":{"serverName":"up.test","fingerprint":"chrome","pinnedPeerCertSha256":"` + pins + `"}}}`)
	p, err := parseShare(shareBase + "type=xhttp&mode=packet-up&security=tls&sni=up.test&alpn=http%2F1.1&pcs=" + pins + "&extra=" + extra)
	if err != nil {
		t.Fatal(err)
	}
	if p.downloadSecurity != "" || p.downloadProfile().certPins != pins {
		t.Fatal("download certificate policy was not inherited")
	}
	if got := p.downloadProfile().effectiveALPN(); got != "h2" {
		t.Fatalf("download protocol = %q, want h2", got)
	}
}

func TestHTTPExternalALPN(t *testing.T) {
	for _, tc := range []struct{ network, alpn string }{{"http", "h2"}, {"http", "http/1.1"}, {"xhttp", "h2"}, {"xhttp", "http/1.1"}} {
		alpn := tc.alpn
		p, err := parseShare(shareBase + "type=" + tc.network + "&security=tls&alpn=" + url.QueryEscape(alpn))
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := p.preview("127.0.0.1:8443")
		if err != nil || c.tlsEnabled || c.runtimeStream().ALPN() != alpn {
			t.Fatalf("external carrier for %s: %v", alpn, err)
		}
		p.config = c
		options := ShareOptions{Security: "tls", Endpoint: "public.test:443", SNI: "public.test"}
		link, err := p.export(options)
		if err != nil {
			t.Fatal(err)
		}
		next, err := parseShare(link)
		if err != nil || next.runtimeStream().ALPN() != alpn {
			t.Fatalf("reimport changed %s: %v", alpn, err)
		}
		options.ALPN = "h2"
		if alpn == "h2" {
			options.ALPN = "http/1.1"
		}
		publicLink, err := p.export(options)
		if tc.network == "xhttp" {
			// An HTTP proxy can use a different version on the public side.
			if err != nil {
				t.Fatal(err)
			}
			public, err := parseShare(publicLink)
			if err != nil || public.effectiveALPN() != options.ALPN {
				t.Fatalf("public XHTTP ALPN = %q, want %q: %v", public.effectiveALPN(), options.ALPN, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "alpn") {
			t.Fatalf("%s accepted different external ALPN %s: %v", tc.network, options.ALPN, err)
		}
		if _, err := c.withValues(map[string]any{"alpn": "h3"}, false); err == nil {
			t.Fatal("accepted HTTP/3 for an external HTTP carrier")
		}
		if _, err := c.withValues(map[string]any{"alpn": "http/1.0"}, false); err == nil {
			t.Fatal("accepted HTTP/1.0 for an external HTTP carrier")
		}
	}
}

func TestShareXHTTPSplitExternalALPN(t *testing.T) {
	const base = "vless://00112233-4455-4677-8899-aabbccddeeff@up.test:443?"
	extra := url.QueryEscape(`{"downloadSettings":{"network":"xhttp","address":"up.test","port":443,"security":"tls","tlsSettings":{"serverName":"up.test"}}}`)
	p, err := parseShare(base + "type=xhttp&mode=packet-up&security=tls&alpn=http%2F1.1&extra=" + extra)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := p.preview("127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	if c.tlsEnabled || c.effectiveALPN() != "http/1.1" || c.downloadProfile().effectiveALPN() != "h2" {
		t.Fatalf("external TLS changed the split versions to %q / %q", c.effectiveALPN(), c.downloadProfile().effectiveALPN())
	}
}

func TestShareCustomHTTPSettings(t *testing.T) {
	for _, tc := range []struct{ network, headers, field string }{
		{"http", "X-Test: private-value", "requestHeaders"},
		{"httpupgrade", "X-Test: private-value", "requestHeaders"},
		{"ws", "X-Test: private-value", "requestHeaders"},
		{"ws", "", "ed: 12"},
	} {
		p, err := parseShare(shareBase + "type=" + tc.network + "&security=tls")
		if err != nil {
			t.Fatal(err)
		}
		p.stream.Headers = tc.headers
		if tc.headers == "" {
			p.stream.MaxEarlyData = 12
		}
		link, err := p.export(ShareOptions{})
		if err != nil {
			t.Fatal(err)
		}
		next, err := parseShare(link)
		if err != nil || !next.sameRuntime(p.config) {
			t.Fatalf("%s settings changed on reimport: %v", tc.network, err)
		}
		_, preview, err := next.preview("")
		if err != nil || !strings.Contains(preview, tc.field) || strings.Contains(preview, "private-value") {
			t.Errorf("%s preview did not show %s safely: %v", tc.network, tc.field, err)
		}
	}
}

func TestShareXHTTPLayoutRoundTrip(t *testing.T) {
	const extra = `{
		"headers":{"X-Upload":" \tflag  "}, "uplinkHTTPMethod":"get", "sessionIDPlacement":"header",
		"seqPlacement":"cookie", "uplinkDataPlacement":"header", "uplinkChunkSize":"64-128",
		"xPaddingBytes":"210-250", "xPaddingObfsMode":true, "xPaddingPlacement":"cookie",
		"downloadSettings":{"network":"xhttp","address":"down.example","port":80,"xhttpSettings":{
			"path":"/read","mode":"auto","extra":{"headers":{"X-Download":"flag"},"sessionIDPlacement":"query",
			"xPaddingBytes":301,"xPaddingObfsMode":true,"xPaddingPlacement":"query"}
		}}
	}`
	p, err := parseShare(shareBase + "type=xhttp&mode=packet-up&extra=" + url.QueryEscape(extra))
	if err != nil {
		t.Fatal(err)
	}
	if p.stream.XHTTP.ChunkSize.Min != 64 || p.stream.XHTTP.Padding.Max != 250 || p.stream.XHTTP.Headers != "X-Upload: flag" ||
		!p.stream.IndependentDownloadLayout || p.stream.DownloadXHTTP.Session != "query" ||
		p.stream.DownloadXHTTP.Headers != "X-Download: flag" || p.stream.DownloadXHTTP.Padding.Min != 301 {
		t.Fatalf("incorrect layouts: %+v / %+v", p.stream.XHTTP, p.stream.DownloadXHTTP)
	}
	saved, err := defaults(false).withValues(p.values(), true)
	if err != nil {
		t.Fatal(err)
	}
	exported, err := parseShare(shareBase + p.shareQuery().Encode())
	if err != nil {
		t.Fatal(err)
	}
	for _, restored := range []config{saved, exported.config} {
		if restored.stream.XHTTP != p.stream.XHTTP || restored.stream.DownloadXHTTP != p.stream.DownloadXHTTP ||
			!restored.stream.IndependentDownloadLayout {
			t.Fatalf("incorrect restored layouts: %+v / %+v", restored.stream.XHTTP, restored.stream.DownloadXHTTP)
		}
	}
}

func TestShareXHTTPLayoutDefaults(t *testing.T) {
	p, err := parseShare(shareBase + "type=xhttp&mode=stream-one&extra=%7B%7D")
	if err != nil {
		t.Fatal(err)
	}
	active := p.runtimeStream().Active().XHTTP
	if active.Padding.Min != 100 || active.Padding.Max != 1000 || active.Method != "POST" ||
		active.Session != "path" || active.Sequence != "path" || active.Data != "auto" {
		t.Fatalf("incorrect XHTTP defaults: %+v", active)
	}
	const split = `{"xPaddingBytes":240,"downloadSettings":{"network":"xhttp","address":"down.example","port":80}}`
	p, err = parseShare(shareBase + "type=xhttp&mode=packet-up&extra=" + url.QueryEscape(split))
	if err != nil {
		t.Fatal(err)
	}
	layout := p.runtimeStream().Active()
	if layout.XHTTP.Padding.Min != 240 || layout.DownloadXHTTP.Padding.Min != 100 || layout.DownloadXHTTP.Padding.Max != 1000 {
		t.Fatalf("download did not use independent defaults: %+v", layout.DownloadXHTTP)
	}
}

func TestShareXHTTPExportSetsModeForInheritedDownloadLayout(t *testing.T) {
	p, err := parseShare(shareBase + "type=xhttp&mode=packet-up&extra=" + url.QueryEscape(`{"uplinkHTTPMethod":"GET","uplinkDataPlacement":"header"}`))
	if err != nil {
		t.Fatal(err)
	}
	p.stream.DownloadPath = "/read"
	var extra xhttpExtra
	if err := json.Unmarshal([]byte(p.shareQuery().Get("extra")), &extra); err != nil {
		t.Fatal(err)
	}
	if extra.Download == nil || extra.Download.HTTP.Mode != "packet-up" || extra.Download.HTTP.Method != "GET" {
		t.Fatalf("Xray download settings must allow the inherited packet layout: %+v", extra.Download)
	}
}

func TestMKCPShareAndConfig(t *testing.T) {
	publishedMask := url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"my-seed"}}]}`)
	published, err := parseShare(shareBase + "type=kcp&security=none&encryption=none&fm=" + publishedMask)
	if err != nil || published.stream.MKCPSeed != "my-seed" {
		t.Fatalf("published mKCP mask: %v", err)
	}

	seed := " seed + 雪 "
	legacy := "type=mkcp&headerType=none&seed=" + url.QueryEscape(seed)
	p, err := parseShare(shareBase + legacy)
	if err != nil || p.stream.MKCPSeed != seed || p.stream.Network != "kcp" {
		t.Fatalf("legacy mKCP link: %v", err)
	}
	_, preview, err := p.preview("")
	if err != nil || !strings.Contains(preview, "fm: mkcp-legacy UDP mask with seed") || strings.Contains(preview, seed) {
		t.Fatal("preview must identify the mKCP mask without revealing its seed")
	}
	stored, err := readConfig(configer.NewMemory(p.values()), false)
	if err != nil || !stored.sameRuntime(p.config) {
		t.Fatalf("saved mKCP profile changed: %v", err)
	}
	link, err := p.export(ShareOptions{Security: "none"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	fm := u.Query().Get("fm")
	var decoded mkcpShareFinalMask
	if err := json.Unmarshal([]byte(fm), &decoded); err != nil || len(decoded.UDP) != 1 ||
		decoded.UDP[0].Type != "mkcp-legacy" || decoded.UDP[0].Settings.Value != seed {
		t.Fatalf("invalid FinalMask export: %v", err)
	}
	again, err := parseShare(link)
	if err != nil || !again.sameRuntime(p.config) {
		t.Fatalf("FinalMask link changed: %v", err)
	}
	combined, err := parseShare(shareBase + "type=kcp&headerType=dtls&seed=" + url.QueryEscape(seed))
	if err != nil {
		t.Fatal(err)
	}
	masks, err := combined.stream.MKCPMaskList()
	if err != nil || len(masks) != 2 || masks[0].Settings.Value != seed || masks[1].Settings.Header != "dtls" {
		t.Fatalf("legacy header did not wrap the seeded packet: %v", err)
	}
	for _, query := range []string{
		"type=kcp&seed=",
		"type=kcp&seed=test&mtu=1400",
		"type=kcp&seed=test&tti=20",
		legacy + "&security=tls",
		"type=kcp&seed=test&headerType=",
		"type=kcp&seed=&headerType=dtls",
		legacy + "&fm=" + url.QueryEscape(fm),
		"type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"header":"unknown","value":"seed"}}]}`),
		"type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"seed"}},{"type":"xdns"}]}`),
	} {
		if _, err := parseShare(shareBase + query); err == nil {
			t.Errorf("accepted unsupported mKCP settings in %s", query)
		}
	}
}

func TestMKCPUnseededShare(t *testing.T) {
	for _, query := range []string{
		"type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{}}]}`),
		"type=kcp&headerType=none&mtu=1350&tti=50",
		"type=mkcp&headerType=none",
	} {
		p, err := parseShare(shareBase + query)
		if err != nil || p.stream.MKCPSeed != "" || p.stream.MKCPMasks != "" {
			t.Fatalf("unseeded mKCP link: %v", err)
		}
		exported, err := p.export(ShareOptions{Security: "none"})
		if err != nil {
			t.Fatal(err)
		}
		reimported, err := parseShare(exported)
		if err != nil || !reimported.sameRuntime(p.config) {
			t.Fatalf("unseeded mKCP link changed: %v", err)
		}
	}
}

func TestMKCPMaskStackShareAndConfig(t *testing.T) {
	stack := `[{"type":"mkcp-legacy","settings":{"header":"dns","value":"carrier.test"}},{"type":"mkcp-legacy","settings":{"value":" seed + 雪 "}},{"type":"mkcp-legacy","settings":{"header":"dtls","value":"preserve this"}}]`
	c, err := defaults(false).withValues(map[string]any{
		"network": "kcp", "tlsEnabled": false, "address": "example.com:443", "mkcpMasks": stack,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	p := shareProfile{config: c}
	link, err := p.export(ShareOptions{Security: "none"})
	if err != nil {
		t.Fatal(err)
	}
	imported, err := parseShare(link)
	if err != nil || imported.stream.MKCPMasks != stack || !c.sameRuntime(imported.config) {
		t.Fatalf("mask stack changed during export and import: %v", err)
	}
	_, preview, err := imported.preview("")
	if err != nil || !strings.Contains(preview, "dns, with seed, dtls") || strings.Contains(preview, "seed + 雪") {
		t.Fatal("preview must show the mask order and omit the seed")
	}
	stored, err := readConfig(configer.NewMemory(imported.values()), false)
	if err != nil || stored.stream.MKCPMasks != stack || !stored.sameRuntime(c) {
		t.Fatalf("saved mask stack changed: %v", err)
	}
	equivalent, err := stored.withValues(map[string]any{
		"mkcpMasks": strings.ReplaceAll(stack, `"dtls","value":"preserve this"`, `"DTLS"`),
	}, false)
	if err != nil || !equivalent.sameRuntime(stored) {
		t.Fatalf("equivalent stack would restart the carrier: %v", err)
	}
	masks, err := stored.stream.MKCPMaskList()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(masks)
	reversed, err := json.Marshal(masks)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := stored.withValues(map[string]any{"mkcpMasks": string(reversed)}, false)
	if err != nil || changed.sameRuntime(stored) {
		t.Fatalf("mask order must affect the carrier: %v", err)
	}

	seeded, err := parseShare(shareBase + "type=kcp&seed=original-seed")
	if err != nil {
		t.Fatal(err)
	}
	cfg := configer.NewMemory(stored.values())
	node := settings{config: seeded.config}
	if err := node.OnSave(cfg); err != nil {
		t.Fatal(err)
	}
	restored, err := readConfig(cfg, false)
	if err != nil || restored.stream.MKCPMasks != "" || !restored.sameRuntime(seeded.config) {
		t.Fatalf("saved seed-only profile retained the mask stack: %v", err)
	}
}

func TestMKCPAdditionalMaskShares(t *testing.T) {
	const salamander = `{"type":"salamander","settings":{"password":" with + 雪 "}}`
	const xdns = `{"type":"xdns","settings":{"domains":[{"names":["delegated.test"],"lenLimit":200,"labelLimit":48,"types":[16],"edns0":1232}],"resolvers":[{"addrs":["udp://127.0.0.1:5353"]}]}}`
	for _, stack := range []string{"[" + salamander + "]", "[" + xdns + "]", "[" + salamander + "," + xdns + "]"} {
		p, err := parseShare("vless://example@example.com:53?security=none&type=kcp&fm=" + url.QueryEscape(`{"udp":`+stack+`}`))
		if err != nil {
			t.Fatal(err)
		}
		_, preview, err := p.preview("")
		if err != nil || strings.Contains(preview, "with + 雪") {
			t.Fatalf("mask preview did not conceal the password: %v", err)
		}
		link, err := p.export(ShareOptions{Security: "none"})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseShare(link)
		if err != nil || parsed.stream.MKCPMasks != stack || !p.sameRuntime(parsed.config) {
			t.Fatalf("mask stack changed on export and import: %v", err)
		}
	}
	for _, stack := range []string{
		`[{"type":"salamander","settings":{"password":"bad"}}]`,
		`[{"type":"salamander","settings":{"password":"valid","packetSize":"512-1200"}}]`,
		`[{"type":"xdns","settings":{"domains":[{"names":["delegated.test"],"types":[1]}]}}]`,
		"[" + xdns + "," + salamander + "]",
		"[" + strings.ReplaceAll(xdns, "udp://", "https://") + "]",
	} {
		if _, err := parseShare("vless://example@example.com:53?security=none&type=kcp&fm=" + url.QueryEscape(`{"udp":`+stack+`}`)); err == nil {
			t.Error("accepted an unsupported mKCP mask profile")
		}
	}
}

func TestMKCPXDNSEquivalentSettings(t *testing.T) {
	const mask = `[{"type":"xdns","settings":{"domains":[{"names":["one.test","two.test"]}],"resolvers":[{"addrs":["Resolver.test"]}]}}]`
	const equivalent = `[{"type":"xdns","settings":{"domains":[{"names":["One.TEST."],"lenLimit":255,"labelLimit":63,"types":[16]},{"names":["two.test."]}],"resolvers":[{"addrs":["udp://resolver.test:53"]}]}}]`
	base, err := defaults(false).withValues(map[string]any{"network": "kcp", "tlsEnabled": false, "mkcpMasks": mask}, false)
	if err != nil {
		t.Fatal(err)
	}
	next, err := base.withValues(map[string]any{"mkcpMasks": equivalent}, false)
	if err != nil || !base.sameRuntime(next) {
		t.Fatalf("equivalent xdns settings would restart the carrier: %v", err)
	}
	if next.values()["mkcpMasks"] != equivalent {
		t.Fatal("the stored profile lost its original xdns settings")
	}
}

func TestQUICPacketShareAndConfig(t *testing.T) {
	key := " packet +%🔑 "
	p, err := parseShare(shareBase + "type=quic&security=tls&quicSecurity=aes-128-gcm&headerType=srtp&key=" + url.QueryEscape(key))
	if err != nil {
		t.Fatal(err)
	}
	want := streamtransport.QUICPacketProfile{Security: "aes-128-gcm", Key: key, HeaderType: "srtp"}
	if p.stream.QUICPacket != want || !p.tlsEnabled || p.encryption != "none" {
		t.Fatal("QUIC packet settings changed the TLS or VLESS profile")
	}
	_, preview, err := p.preview("")
	if err != nil || strings.Contains(preview, key) || !strings.Contains(preview, "key: configured") {
		t.Fatal("QUIC packet key preview", err)
	}
	link, err := p.export(ShareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	reimported, err := parseShare(link)
	if err != nil || reimported.stream.QUICPacket != want || !p.sameRuntime(reimported.config) {
		t.Fatal("QUIC packet settings changed during share round trip", err)
	}
	for _, server := range []bool{false, true} {
		old, err := readConfig(configer.NewMemory(map[string]any{"network": "quic"}), server)
		if err != nil || old.stream.QUICPacket != (streamtransport.QUICPacketProfile{}) {
			t.Fatal("saved plain QUIC profile changed", err)
		}
		inactive, err := old.withValues(map[string]any{"quicSecurity": "none", "quicKey": key, "quicHeaderType": "none"}, false)
		if err != nil || !old.sameRuntime(inactive) {
			t.Fatal("inactive packet settings changed the plain QUIC runtime", err)
		}
		keyed, err := old.withValues(map[string]any{"quicSettings": map[string]any{
			"security": strings.ToUpper(want.Security), "key": key, "header": map[string]any{"type": want.HeaderType},
		}}, false)
		if err != nil || keyed.stream.QUICPacket != want || old.sameRuntime(keyed) {
			t.Fatal("QUIC packet object did not change the runtime", err)
		}
		saved, err := readConfig(configer.NewMemory(keyed.values()), server)
		if err != nil || saved.stream.QUICPacket != want || !saved.sameRuntime(keyed) {
			t.Fatal("saving QUIC packet settings changed the profile", err)
		}
		for _, field := range []map[string]any{{"quicKey": "another"}, {"quicHeaderType": "wireguard"}} {
			edited, err := saved.withValues(field, false)
			if err != nil || saved.sameRuntime(edited) {
				t.Fatal("QUIC packet edit did not change the runtime", err)
			}
		}
	}
	for _, query := range []string{
		"type=quic&security=tls&quicSecurity=unsupported",
		"type=quic&security=tls&headerType=dns",
		"type=quic&security=none&quicSecurity=aes-128-gcm",
		"type=tcp&security=tls&key=unexpected",
	} {
		if _, err := parseShare(shareBase + query); err == nil {
			t.Errorf("accepted invalid packet settings: %s", query)
		}
	}
}
