package vless

import (
	"crypto/ecdh"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
)

const thirdPartyShareUUID = "12345678-abcd-abcd-abcd-123456789abc"

type thirdPartyShareFixture struct {
	name, link, id, alpn string
	fields               map[string]any
	layout               streamtransport.XHTTPLayout
}

func thirdPartyShareFixtures(t testing.TB) []thirdPartyShareFixture {
	t.Helper()
	const exported = "vless://" + thirdPartyShareUUID + "@"
	key, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	return []thirdPartyShareFixture{
		// 3x-ui genVlessLink at 342ec301453dca0923700f59f0c094c7d37e9664,
		// run with test inbounds and documentation addresses.
		// https://github.com/MHSanaei/3x-ui/blob/342ec301453dca0923700f59f0c094c7d37e9664/frontend/src/lib/xray/inbound-link.ts
		{
			name: "3x-ui/websocket-ipv6",
			link: exported + "[2001:db8::27]:443?type=ws&encryption=none&path=%2Fgate%252Fsocket%3Fed%3D2048%26profile%3Da%252Bb" +
				"&host=edge.example&security=tls&alpn=&sni=tls.example#WebSocket%20%E2%80%A2%20%E9%9B%AA",
			alpn: "http/1.1",
			fields: map[string]any{
				"address": "[2001:db8::27]:443", "network": "ws", "tlsEnabled": true, "serverName": "tls.example",
				"host": "edge.example", "path": "/gate%2Fsocket?profile=a%2Bb", "shareLabel": "WebSocket • 雪",
				"maxEarlyData": 2048, "earlyDataHeaderName": "Sec-WebSocket-Protocol",
			},
		},
		{
			name: "3x-ui/split-xhttp",
			link: exported + "panel.example:443?type=xhttp&encryption=none&path=%2Fupload&host=edge.example&mode=packet-up&x_padding_bytes=150-275" +
				"&extra=%7B%22mode%22%3A%22packet-up%22%2C%22xPaddingBytes%22%3A%22150-275%22%2C%22sessionIDPlacement%22%3A%22header%22" +
				"%2C%22sessionIDKey%22%3A%22X-Route%22%2C%22scMaxEachPostBytes%22%3A%221000-2000%22%2C%22sessionPlacement%22%3A%22header%22" +
				"%2C%22sessionKey%22%3A%22X-Route%22%2C%22downloadSettings%22%3A%7B%22address%22%3A%22download.example%22%2C%22port%22%3A8443" +
				"%2C%22network%22%3A%22xhttp%22%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22serverName%22%3A%22down-sni.example%22" +
				"%2C%22alpn%22%3A%5B%22h2%22%5D%2C%22fingerprint%22%3A%22firefox%22%7D%2C%22xhttpSettings%22%3A%7B%22path%22%3A%22%2Fread%22" +
				"%2C%22host%22%3A%22down-host.example%22%7D%7D%2C%22headers%22%3A%7B%22X-Profile%22%3A%22qa%22%7D%7D&security=tls&alpn=&sni=tls.example#Split%20upload",
			alpn: "h2",
			fields: map[string]any{
				"network": "xhttp", "host": "edge.example", "path": "/upload", "xhttpMode": "packet-up", "scMaxEachPostBytes": "1000-2000",
				"downloadAddress": "download.example:8443", "downloadPath": "/read", "downloadHost": "down-host.example",
				"downloadSecurity": "tls", "downloadALPN": "h2", "downloadServerName": "down-sni.example", "downloadTLSFingerprint": "firefox",
			},
			layout: streamtransport.XHTTPLayout{
				Padding: streamtransport.LimitRange{Min: 150, Max: 275}, Session: "header", SessionKey: "X-Route", Headers: "X-Profile: qa",
			},
		},
		{
			name: "3x-ui/reality-hybrid-chrome",
			link: exported + "192.0.2.47:443?type=tcp&encryption=none&security=reality&support-x25519mlkem768=true" +
				"&pbk=" + publicKey + "&fp=chrome&sni=www.example.com&sid=82ac&spx=%2Ff0cebb65a800ac1%3Fq%3Dsample#REALITY%20%E2%80%A2%20Chrome",
			fields: map[string]any{
				"network": "raw", "security": "reality", "serverName": "www.example.com", "publicKey": publicKey,
				"shortId": "82ac", "fingerprint": "chrome133", "realitySpiderX": "/f0cebb65a800ac1?q=sample",
			},
		},
		{
			name: "3x-ui/mkcp-finalmask",
			link: exported + "198.51.100.7:443?type=kcp&encryption=none&mtu=1350&tti=50" +
				"&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22mkcp-legacy%22%2C%22settings%22%3A%7B%22value%22%3A%22test+seed+%2B+%E9%9B%AA%22%7D%7D" +
				"%2C%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22test-mask%22%7D%7D%5D%7D&security=none#mKCP%20%2B%20Salamander",
			fields: map[string]any{
				"network": "kcp", "shareLabel": "mKCP + Salamander",
				"mkcpMasks": `[{"type":"mkcp-legacy","settings":{"value":"test seed + 雪"}},{"type":"salamander","settings":{"password":"test-mask"}}]`,
			},
		},
		{
			name: "3x-ui/httpupgrade",
			link: exported + "example.net:443?type=httpupgrade&encryption=none&path=%2Frelay%3Fsegment%3Da%252Fb&host=upgrade.example&security=none#Upgrade",
			alpn: "http/1.1",
			fields: map[string]any{
				"network": "httpupgrade", "host": "upgrade.example", "path": "/relay?segment=a%2Fb", "tlsEnabled": false,
			},
		},
		// https://github.com/XTLS/libXray/blob/main/share/parse_share_test.go
		{
			name: "libXray/grpc-multi",
			link: exported + "g.example:443?encryption=none&type=grpc&serviceName=svc&authority=auth.here&mode=multi",
			alpn: "h2",
			fields: map[string]any{
				"network": "grpc", "serviceName": "svc", "host": "auth.here", "grpcMode": "multi", "tlsEnabled": false,
			},
		},
		// The public report uses placeholders for the credential, address, and key.
		// https://github.com/batonogov/xray-health-exporter/issues/92
		{
			name: "xray-health-exporter/grpc-reality-with-slash",
			link: exported + "relay.example:443/?type=grpc&encryption=none&serviceName=grpc&authority=&security=reality&pbk=" +
				publicKey + "&fp=chrome&sni=handshake.example&sid=82ac&spx=%2F#Monitor",
			alpn: "h2",
			fields: map[string]any{
				"network": "grpc", "host": "relay.example:443", "serviceName": "grpc",
				"security": "reality", "serverName": "handshake.example", "fingerprint": "chrome133",
			},
		},
		// https://github.com/mhyrzt/xrat/blob/master/docs/src/05-reference/protocols.md
		{
			name: "xrat/websocket-custom-id",
			link: "vless://uuid-123@example.com:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fray#My%20Node",
			id:   "eafaa73d-7569-5ce5-93cd-fea0c2b14916",
			alpn: "http/1.1",
			fields: map[string]any{
				"network": "ws", "host": "cdn.example.com", "path": "/ray", "shareLabel": "My Node",
			},
		},
		{
			name: "xrat/xhttp-flat-padding",
			link: "vless://uuid-def@example.com:443?type=xhttp&mode=auto&xPaddingBytes=100-1000&extra=%7B%22noSSEHeader%22%3Atrue%7D#XHTTP%20Node",
			id:   "e13c253b-0427-501b-8bf6-1d9ebf2ab0fd",
			alpn: "http/1.1",
			fields: map[string]any{
				"network": "xhttp", "xhttpMode": "auto", "shareLabel": "XHTTP Node", "tlsEnabled": false,
			},
			layout: streamtransport.XHTTPLayout{Padding: streamtransport.LimitRange{Min: 100, Max: 1000}, NoSSEHeader: true},
		},
		// https://github.com/MHSanaei/3x-ui/issues/6473
		{
			name: "3x-ui/legacy-wechat-header",
			link: exported + "legacy.example:443?type=kcp&headerType=wechat-video&seed=legacy-test#Legacy",
			fields: map[string]any{
				"network":   "kcp",
				"mkcpMasks": `[{"type":"mkcp-legacy","settings":{"value":"legacy-test"}},{"type":"mkcp-legacy","settings":{"header":"wechat"}}]`,
			},
		},
	}
}

func TestThirdPartyShareLinks(t *testing.T) {
	for _, tc := range thirdPartyShareFixtures(t) {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parseShare(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			wantID := tc.id
			if wantID == "" {
				wantID = thirdPartyShareUUID
			}
			if p.id.String() != wantID || p.effectiveALPN() != tc.alpn {
				t.Fatalf("UUID = %s, effective ALPN = %q", p.id, p.effectiveALPN())
			}
			values := p.values()
			for field, want := range tc.fields {
				if got := values[field]; got != want {
					t.Errorf("%s = %#v, want %#v", field, got, want)
				}
			}
			if p.stream.XHTTP != tc.layout {
				t.Errorf("XHTTP layout = %+v, want %+v", p.stream.XHTTP, tc.layout)
			}
			saved, err := readConfig(configer.NewMemory(values), false)
			if err != nil || !p.sameRuntime(saved) {
				t.Fatalf("saved profile changed the imported settings: %v", err)
			}
			options := ShareOptions{}
			if !p.tlsEnabled {
				options.Security = "none"
			}
			link, err := (shareProfile{config: saved, id: p.id}).export(options)
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(link)
			if err != nil || !p.sameRuntime(next.config) || next.id != p.id || next.shareLabel != p.shareLabel {
				t.Fatalf("exported link changed the imported profile: %v", err)
			}
		})
	}
}

func TestThirdPartyShareLinkConflicts(t *testing.T) {
	for _, tc := range []struct{ suffix, field string }{
		{"/other?type=ws", "link"},
		{"%2F?type=ws", "link"},
		{"?type=xhttp&mode=stream-up&extra=%7B%22mode%22%3A%22packet-up%22%7D", "mode"},
		{"?type=xhttp&x_padding_bytes=200-300&extra=%7B%22xPaddingBytes%22%3A%22150-275%22%7D", "xPaddingBytes"},
		{"?type=xhttp&xPaddingBytes=0&x_padding_bytes=150-275", "xPaddingBytes"},
		{"?type=xhttp&extra=%7B%22sessionPlacement%22%3A%22header%22%2C%22sessionIDPlacement%22%3A%22query%22%7D", "sessionIDPlacement"},
		{"?type=xhttp&extra=%7B%22sessionKey%22%3A%22X-First%22%2C%22sessionIDKey%22%3A%22X-Last%22%7D", "sessionIDKey"},
		{"?security=reality&fp=chrome&support-x25519mlkem768=unknown", "support-x25519mlkem768"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			_, err := parseShare("vless://12345678-abcd-abcd-abcd-123456789abc@relay.example:443" + tc.suffix)
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected an error for %s, got %v", tc.field, err)
			}
		})
	}
}
