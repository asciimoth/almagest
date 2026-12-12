package vless

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/miekg/dns"
	"golang.org/x/crypto/cryptobyte"
)

func FuzzVLESSShare(f *testing.F) {
	const endpoint = "vless://example@relay.test:443"
	reality := endpoint + "?security=reality&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	verifyKey, _ := mldsa65.NewKeyFromSeed(new([mldsa65.SeedSize]byte))
	for _, fixture := range thirdPartyShareFixtures(f) {
		f.Add(fixture.link)
	}
	for _, raw := range []string{
		endpoint,
		endpoint + "?type=ws&security=tls&path=%2Frelay&ed=512#Example",
		endpoint + "?security=tls&fp=hellochrome_120",
		endpoint + "?type=xhttp&mode=stream-up&security=tls&fp=unsafe&vcn=relay.test&extra=" +
			url.QueryEscape(`{"downloadSettings":{"address":"down.test","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"relay.test","verifyPeerCertByName":"relay.test","fingerprint":"unsafe"}}}`),
		endpoint + "?type=xhttp&mode=packet-up&extra=" + url.QueryEscape(`{"sessionPlacement":"header","sessionKey":"X-ID","scMaxEachPostBytes":"512-1024"}`),
		endpoint + "?type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"seed"}}]}`),
		endpoint + "?security=none&security=tls",
		endpoint + "?security=tls&ech=bootstrap-dns",
		endpoint + "?security=tls&fp=hellogolang&alpn=h2,http/1.1",
		endpoint + "?type=quic&security=tls&headerType=srtp&quicSecurity=aes-128-gcm&key=test",
		endpoint + "?type=tcp&headerType=http&path=%2Frelay",
		endpoint + "?type=tcp&headerType=http&rawHttpRequestHeaders=X-Test%3A%20one",
		endpoint + "?type=h2&method=PUT&requestHeaders=X-Test%3A%20one",
		endpoint + "?udpEnabled=1&muxProtocol=xray&muxMaxConnections=2&muxMaxStreams=3",
		endpoint + "?packetEncoding=xudp&reverseEnabled=false",
		endpoint + "?type=ws&path=%2Frelay%3Fed%3D512&ed=512",
		endpoint + "?type=ws&ed=-1",
		endpoint + "?type=ws&path=%2Frelay%3Fed%3D",
		endpoint + "?type=ws&path=%2Frelay&ed=512&eh=X-Test",
		endpoint + "?type=kcp",
		endpoint + "?type=mkcp&seed=legacy",
		endpoint + "?type=kcp&seed=",
		endpoint + "?type=kcp&headerType=wechat-video&seed=",
		endpoint + "?type=kcp&headerType=wechat-video&fm=%7B%7D",
		endpoint + "?type=kcp&fm=%7B%7D",
		endpoint + "?type=made-up",
		endpoint + "?type=h2&security=tls&alpn=http/1.1",
		endpoint + "?security=tls&alpn=h2,%20http/1.1",
		endpoint + "?security=tls&allowInsecure=false&vcn=relay.test",
		endpoint + "?security=tls&fp=not-a-fingerprint",
		endpoint + "?security=tls&fp=%20chrome",
		endpoint + "?type=websocket",
		endpoint + "?type=splithttp&mode=stream-one",
		endpoint + "?udpEnabled=maybe",
		endpoint + "?muxMaxStreams=many",
		endpoint + "?unknown=value",
		endpoint + "?type=xdrive",
		endpoint + "?security=reality",
		reality + "&fp=chrome&pqv=" + base64.RawURLEncoding.EncodeToString(verifyKey.Bytes()),
		reality + "&fp=chrome&pqv=invalid",
		reality + "&fp=chrome&spx=invalid",
		reality + "&fp=chrome&support-x25519mlkem768=invalid",
		reality + "&fp=not-a-fingerprint",
		endpoint + "?security=tls&sni=%2Fwrong",
		endpoint + "?security=tls&pcs=invalid",
		endpoint + "?security=bad",
		endpoint + "?type=ws&ed=%XX",
		endpoint + "#%FF",
		"vless://example:password@relay.test:443",
		"vless://example@relay.test:0",
		"vless://example@[2001:db8::1]:443?type=grpc",
		"vless://example@[2001:db8::1]:443?type=ws",
		"vless://[::1]:443",
		"",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16<<10 {
			return
		}
		checkShareRoundTrip(t, raw)
	})
}

func checkShareRoundTrip(t *testing.T, raw string) {
	t.Helper()
	profile, err := parseShare(raw)
	if err != nil {
		return
	}
	options := ShareOptions{}
	if !profile.tlsEnabled {
		options.Security = "none"
	}
	exported, err := profile.export(options)
	if err != nil {
		return
	}
	decoded, err := parseShare(exported)
	if err != nil {
		t.Fatalf("exported share could not be imported: %v", err)
	}
	if decoded.id != profile.id || decoded.address != profile.address || decoded.shareLabel != profile.shareLabel ||
		!profile.sameRuntime(decoded.config) {
		t.Fatal("share round trip changed the endpoint, identity, label, or runtime settings")
	}
	duplicate, err := url.Parse(exported)
	if err != nil {
		t.Fatal(err)
	}
	security := duplicate.Query().Get("security")
	duplicate.RawQuery += "&security=" + url.QueryEscape(security)
	if _, err := parseShare(duplicate.String()); err == nil {
		t.Fatal("accepted a repeated security field")
	}
}

func FuzzVLESSShareEndpoint(f *testing.F) {
	knownEndpoints := make(map[string]bool)
	for _, seed := range []struct {
		address string
		valid   bool
	}{
		{"wrapper.test:8443", true},
		{"[fe80::1%eth0]:8443", true},
		{"wrapper.test:0", false},
		{"user@wrapper.test:8443", false},
		{"wrapper.test/path:8443", false},
	} {
		f.Add(seed.address, uint8(0))
		knownEndpoints[seed.address] = seed.valid
	}
	f.Add("wrapper.test:8443", uint8(1))
	f.Add("wrapper.test:8443", uint8(2))
	f.Add("wrapper.test:8443", uint8(3))
	f.Add("", uint8(1))

	const link = "vless://example@relay.test:443?type=ws&path=%2Fprobe&security=tls"
	profiles := make([]shareProfile, 4)
	for i, extra := range []string{
		"",
		"&pcs=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"&ech=bootstrap-dns",
		"&fp=firefox",
	} {
		p, err := parseShare(link + extra)
		if err != nil {
			f.Fatal(err)
		}
		profiles[i] = p
	}

	f.Fuzz(func(t *testing.T, endpoint string, variant uint8) {
		if len(endpoint) > 512 {
			return
		}
		index := int(variant) % len(profiles)
		p := profiles[index]
		local, summary, err := p.preview(endpoint)
		if endpoint == "" {
			if err != nil || summary == "" || !p.sameRuntime(local) {
				t.Fatalf("preview changed the original TLS profile: %v", err)
			}
			return
		}
		if index != 0 {
			if err == nil || summary != "" {
				t.Fatal("external TLS preview accepted a profile that requires the node to handle TLS")
			}
			return
		}
		if valid, known := knownEndpoints[endpoint]; known && valid != (err == nil) {
			t.Fatalf("preview for %q returned %v, want accepted=%t", endpoint, err, valid)
		}
		if err != nil {
			if summary != "" {
				t.Fatal("invalid endpoint produced an import summary")
			}
			return
		}
		if local.address != endpoint || local.tlsEnabled || summary == "" || !reflect.DeepEqual(local.stream, p.stream) {
			t.Fatal("external TLS preview changed the endpoint, TLS mode, or transport incorrectly")
		}
		exported, err := p.export(ShareOptions{Endpoint: endpoint})
		if err != nil {
			t.Fatalf("could not export the accepted endpoint: %v", err)
		}
		decoded, err := parseShare(exported)
		if err != nil || decoded.address != endpoint || !decoded.tlsEnabled || decoded.tlsServerName() != p.tlsServerName() || decoded.id != p.id {
			t.Fatalf("exported endpoint changed the authority, TLS identity, or user: %v", err)
		}
	})
}

func FuzzVLESSSharePreviewModes(f *testing.F) {
	const base = "vless://example@relay.test:443?"
	parse := func(query string) shareProfile {
		p, err := parseShare(base + query)
		if err != nil {
			f.Fatal(err)
		}
		return p
	}
	ws := parse("type=ws&path=%2Fprobe&security=tls")
	split := parse("type=xhttp&mode=stream-up&security=tls&sni=relay.test")
	profiles := []shareProfile{
		ws,
		parse("type=ws&security=tls&ech=bootstrap-dns"),
		split,
		parse("type=quic&security=tls&headerType=srtp&quicSecurity=aes-128-gcm&key=test"),
		split,
		parse("type=ws&security=none"),
		parse("security=reality&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		ws, ws, ws, parse("type=ws&security=tls&fp=firefox"),
		split, split, split,
		parse("type=http&security=tls&alpn=h2"),
		split,
		parse("type=kcp&security=none&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"seed"}}]}`)),
		parse("type=kcp&security=none&fm=" + url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"test-mask"}}]}`)),
		ws,
	}
	profiles[2].downloadAddress = "other.test:443"
	profiles[4].alpn = "h3"
	profiles[7].flow = visionFlow
	profiles[8].certPins = strings.Repeat("aa", 32)
	profiles[9].verifyNames = "relay.test"
	for _, index := range []int{11, 12, 13} {
		profiles[index].downloadAddress = profiles[index].address
		profiles[index].downloadSecurity = "tls"
		profiles[index].downloadServerName = "relay.test"
	}
	profiles[12].downloadServerName = "other.test"
	profiles[13].stream.DownloadALPN = "http/1.1"
	profiles[15].stream.XHTTP.Headers = "X-Upload: secret"
	profiles[15].stream.DownloadXHTTP.Headers = "X-Download: secret"
	profiles[15].downloadAddress = profiles[15].address
	profiles[18].encryption = "invalid"
	for mode := range profiles {
		f.Add("local.test:8443", uint8(mode))
		f.Add("", uint8(mode))
	}
	f.Add("invalid-endpoint", uint8(0))
	f.Fuzz(func(t *testing.T, endpoint string, mode uint8) {
		if len(endpoint) > 512 {
			return
		}
		p := profiles[int(mode)%len(profiles)]
		local, summary, err := p.preview(endpoint)
		if endpoint == "" {
			if err != nil || summary == "" || !p.sameRuntime(local) {
				t.Fatalf("unchanged share preview = %q, %v", summary, err)
			}
			return
		}
		if err != nil {
			if summary != "" {
				t.Fatal("rejected external TLS endpoint produced an import summary")
			}
			return
		}
		if summary == "" || local.address != endpoint || local.tlsEnabled || local.validateProfile() != nil {
			t.Fatal("accepted external TLS preview did not produce a valid local profile")
		}
		if p.downloadAddress == p.address && p.downloadAddress != "" && local.downloadAddress != endpoint {
			t.Fatal("shared download endpoint did not follow the local forwarder")
		}
	})
}

func FuzzVLESSShareExportOptions(f *testing.F) {
	const base = "vless://example@relay.test:443?"
	queries := []string{
		"type=tcp&security=tls&sni=relay.test",
		"type=tcp&security=none",
		"type=xhttp&mode=stream-one&security=none&alpn=http%2F1.1",
		"type=http&security=none",
		"type=ws&security=none",
		"type=tcp&security=reality&fp=chrome&sni=relay.test&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	profiles := make([]shareProfile, 19)
	for i, query := range queries {
		p, err := parseShare(base + query)
		if err != nil {
			f.Fatal(err)
		}
		profiles[i] = p
	}
	profiles[6], profiles[7], profiles[8], profiles[9] = profiles[0], profiles[0], profiles[1], profiles[0]
	profiles[6].tlsConfig = "named-policy"
	profiles[7].address, profiles[7].serverName = "invalid-address", ""
	profiles[8].flow = "invalid-flow"
	profiles[9].alpn = strings.Repeat("x", 256)
	profiles[10], profiles[11] = profiles[1], profiles[1]
	profiles[10].stream.HeaderType = "http"
	profiles[10].stream.Host = "relay.test"
	profiles[10].stream.RawHTTPStatus = 418
	profiles[11].mux = streammux.Config{Protocol: streammux.Yamux, Connections: 1, Streams: 2, Padding: true}
	profiles[12] = profiles[4]
	profiles[12].stream.Path = "/socket?ed=1"
	profiles[13], profiles[14], profiles[15] = profiles[2], profiles[2], profiles[2]
	for _, variant := range []int{13, 14, 15} {
		profiles[variant].stream.Mode = "stream-up"
	}
	profiles[13].downloadAddress = "download.test:443"
	profiles[14].downloadSecurity, profiles[14].downloadTLSConfig = "tls", "named-policy"
	profiles[15].downloadSecurity = "tls"
	profiles[16], profiles[17] = profiles[1], profiles[1]
	profiles[17].address = "invalid-address"
	profiles[18] = profiles[0]
	profiles[18].serverName = ""

	for variant := range profiles {
		f.Add(uint8(variant), "", "none", "", "")
	}
	for _, seed := range []struct {
		variant                       uint8
		endpoint, security, sni, alpn string
	}{
		{1, "", "none", "unexpected.test", ""},
		{1, "public.test:443", "tls", "public.test", "h2"},
		{1, "0:1", "tls", "0", "\x8c"},
		{2, "public.test:443", "tls", "public.test", ""},
		{3, "public.test:443", "tls", "public.test", "h2"},
		{3, "public.test:443", "tls", "public.test", "http/1.1"},
		{0, "public.test:443", "", "", ""},
		{7, "public.test:443", "", "", ""},
		{8, "public.test:443", "none", "", ""},
		{9, "", "", "", ""},
		{13, "public.test:443", "tls", "public.test", ""},
		{14, "", "none", "", ""},
		{15, "public.test:443", "none", "", ""},
		{16, "public.test:443", "tls", "bad name", ""},
		{18, "public.test:443", "", "", ""},
		{1, "", "tls", "", ""},
		{1, "", "", "", ""},
		{1, "invalid-address", "none", "", ""},
	} {
		f.Add(seed.variant, seed.endpoint, seed.security, seed.sni, seed.alpn)
	}
	f.Fuzz(func(t *testing.T, variant uint8, endpoint, security, sni, alpn string) {
		if len(endpoint)+len(security)+len(sni)+len(alpn) > 4096 {
			return
		}
		p := profiles[int(variant)%len(profiles)]
		text, err := p.export(ShareOptions{Endpoint: endpoint, Security: security, SNI: sni, ALPN: alpn})
		if err != nil {
			return
		}
		decoded, err := parseShare(text)
		if err != nil || decoded.id != p.id {
			t.Fatalf("exported VLESS share could not be imported with the same identity: %v", err)
		}
		wantAddress := p.address
		if endpoint != "" {
			wantAddress = endpoint
		}
		if decoded.address != wantAddress {
			t.Fatalf("exported endpoint = %q, want %q", decoded.address, wantAddress)
		}
	})
}

func FuzzVLESSStoredConfig(f *testing.F) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const encryption = encMethod + ".native.1rtt." + key
	const xhttp = `"network":"xhttp","host":"relay.test",`
	f.Add(false, `{"address":"[2001:db8::1]:443","network":"xhttp","xhttpLayout":"{\"sessionPlacement\":\"header\"}","scMaxEachPostBytes":"10-20"}`)
	f.Add(false, `{"network":"quic","quicSettings":{"header":{"type":"srtp"},"security":"none"}}`)
	f.Add(true, `{"address":":0","tlsEnabled":false,"vlessRoute":true,"routes":"9, 3, 9","users":[{"uuidSecret":"peer"}],"fallbacks":[{"dest":8080,"path":"/probe"}]}`)
	f.Add(true, `{"security":"reality","serverNames":["relay.test"],"shortIds":["","f2a1"],"realityTarget":"relay.test:443","minClientVer":"1.2","maxClientVer":"2.0.0"}`)
	f.Add(true, `{"tlsEnabled":false,"decryption":"mlkem768x25519plus.xorpub.15-30s.100-50-100","decryptionSecret":"key"}`)
	f.Add(false, `{"serverName":"relay.test","certPins":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}`)
	f.Add(true, `{"users":[{"id":"one"},{"id":"one"}]}`)
	f.Add(true, `{"fallbacks":[{}]}`)
	f.Add(false, "{}")
	f.Add(true, `{"serverName":"relay.test","certPins":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}`)
	for _, seed := range []string{
		`{"shareLabel":"relay","muxPadding":true,"network":"mkcp","tlsEnabled":false}`,
		`{"network":"xdrive"}`,
		`{"network":"quic","tlsEnabled":false}`,
		`{"network":"quic","tlsFingerprint":"firefox"}`,
		`{"network":"kcp"}`,
		`{"muxProtocol":"sing-auto"}`,
		`{"muxProtocol":"xray","muxMaxStreams":-1}`,
		`{"muxProtocol":"xray","network":"http"}`,
		`{"muxProtocol":"smux","network":"http"}`,
		`{"muxProtocol":"xray","flow":"xtls-rprx-vision"}`,
		`{"network":"ws","host":"relay.test","muxProtocol":"xray","encryption":"` + encryption + `"}`,
		`{"network":"grpc","host":"relay.test","udpEnabled":true,"encryption":"` + encryption + `"}`,
		`{"network":"ws","host":"relay.test","security":"reality"}`,
		`{"security":"tls","tlsEnabled":false}`,
		`{"verifyNames":"relay.test,bad/name"}`,
		`{"tlsFingerprint":"invalid"}`,
		`{"tlsFingerprint":"hellochrome_120"}`,
		`{"encryption":"` + encMethod + `.native.invalid.` + key + `"}`,
		`{"flow":"xtls-rprx-vision","tlsEnabled":false}`,
		`{"flow":"xtls-rprx-vision","udpEnabled":true}`,
		`{"decryptionSecret":"listener-only"}`,
		`{"security":"reality","serverName":"bad/name"}`,
		`{"security":"reality","serverName":"relay.test","shortId":"odd"}`,
		`{"security":"reality","serverName":"relay.test","publicKey":"bad"}`,
		`{"security":"reality","serverName":"relay.test","publicKey":"` + key + `","fingerprint":"unknown"}`,
		`{"security":"reality","serverNames":["relay.test"]}`,
		`{"security":"reality","network":"grpc","host":"relay.test","udpEnabled":true}`,
		`{` + xhttp + `"maxConnections":3,"scMaxEachPostBytes":"10-20","xhttpMode":"packet-up"}`,
		`{` + xhttp + `"xhttpMode":"packet-up","scMaxBufferedPosts":10}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"bogus"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"tls","downloadVerifyNames":"a.test, b.test"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"tls","downloadVerifyNames":"bad/name"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"tls","downloadCertPins":"invalid"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"tls","downloadServerName":"bad/name"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"tls","downloadServerName":"relay.test","downloadECHConfigList":"bootstrap-dns","downloadVerifyNames":"other.test"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadECHConfigList":"bootstrap-dns"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadSecurity":"reality"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadAddress":"invalid"}`,
		`{` + xhttp + `"alpn":"h3","tlsEnabled":false}`,
		`{` + xhttp + `"security":"reality","alpn":"http/1.1"}`,
		`{` + xhttp + `"xhttpMode":"stream-up","tlsEnabled":false,"downloadALPN":"h3"}`,
		`{` + xhttp + `"alpn":"h2,http/1.1"}`,
		`{"address":[]}`,
		`{"requestHeaders":[]}`,
		`{"downloadXhttpLayout":[]}`,
		`{"downloadXhttpLayout":"{"}`,
		`{"serverNames":true}`,
		`{"shortIds":["aabb",false]}`,
		`{"maxConnections":false}`,
		`{"maxConnections":"3-2"}`,
		`{"maxConnections":"invalid"}`,
		`{"scMaxEachPostBytes":true}`,
		`{"scMinPostsIntervalMs":"invalid"}`,
		`{"scMinPostsIntervalMs":"-5"}`,
		`{"rawHttpStatus":[]}`,
		`{"shareLabel":false}`,
		`{"muxPadding":[]}`,
		`{"reverseEnabled":[]}`,
		`{"tlsEnabled":[]}`,
		`{"udpEnabled":[]}`,
		`{"packetEncoding":"invalid"}`,
		`{"quicSettings":{}}`,
		`{"network":"quic","quicSettings":{"key":" value ","security":"AES-128-GCM"},"tlsEnabled":true}`,
		`{"network":"quic","quicSettings":{},"quicKey":"key"}`,
		`{"network":"quic","quicSettings":{"key":2}}`,
		`{"network":"quic","quicSettings":{"header":{"type":2}}}`,
		`{"network":"quic","quicSettings":{"header":false}}`,
		`{"network":"quic","quicSettings":{"unknown":true}}`,
		`{"xdriveSettings":{}}`,
		`{"finalmask":{}}`,
		`{"echConfigList":"%%"}`,
		`{"address":"relay.test:443","echConfigList":"bootstrap-dns","verifyNames":"Other.test"}`,
		`{"address":"relay.test:443","echConfigList":"bootstrap-dns","verifyNames":"RELAY.TEST."}`,
		`{"echConfigList":"bootstrap-dns","tlsEnabled":false}`,
		`{"echConfigList":"bootstrap-dns","address":"192.0.2.1:443"}`,
		`{"address":"relay.test:443","echConfigList":"bootstrap-dns","network":"xhttp","xhttpMode":"stream-up","downloadSecurity":"none"}`,
		`{"network":"xhttp","xhttpMode":"stream-up","downloadSecurity":"tls","downloadXhttpLayout":"{}","downloadAddress":"down.test:443"}`,
		`{"tlsConfig":"default","downloadTLSConfig":"default","network":"tcp","headerType":"","security":"tls"}`,
	} {
		f.Add(false, seed)
	}
	for _, seed := range []string{
		`{"fallbacks":[{"dest":80}]}`,
		`{"fallbacks":[{"id":"repeat","dest":80},{"id":"repeat","dest":443}]}`,
		`{"fallbacks":[` + strings.Repeat(`{"dest":80},`, 64) + `{"dest":80}]}`,
		`{"encryption":"` + encryption + `"}`,
		`{"decryption":"mlkem768x25519plus.native.invalid"}`,
		`{"tlsEnabled":false,"users":[{"flow":"xtls-rprx-vision"}]}`,
		`{"security":"reality","serverName":"relay.test","realityTarget":"bad"}`,
		`{"security":"reality","mldsa65Verify":"client-only"}`,
		`{"security":"reality","serverNames":[]}`,
		`{` + xhttp + `"xhttpMode":"stream-up","downloadAddress":"download.test:443"}`,
		`{"vlessRoute":[]}`,
		`{"routes":true}`,
		`{"routes":"65536"}`,
		`{"users":true}`,
		`{"users":[false]}`,
		`{"users":[{"reverseRole":"invalid"}]}`,
		`{"users":[{"flow":false}]}`,
		`{"fallbacks":[],"echKeySecret":"secret"}`,
		`{"fallbacks":{},"echKeySecret":"secret"}`,
		`{"fallbacks":[{"dest":80}],"headerType":"http"}`,
		`{"echConfigList":"bootstrap-dns"}`,
		`{"flow":"xtls-rprx-vision"}`,
		`{"users":[{"flow":"xtls-rprx-vision","uuidSecret":"secret"}]}`,
		`{"users":[{"reverseRole":"bridge"},{"reverseRole":"bridge"}]}`,
		`{"users":[{"reverseRole":"bridge"},{"reverseRole":"bridge","reverseTag":"second"}]}`,
		`{"users":[{"reverseRole":"bridge","reverseTag":"first"},{"reverseRole":"bridge","reverseTag":"second"},{"reverseRole":"access"}]}`,
		`{"users":[{"reverseTag":"unused"}]}`,
		`{"users":[{"reverseRole":"bridge","flow":"xtls-rprx-vision"}]}`,
	} {
		f.Add(true, seed)
	}

	f.Fuzz(func(t *testing.T, server bool, raw string) {
		if len(raw) > 16<<10 {
			return
		}
		var values map[string]any
		if err := json.Unmarshal([]byte(raw), &values); err != nil {
			return
		}
		var factory pasta.NodeClassFactory = VlessClientClass{}
		if server {
			factory = VlessServerClass{}
		}
		node, err := factory.NewNode(configer.NewMemory(values))
		if err != nil {
			return
		}
		// Compare canonical snapshots because a node can drop settings that
		// belong to the opposite role when it first saves the input.
		saved := configer.NewMemory(nil)
		if err := node.OnSave(saved); err != nil {
			t.Fatalf("could not save node settings: %v", err)
		}
		reloaded, err := factory.NewNode(saved)
		if err != nil {
			t.Fatalf("saved configuration could not be loaded: %v", err)
		}
		resaved := configer.NewMemory(nil)
		if err := reloaded.OnSave(resaved); err != nil {
			t.Fatalf("could not resave reloaded node settings: %v", err)
		}
		if !reflect.DeepEqual(saved.Snapshot(), resaved.Snapshot()) {
			t.Fatal("save and reload changed persisted settings")
		}
	})
}

func FuzzVLESSServerFormRows(f *testing.F) {
	f.Add(false, `[null]`)
	f.Add(false, `[{"id":"peer","template":"user","values":{"name":" Peer ","uuidSecret":" key ","reverseRole":"bridge","reverseTag":" lab "}}]`)
	f.Add(false, `{"id":"peer","template":"user","values":{"flow":"xtls-rprx-vision"}}`)
	f.Add(false, `[{"id":"peer","template":"user"},{"id":"peer","template":"user"}]`)
	f.Add(false, `{"id":"peer","template":"user","values":{"reverseTag":[]}}`)
	f.Add(true, `[{"id":"web","template":"fallback","values":{"name":" EXAMPLE.test ","alpn":"H2","path":"/probe","dest":8080,"xver":2}}]`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":"[::1]:443","type":"tcp"}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":"localhost:80","type":"udp"}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"name":[],"dest":80}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":80,"xver":"bad"}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":80,"xver":3}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":80,"path":"bad"}}`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":80,"path":"/bad\npath"}}`)
	f.Add(true, `[{"id":"web","values":{"dest":80}},{"id":"web","values":{"dest":80}}]`)
	f.Add(true, `{"id":"web","template":"fallback","values":{"dest":0}}`)
	f.Add(true, "["+strings.Repeat("{},", 64)+"{}]")
	f.Add(true, `[]`)
	f.Fuzz(func(t *testing.T, fallback bool, input string) {
		if len(input) > 8<<10 {
			return
		}
		var raw any
		if err := json.Unmarshal([]byte(input), &raw); err != nil {
			return
		}
		if fallback {
			rules, err := parseFallbacks(raw, false)
			if err != nil {
				return
			}
			saved := fallbackValues(rules)
			reloaded, err := parseFallbacks(saved, true)
			if err != nil || !reflect.DeepEqual(reloaded, rules) {
				t.Fatalf("fallback rows changed on save and reload: %v", err)
			}
			return
		}
		users, err := parseUsers(raw, false)
		if err != nil {
			return
		}
		saved := (config{server: true, users: users}).values()["users"]
		reloaded, err := parseUsers(saved, true)
		if err != nil || !reflect.DeepEqual(reloaded, users) {
			t.Fatalf("user rows changed on save and reload: %v", err)
		}
	})
}

func FuzzVLESSECHConfigList(f *testing.F) {
	key := newECHTestKey(f)
	var list cryptobyte.Builder
	list.AddUint16LengthPrefixed(func(entries *cryptobyte.Builder) {
		entries.AddUint16(1) // A version clients can skip.
		entries.AddUint16(0)
		entries.AddBytes(key.Config)
	})
	encoded, err := list.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(encoded)
	f.Add(encoded[:len(encoded)-1])
	f.Add([]byte{0, 4, 0xfe, 0x0d, 0, 0})
	f.Add([]byte{0, 0})
	f.Add([]byte{0, 1, 0})
	for _, extensions := range [][]byte{
		{0, 1, 0, 0},    // An optional extension.
		{0x80, 1, 0, 0}, // An unsupported mandatory extension.
		{0, 1, 0, 1},    // A truncated extension value.
	} {
		config := bytes.Clone(key.Config)
		binary.BigEndian.PutUint16(config[2:], uint16(len(config)-4+len(extensions)))
		binary.BigEndian.PutUint16(config[len(config)-2:], uint16(len(extensions)))
		config = append(config, extensions...)
		f.Add(append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...))
	}
	unsupported := bytes.Clone(key.Config)
	// The suite vector follows the version, body length, config ID, KEM ID
	// and the length-prefixed X25519 public key.
	suites := 9 + int(binary.BigEndian.Uint16(unsupported[7:]))
	binary.BigEndian.PutUint16(unsupported[suites+2:], 0xffff)
	f.Add(append(binary.BigEndian.AppendUint16(nil, uint16(len(unsupported))), unsupported...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65537 {
			return
		}
		encoded := base64.StdEncoding.EncodeToString(data)
		validateErr := validateECHConfigList(data)
		got, err := decodeECHConfigList(encoded)
		if err := validateECHSetting(encoded+"!", "relay.test"); err == nil {
			t.Fatal("accepted a malformed base64 ECH setting")
		}
		if validateErr != nil {
			if err == nil {
				t.Fatal("base64 decoder accepted an invalid ECH config list")
			}
			return
		}
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("ECH config list changed when decoded from base64: %v", err)
		}
		if err := validateECHSetting(encoded, "relay.test"); err != nil {
			t.Fatalf("valid ECH config list was rejected as a setting: %v", err)
		}
		if err := validateECHConfigList(append(bytes.Clone(data), 0)); err == nil {
			t.Fatal("accepted bytes after the framed config list")
		}
	})
}

func FuzzVLESSECHServerKeys(f *testing.F) {
	key := newECHTestKey(f)
	var pair cryptobyte.Builder
	pair.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PrivateKey) })
	pair.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.Config) })
	encoded, err := pair.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	mismatched := bytes.Clone(encoded)
	mismatched[2+len(key.PrivateKey)/2] ^= 0xff
	unsupportedVersion := bytes.Clone(encoded)
	unsupportedVersion[4+len(key.PrivateKey)] ^= 0xff
	invalidConfig := bytes.Clone(encoded)
	invalidConfig[8+len(key.PrivateKey)+1] ^= 0xff // KEM ID, after the config identifier.
	f.Add(encoded)
	f.Add(append(bytes.Clone(encoded), encoded...))
	f.Add(mismatched)
	f.Add(unsupportedVersion)
	f.Add(invalidConfig)
	f.Add(encoded[:len(encoded)-1])
	f.Add([]byte{})

	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	f.Cleanup(func() { w.Close() })
	id, err := w.AddNode(&pasta.BasicNode{}, NodeTypeVlessServer, "server")
	if err != nil {
		f.Fatal(err)
	}
	secret := new(encryptionTestSecrets)
	base := nodekit.Base{W: w, ID: id, Runtime: encryptionTestRuntime{secrets: secret}}
	c := defaults(true)
	c.echKeySecret = "private"

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		secret.privateKey = base64.StdEncoding.EncodeToString(data)
		w.Lock()
		missing := c
		missing.echKeySecret = ""
		if _, err := missing.echServerKeys(&base); err == nil {
			w.Unlock()
			t.Fatal("listener accepted a missing ECH key secret")
		}
		keys, err := c.echServerKeys(&base)
		node := &serverNode{settings: settings{Base: base, config: c}}
		if err != nil && node.sameECHKeys() {
			w.Unlock()
			t.Fatal("listener treated invalid ECH keys as unchanged")
		}
		w.Unlock()
		if err != nil {
			if bytes.Equal(data, encoded) {
				t.Fatalf("generated server key was rejected: %v", err)
			}
			return
		}
		if bytes.Equal(data, mismatched) || bytes.Equal(data, unsupportedVersion) ||
			bytes.Equal(data, invalidConfig) || len(keys) == 0 {
			t.Fatal("accepted an invalid ECH key/config pair")
		}
		node.activeECHKeys = keys
		w.Lock()
		matched := node.sameECHKeys()
		w.Unlock()
		if !matched {
			t.Fatal("listener treated matching ECH keys as changed")
		}
		changed := append([]tls.EncryptedClientHelloKey(nil), keys...)
		changed[0].Config = bytes.Clone(keys[0].Config)
		changed[0].Config[0] ^= 1
		node.activeECHKeys = changed
		w.Lock()
		matched = node.sameECHKeys()
		w.Unlock()
		if matched {
			t.Fatal("listener treated a changed ECH config as unchanged")
		}
		node.config.echKeySecret = ""
		if node.sameECHKeys() {
			t.Fatal("listener ignored removal of active ECH keys")
		}
		node.activeECHKeys = nil
		if !node.sameECHKeys() {
			t.Fatal("listener treated absent ECH keys as changed")
		}
		exported, err := echShareList(keys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeECHConfigList(exported); err != nil {
			t.Fatalf("server keys did not yield a client config list: %v", err)
		}
		var rebuilt cryptobyte.Builder
		for _, key := range keys {
			rebuilt.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PrivateKey) })
			rebuilt.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.Config) })
		}
		got, err := rebuilt.Bytes()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("ECH key decoding dropped or changed bytes: %v", err)
		}
	})
}

func FuzzVLESSECHShareListSize(f *testing.F) {
	key := newECHTestKey(f)
	limit := (1<<16 - 1) / len(key.Config)
	for _, count := range []uint16{0, 1, 2, uint16(limit - 1), uint16(limit), uint16(limit + 1), 1024} {
		f.Add(count)
	}
	f.Fuzz(func(t *testing.T, count uint16) {
		if int(count) > limit+1 {
			return
		}
		keys := make([]tls.EncryptedClientHelloKey, count)
		for i := range keys {
			keys[i] = key
		}
		encoded, err := echShareList(keys)
		if int(count)*len(key.Config) > 1<<16-1 {
			if err == nil || encoded != "" {
				t.Fatal("oversized ECH config list was exported")
			}
			return
		}
		if err != nil {
			t.Fatalf("valid size ECH config list was rejected: %v", err)
		}
		wire, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(wire) != 2+int(count)*len(key.Config) {
			t.Fatalf("ECH config list length changed after encoding: %v", err)
		}
		if count != 0 {
			if err := validateECHConfigList(wire); err != nil {
				t.Fatalf("valid ECH config list was rejected: %v", err)
			}
		}
	})
}

func FuzzVLESSECHResolver(f *testing.F) {
	for _, value := range []string{
		"bootstrap-dns", "config.test+udp://[2001:db8::1]", "https://resolver.test/dns-query?mode=dns",
		"h2c://resolver.test/dns-query", "udp://resolver.test:0", "https://user@resolver.test/", "",
		"bad/name+bootstrap-dns", "udp://[resolver.test]", "udp://[127.0.0.1]", "udp://a:b:53", "udp://resolver.test:",
		"udp://resolver.test/dns-query", "tcp://resolver.test",
	} {
		f.Add(value, "Relay.Example.")
	}
	f.Fuzz(func(t *testing.T, value, inner string) {
		if len(value)+len(inner) > 4096 {
			return
		}
		resolver, err := parseECHResolver(value, inner)
		if err != nil {
			return
		}
		if !strings.HasSuffix(resolver.name, ".") || resolver.name != strings.ToLower(resolver.name) {
			t.Fatalf("noncanonical lookup name %q", resolver.name)
		}
		switch resolver.scheme {
		case "udp":
			if host, port, err := net.SplitHostPort(resolver.address); err != nil || host == "" || port == "" {
				t.Fatalf("invalid normalized UDP endpoint: %q, %v", resolver.address, err)
			}
		case "https", "h2c":
			endpoint, err := url.Parse(resolver.endpoint)
			want := "https"
			if resolver.scheme == "h2c" {
				want = "http"
			}
			if err != nil || endpoint.Scheme != want || endpoint.Hostname() == "" {
				t.Fatalf("invalid normalized DoH endpoint: %q, %v", resolver.endpoint, err)
			}
		case echBootstrapDNS:
			if resolver.address != "" || resolver.endpoint != "" {
				t.Fatal("bootstrap discovery acquired a separate endpoint")
			}
		default:
			t.Fatalf("unexpected resolver scheme %q", resolver.scheme)
		}
	})
}

func FuzzVLESSRouteValues(f *testing.F) {
	for _, seed := range []string{"", "0", "2,2,1\n65535", "65536", "-1", "1,invalid"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			return
		}
		routes, err := parseRouteValues(data)
		if err != nil {
			return
		}
		for i := 1; i < len(routes); i++ {
			if routes[i-1] >= routes[i] {
				t.Fatalf("route values are out of order or duplicated: %v", routes)
			}
		}
		got, err := parseRouteValues(formatRouteValues(routes))
		if err != nil || !slices.Equal(routes, got) {
			t.Fatalf("route values changed on round trip: %v, %v", got, err)
		}
	})
}

func FuzzVLESSXHTTPLayout(f *testing.F) {
	for _, seed := range []string{
		"", "{}", `{"paddingPlacement":"header","paddingKey":"X-Pad","xPaddingBytes":"90-100"}`,
		`{"headers":{"X-ID":"one","x-id":"two"}}`, `{"sessionKey":"X-ID","SessionKey":"X-Other"}`,
		`{"sessionIDKey":"X-ID","sessionKey":"X-Other"}`, `{"headers":{"X-ID":"one\r\ntwo"}}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 8<<10 {
			return
		}
		layout, err := parseXHTTPLayout(data)
		if err != nil {
			return
		}
		got, err := parseXHTTPLayout(xhttpLayoutText(layout, true))
		if err != nil || got != layout {
			t.Fatalf("layout changed on round trip: %+v, %v", got, err)
		}
	})
}

func FuzzVLESSXHTTPJSONFields(f *testing.F) {
	for _, seed := range []string{
		`{}`, `{"headers":{"X-Id":"one","x-id":"two"}}`,
		`{"items":[{"Name":1},{"name":2}]}`,
		`{"items":[{"Name":1,"name":2}]}`,
		`{"nested":{"na\u006de":1,"name":2}}`,
		`{"nämé":1}`, `{"nested":[1,true,null,{"ok":[]}]}`,
		`{"nested":[{"valid":1},`, `{"nested":{"ok":1`, `{"`,
		`[]`, `true`, `null`, `{"ok":1} {"extra":2}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16<<10 {
			return
		}
		_ = checkXHTTPJSONFields(json.NewDecoder(strings.NewReader(raw)))
		var value any
		err := decodeXHTTPJSON(raw, &value)
		if err == nil && !json.Valid([]byte(raw)) {
			t.Fatal("accepted malformed XHTTP JSON")
		}
		if len(raw) <= 256 {
			key, _ := json.Marshal("field" + raw)
			folded, _ := json.Marshal(strings.ToUpper("field" + raw))
			duplicate := `{"outer":[{` + string(key) + `:1,` + string(folded) + `:2}]}`
			if err := decodeXHTTPJSON(duplicate, &value); err == nil {
				t.Fatal("accepted case-insensitive duplicate XHTTP fields in a nested object")
			}
		}
	})
}

func FuzzVLESSXHTTPShareExtra(f *testing.F) {
	const endpoint = `"address":"download.test","port":8443,"network":"xhttp"`
	download := func(fields string) string {
		return `{"downloadSettings":{` + endpoint + fields + `}}`
	}
	public := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, seed := range []struct {
		tls                  bool
		mode, padding, extra string
	}{
		{false, "", "", "{}"},
		{false, "packet-up", "100-200", `{"xmux":{"maxConcurrency":"1-2"},"scMinPostsIntervalMs":"5-10"}`},
		{false, "packet-up", "100-200", `{"xPaddingBytes":"150-200"}`},
		{false, "packet-up", "oops", "{}"},
		{false, "stream-one", "", `{"scMaxEachPostBytes":1000}`},
		{false, "stream-up", "", `{"mode":"packet-up"}`},
		{false, "stream-one", "", download(`,"security":"none"`)},
		{false, "stream-up", "", download(`,"security":"none","alpn":"h2","xhttpSettings":{"path":"/read","extra":{"sessionPlacement":"header","sessionKey":"X-Route"}}`)},
		{false, "stream-up", "", download(`,"security":"none","alpn":"h3"`)},
		{false, "stream-up", "", download(`,"security":"unknown"`)},
		{false, "stream-up", "", download(`,"security":"none","tlsSettings":{}`)},
		{false, "stream-up", "", download(`,"security":"none","xhttpSettings":{"path":" /read"}`)},
		{false, "stream-up", "", download(`,"security":"none","xhttpSettings":{"mode":"bad"}`)},
		{false, "stream-up", "", download(`,"security":"none","xhttpSettings":{},"splithttpSettings":{}`)},
		{false, "stream-up", "", download(`,"security":"none","splithttpSettings":{}`)},
		{false, "stream-up", "", download("")},
		{false, "stream-up", "", `{"downloadSettings":{"address":"2001:db8::1","port":443,"network":"xhttp"}}`},
		{false, "stream-up", "", `{"sessionIDKey":"X-One","sessionKey":"X-Two"}`},
		{false, "stream-up", "", download(`,"security":"none","xhttpSettings":{"headers":{"bad name":"value"}}`)},
		{true, "stream-up", "", download("")},
		{true, "stream-up", "", download(`,"security":"tls","alpn":"h2"`)},
		{true, "stream-up", "", download(`,"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"]}`)},
		{true, "stream-up", "", download(`,"security":"tls","tlsSettings":{"fingerprint":"bad"}`)},
		{true, "stream-up", "", download(`,"security":"reality"`)},
		{true, "stream-up", "", download(`,"security":"reality","realitySettings":{"serverName":"download.test","password":"` + public + `","shortId":"ab","fingerprint":"chrome"}`)},
		{true, "stream-up", "", download(`,"security":"reality","realitySettings":{"publicKey":"different","password":"` + public + `"}`)},
		{true, "stream-up", "", download(`,"security":"reality","realitySettings":{"fingerprint":"bad"}`)},
		{false, "stream-up", "", `{"downloadSettings":{"address":"download.test","port":65536,"network":"xhttp"}}`},
		{false, "stream-up", "", `{"downloadSettings":{},"DownloadSettings":{}}`},
	} {
		f.Add(seed.tls, seed.mode, seed.padding, seed.extra)
	}
	f.Fuzz(func(t *testing.T, tlsEnabled bool, mode, padding, extra string) {
		if len(mode)+len(padding)+len(extra) > 16<<10 {
			return
		}
		query := url.Values{"type": {"xhttp"}, "extra": {extra}}
		if tlsEnabled {
			query.Set("security", "tls")
		}
		if mode != "" {
			query.Set("mode", mode)
		}
		if padding != "" {
			query.Set("x_padding_bytes", padding)
		}
		checkShareRoundTrip(t, "vless://example@relay.test:443?"+query.Encode())
	})
}

func FuzzVLESSXHTTPServerDownloadExtra(f *testing.F) {
	for _, mode := range []uint8{0, 1, 2, 3} {
		f.Add(mode, "download.test")
	}
	f.Add(uint8(3), "")
	f.Fuzz(func(t *testing.T, mode uint8, host string) {
		if len(host) > 1024 {
			return
		}
		c := defaults(true)
		c.address, c.tlsEnabled = "relay.test:443", false
		c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
		c.stream.Host, c.stream.DownloadHost, c.stream.DownloadPath = "relay.test", host, "/download"
		c.stream.IndependentDownloadLayout = true
		if mode&1 != 0 {
			c.stream.DownloadXHTTP.Method = "GET"
		}
		if mode&2 != 0 {
			c.alpn = "http/1.1"
		}
		text := c.shareXHTTPExtra()
		var extra xhttpExtra
		if err := json.Unmarshal([]byte(text), &extra); err != nil || extra.Download == nil || extra.Download.HTTP == nil {
			t.Fatalf("server download extra = %q, %v", text, err)
		}
		if extra.Download.Address != "relay.test" || extra.Download.Port != 443 || extra.Download.Security != "none" {
			t.Fatal("server download extra lost the shared endpoint")
		}
		if (extra.Download.HTTP.Mode == "packet-up") != (mode&1 != 0) ||
			(extra.Download.ALPN == "h2") != (mode&2 == 0) {
			t.Fatal("server download extra lost its layout mode or ALPN")
		}
	})
}

func FuzzVLESSECHDiscoveryResponse(f *testing.F) {
	const name = "relay.test."
	key := newECHTestKey(f)
	text, err := echShareList([]tls.EncryptedClientHelloKey{key})
	if err != nil {
		f.Fatal(err)
	}
	config, err := decodeECHConfigList(text)
	if err != nil {
		f.Fatal(err)
	}
	query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
	query.Id = 7
	answer := echTestAnswer(query, config, 60)
	wrongID := answer.Copy()
	wrongID.Id++
	wrongName := answer.Copy()
	wrongName.Question[0].Name = "other.test."
	refused := answer.Copy()
	refused.Rcode = dns.RcodeRefused
	multiple := answer.Copy()
	alias := answer.Answer[0].(*dns.HTTPS)
	alias = dns.Copy(alias).(*dns.HTTPS)
	alias.Priority = 0
	multiple.Answer = append([]dns.RR{alias}, multiple.Answer...)
	multiple.Answer = append(multiple.Answer, dns.Copy(answer.Answer[0]))
	for _, seed := range []*dns.Msg{answer, echTestAnswer(query, nil, 60), query, wrongID, wrongName, refused, multiple} {
		wire, err := seed.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire, uint32(0))
		if seed == answer {
			f.Add(wire, uint32(59))
			f.Add(wire, uint32(60))
		}
	}
	f.Add([]byte{}, uint32(0))
	f.Fuzz(func(t *testing.T, data []byte, age uint32) {
		if len(data) > dns.MaxMsgSize {
			return
		}
		resolver := echResolver{name: name}
		list, ttl, err := resolver.parseResponse(query, data, age)
		baseList, baseTTL, baseErr := resolver.parseResponse(query, data, 0)
		expires := age > 0 && age >= baseTTL
		if (err == nil) != (baseErr == nil && !expires) {
			t.Fatalf("Age %d changed response acceptance with TTL %d: %v, %v", age, baseTTL, err, baseErr)
		}
		if err != nil {
			return
		}
		if ttl != baseTTL-age || !bytes.Equal(list, baseList) {
			t.Fatal("Age changed the selected ECH config or produced the wrong remaining TTL")
		}
		if err := validateECHConfigList(list); err != nil {
			t.Fatalf("discovery returned an invalid ECH config list: %v", err)
		}
		if len(data) < 2 || binary.BigEndian.Uint16(data) != query.Id {
			t.Fatal("accepted a DNS reply with a different query ID")
		}
	})
}

func FuzzVLESSFormConfig(f *testing.F) {
	f.Add(false, `{"transportSecurity":"none","tlsEnabled":true,"security":"reality","address":"relay.test:443"}`)
	f.Add(false, `{"transportSecurity":"tls","tlsEnabled":false,"alpn":"h2,h3"}`)
	f.Add(false, `{"transportSecurity":"tls","alpn":"`+strings.Repeat("a", 256)+`"}`)
	f.Add(false, `{"transportSecurity":"tls","address":"relay.test:65536"}`)
	f.Add(false, `{"transportSecurity":[]}`)
	f.Add(false, `{"transportSecurity":{}}`)
	f.Add(false, `{"reverseEnabled":true,"udpEnabled":true}`)
	f.Add(false, `{"reverseEnabled":true,"flow":"xtls-rprx-vision"}`)
	f.Add(false, `{"reverseEnabled":true,"network":"xhttp","host":"relay.test","xhttpMode":"stream-one"}`)
	f.Add(false, `{"reverseEnabled":true,"network":"xhttp","host":"relay.test","xhttpMode":"stream-up"}`)
	f.Add(true, `{"transportSecurity":"reality","serverNames":"relay.test","shortIds":"a1","realityTarget":"target.test:443"}`)
	f.Add(true, `{"transportSecurity":"tls","serverName":""}`)
	f.Add(true, `{"address":":0","transportSecurity":"tls","users":[{"id":"peer","template":"user","values":{"reverseRole":"bridge"}}]}`)
	f.Add(true, `{"reverseEnabled":true}`)

	f.Fuzz(func(t *testing.T, server bool, raw string) {
		if len(raw) > 16<<10 {
			return
		}
		var values map[string]any
		if err := json.Unmarshal([]byte(raw), &values); err != nil {
			return
		}
		var before map[string]any
		if err := json.Unmarshal([]byte(raw), &before); err != nil {
			t.Fatal(err)
		}
		base := defaults(server)
		got, err := base.withFormValues(values)
		if !reflect.DeepEqual(values, before) {
			t.Fatal("form decoding changed the caller's values")
		}
		if selector, exists := before[transportSecurityField]; exists {
			text, _ := selector.(string)
			switch text {
			case "none", "tls", "reality":
				delete(before, transportSecurityField)
				before["security"], before["tlsEnabled"] = text, text != "none"
				want, wantErr := base.withValues(before, false)
				if (err == nil) != (wantErr == nil) || (err == nil && !reflect.DeepEqual(got.values(), want.values())) {
					t.Fatalf("transport selector %q decoded differently from explicit security settings: %v", text, err)
				}
			default:
				if err == nil {
					t.Fatal("accepted an invalid transport security selector")
				}
			}
		}
		if err != nil || got.validate() != nil {
			return
		}
		canonical := got.values()
		saved, err := readConfig(configer.NewMemory(canonical), server)
		if err != nil || saved.validate() != nil || !reflect.DeepEqual(saved.values(), canonical) {
			t.Fatalf("valid form settings did not survive saving and loading: %v", err)
		}
	})
}
