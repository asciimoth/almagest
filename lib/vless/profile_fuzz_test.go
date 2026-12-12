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

func FuzzVLESSStoredConfig(f *testing.F) {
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
		`{"address":[]}`,
		`{"requestHeaders":[]}`,
		`{"downloadXhttpLayout":[]}`,
		`{"downloadXhttpLayout":"{"}`,
		`{"serverNames":true}`,
		`{"shortIds":["aabb",false]}`,
		`{"maxConnections":false}`,
		`{"maxConnections":"3-2"}`,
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
		`{"network":"xhttp","xhttpMode":"stream-up","downloadECHConfigList":"bootstrap-dns"}`,
		`{"network":"xhttp","xhttpMode":"stream-up","downloadSecurity":"tls","downloadCertPins":"invalid"}`,
		`{"network":"xhttp","xhttpMode":"stream-up","downloadSecurity":"tls","downloadVerifyNames":"bad/name"}`,
		`{"network":"xhttp","xhttpMode":"stream-up","downloadSecurity":"tls","downloadServerName":"bad/name"}`,
		`{"network":"xhttp","xhttpMode":"stream-up","downloadAddress":"invalid"}`,
		`{"network":"xhttp","xhttpMode":"packet-up","scMaxBufferedPosts":10}`,
		`{"tlsConfig":"default","downloadTLSConfig":"default","network":"tcp","headerType":"","security":"tls"}`,
	} {
		f.Add(false, seed)
	}
	for _, seed := range []string{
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
		validateErr := validateECHConfigList(data)
		got, err := decodeECHConfigList(base64.StdEncoding.EncodeToString(data))
		if validateErr != nil {
			if err == nil {
				t.Fatal("base64 decoder accepted an invalid ECH config list")
			}
			return
		}
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("ECH config list changed when decoded from base64: %v", err)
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
	f.Add(encoded)
	f.Add(append(bytes.Clone(encoded), encoded...))
	f.Add(mismatched)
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
		keys, err := c.echServerKeys(&base)
		w.Unlock()
		if err != nil {
			if bytes.Equal(data, encoded) {
				t.Fatalf("generated server key was rejected: %v", err)
			}
			return
		}
		if bytes.Equal(data, mismatched) || len(keys) == 0 {
			t.Fatal("accepted mismatched or empty ECH keys")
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

func FuzzVLESSECHResolver(f *testing.F) {
	for _, value := range []string{
		"bootstrap-dns", "config.test+udp://[2001:db8::1]", "https://resolver.test/dns-query?mode=dns",
		"h2c://resolver.test/dns-query", "udp://resolver.test:0", "https://user@resolver.test/", "",
		"bad/name+bootstrap-dns", "udp://[resolver.test]", "udp://a:b:53", "udp://resolver.test:",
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
		{true, "stream-up", "", download("")},
		{true, "stream-up", "", download(`,"security":"tls","alpn":"h2"`)},
		{true, "stream-up", "", download(`,"security":"tls","tlsSettings":{"alpn":["h2","http/1.1"]}`)},
		{true, "stream-up", "", download(`,"security":"tls","tlsSettings":{"fingerprint":"bad"}`)},
		{true, "stream-up", "", download(`,"security":"reality"`)},
		{true, "stream-up", "", download(`,"security":"reality","realitySettings":{"serverName":"download.test","password":"` + public + `","shortId":"ba","fingerprint":"chrome"}`)},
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
