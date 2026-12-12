package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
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
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/miekg/dns"
	"golang.org/x/crypto/cryptobyte"
)

func FuzzVLESSShare(f *testing.F) {
	const endpoint = "vless://example@relay.test:443"
	for _, raw := range []string{
		endpoint,
		endpoint + "?type=ws&security=tls&path=%2Frelay&ed=512#Example",
		endpoint + "?type=xhttp&mode=packet-up&extra=" + url.QueryEscape(`{"sessionPlacement":"header","sessionKey":"X-ID","scMaxEachPostBytes":"512-1024"}`),
		endpoint + "?type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"seed"}}]}`),
		endpoint + "?security=none&security=tls",
		"vless://[::1]:443",
		"",
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 16<<10 {
			return
		}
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
			decoded.tlsEnabled != profile.tlsEnabled || decoded.security != profile.security {
			t.Fatal("share round trip changed identity, endpoint, label, or security")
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
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65537 {
			return
		}
		if err := validateECHConfigList(data); err != nil {
			return
		}
		got, err := decodeECHConfigList(base64.StdEncoding.EncodeToString(data))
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
	} {
		f.Add(value, "Relay.Example.")
	}
	f.Fuzz(func(t *testing.T, value, inner string) {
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
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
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

type echFuzzPacket struct {
	gonnect.PacketConn
	reply   []byte
	matchID bool
}

func (p *echFuzzPacket) Read(b []byte) (int, error) { return copy(b, p.reply), nil }
func (p *echFuzzPacket) Close() error               { return nil }

func (p *echFuzzPacket) Write(b []byte) (int, error) {
	if len(p.reply) >= 2 {
		copy(p.reply[:2], b[:2])
		if !p.matchID {
			p.reply[0] ^= 1
		}
	}
	return len(b), nil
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
	answer := echTestAnswer(query, config, 60)
	for _, seed := range []*dns.Msg{answer, echTestAnswer(query, nil, 60), query} {
		wire, err := seed.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(true, wire)
		f.Add(false, wire)
	}
	f.Add(true, []byte{})
	f.Fuzz(func(t *testing.T, matchID bool, data []byte) {
		if len(data) > dns.MaxMsgSize {
			return
		}
		route := &echPacketRoute{
			packetDial: func(context.Context, string, string) (gonnect.PacketConn, error) {
				return &echFuzzPacket{reply: bytes.Clone(data), matchID: matchID}, nil
			},
		}
		discover, err := newECHDiscovery(nil, "udp://192.0.2.53", name, nil)
		if err != nil {
			t.Fatal(err)
		}
		list, _, err := discover.lookup(t.Context(), route)
		if err != nil {
			return
		}
		if !matchID {
			t.Fatal("accepted a reply with a different query ID")
		}
		if err := validateECHConfigList(list); err != nil {
			t.Fatalf("discovery returned an invalid ECH config list: %v", err)
		}
	})
}
