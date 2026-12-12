package vless

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	M "github.com/sagernet/sing/common/metadata"
)

func FuzzVLESSUserID(f *testing.F) {
	for _, value := range []string{
		"00112233-4455-6677-8899-AABBCCDDEEFF",
		"00000000-0000-0000-0000-000000000000",
		"{00112233-4455-6677-8899-aabbccddeeff}",
		" peer ",
		strings.Repeat("é", 15),
		strings.Repeat("é", 15) + "x",
		"\xff",
		"",
	} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		id, err := normalizeUserID(value)
		switch {
		case len(value) == 36:
			want, parseErr := uuid.FromString(value)
			if parseErr != nil {
				if err == nil {
					t.Fatal("accepted an invalid UUID")
				}
				return
			}
			if err != nil || id != want {
				t.Fatalf("canonical UUID changed: got %v, %v", id, err)
			}
		case len(value) > 0 && len(value) <= 30 && utf8.ValidString(value):
			if err != nil || id != uuid.NewV5(uuid.Nil, value) {
				t.Fatalf("custom user ID did not preserve the input bytes: got %v, %v", id, err)
			}
		default:
			if err == nil {
				t.Fatal("accepted a noncanonical UUID outside the custom ID limits")
			}
		}
	})
}

func FuzzVLESSDestination(f *testing.F) {
	for _, seed := range []struct{ network, address string }{
		{"tcp", "relay.test:443"},
		{"udp4", "192.0.2.1:53"},
		{"udp4", "[::ffff:192.0.2.1]:53"},
		{"udp6", "[2001:db8::1]:65535"},
		{"udp6", "[fe80::1%eth0]:53"},
		{"udp6", "192.0.2.1:53"},
		{"udp6", ":0"},
		{"tcp4", "0.0.0.0:0"},
		{"tcp6", "[::]:0"},
		{"tcp", "example.test:bad-port"},
		{"tcp", "relay.test:65536"},
		{"tcp", strings.Repeat("a", 256) + ":80"},
	} {
		f.Add(seed.network, seed.address)
	}
	f.Fuzz(func(t *testing.T, network, address string) {
		if len(network)+len(address) > 4096 {
			return
		}
		if dst, err := parseDestination(network, address); err == nil {
			got, err := parseDestination(network, dst.String())
			if err != nil || got != dst {
				t.Fatalf("canonical destination %v decoded as %v, %v", dst, got, err)
			}
			if dst.IsIP() {
				got, err := packetDestination(network, net.UDPAddrFromAddrPort(dst.AddrPort()))
				if err != nil || got != dst {
					t.Fatalf("UDP address for %v decoded as %v, %v", dst, got, err)
				}
			}
		}
		if dst, dynamic, err := reverseBindAddress(network, address); err == nil {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			input, err := strconv.ParseUint(port, 10, 16)
			if err != nil || dynamic != (input == 0) {
				t.Fatalf("reverse bind for %q reported dynamic=%v", address, dynamic)
			}
			if dynamic && dst.Port != 49152 || !dynamic && uint64(dst.Port) != input {
				t.Fatalf("reverse bind for %q selected port %d", address, dst.Port)
			}
		}
	})
}

func FuzzVLESSPacketDestination(f *testing.F) {
	for _, seed := range []struct {
		network, host, zone string
		port                int
	}{
		{"udp", "192.0.2.1", "", 53},
		{"udp4", "::ffff:192.0.2.1", "", 65535},
		{"udp6", "192.0.2.1", "", 53},
		{"udp6", "fe80::1", "eth0", 53},
		{"udp6", "2001:db8::1", "", 65536},
		{"udp", "peer.test", "", 53},
		{"udp", "::1", "", -1},
		{"udp", "::1", "", 0},
	} {
		f.Add(seed.network, seed.host, seed.zone, seed.port)
	}
	f.Fuzz(func(t *testing.T, network, host, zone string, port int) {
		if len(network)+len(host)+len(zone) > 1024 {
			return
		}
		ip := net.ParseIP(host)
		addr := &net.UDPAddr{IP: ip, Port: port, Zone: zone}
		parsed, err := packetDestination(network, addr)
		valid := ip != nil && port > 0 && port <= 65535 && zone == "" &&
			(network != "udp4" && network != "tcp4" || ip.To4() != nil) &&
			(network != "udp6" && network != "tcp6" || ip.To4() == nil)
		if (err == nil) != valid {
			t.Fatalf("UDP destination %v on %q returned %v", addr, network, err)
		}
		if valid && (parsed.Port != uint16(port) || !ip.Equal(parsed.Addr.AsSlice()) || parsed.Addr.Is4In6()) {
			t.Fatalf("UDP destination %v decoded as %v", addr, parsed)
		}
		address := net.JoinHostPort(host, strconv.Itoa(port))
		got, err := packetDestination(network, &gonnect.NetAddr{Net: network, Addr: address})
		want, parseErr := parseDestination(network, address)
		if (err == nil) != (parseErr == nil) || got != want {
			t.Fatalf("text destination %q decoded as %v, %v, want %v, %v", address, got, err, want, parseErr)
		}
		for _, invalid := range []net.Addr{nil, (*net.UDPAddr)(nil)} {
			if got, err := packetDestination(network, invalid); err == nil || got != (M.Socksaddr{}) {
				t.Fatalf("empty address returned %v, %v", got, err)
			}
		}
	})
}

func FuzzVLESSCertificatePins(f *testing.F) {
	const pin = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	f.Add("")
	f.Add(pin)
	f.Add(pin + ", " + strings.ToUpper(pin))
	f.Add(pin[:2] + ":" + pin[2:])
	f.Add(pin + ",")
	f.Add(pin[:len(pin)-1])
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 4096 {
			return
		}
		pins, err := decodeCertPins(text)
		if err != nil {
			return
		}
		for pin := range pins {
			canonical := hex.EncodeToString(pin[:])
			decoded, err := decodeCertPins(canonical + "," + strings.ToUpper(canonical))
			if err != nil || len(decoded) != 1 || !decoded[pin] {
				t.Fatalf("canonical pin %q failed to decode and deduplicate: %v", canonical, err)
			}
		}
		if _, err := decodeCertPins(text + ",bad"); err == nil {
			t.Fatal("accepted an invalid suffix in a pin list")
		}
	})
}

func FuzzVLESSRealityCredentials(f *testing.F) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	f.Add(key, "")
	f.Add(key, "00ff")
	f.Add(key+"=", "ABCDEF0123456789")
	f.Add(key[:5]+"\n"+key[6:], "abc")
	f.Add("", "000000000000000000")
	f.Fuzz(func(t *testing.T, key, shortID string) {
		if len(key)+len(shortID) > 4096 {
			return
		}
		if raw, err := decodeKey(key); err == nil {
			if len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != key {
				t.Fatal("accepted a noncanonical REALITY key")
			}
		}
		if id, err := decodeShortID(shortID); err == nil {
			if len(shortID) > 16 || len(shortID)%2 != 0 {
				t.Fatal("accepted an invalid short ID length")
			}
			want := strings.ToLower(shortID) + strings.Repeat("0", 16-len(shortID))
			if hex.EncodeToString(id[:]) != want {
				t.Fatal("short ID did not preserve the decoded bytes and zero padding")
			}
		}
	})
}

func FuzzVLESSEncryptionSettings(f *testing.F) {
	for _, seed := range []struct{ profile, lifetime string }{
		{"none", "0s"},
		{"native.1rtt", "15-30s"},
		{"xorpub.0rtt.100-35-65553", "65535s"},
		{"random.1rtt.100-35-35.100-0-1001.0-0-1", "65536s"},
		{"native.1rtt.99-35-35", "30-15s"},
		{"native.1rtt.100-35-35.10-0-100", "15"},
		{"native.1rtt.100-35-35.0-0-1.100-0-10", "15s"},
		{"native.1rtt.100-35", "1s"},
		{"native.1rtt.100-35-1", "1s"},
		{encMethod + ".native.1rtt.100-35-35", "1s"},
		{"bad.0rtt", ""},
	} {
		f.Add(seed.profile, seed.lifetime)
	}
	f.Fuzz(func(t *testing.T, profile, lifetime string) {
		if len(profile) > 4096 || len(lifetime) > 128 {
			return
		}
		key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		_, _ = (config{encryption: profile}).encryptionClient()
		c := config{encryption: encMethod + "." + profile + "." + key}
		if client, err := c.encryptionClient(); err == nil {
			if client == nil {
				t.Fatal("configured encryption produced no client")
			}
			c.encryption += ".invalid-key"
			if _, err := c.encryptionClient(); err == nil {
				t.Fatal("accepted an invalid trailing encryption key")
			}
		}
		upper, err := ticketLifetime(lifetime)
		if err == nil {
			canonical := strconv.FormatUint(upper, 10) + "s"
			if got, err := ticketLifetime(canonical); err != nil || got != upper || upper > 65535 {
				t.Fatalf("canonical ticket lifetime %q returned %d, %v", canonical, got, err)
			}
			if _, err := ticketLifetime(lifetime + "s"); err == nil {
				t.Fatal("accepted a duplicated ticket lifetime unit")
			}
		}
	})
}

func FuzzVLESSRealityListenerPolicy(f *testing.F) {
	f.Add("relay.test, alternate.test", `"", aabb`, "1.2", "2.0.0", 1000)
	f.Add("relay.test", "ff", "", "", 0)
	f.Add("relay.test", "ff", "2.0", "1.2", 0)
	f.Add("relay.test", "f", "1.2", "", 0)
	f.Add("relay.test", "ff", "256", "", 0)
	f.Add("relay.test", "ff", "", "1.2.3.4", 0)
	f.Add("relay.test", "ff", "", "", -1)
	f.Add("relay.test.", "ff", "256", "", -1)
	f.Add("192.0.2.1", "f", "", "1.2.3.4", 0)
	f.Add("", "", "", "", 0)
	f.Fuzz(func(t *testing.T, names, ids, minVersion, maxVersion string, clockMS int) {
		if len(names)+len(ids)+len(minVersion)+len(maxVersion) > 4096 {
			return
		}
		serverNames, err := realityList(names)
		if err != nil {
			t.Fatal(err)
		}
		shortIDs, err := realityList(ids)
		if err != nil {
			t.Fatal(err)
		}
		c := config{profile: profile{
			serverNames: serverNames, shortIDs: shortIDs, minClientVer: minVersion,
			maxClientVer: maxVersion, maxTimeDiff: clockMS,
		}}
		policy, err := c.listenerPolicy()
		if err != nil {
			return
		}
		slices.Reverse(serverNames)
		slices.Reverse(shortIDs)
		c.serverNames, err = realityList(formatRealityList(serverNames))
		if err != nil {
			t.Fatal(err)
		}
		c.shortIDs, err = realityList(formatRealityList(shortIDs))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.listenerPolicy(); err != nil || !policy.equal(got) {
			t.Fatalf("reordered form values changed the listener policy: %v", err)
		}
		if int64(policy.maxTimeDiff/time.Millisecond) != int64(clockMS) || policy.maxTimeDiff < 0 {
			t.Fatalf("invalid clock tolerance %v from %d milliseconds", policy.maxTimeDiff, clockMS)
		}
	})
}

func FuzzVLESSRealityList(f *testing.F) {
	for _, seed := range []string{
		`[]`, `["relay.test", ""]`, `["relay.test", 1]`,
		`[null]`, `{"name":"relay.test"}`, `null`, `"relay.test"`,
		`["\u0061", false]`, `broken`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		var value any
		if json.Unmarshal([]byte(raw), &value) != nil {
			return
		}
		got, err := realityList(value)
		if form, ok := value.(string); ok {
			want := nodekit.SplitListText(form)
			for i, field := range want {
				if field == `""` {
					want[i] = ""
				}
			}
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("form conversion = %q, %v; want %q", got, err, want)
			}
			return
		}
		values, array := value.([]any)
		if !array {
			if err == nil {
				t.Fatalf("accepted non-array JSON value %T", value)
			}
			return
		}
		want := make([]string, len(values))
		for i, item := range values {
			text, ok := item.(string)
			if !ok {
				if err == nil {
					t.Fatalf("accepted non-string array item %T", item)
				}
				return
			}
			want[i] = text
		}
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("list conversion = %q, %v; want %q", got, err, want)
		}
		fromStrings, err := realityList(want)
		if err != nil || !slices.Equal(fromStrings, want) {
			t.Fatalf("string slice conversion = %q, %v; want %q", fromStrings, err, want)
		}
		if len(want) > 0 {
			fromStrings[0] = "changed"
			if !slices.Equal(got, want) {
				t.Fatal("list conversion retained a mutable input slice")
			}
		}
	})
}
