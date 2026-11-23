package vless

import (
	"net/url"
	"strings"
	"testing"

	"github.com/gofrs/uuid/v5"
)

func TestCustomUserIDMapping(t *testing.T) {
	// Published vectors: https://github.com/XTLS/Xray-core/issues/158 and
	// https://xtls.github.io/en/config/outbounds/vless.html.
	for _, tc := range []struct{ text, mapped string }{
		{"example", "feb54431-301b-52bb-a6dd-e1e93e81bb9e"},
		{"我爱🍉老师1314", "5783a3e7-e373-51cd-8642-c83782b807c5"},
	} {
		for _, text := range []string{tc.text, tc.mapped, strings.ToUpper(tc.mapped)} {
			id, err := normalizeUserID(text)
			if err != nil || id.String() != tc.mapped {
				t.Errorf("mapping %q = %s, %v; want %s", text, id, err, tc.mapped)
			}
		}
	}
}

func TestCustomUserIDValidation(t *testing.T) {
	for _, text := range []string{"x", strings.Repeat("x", 30), strings.Repeat("爱", 10), " ", "\x00", uuid.Nil.String()} {
		if _, err := normalizeUserID(text); err != nil {
			t.Errorf("rejected valid ID %q: %v", text, err)
		}
	}
	for _, text := range []string{"", strings.Repeat("x", 31), strings.Repeat("爱", 10) + "x", "\xff", "00112233445546778899aabbccddeeff00", "00112233-4455-4677-8899-aabbccddeefg"} {
		if _, err := normalizeUserID(text); err == nil || (text != "" && strings.Contains(err.Error(), text)) {
			t.Errorf("invalid ID accepted or exposed: %q", text)
		}
	}
	base, _ := normalizeUserID("example")
	for _, text := range []string{"Example", " example", "example "} {
		id, err := normalizeUserID(text)
		if err != nil || id == base {
			t.Errorf("changed custom ID bytes for %q", text)
		}
	}
	composed, _ := normalizeUserID("é")
	decomposed, _ := normalizeUserID("e\u0301")
	if composed == decomposed {
		t.Fatal("normalized Unicode instead of preserving UTF-8 bytes")
	}
}

func TestCustomUserIDShareRoundTrip(t *testing.T) {
	for _, text := range []string{"example", "我爱🍉老师1314", " a:b@c/%?# + ", strings.Repeat("爱", 10)} {
		u := url.URL{Scheme: "vless", User: url.User(text), Host: "relay.test:443", RawQuery: "security=tls"}
		p, err := parseShare(u.String())
		if err != nil {
			t.Fatal(err)
		}
		if _, preview, err := p.preview(""); err != nil || strings.Contains(preview, text) || strings.Contains(preview, p.id.String()) {
			t.Fatal("preview exposed the credential", err)
		}
		link, err := p.export(ShareOptions{})
		if err != nil {
			t.Fatal(err)
		}
		exported, err := url.Parse(link)
		if err != nil || exported.User.Username() != p.id.String() {
			t.Fatal("share export must use the mapped UUID", err)
		}
		next, err := parseShare(link)
		if err != nil || next.id != p.id || !next.sameRuntime(p.config) {
			t.Fatal("share link changed the identity", err)
		}
	}
	for _, user := range []string{"", "%FF", strings.Repeat("x", 31), "example:password"} {
		if _, err := parseShare("vless://" + user + "@relay.example:443"); err == nil {
			t.Errorf("accepted invalid share user information %q", user)
		}
	}
}
