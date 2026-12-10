package vless

import (
	"encoding/base64"
	"testing"

	"github.com/asciimoth/configer/configer"
)

func TestTransportSecurityForm(t *testing.T) {
	for _, server := range []bool{false, true} {
		n := settings{config: defaults(server)}
		for _, mode := range []string{"none", "reality", "tls"} {
			values := map[string]any{transportSecurityField: mode}
			if mode == "reality" {
				if server {
					values["realityTarget"] = "target.test:443"
					values["serverNames"] = "peer.test"
					values["shortIds"] = "af"
				} else {
					values["serverName"] = "peer.test"
					values["publicKey"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
				}
			}
			next, err := n.config.withFormValues(values)
			if err != nil {
				t.Fatalf("server=%t mode=%s: %v", server, mode, err)
			}
			n.config = next
			block := n.block()
			if err := block.Validate(); err != nil {
				t.Fatal(err)
			}
			if got := n.transportSecuritySelector().Value; got != mode {
				t.Fatalf("server=%t: menu shows %v after selecting %s", server, got, mode)
			}
			saved := configer.NewMemory(nil)
			if err := n.OnSave(saved); err != nil {
				t.Fatal(err)
			}
			raw := saved.Snapshot().(map[string]any)
			if _, exists := raw[transportSecurityField]; exists {
				t.Fatal("menu selector leaked into stored profiles")
			}
			restored, err := readConfig(saved, server)
			if err != nil || !next.sameRuntime(restored) {
				t.Fatalf("server=%t mode=%s: profile did not survive restore: %v", server, mode, err)
			}
		}
	}
	c := defaults(false)
	if _, err := c.withFormValues(map[string]any{transportSecurityField: "other"}); err == nil {
		t.Fatal("unknown transport security accepted")
	}
	if next, err := c.withFormValues(map[string]any{"tlsEnabled": false}); err != nil || next.tlsEnabled {
		t.Fatalf("legacy Formular edit rejected: %v", err)
	}
}
