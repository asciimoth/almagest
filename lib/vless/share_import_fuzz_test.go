package vless_test

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/vless"
)

func FuzzVLESSShareImportCredential(f *testing.F) {
	const id = "00112233-4455-4677-8899-aabbccddeeff"
	const base = "vless://" + id + "@relay.test:443?security=none"
	for _, seed := range []struct {
		mode uint8
		uri  string
	}{
		{0, base},
		{1, base},
		{2, base + "&type=ws&path=%2Frelay#Office%20VPN"},
		{3, base + "&type=grpc&serviceName=relay"},
		{0, base + "&udpEnabled=1&packetEncoding=xudp"},
		{0, "vless://custom-id@relay.test:443?security=none"},
		{0, base + "&security=tls"},
		{0, base + "&flow=invalid"},
		{0, "vless://bad"},
	} {
		f.Add(seed.mode, seed.uri)
	}
	f.Fuzz(func(t *testing.T, mode uint8, uri string) {
		if len(uri) > 4096 {
			return
		}
		e, saves := shareEngine(t, map[string]any{"client": map[string]any{
			"Class": vless.NodeTypeVlessClient, "address": "old.test:8443", "tlsEnabled": false,
		}}, nil)
		node := testkit.NodeIDByName(t, e.Engine, "main", "client")
		req := vless.ShareAction{Node: node, URI: uri}
		if mode&2 != 0 {
			req.LocalEndpoint = "local.test:8443"
		}
		_, previewErr := vless.RunShareAction(e.Engine, "vless_preview", req)
		if e.Secrets.SecretCount() != 0 {
			t.Fatal("share preview changed secrets")
		}
		done := startImport(e.Engine, req)
		select {
		case ack := <-saves:
			if previewErr != nil {
				t.Fatalf("invalid preview started a credential save: %v", previewErr)
			}
			var saveErr error
			if mode&1 != 0 {
				saveErr = errors.New("injected persistence failure")
			}
			ack <- saveErr
			err := importResult(t, done)
			if !errors.Is(err, saveErr) {
				t.Fatalf("import result = %v, save result = %v", err, saveErr)
			}
			if saveErr != nil {
				if e.Secrets.SecretCount() != 0 {
					t.Fatal("failed import kept a generated UUID")
				}
				return
			}
			saved := savedShareNode(t, e.Engine, "client")
			selector, _ := saved["uuidSecret"].(string)
			if selector == "" || e.Secrets.SecretCount() != 1 {
				t.Fatal("successful import did not persist one UUID selector")
			}
			if exported, err := vless.RunShareAction(e.Engine, "vless_export", vless.ShareAction{Node: node}); err == nil {
				u, parseErr := url.Parse(exported)
				if parseErr != nil || u.Scheme != "vless" || u.User == nil || u.User.Username() == "" {
					t.Fatalf("imported credential exported an invalid share: %v", parseErr)
				}
			}
		case err := <-done:
			if err == nil {
				t.Fatal("import returned success without a durable save")
			}
			if e.Secrets.SecretCount() != 0 {
				t.Fatal("rejected import changed secrets")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("import did not finish or request a save")
		}
	})
}
