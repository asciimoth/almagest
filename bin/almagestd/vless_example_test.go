package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/almagest/bin/api"
	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/httpe2etest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

func TestVlessExamples(t *testing.T) {
	for _, example := range []string{"047-vless-client-and-server", "048-vless-external-tls"} {
		t.Run(example, func(t *testing.T) {
			store, err := openExampleStore("../../examples")
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close() //nolint:errcheck
			service := snapshotService{examples: store, storagePath: t.TempDir()}
			loaded, err := service.loadExample(t.Context(), example, "en")
			if err != nil {
				t.Fatal(err)
			}
			defer loaded.cleanup()
			ca, err := generateTLSBuiltinCA(api.TLSBuiltinCAOptions{Issuer: "Example CA"}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			manager, err := openKVManagerWithOptions(filepath.Join(loaded.filesPath, kvDBFileName), bboltKVManagerOptions{BuiltinCA: ca})
			if err != nil {
				t.Fatal(err)
			}
			defer manager.Close() //nolint:errcheck
			secret, err := manager.GetSecret("vless-example", "VLESS Client")
			if err != nil {
				t.Fatalf("read bundled UUID: %v", err)
			}
			if _, err := manager.GetSecret("vless-example", "HTTP Client"); !errors.Is(err, storage.ErrSecretAccessDenied) {
				t.Fatalf("unexpected secret access for HTTP Client: %v", err)
			}
			logf := logging.NewDebugLogFactory(2048)
			sys := e2etest.NewDebugSystem()
			engine, err := almagest.BuildEngine(t.Context(), loaded.config, logf, sys, nil, nil, manager, manager, nil, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close() //nolint:errcheck
			e := e2etest.NewNodeE2EFromEngine(t, engine, logf, sys, nil)
			node := func(name string) uint64 {
				v, ok := engine.NodeByName("main", name)
				if !ok {
					t.Fatalf("missing %s", name)
				}
				return v
			}
			client, server := node("VLESS Client"), node("VLESS Server")
			http := node("HTTP Client")
			e.SubscribeMenus(client, server, http, node("HTTP Server"))
			e.WaitNodeLabel(client, "127.0.0.1:8443")
			e.WaitNodeLabel(server, "127.0.0.1:8443")
			ops := httpe2etest.NewHTTPOps(e)
			ops.WaitServerListening(node("HTTP Server"), "127.0.0.1:8080")
			ops.SendClientRequest(http)
			ops.WaitClientResponse(http, "200 OK", "VLESS example response")
			if example == "047-vless-client-and-server" {
				exerciseVlessTLSChanges(t, e, manager, client, server, http)
			} else {
				// An IP literal sends no SNI. The external wrapper must verify
				// the configured IP against the server's fallback certificate.
				applyVlessExampleConfig(e, node("Client TLS"), map[string]any{"clientServerName": "127.0.0.1"})
				ops.SendClientRequest(http)
				ops.WaitClientFailure(http, "IP SANs")
				applyVlessExampleConfig(e, node("Server TLS"), map[string]any{"serverName": "127.0.0.1"})
				e.WaitNodeLabel(server, "127.0.0.1:8443")
				ops.SendClientRequest(http)
				ops.WaitClientResponse(http, "200 OK", "VLESS example response")
			}
			saved := configer.NewMemory(nil)
			if err := engine.SaveConfig(saved); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(saved.Snapshot())
			if err != nil || strings.Contains(string(raw), secret.Value) || !strings.Contains(string(raw), "vless-example") {
				t.Fatal("invalid secret persistence")
			}
		})
	}
}

func applyVlessExampleConfig(e *e2etest.NodeE2E, node uint64, values map[string]any) {
	e.T.Helper()
	if !e.Engine.SendNodeFormularMsgAndWait("main", node, formular.FormApplyMessage{
		MessageBase: e2etest.FormMessageBase(formular.MessageFormApply, node), BlockID: "config", Values: values,
	}) {
		e.T.Fatal("config form was not delivered")
	}
}

func exerciseVlessTLSChanges(t *testing.T, e *e2etest.NodeE2E, manager *bboltKVManager, client, server, http uint64) {
	t.Helper()
	// No SNI is sent for an IP literal. Verify the IP SAN using the named
	// policy and the listener's configured fallback certificate name.
	applyVlessExampleConfig(e, server, map[string]any{"serverName": "127.0.0.1", "alpn": "vless-test"})
	applyVlessExampleConfig(e, client, map[string]any{"serverName": "", "alpn": "vless-test"})
	e.WaitNodeLabel(server, "127.0.0.1:8443")
	session := apiSession{engine: e.Engine}
	policy := testTLSPolicy(tlsBuiltinCACertName)
	policy.Pins = []api.TLSPin{{
		Kind: "certificate", Fingerprint: strings.Repeat("ab", 32),
		Scope: api.TLSScope{IPPrefixes: []string{"127.0.0.1/32"}},
	}}
	result, err := manager.setTLSPolicy("example-policy", policy)
	if err != nil {
		t.Fatal(err)
	}
	session.sendTLSMutationInbox(result)
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(client, "config", "tlsConfig")
		return ok && item.Value == "default" && slices.Contains(item.AllowedValues, any("example-policy"))
	}, "new TLS policy available for selection")
	applyVlessExampleConfig(e, client, map[string]any{"tlsConfig": "example-policy"})
	menuPolicy := func(name, status string) {
		e2etest.Eventually(t, func() bool {
			item, ok := e.MenuItem(client, "config", "tlsConfig")
			return ok && item.Value == name && item.Status == status && slices.Contains(item.AllowedValues, any(name))
		}, "TLS policy %s", name)
	}
	menuPolicy("example-policy", "")
	ops := httpe2etest.NewHTTPOps(e)
	ops.SendClientRequest(http)
	ops.WaitClientFailure(http, "pin mismatch")
	result, err = manager.setTLSPolicy("example-policy", testTLSPolicy(tlsBuiltinCACertName))
	if err != nil {
		t.Fatal(err)
	}
	session.sendTLSMutationInbox(result)
	ops.AssertClientRequestReturns(http, "VLESS example response", 5*time.Second)
	result, err = manager.renameTLSPolicy("example-policy", "renamed")
	if err != nil {
		t.Fatal(err)
	}
	session.sendTLSMutationInbox(result)
	menuPolicy("renamed", "")
	result, err = manager.deleteTLSPolicy("renamed")
	if err != nil {
		t.Fatal(err)
	}
	session.sendTLSMutationInbox(result)
	menuPolicy("renamed", formular.StatusWarn)
	// The panel includes the displayed policy when the user edits ALPN.
	selected, _ := e.MenuItem(client, "config", "tlsConfig")
	applyVlessExampleConfig(e, client, map[string]any{"tlsConfig": selected.Value, "alpn": "vless-test\nhttp/1.1"})
	ops.AssertClientRequestReturns(http, "VLESS example response", 5*time.Second)
	result, err = manager.setTLSPolicy("renamed", policy)
	if err != nil {
		t.Fatal(err)
	}
	session.sendTLSMutationInbox(result)
	menuPolicy("renamed", "")
	ops.SendClientRequest(http)
	ops.WaitClientFailure(http, "pin mismatch")
	applyVlessExampleConfig(e, client, map[string]any{"tlsConfig": "default"})
	ops.AssertClientRequestReturns(http, "VLESS example response", 5*time.Second)
	replacement, err := generateTLSBuiltinCA(api.TLSBuiltinCAOptions{Issuer: "Replacement example CA"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	result, err = manager.setTLSBuiltinCA(replacement)
	if err != nil {
		t.Fatal(err)
	}
	// Deliver the trust update first. A successful request after both updates
	// alone could also mean both peers kept using the old CA.
	session.sendTLSMutationInbox(tlsMutationResult{policyNotifications: result.policyNotifications})
	ops.WaitClientReady(http)
	ops.SendClientRequest(http)
	ops.WaitClientFailure(http, "unknown authority")
	session.sendTLSLocalCAInbox(result.localCANotifications)
	ops.AssertClientRequestReturns(http, "VLESS example response", 5*time.Second)
}
