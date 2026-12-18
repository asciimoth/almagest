package main

import (
	"bytes"
	"context"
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
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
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
			trigger := newNodeConfigAutosaveTrigger()
			engine, err := almagest.BuildEngine(t.Context(), loaded.config, logf, sys, nil, nil, manager, manager, nil, nil, true,
				almagest.WithNodeConfigChangeCallback(trigger.Notify))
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
				conf := &Config{Main: loaded.config}
				writer := &configAutosaveTestWriter{}
				persistence := newTestConfigPersistence(t, conf, writer)
				saver := newConfigAutosaver(engine, conf, persistence, logf.EngineLogger(), time.Millisecond)
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				done := make(chan struct{})
				go func() { defer close(done); trigger.Run(ctx, saver) }()
				defer func() { cancel(); <-done }()
				exerciseVlessDedicatedHWID(t, e, writer, client)
				ops.AssertClientRequestReturns(http, "VLESS example response", 5*time.Second)
				exerciseVlessExampleEnrollment(t, e, server, http, node("VLESS Import Client"), node("HTTP Import Check"))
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

func exerciseVlessDedicatedHWID(t *testing.T, e *e2etest.NodeE2E, writer *configAutosaveTestWriter, client uint64) {
	t.Helper()
	session := (&AdminAPI{}).newAPISession(e.Engine, nil, nil)
	defer session.close()
	press, err := json.Marshal(formular.ButtonPressMessage{
		MessageBase: e2etest.FormMessageBase(formular.MessageButtonPress, client),
		BlockID:     "config",
		ButtonID:    "generateHWID",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := api.SendNodeFormularMessageRequest{Workspace: almagest.MainWorkspace, Node: client, Message: press}
	response, err := session.handleMessage(mustRequest(t, "hwid", api.SurfaceEngine, string(api.MethodEngineSendNodeFormularMessage), request))
	if err != nil || response.Error != nil {
		t.Fatalf("HWID action failed: %v %v", err, response.Error)
	}
	var hwid string
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(client, "config", "hwid")
		if !ok || !item.Readonly {
			return false
		}
		hwid, _ = item.Value.(string)
		return hwid != ""
	}, "display the saved HWID")
	writes := writer.snapshot()
	if len(writes) != 1 {
		t.Fatalf("HWID configuration writes = %d, want 1", len(writes))
	}
	conf, err := ParseConfig(writes[0], []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	values := conf.Main.Snapshot().(map[string]any)["nodes"].(map[string]any)["VLESS Client"].(map[string]any)
	if values["hwid"] != hwid || values["uuidSecret"] != "vless-example" {
		t.Fatal("saved configuration differs from the displayed HWID or original UUID selector")
	}
}

func exerciseVlessExampleEnrollment(t *testing.T, e *e2etest.NodeE2E, server, readyHTTP, client, practiceHTTP uint64) {
	t.Helper()
	const endpoint = "127.0.0.1:8443"
	e.SubscribeMenus(practiceHTTP)
	e.WaitNodeLabel(client, "UUID secret unavailable")

	users := []formular.ArrayElementValue{
		{ID: "example", Template: "user", Values: map[string]any{"name": "Example user", "uuidSecret": "vless-example"}},
		{ID: "practice", Template: "user", Values: map[string]any{"name": "Practice client"}},
	}
	applyVlessExampleConfig(e, server, map[string]any{"users": users})
	if !e.Engine.SendNodeFormularMsgAndWait("main", server, formular.ButtonPressMessage{
		MessageBase: e2etest.FormMessageBase(formular.MessageButtonPress, server),
		BlockID:     "config",
		ButtonID:    "generateUUID",
		ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: "practice"}},
	}) {
		t.Fatal("Generate UUID button press was not delivered")
	}

	var uri string
	export := vless.ShareAction{Node: server, ShareOptions: vless.ShareOptions{Row: "practice", Endpoint: endpoint}}
	e2etest.Eventually(t, func() bool {
		var err error
		uri, err = vless.RunShareAction(e.Engine, string(api.MethodVLESSExport), export)
		return err == nil
	}, "export a share link for the generated user")
	request := vless.ShareAction{Node: client, URI: uri}
	preview, err := vless.RunShareAction(e.Engine, string(api.MethodVLESSPreview), request)
	if err != nil || !strings.Contains(preview, "Label: Practice client") {
		t.Fatalf("preview the practice client profile: %q, %v", preview, err)
	}
	if _, err := vless.RunShareAction(e.Engine, string(api.MethodVLESSImport), request); err != nil {
		t.Fatalf("import the practice client profile: %v", err)
	}
	e.WaitNodeLabel(client, endpoint)
	ops := httpe2etest.NewHTTPOps(e)
	ops.SendClientRequest(practiceHTTP)
	ops.WaitClientResponse(practiceHTTP, "200 OK", "VLESS example response")

	applyVlessExampleConfig(e, server, map[string]any{"users": users[:1]})
	ops.SendClientRequest(practiceHTTP)
	ops.WaitClientAnyFailure(practiceHTTP)
	ops.AssertClientRequestReturns(readyHTTP, "VLESS example response", 5*time.Second)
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
	menuPolicy("renamed", formular.StatusError)
	e.WaitNodeLabel(client, "invalid TLS config")
	ops.SendClientRequest(http)
	ops.WaitClientAnyFailure(http)
	// The panel includes the displayed policy when the user edits ALPN.
	selected, _ := e.MenuItem(client, "config", "tlsConfig")
	applyVlessExampleConfig(e, client, map[string]any{"tlsConfig": selected.Value, "alpn": "vless-test\nhttp/1.1"})
	menuPolicy("renamed", formular.StatusError)
	e.WaitNodeLabel(client, "invalid TLS config")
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

func TestVlessShareAdminAPI(t *testing.T) {
	manager, err := openKVManager(filepath.Join(t.TempDir(), "kv.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close() //nolint:errcheck
	conf, err := ParseConfig([]byte(`{"nodes":{"client":{"Class":"almagest/VlessClient","address":"existing.example:443"}}}`), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	trigger := newNodeConfigAutosaveTrigger()
	logs := logging.NewDebugLogFactory(64)
	engine, err := almagest.BuildEngine(t.Context(), conf.Main, logs, e2etest.NewDebugSystem(), nil, nil, manager, nil, nil, nil, true,
		almagest.WithNodeConfigChangeCallback(trigger.Notify))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	writer := &configAutosaveTestWriter{failWrites: 1}
	saver := newConfigAutosaver(engine, conf, newTestConfigPersistence(t, conf, writer), logs.EngineLogger(), time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); trigger.Run(ctx, saver) }()
	defer func() { cancel(); <-done }()
	session := (&AdminAPI{secrets: manager}).newAPISession(engine, nil, nil)
	defer session.close()
	node, _ := engine.NodeByName("main", "client")
	const id = "00112233-4455-4677-8899-aabbccddeeff"
	link := "vless://" + id + "@vpn.example:8443?type=ws&security=tls&sni=name.example&path=%2Fv#Work"
	before, err := saver.Snapshot(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, uri, localEndpoint, message string
	}{
		{"invalid endpoint", link, "forwarder/path:443", "localEndpoint"},
		{"invalid ECH config list", "vless://" + id + "@vpn.example:8443?security=tls&ech=required", "", "ech: enter a base64 ECHConfigList"},
		{"raw gRPC codec", "vless://" + id + "@vpn.example:8443?security=tls&type=grpc&serviceName=GraphTunnel&mode=guna", "", "mode: unsupported for this profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{"node": node, "uri": tc.uri, "localEndpoint": tc.localEndpoint}
			rejected, err := session.handleMessage(mustRequest(t, "invalid", api.SurfaceSecrets, string(api.MethodVLESSImport), payload))
			if err != nil || rejected.Error == nil || !strings.Contains(rejected.Error.Message, tc.message) {
				t.Fatalf("expected %q before import, got %v %v", tc.message, rejected.Error, err)
			}
			secrets, err := manager.secretsSnapshot()
			if err != nil || len(secrets.Secrets) != 0 || writer.attemptCount() != 0 {
				t.Fatal("invalid import changed secrets or attempted a config save", err)
			}
			after, err := saver.Snapshot(false)
			if err != nil || after != before {
				t.Fatal("invalid import changed the live configuration", err)
			}
		})
	}
	call := func(method api.SecretsMethod, payload map[string]any) string {
		t.Helper()
		payload["node"] = node
		response, err := session.handleMessage(mustRequest(t, "test", api.SurfaceSecrets, string(method), payload))
		if err != nil || response.Error != nil {
			t.Fatalf("%s request failed: %v %v", method, err, response.Error)
		}
		var output string
		if err = json.Unmarshal(response.Result, &output); err != nil {
			t.Fatal(err)
		}
		return output
	}
	preview := call(api.MethodVLESSPreview, map[string]any{"uri": link})
	if !strings.Contains(preview, "host: name.example") || strings.Contains(preview, id) {
		t.Fatal("invalid preview")
	}
	call(api.MethodVLESSImport, map[string]any{"uri": link})
	writes := writer.snapshot()
	if len(writes) != 1 || writer.attemptCount() != 2 || bytes.Contains(writes[0], []byte(id)) {
		t.Fatal("expected one saved configuration after retry with the UUID stored only in Secrets")
	}
	saved, err := ParseConfig(writes[0], []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	values := saved.Main.Snapshot().(map[string]any)["nodes"].(map[string]any)["client"].(map[string]any)
	if values["tlsEnabled"] == false || values["serverName"] != "name.example" || values["host"] != "name.example" || values["shareLabel"] != "Work" {
		t.Fatal("saved profile differs from preview")
	}
	key := values["uuidSecret"].(string)
	if _, err := manager.GetSecret(key, "other"); !errors.Is(err, storage.ErrSecretAccessDenied) {
		t.Fatal("another node could read the imported UUID")
	}
	uri := call(api.MethodVLESSExport, map[string]any{})
	if !strings.HasPrefix(uri, "vless://"+id+"@vpn.example:8443?") || !strings.HasSuffix(uri, "#Work") {
		t.Fatal("invalid private export response")
	}

	t.Run("form dialog", func(t *testing.T) {
		other := session.admin.newAPISession(engine, nil, nil)
		defer other.close()
		formularCall := func(from *apiSession, m any) json.RawMessage {
			t.Helper()
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			response, err := from.handleMessage(mustRequest(t, "formular", api.SurfaceEngine,
				string(api.MethodEngineSendNodeFormularMessage), api.SendNodeFormularMessageRequest{
					Workspace: almagest.MainWorkspace, Node: node, Message: raw,
				}))
			if err != nil || response.Error != nil {
				t.Fatalf("Formular request failed: %v %v", err, response.Error)
			}
			return response.Result
		}
		base := formular.MessageBase{Type: formular.MessageButtonPress, MenuID: pasta.NodeMenuID(node), MenuGeneration: 1, BlockGeneration: 1}
		open := func(from *apiSession, button string) formular.Dialog {
			t.Helper()
			raw := formularCall(from, formular.ButtonPressMessage{MessageBase: base, BlockID: "config", ButtonID: button})
			var created formular.DialogCreateMessage
			if err := json.Unmarshal(raw, &created); err != nil {
				t.Fatal(err)
			}
			if err := created.Validate(); err != nil || created.Dialog.Kind != formular.DialogKindForm {
				t.Fatal("expected a valid native form dialog", err)
			}
			return created.Dialog
		}
		action := func(from *apiSession, dialog formular.Dialog, id, invocation string, values map[string]any) formular.DialogActionResultMessage {
			t.Helper()
			raw := formularCall(from, formular.DialogActionMessage{
				MessageBase: formular.MessageBase{Type: formular.MessageDialogAction, MenuID: base.MenuID, MenuGeneration: 1},
				DialogID:    dialog.ID, ActionID: id, InvocationID: invocation, Values: values,
			})
			var result formular.DialogActionResultMessage
			if err := json.Unmarshal(raw, &result); err != nil {
				t.Fatal(err)
			}
			if err := result.Validate(); err != nil || result.DialogID != dialog.ID || result.InvocationID != invocation {
				t.Fatal("expected a correlated dialog result", err)
			}
			return result
		}
		importDialog := open(session, "importShare")
		values := map[string]any{"uri": link}
		if got := action(session, importDialog, "apply", "early", values); got.Status != formular.StatusError {
			t.Fatal("applied without a preview")
		}
		bad := map[string]any{"uri": link, "localEndpoint": "forwarder/path:443"}
		if got := action(session, importDialog, "preview", "invalid", bad); got.Status != formular.StatusError || got.Close {
			t.Fatal("invalid preview should leave the dialog open")
		}
		if got := action(session, importDialog, "preview", "preview", values); got.Status != formular.StatusOK || got.Close ||
			strings.Contains(got.Text, id) || !strings.Contains(got.Text, "name.example") {
			t.Fatal("expected a redacted preview")
		}
		edited := map[string]any{"uri": link, "localEndpoint": "127.0.0.1:9999"}
		if got := action(session, importDialog, "apply", "edited", edited); got.Status != formular.StatusError {
			t.Fatal("applied unpreviewed values")
		}
		if got := action(other, importDialog, "apply", "other", values); got.Status != formular.StatusError {
			t.Fatal("another API session could apply the dialog")
		}
		if got := action(session, importDialog, "apply", "approved", values); got.Status != formular.StatusOK || !got.Close {
			t.Fatalf("could not apply a matching preview: %s", got.Text)
		}
		exportDialog := open(session, "exportShare")
		exportValues := map[string]any{"security": vlessBuiltInSecurity}
		if got := action(other, exportDialog, "export", "other", exportValues); got.Status != formular.StatusError || strings.Contains(got.Text, id) {
			t.Fatal("another API session could read the share link")
		}
		if got := action(session, exportDialog, "export", "export", exportValues); got.Status != formular.StatusOK || got.Text != uri || got.Close {
			t.Fatal("the initiating session did not receive the link")
		}
		formularCall(session, formular.DialogCancelMessage{
			MessageBase: formular.MessageBase{Type: formular.MessageDialogCancel, MenuID: base.MenuID, MenuGeneration: 1},
			DialogID:    exportDialog.ID,
		})
		if got := action(session, exportDialog, "export", "canceled", exportValues); got.Status != formular.StatusError {
			t.Fatal("canceled dialog still accepts actions")
		}
		exportDialog = open(session, "exportShare")
		engine.RemoveNode(almagest.MainWorkspace, node)
		engine.Undo(almagest.MainWorkspace)
		restored, ok := engine.NodeByName(almagest.MainWorkspace, "client")
		if !ok || restored != node {
			t.Fatalf("Undo restored node %d, want %d", restored, node)
		}
		if got := action(session, exportDialog, "export", "stale", exportValues); got.Status != formular.StatusError ||
			!strings.Contains(got.Text, "dialog is no longer active") {
			t.Fatal("a dialog remained active after Undo restored the node")
		}
		if got := action(session, open(session, "exportShare"), "export", "restored", exportValues); got.Status != formular.StatusOK ||
			got.Text != uri {
			t.Fatal("the restored client could not export from a new dialog")
		}
	})
}
