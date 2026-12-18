package vless_test

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/gofrs/uuid/v5"
)

func TestServerKeyShareAndClipboard(t *testing.T) {
	const id = "00112233-4455-4677-8899-aabbccddeeff"
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateText := base64.RawURLEncoding.EncodeToString(private.Bytes())
	publicText := base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	seed := base64.RawURLEncoding.EncodeToString(kem.Bytes())
	kemPublic := base64.RawURLEncoding.EncodeToString(kem.EncapsulationKey().Bytes())
	for _, tc := range []struct{ setting, mode, selector, query, secret, want string }{
		{"security", "reality", "privateKeySecret", "pbk", privateText, publicText},
		{"decryption", "mlkem768x25519plus.native.0s", "decryptionSecret", "encryption", privateText, "mlkem768x25519plus.native.1rtt." + publicText},
		{"decryption", "mlkem768x25519plus.xorpub.30-60s.100-64-128", "decryptionSecret", "encryption", seed, "mlkem768x25519plus.xorpub.0rtt." + kemPublic},
		{"decryption", "mlkem768x25519plus.random.60s", "decryptionSecret", "encryption", privateText + "." + seed, "mlkem768x25519plus.random.0rtt." + publicText + "." + kemPublic},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			secrets := e2etest.NewSecretsStorage()
			secrets.SetSecret("server-identity", storage.Secret{Value: tc.secret}, "server")
			secrets.SetSecret("user-uuid", storage.Secret{Value: id}, "server")
			settings := map[string]any{
				"Class": vless.NodeTypeVlessServer, tc.setting: tc.mode, tc.selector: "server-identity",
				"serverName": "relay.example", "realityTarget": "target.example:443",
				"users": []any{map[string]any{"id": "phone", "uuidSecret": "user-uuid"}},
			}
			e, saves := shareEngine(t, map[string]any{
				"server": settings,
				"client": map[string]any{"Class": vless.NodeTypeVlessClient},
			}, secrets)
			node := testkit.NodeIDByName(t, e.Engine, "main", "server")
			req := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Endpoint: "peer.example:443", Row: "phone"}}
			link, err := vless.RunShareAction(e.Engine, "vless_export", req)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(link)
			if err != nil || u.User.Username() != id || u.Query().Get(tc.query) != tc.want {
				t.Fatal("export did not contain the user's UUID and public key settings")
			}
			if tc.query == "encryption" {
				client := testkit.NodeIDByName(t, e.Engine, "main", "client")
				done := startImport(e.Engine, vless.ShareAction{Node: client, URI: link})
				nextSave(t, saves) <- nil
				if err := importResult(t, done); err != nil {
					t.Fatal(err)
				}
				if savedShareNode(t, e.Engine, "client")["encryption"] != tc.want {
					t.Fatal("import changed the encryption profile")
				}
			}
			saved := savedShareNode(t, e.Engine, "server")
			if saved[tc.selector] != "server-identity" {
				t.Fatal("saved config lost the secret selector")
			}
			encoded, err := json.Marshal(saved)
			if err != nil {
				t.Fatal(err)
			}
			clipboard := e.Engine.Copy("main", []uint64{node})
			for key := range strings.SplitSeq(tc.secret, ".") {
				if strings.Contains(link, key) || strings.Contains(string(encoded), key) || strings.Contains(clipboard, key) {
					t.Fatal("private key escaped Secrets")
				}
			}
			if strings.Contains(clipboard, "server-identity") || strings.Contains(clipboard, "user-uuid") {
				t.Fatal("clipboard retained a server secret selector")
			}
			ids := e.Engine.Paste("main", clipboard)
			if len(ids) != 1 {
				t.Fatal("could not paste the server profile")
			}
			snap, ok := e.Engine.NodeSnapshot("main", ids[0])
			if !ok || snap.Placeholder || savedShareNode(t, e.Engine, snap.Name)[tc.setting] != tc.mode {
				t.Fatal("pasted server lost its security mode")
			}
		})
	}
}

func TestReverseRoleShareExport(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	const accessID = "00112233-4455-4677-8899-aabbccddeeff"
	secrets.SetSecret("access-key", storage.Secret{Value: accessID}, "portal")
	secrets.SetSecret("bridge-key", storage.Secret{Value: "11223344-5566-4788-99aa-bbccddeeff00"}, "portal")
	secrets.SetSecret("forward-key", storage.Secret{Value: "22334455-6677-4899-aabb-ccddeeff0011"}, "portal")
	e, _ := shareEngine(t, map[string]any{"portal": map[string]any{
		"Class": vless.NodeTypeVlessServer, "muxProtocol": "xray", "udpEnabled": true,
		"users": []any{
			map[string]any{"id": "access", "reverseRole": "access", "uuidSecret": "access-key"},
			map[string]any{"id": "bridge", "reverseRole": "bridge", "uuidSecret": "bridge-key"},
			map[string]any{"id": "forward", "uuidSecret": "forward-key"},
		},
	}}, secrets)
	node := testkit.NodeIDByName(t, e.Engine, "main", "portal")
	req := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Endpoint: "portal.test:443", Row: "access"}}
	link, err := vless.RunShareAction(e.Engine, "vless_export", req)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link)
	if err != nil || u.User.Username() != accessID || u.Host != req.Endpoint || u.Query().Get("security") != "tls" {
		t.Fatal("access link did not preserve the endpoint, identity, and TLS")
	}
	req.Row = "bridge"
	link, err = vless.RunShareAction(e.Engine, "vless_export", req)
	if err != nil {
		t.Fatal(err)
	}
	u, err = url.Parse(link)
	if err != nil || u.User.Username() != "11223344-5566-4788-99aa-bbccddeeff00" ||
		u.Query().Get("reverseEnabled") != "true" || u.Query().Has("muxProtocol") || u.Query().Has("udpEnabled") {
		t.Fatal("bridge link did not preserve the bridge role and credential")
	}
	req.Row = "forward"
	link, err = vless.RunShareAction(e.Engine, "vless_export", req)
	if err != nil {
		t.Fatal(err)
	}
	u, err = url.Parse(link)
	if err != nil || u.Query().Has("reverseEnabled") || u.Query().Get("muxProtocol") != "xray" || u.Query().Get("udpEnabled") != "true" {
		t.Fatal("forward link omitted the server's mux and UDP settings")
	}
}

func shareEngine(t *testing.T, nodes map[string]any, secrets *e2etest.SecretsStorage) (*e2etest.NodeE2E, chan chan error) {
	t.Helper()
	saves := make(chan chan error, 8)
	if secrets == nil {
		secrets = e2etest.NewSecretsStorage()
	}
	logs := logging.NewDebugLogFactory(1024)
	sys := e2etest.NewDebugSystem()
	e, err := almagest.BuildEngine(context.Background(), configer.NewMemory(map[string]any{"nodes": nodes}), logs, sys, nil, nil, secrets, nil, nil, e2etest.NewTestDebugPool(t), true, almagest.WithNodeConfigChangeCallback(func(uint64) <-chan error {
		ack := make(chan error, 1)
		saves <- ack
		return ack
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e2etest.NewNodeE2EFromEngine(t, e, logs, sys, secrets), saves
}

func nextSave(t *testing.T, saves chan chan error) chan error {
	t.Helper()
	select {
	case ack := <-saves:
		return ack
	case <-time.After(3 * time.Second):
		t.Fatal("save was not requested")
		return nil
	}
}

func startImport(engine almagest.Engine, req vless.ShareAction) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := vless.RunShareAction(engine, "vless_import", req)
		done <- err
	}()
	return done
}

func importResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("import did not finish")
		return nil
	}
}

func savedShareNode(t *testing.T, e almagest.Engine, name string) map[string]any {
	t.Helper()
	cfg := configer.NewMemory(nil)
	if err := e.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Snapshot().(map[string]any)["nodes"].(map[string]any)[name].(map[string]any)
}

func TestGenerateDedicatedHWID(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{
		"client": map[string]any{"Class": vless.NodeTypeVlessClient, "tlsConfig": "old-policy"},
		"second": map[string]any{"Class": vless.NodeTypeVlessClient},
		"server": map[string]any{"Class": vless.NodeTypeVlessServer},
	}, nil)
	client := testkit.NodeIDByName(t, e.Engine, "main", "client")
	second := testkit.NodeIDByName(t, e.Engine, "main", "second")
	server := testkit.NodeIDByName(t, e.Engine, "main", "server")
	e.SubscribeMenus(client, second, server)
	generate := func(node uint64) {
		t.Helper()
		if !e.Engine.SendNodeFormularMsgAndWait("main", node, formular.ButtonPressMessage{
			MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node)}, BlockID: "config", ButtonID: "generateHWID",
		}) {
			t.Fatal("HWID action was not delivered")
		}
	}
	readHWID := func(name string) string {
		value, _ := savedShareNode(t, e.Engine, name)["hwid"].(string)
		return value
	}
	assertNoSave := func() {
		t.Helper()
		select {
		case <-saves:
			t.Fatal("unexpected configuration save")
		default:
		}
	}
	if _, exists := savedShareNode(t, e.Engine, "client")["hwid"]; exists {
		t.Fatal("default config contains an HWID")
	}
	e2etest.Eventually(t, func() bool {
		_, clientReady := e.MenuItem(client, "config", "generateHWID")
		_, serverReady := e.MenuBlock(server, "config")
		return clientReady && serverReady
	}, "client offers HWID generation")
	if _, exists := e.MenuItem(server, "config", "generateHWID"); exists {
		t.Fatal("server menu contains the HWID action")
	}
	generate(server)
	assertNoSave()

	generate(client)
	failedSave := nextSave(t, saves)
	if got := readHWID("client"); got == "" {
		t.Fatal("pending save has no HWID")
	}
	e2etest.Eventually(t, func() bool {
		button, ok := e.MenuItem(client, "config", "generateHWID")
		_, visible := e.MenuItem(client, "config", "hwid")
		return ok && button.Inactive && button.Label == "Saving dedicated HWID…" && !visible
	}, "show save progress before revealing the HWID")
	failedSave <- errors.New("test save failed")
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(client, "config", "configError")
		return ok && item.Text == "test save failed" && readHWID("client") == ""
	}, "failed save leaves the node without an HWID")

	generate(client)
	ack := nextSave(t, saves)
	hwid := readHWID("client")
	id, err := uuid.FromString(hwid)
	if err != nil || id.Version() != uuid.V4 {
		t.Fatalf("generated HWID is not a random UUID: %q", hwid)
	}
	generate(client)
	assertNoSave()
	if readHWID("client") != hwid {
		t.Fatal("duplicate action changed the pending HWID")
	}
	if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: client,
		Payload: storage.TlsConfigChanged{NamePrev: "old-policy", NameNew: "new-policy"}}}) {
		t.Fatal("TLS policy rename was not delivered")
	}
	ack <- nil
	renameSave := nextSave(t, saves)
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(client, "config", "hwid")
		return ok && item.Readonly && item.Value == hwid
	}, "saved HWID is shown in the menu")
	values := savedShareNode(t, e.Engine, "client")
	if values["tlsConfig"] != "new-policy" || values["hwid"] != hwid {
		t.Fatal("resave did not retain the acknowledged HWID and renamed policy")
	}
	renameSave <- nil
	generate(client)
	assertNoSave()

	generate(second)
	secondAck := nextSave(t, saves)
	if other := readHWID("second"); other == "" || other == hwid {
		t.Fatalf("second node did not receive its own HWID: %q", other)
	}
	secondAck <- nil

	const accountID = "00112233-4455-4677-8899-aabbccddeeff"
	request := vless.ShareAction{Node: client, URI: "vless://" + accountID + "@relay.example:443?security=tls"}
	done := startImport(e.Engine, request)
	nextSave(t, saves) <- nil
	if err := importResult(t, done); err != nil {
		t.Fatal(err)
	}
	saved := savedShareNode(t, e.Engine, "client")
	if saved["hwid"] != hwid {
		t.Fatal("share-link import changed the HWID")
	}
	link, err := vless.RunShareAction(e.Engine, "vless_export", request)
	if err != nil || !strings.Contains(link, accountID) || strings.Contains(link, hwid) {
		t.Fatalf("unexpected exported share link %q: %v", link, err)
	}
	if data := e.Engine.Copy("main", []uint64{client}); data == "" || strings.Contains(data, hwid) {
		t.Fatal("clipboard did not omit the node's HWID")
	}

	restored, _ := shareEngine(t, map[string]any{"client": saved}, e.Secrets)
	restoredClient := testkit.NodeIDByName(t, restored.Engine, "main", "client")
	restored.SubscribeMenus(restoredClient)
	e2etest.Eventually(t, func() bool {
		item, ok := restored.MenuItem(restoredClient, "config", "hwid")
		return ok && item.Value == hwid
	}, "restored node retains its HWID")
}

func TestShareImportRollbackAndPrivateExport(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient, "address": "old.example:8443", "tlsEnabled": false}}, nil)
	node := testkit.NodeIDByName(t, e.Engine, "main", "client")
	e.SubscribeMenus(node)
	const id = "00112233-4455-4677-8899-aabbccddeeff"
	req := vless.ShareAction{Node: node, URI: "vless://" + id + "@[2001:db8::1]:443?security=none&type=ws&path=%2Frelay#Office%20VPN"}
	preview, err := vless.RunShareAction(e.Engine, "vless_preview", req)
	if err != nil || strings.Contains(preview, id) || !strings.Contains(preview, "Office VPN") || e.Secrets.SecretCount() != 0 {
		t.Fatal("invalid preview", err)
	}
	bad := req
	bad.URI = strings.Replace(req.URI, "none", "tls&flow=unknown", 1)
	if _, err = vless.RunShareAction(e.Engine, "vless_import", bad); err == nil || e.Secrets.SecretCount() != 0 {
		t.Fatal("invalid link changed secrets")
	}
	for _, saveErr := range []error{errors.New("interrupted save"), nil, nil} {
		done := startImport(e.Engine, req)
		ack := nextSave(t, saves)
		save := savedShareNode(t, e.Engine, "client")
		if save["uuidSecret"] == "" || strings.Contains(fmt.Sprint(save), id) {
			t.Fatal("durable configuration must contain a selector")
		}
		ack <- saveErr
		if err = importResult(t, done); !errors.Is(err, saveErr) {
			t.Fatalf("save error = %v", err)
		}
		if saveErr != nil && (e.Secrets.SecretCount() != 0 || savedShareNode(t, e.Engine, "client")["address"] != "old.example:8443") {
			t.Fatal("failed import changed existing node")
		}
	}
	e2etest.Eventually(t, func() bool {
		menu := e.Menu(node)
		block, ok := e2etest.FindBlock(menu, "config")
		if !ok || !menu.Force {
			return false
		}
		for _, item := range block.Items {
			if item.ID == "network" {
				return item.Value == "ws"
			}
		}
		return false
	}, "import replaces the visible menu draft with the saved transport")
	export := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Security: "none"}}
	link, err := vless.RunShareAction(e.Engine, "vless_export", export)
	if err != nil || !strings.Contains(link, id+"@[2001:db8::1]:443") || !strings.HasSuffix(link, "#Office%20VPN") || e.Secrets.SecretCount() != 1 {
		t.Fatal("export or repeated import failed", err)
	}
	menu, err := json.Marshal(e.Menu(node))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(menu), id) || strings.Contains(fmt.Sprint(e.LogFactory.Drain()), id) || strings.Contains(e.Engine.Copy("main", []uint64{node}), id) {
		t.Fatal("credential leaked")
	}
}

func TestGenerateUUIDRecoversAfterReorderAndRename(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{"server": map[string]any{"Class": vless.NodeTypeVlessServer, "tlsEnabled": false, "users": []any{map[string]any{"id": "a"}, map[string]any{"id": "b"}}}}, nil)
	node := testkit.NodeIDByName(t, e.Engine, "main", "server")
	generate := func() {
		e.Engine.SendNodeFormularMsgAndWait("main", node, formular.ButtonPressMessage{MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node)}, BlockID: "config", ButtonID: "generateUUID", ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: "a"}}})
	}
	getKey := func(name string) string {
		for _, v := range savedShareNode(t, e.Engine, name)["users"].([]any) {
			row := v.(map[string]any)
			if row["id"] == "a" {
				k, _ := row["uuidSecret"].(string)
				return k
			}
		}
		t.Fatal("missing row")
		return ""
	}
	generate()
	ack := nextSave(t, saves)
	key := getKey("server")
	if key == "" {
		t.Fatal("missing selector")
	}
	ack <- errors.New("interrupted save")
	testkit.Eventually(t, func() bool { return getKey("server") == "" }, "failed save rolls back selector")
	applyConfig(e, node, map[string]any{"users": []formular.ArrayElementValue{{ID: "b", Template: "user", Values: map[string]any{}}, {ID: "a", Template: "user", Values: map[string]any{"name": "renamed"}}}})
	if err := e.Engine.RenameNode("main", node, "new server"); err != nil {
		t.Fatal(err)
	}
	e.Secrets.RenameNodeReferences("server", "new server")
	generate()
	nextSave(t, saves) <- nil
	action := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Endpoint: "public:443", Security: "none", Row: "a"}}
	testkit.Eventually(t, func() bool {
		link, err := vless.RunShareAction(e.Engine, "vless_export", action)
		return err == nil && strings.HasSuffix(link, "#renamed")
	}, "saved credential becomes active")
	generate()
	if getKey("new server") != key || e.Secrets.SecretCount() != 1 {
		t.Fatal("retry rotated credential")
	}
	data := e.Engine.Copy("main", []uint64{node})
	if strings.Contains(data, key) {
		t.Fatal("copy kept UUID selector")
	}
	ids := e.Engine.Paste("main", data)
	if len(ids) != 1 {
		t.Fatal("paste failed")
	}
	action.Node = ids[0]
	if _, err := vless.RunShareAction(e.Engine, "vless_export", action); err == nil {
		t.Fatal("pasted row exported source credential")
	}
}

func TestGenerateUUIDAfterInterruptedSave(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	nodes := map[string]any{"server": map[string]any{"Class": vless.NodeTypeVlessServer, "tlsEnabled": false, "users": []any{map[string]any{"id": "phone"}}}}
	var key string
	generate := func(t *testing.T, e *e2etest.NodeE2E) uint64 {
		node := testkit.NodeIDByName(t, e.Engine, "main", "server")
		e.Engine.SendNodeFormularMsgAndWait("main", node, formular.ButtonPressMessage{MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node)}, BlockID: "config", ButtonID: "generateUUID", ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: "phone"}}})
		return node
	}
	t.Run("stop before acknowledgment", func(t *testing.T) {
		e, saves := shareEngine(t, nodes, secrets)
		generate(t, e)
		nextSave(t, saves)
		row := savedShareNode(t, e.Engine, "server")["users"].([]any)[0].(map[string]any)
		key = row["uuidSecret"].(string)
	})
	t.Run("retry on restored graph", func(t *testing.T) {
		e, saves := shareEngine(t, nodes, secrets)
		node := generate(t, e)
		nextSave(t, saves) <- nil
		action := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Row: "phone", Endpoint: "peer:443", Security: "none"}}
		testkit.Eventually(t, func() bool { _, err := vless.RunShareAction(e.Engine, "vless_export", action); return err == nil }, "restored user can export its credential")
		row := savedShareNode(t, e.Engine, "server")["users"].([]any)[0].(map[string]any)
		if row["uuidSecret"] != key || secrets.SecretCount() != 1 {
			t.Fatal("retry created a replacement secret")
		}
	})
}

func TestVLESSRouteRejectsRecoveredCredentialConflict(t *testing.T) {
	checkRecoveredCredentialConflict(t, true, "f1a8af42-d999-38b2-a509-d8231912322a")
}

func TestServerRejectsRecoveredCredentialConflict(t *testing.T) {
	checkRecoveredCredentialConflict(t, false, "f1a8af42-d999-5000-a509-d8231912322a")
}

func checkRecoveredCredentialConflict(t *testing.T, route bool, recovered string) {
	t.Helper()
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("current", storage.Secret{Value: "f1a8af42-d999-5000-a509-d8231912322a"}, "server")
	owner := fmt.Sprintf("vless.user.%x", sha256.Sum256([]byte("phone")))
	if _, err := secrets.NewGeneratedSecret(storage.Secret{Value: recovered}, "server", owner); err != nil {
		t.Fatal(err)
	}
	e, saves := shareEngine(t, map[string]any{"server": map[string]any{
		"Class": vless.NodeTypeVlessServer, "tlsEnabled": false, "vlessRoute": route,
		"users": []any{map[string]any{"id": "current", "uuidSecret": "current"}, map[string]any{"id": "phone"}},
	}}, secrets)
	node := testkit.NodeIDByName(t, e.Engine, "main", "server")
	e.SubscribeMenus(node)
	if !e.Engine.SendNodeFormularMsgAndWait("main", node, formular.ButtonPressMessage{
		MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node)}, BlockID: "config", ButtonID: "generateUUID",
		ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: "phone"}},
	}) {
		t.Fatal("generate action was not delivered")
	}
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(node, "config", "configError")
		return ok && strings.Contains(item.Text, "duplicate UUID")
	}, "generation rejects the conflicting recovered UUID")
	select {
	case <-saves:
		t.Fatal("conflicting credential requested a configuration save")
	default:
	}
}

func TestImportFailurePreservesLiveSelectorRename(t *testing.T) {
	const original = "11111111-2222-4333-8444-555555555555"
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("old", storage.Secret{Value: original}, "client")
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{
		"Class": vless.NodeTypeVlessClient, "uuidSecret": "old", "tlsEnabled": false,
	}}, secrets)
	node := testkit.NodeIDByName(t, e.Engine, "main", "client")
	req := vless.ShareAction{Node: node, URI: "vless://00112233-4455-4677-8899-aabbccddeeff@new.example:443"}
	done := startImport(e.Engine, req)
	ack := nextSave(t, saves)

	secrets.SetSecret("renamed", storage.Secret{Value: original}, "client")
	secrets.DeleteSecret("old")
	e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: node,
		Payload: storage.SecretValueChanged{SecretNamePrev: "old", SecretNameNew: "renamed"}}})
	select {
	case <-saves:
		t.Fatal("live rename scheduled a write of the pending import")
	default:
	}
	saveErr := errors.New("could not save import")
	ack <- saveErr
	if err := importResult(t, done); !errors.Is(err, saveErr) {
		t.Fatalf("import error = %v", err)
	}
	rollback := nextSave(t, saves)
	if got := savedShareNode(t, e.Engine, "client")["uuidSecret"]; got != "renamed" || secrets.SecretCount() != 1 {
		t.Fatalf("rollback selector = %v, secret count = %d", got, secrets.SecretCount())
	}
	rollback <- nil
}

func TestImportRollbackPreservesReplacedSecret(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient}}, nil)
	node := testkit.NodeIDByName(t, e.Engine, "main", "client")
	req := vless.ShareAction{Node: node, URI: "vless://00112233-4455-4677-8899-aabbccddeeff@peer.example:443"}
	done := startImport(e.Engine, req)
	ack := nextSave(t, saves)
	key := savedShareNode(t, e.Engine, "client")["uuidSecret"].(string)
	e.Secrets.SetSecret(key, storage.Secret{Value: "replacement"}, "client")
	saveErr := errors.New("save failed")
	ack <- saveErr
	if !errors.Is(importResult(t, done), saveErr) {
		t.Fatal("missing save error")
	}
	if got, _ := e.Secrets.SecretValue(key); got != "replacement" {
		t.Fatal("import rollback deleted a replacement secret")
	}
}

func TestShareImportRetryKeepsRecoveredSecret(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	nodes := map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient}}
	start := func(t *testing.T, e *e2etest.NodeE2E, id string) <-chan error {
		t.Helper()
		node := testkit.NodeIDByName(t, e.Engine, "main", "client")
		req := vless.ShareAction{Node: node, URI: "vless://" + id + "@peer.example:443"}
		return startImport(e.Engine, req)
	}
	var key string
	t.Run("interrupted", func(t *testing.T) {
		e, saves := shareEngine(t, nodes, secrets)
		start(t, e, "example")
		nextSave(t, saves)
		key = savedShareNode(t, e.Engine, "client")["uuidSecret"].(string)
	})
	t.Run("retry", func(t *testing.T) {
		e, saves := shareEngine(t, nodes, secrets)
		for _, saveErr := range []error{errors.New("write failed"), nil} {
			// Retry with the mapped form after importing the custom ID.
			done := start(t, e, "feb54431-301b-52bb-a6dd-e1e93e81bb9e")
			ack := nextSave(t, saves)
			if got := savedShareNode(t, e.Engine, "client")["uuidSecret"]; got != key {
				t.Fatal("retry replaced the recovered selector")
			}
			ack <- saveErr
			if err := importResult(t, done); !errors.Is(err, saveErr) {
				t.Fatalf("save error = %v", err)
			}
			if _, ok := secrets.SecretValue(key); !ok {
				t.Fatal("retry deleted a secret from an earlier import")
			}
		}
	})
}

func TestCustomIDShareImport(t *testing.T) {
	const custom = "我爱🍉老师1314"
	const mapped = "5783a3e7-e373-51cd-8642-c83782b807c5"
	for _, existing := range []string{"", custom, mapped} {
		t.Run("existing="+existing, func(t *testing.T) {
			secrets := e2etest.NewSecretsStorage()
			selector := ""
			if existing != "" {
				selector = "credential"
				secrets.SetSecret(selector, storage.Secret{Value: existing}, "client")
			}
			e, saves := shareEngine(t, map[string]any{"client": map[string]any{
				"Class": vless.NodeTypeVlessClient, "uuidSecret": selector,
			}}, secrets)
			node := testkit.NodeIDByName(t, e.Engine, "main", "client")
			e.SubscribeMenus(node)
			for _, text := range []string{custom, mapped} {
				u := url.URL{Scheme: "vless", User: url.User(text), Host: "peer.example:443", RawQuery: "security=tls"}
				req := vless.ShareAction{Node: node, URI: u.String()}
				preview, err := vless.RunShareAction(e.Engine, "vless_preview", req)
				if err != nil || strings.Contains(preview, custom) || strings.Contains(preview, mapped) {
					t.Fatal("preview exposed the identity", err)
				}
				done := startImport(e.Engine, req)
				nextSave(t, saves) <- nil
				if err := importResult(t, done); err != nil {
					t.Fatal(err)
				}
				key := savedShareNode(t, e.Engine, "client")["uuidSecret"].(string)
				if selector == "" {
					selector = key
				}
				if key != selector || secrets.SecretCount() != 1 {
					t.Fatal("equivalent identity created a replacement secret")
				}
				want := existing
				if want == "" {
					want = mapped
				}
				if value, ok := secrets.SecretValue(key); !ok || value != want {
					t.Fatal("import changed existing secret material")
				}
				link, err := vless.RunShareAction(e.Engine, "vless_export", vless.ShareAction{Node: node})
				if err != nil || !strings.HasPrefix(link, "vless://"+mapped+"@peer.example:443?") {
					t.Fatal("export changed the mapped identity", err)
				}
			}
			menu, _ := json.Marshal(e.Menu(node))
			saved := fmt.Sprint(savedShareNode(t, e.Engine, "client"))
			all := string(menu) + saved + fmt.Sprint(e.LogFactory.Drain())
			if strings.Contains(all, custom) || strings.Contains(all, mapped) {
				t.Fatal("credential exposed in ordinary node state")
			}
		})
	}
}

func TestCustomIDServerShareExport(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("credential", storage.Secret{Value: "example"}, "server")
	e, _ := shareEngine(t, map[string]any{"server": map[string]any{
		"Class": vless.NodeTypeVlessServer,
		"users": []any{map[string]any{"id": "phone", "uuidSecret": "credential"}},
	}}, secrets)
	node := testkit.NodeIDByName(t, e.Engine, "main", "server")
	link, err := vless.RunShareAction(e.Engine, "vless_export", vless.ShareAction{Node: node,
		ShareOptions: vless.ShareOptions{Endpoint: "peer.example:443", Row: "phone"}})
	if err != nil || !strings.HasPrefix(link, "vless://feb54431-301b-52bb-a6dd-e1e93e81bb9e@peer.example:443?") {
		t.Fatal("server export changed the mapped identity", err)
	}
}

func TestImportWaitsForRenamedSelectorToBeSaved(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient}}, nil)
	node := testkit.NodeIDByName(t, e.Engine, "main", "client")
	const id = "00112233-4455-4677-8899-aabbccddeeff"
	req := vless.ShareAction{Node: node, URI: "vless://" + id + "@peer.example:443"}
	done := startImport(e.Engine, req)
	first := nextSave(t, saves)
	key := savedShareNode(t, e.Engine, "client")["uuidSecret"].(string)
	e.Secrets.SetSecret("renamed", storage.Secret{Value: id}, "client")
	e.Secrets.DeleteSecret(key)
	e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: node,
		Payload: storage.SecretValueChanged{SecretNamePrev: key, SecretNameNew: "renamed"}}})
	first <- nil
	second := nextSave(t, saves)
	export := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Security: "none"}}
	if _, err := vless.RunShareAction(e.Engine, "vless_export", export); err == nil {
		t.Fatal("export exposed the new credential before the rename was saved")
	}
	if got := savedShareNode(t, e.Engine, "client")["uuidSecret"]; got != "renamed" {
		t.Fatalf("second save uses selector %v", got)
	}
	second <- nil
	if err := importResult(t, done); err != nil {
		t.Fatal(err)
	}
	if link, err := vless.RunShareAction(e.Engine, "vless_export", export); err != nil || !strings.Contains(link, id+"@peer.example:443") {
		t.Fatal("could not export the acknowledged credential", err)
	}
}

func TestRealityShareSelection(t *testing.T) {
	signingSeed := [32]byte{1}
	verify, _ := mldsa65.NewKeyFromSeed(&signingSeed)
	seed := base64.RawURLEncoding.EncodeToString(signingSeed[:])
	encodedKey := base64.RawURLEncoding.EncodeToString(verify.Bytes())
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("x25519", storage.Secret{Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}, "server")
	secrets.SetSecret("server-signer", storage.Secret{Value: seed}, "server")
	secrets.SetSecret("uuid", storage.Secret{Value: "00112233-4455-4677-8899-aabbccddeeff"}, "server")
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient}, "server": map[string]any{
		"Class": vless.NodeTypeVlessServer, "security": "reality", "serverNames": []any{"one.test", "two.test"},
		"shortIds": []any{"", "aa"}, "privateKeySecret": "x25519", "mldsa65SeedSecret": "server-signer", "realityTarget": "target.test:443",
		"users": []any{map[string]any{"id": "user", "uuidSecret": "uuid"}},
	}}, secrets)
	node := testkit.NodeIDByName(t, e.Engine, "main", "server")
	req := vless.ShareAction{Node: node, ShareOptions: vless.ShareOptions{Endpoint: "peer.test:443", Row: "user", Security: "reality"}}
	empty, other := "", "ab"
	for _, selection := range []struct {
		name  string
		id    *string
		valid bool
	}{
		{"", nil, false}, {"one.test", nil, false}, {"three.test", &empty, false}, {"one.test", &other, false}, {"two.test", &empty, true},
	} {
		req.ServerName, req.ShortID = selection.name, selection.id
		link, err := vless.RunShareAction(e.Engine, "vless_export", req)
		if !selection.valid {
			if err == nil || link != "" {
				t.Fatal("exported ambiguous or unlisted selection")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		uri, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		q := uri.Query()
		if q.Get("sni") != "two.test" || !q.Has("sid") || q.Get("sid") != "" || q.Get("pqv") != encodedKey ||
			strings.Contains(link, seed) || strings.Contains(link, "server-signer") {
			t.Fatal("invalid peer settings")
		}
		client := testkit.NodeIDByName(t, e.Engine, "main", "client")
		importReq := vless.ShareAction{Node: client, URI: link}
		preview, err := vless.RunShareAction(e.Engine, "vless_preview", importReq)
		if err != nil || !strings.Contains(preview, encodedKey) {
			t.Fatal("verification key missing from preview", err)
		}
		done := startImport(e.Engine, importReq)
		nextSave(t, saves) <- nil
		if err := importResult(t, done); err != nil {
			t.Fatal(err)
		}
		exported, err := vless.RunShareAction(e.Engine, "vless_export", vless.ShareAction{Node: client})
		if err != nil || exported != link {
			t.Fatal("imported client did not preserve the signed profile", err)
		}
	}
	if clip := e.Engine.Copy("main", []uint64{node}); strings.Contains(clip, seed) || strings.Contains(clip, "server-signer") {
		t.Fatal("copied seed or selector")
	}
}

func TestHTTPServerShareIgnoresClientHeaders(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("user-key", storage.Secret{Value: "00112233-4455-4677-8899-aabbccddeeff"}, "server")
	e, _ := shareEngine(t, map[string]any{"server": map[string]any{
		"Class": vless.NodeTypeVlessServer, "network": "http", "host": "route.test",
		"requestHeaders": "X-Client: unused",
		"users":          []any{map[string]any{"id": "user", "uuidSecret": "user-key"}},
	}}, secrets)
	req := vless.ShareAction{Node: testkit.NodeIDByName(t, e.Engine, "main", "server"),
		ShareOptions: vless.ShareOptions{Endpoint: "peer.test:443", Row: "user"}}
	link, err := vless.RunShareAction(e.Engine, "vless_export", req)
	if err != nil || !strings.Contains(link, "type=http") || strings.Contains(link, "unused") {
		t.Fatal("failed to export the active HTTP profile", err)
	}
}

func TestHTTPTransportShareActions(t *testing.T) {
	e, saves := shareEngine(t, map[string]any{"client": map[string]any{"Class": vless.NodeTypeVlessClient}}, nil)
	node := testkit.NodeIDByName(t, e.Engine, "main", "client")
	e.SubscribeMenus(node)
	for _, tc := range []struct {
		query   string
		preview string
		fields  map[string]string
	}{
		{"type=ws&path=%2Fgraph%3Fed%3D26", "path: /graph?ed=26", map[string]string{"maxEarlyData": "26", "earlyDataHeaderName": "Sec-WebSocket-Protocol", "path": "/graph"}},
		{"type=ws&path=%2Fgraph&ed=25&eh=X-Early", "eh: X-Early", map[string]string{"maxEarlyData": "25", "earlyDataHeaderName": "X-Early"}},
		{"type=grpc&serviceName=%2Fgraph%2Frpc%2FBatch&mode=multi", "mode: multi", map[string]string{"serviceName": "/graph/rpc/Batch", "grpcMode": "multi"}},
		{"type=httpupgrade&path=%2Fupgrade&host=route.test", "Transport: httpupgrade", map[string]string{"network": "httpupgrade", "host": "route.test", "path": "/upgrade"}},
		{"type=http&method=PATCH&path=%2Fchannel", "method: PATCH", map[string]string{"network": "http", "httpMethod": "PATCH", "path": "/channel"}},
		{"type=ws&ed=12&eh=&requestHeaders=X-Example%3A%20private-value", "requestHeaders: configured", map[string]string{"requestHeaders": "X-Example: private-value", "maxEarlyData": "12"}},
		{"type=ws&muxProtocol=yamux&muxPadding=true&muxMaxConnections=2&muxMaxStreams=3&udpEnabled=true", "muxProtocol: yamux", map[string]string{"muxProtocol": "yamux", "muxPadding": "true", "muxMaxConnections": "2", "muxMaxStreams": "3", "udpEnabled": "true"}},
		{"type=tcp&packetEncoding=xudp", "packetEncoding: xudp", map[string]string{"udpEnabled": "true", "packetEncoding": "xudp"}},
		{"type=tcp&reverseEnabled=true", "reverseEnabled: true", map[string]string{"reverseEnabled": "true"}},
		{"type=tcp&sni=peer.test&ech=bootstrap-dns", "ECH uses the Bootstrap DNS port", map[string]string{"echConfigList": "bootstrap-dns"}},
	} {
		req := vless.ShareAction{Node: node, URI: "vless://00112233-4455-4677-8899-aabbccddeeff@relay.test:443?security=tls&" + tc.query}
		preview, err := vless.RunShareAction(e.Engine, "vless_preview", req)
		if err != nil || !strings.Contains(preview, tc.preview) {
			t.Fatalf("%s: preview missing %q: %v", tc.query, tc.preview, err)
		}
		for range 2 {
			done := startImport(e.Engine, req)
			nextSave(t, saves) <- nil
			if err := importResult(t, done); err != nil {
				t.Fatal(err)
			}
			config := savedShareNode(t, e.Engine, "client")
			for key, want := range tc.fields {
				if fmt.Sprint(config[key]) != want {
					t.Fatalf("%s: %s = %v, want %s", tc.query, key, config[key], want)
				}
			}
			req.URI, err = vless.RunShareAction(e.Engine, "vless_export", vless.ShareAction{Node: node})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
