package amnezianodes

import (
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/wireguard"
)

func TestAmneziaCtrlAddsDeprecationWarning(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(1024))
	t.Cleanup(func() { w.Close() })
	if err := w.AddNodeClass(AmneziaCtrlClass{}); err != nil {
		t.Fatalf("add AmneziaCtrl class: %v", err)
	}

	id, err := w.AddNodeByClass(NodeTypeAmneziaCtrl, "legacy")
	if err != nil {
		t.Fatalf("add AmneziaCtrl node: %v", err)
	}
	snapshot, ok := w.NodeSnapshot(id)
	if !ok {
		t.Fatalf("AmneziaCtrl node %d is missing", id)
	}
	if len(snapshot.Popups) != 1 {
		t.Fatalf("AmneziaCtrl popups = %#v, want one deprecation warning", snapshot.Popups)
	}
	warning := snapshot.Popups[0]
	if warning.Type != pasta.NodePopupWard || warning.Text != "@amnezia_ctrl_deprecated" {
		t.Fatalf("AmneziaCtrl popup = %#v, want stable localization ID", warning)
	}
}

func TestAmneziaCtrlClassPortsAndMenu(t *testing.T) {
	class := AmneziaCtrlClass{}
	if NodeTypeAmneziaCtrl != "almagest/AmneziaCtrl" {
		t.Fatalf("node type = %q, want %q", NodeTypeAmneziaCtrl, "almagest/AmneziaCtrl")
	}
	if got := class.ClassName(); got != NodeTypeAmneziaCtrl {
		t.Fatalf("class name = %q, want %q", got, NodeTypeAmneziaCtrl)
	}
	params := class.DefaultNodeParams()
	if params.PrimaryType != wireguardnodes.TypeWGCtrl || len(params.InitialPorts) != 2 {
		t.Fatalf("default params = %#v", params)
	}
	if port := params.InitialPorts[0]; port.Direction != "right" || port.Name != "WireGuard" || len(port.Types) != 1 || port.Types[0] != wireguardnodes.TypeWGCtrl {
		t.Fatalf("WireGuard port = %#v", port)
	}
	if port := params.InitialPorts[1]; port.Direction != "right" || port.Name != "Network" || len(port.Types) != 1 || port.Types[0] != nodekit.TypeNetwork {
		t.Fatalf("Network port = %#v", port)
	}

	raw, err := (AmneziaCtrlClass{}).NewNode(configer.NewMemory(map[string]any{
		fieldEnabled: true, fieldConnectionSecret: "connection-name", fieldServerCountryCode: "DE",
	}))
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	node := raw.(*amneziaNode)
	node.installationUUID = "2dd447bb-4c2f-4e8b-8da4-e9816b44bdf5"
	if node.config.serverCountryCode != "de" {
		t.Fatalf("normalized country = %q, want de", node.config.serverCountryCode)
	}
	for _, block := range []formular.Block{node.statusBlock(), node.configBlock()} {
		if block.ID == "" || len(block.Items) == 0 {
			t.Fatalf("menu block = %#v", block)
		}
	}
	connection, found := amneziaMenuItem(node.configBlock(), fieldConnectionSecret)
	if !found || connection.Help != "" || connection.Field == nil || connection.Value != "connection-name" || connection.Selector != nodekit.SecretNameSelector {
		t.Fatalf("connection secret selector = %#v", connection)
	}
	for _, fieldID := range []string{fieldEnabled, fieldConnectEvent} {
		item, found := amneziaMenuItem(node.configBlock(), fieldID)
		if !found || item.Help != "" || item.Field == nil {
			t.Fatalf("config field %q = %#v", fieldID, item)
		}
	}
	transport, found := amneziaMenuItem(node.statusBlock(), "peerTransport")
	if !found || transport.Field == nil || !transport.Readonly || transport.Value != "WireGuard default" {
		t.Fatalf("peer transport status = %#v", transport)
	}
	uuid, found := amneziaMenuItem(node.statusBlock(), "installationUUID")
	if !found || uuid.Field == nil || !uuid.Readonly || uuid.Value != node.installationUUID {
		t.Fatalf("installation UUID status = %#v", uuid)
	}
}

func TestAmneziaConfigValidation(t *testing.T) {
	config := defaultAmneziaConfig()
	if err := validateAmneziaConfig(config); err == nil {
		t.Fatal("empty connection secret was accepted")
	}
	config.connectionSecret = "connection"
	config.serverCountryCode = "gbr"
	if err := validateAmneziaConfig(config); err == nil {
		t.Fatal("three-letter server country was accepted")
	}
	config.serverCountryCode = "ge"
	config.gatewayURL = "file:///secret"
	if err := validateAmneziaConfig(config); err == nil {
		t.Fatal("non-HTTP gateway URL was accepted")
	}
	config.gatewayURL = "https://gateway.example/"
	if err := validateAmneziaConfig(config); err != nil {
		t.Fatalf("valid config: %v", err)
	}
}

func TestAmneziaFieldValidationDoesNotUseOtherUncommittedFields(t *testing.T) {
	config := defaultAmneziaConfig()
	for _, fieldID := range []string{fieldServerCountryCode, fieldGatewayURL} {
		if err := validateAmneziaConfigField(config, fieldID); err != nil {
			t.Errorf("empty optional field %q: %v", fieldID, err)
		}
	}

	config.serverCountryCode = "gbr"
	if err := validateAmneziaConfigField(config, fieldServerCountryCode); err == nil {
		t.Error("invalid server country was accepted")
	}
	config.gatewayURL = "file:///secret"
	if err := validateAmneziaConfigField(config, fieldGatewayURL); err == nil {
		t.Error("invalid gateway URL was accepted")
	}
}

func TestAmneziaStorageIDSurvivesConfigRoundTripAndRename(t *testing.T) {
	raw, err := (AmneziaCtrlClass{}).NewNode(configer.NewMemory(map[string]any{
		fieldConnectionSecret: "connection-name",
		fieldStorageID:        "invalid user value",
	}))
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	node := raw.(*amneziaNode)
	if err := node.OnInit(nil, nil, 0, NodeTypeAmneziaCtrl, &pasta.NodeInitData{Name: "Amnezia Service"}, false, false, false, false); err != nil {
		t.Fatalf("initialize node: %v", err)
	}
	want := amneziaStorageID("Amnezia Service")
	if node.config.storageID != want {
		t.Fatalf("storage ID = %q, want %q", node.config.storageID, want)
	}

	saved := configer.NewMemory(map[string]any{})
	if err := node.OnSave(saved); err != nil {
		t.Fatalf("save node: %v", err)
	}
	restoredRaw, err := (AmneziaCtrlClass{}).NewNode(saved)
	if err != nil {
		t.Fatalf("restore node: %v", err)
	}
	restored := restoredRaw.(*amneziaNode)
	if err := restored.OnInit(nil, nil, 0, NodeTypeAmneziaCtrl, &pasta.NodeInitData{Name: "Renamed Amnezia"}, false, false, false, false); err != nil {
		t.Fatalf("initialize restored node: %v", err)
	}
	if restored.config.storageID != want {
		t.Fatalf("restored storage ID = %q, want %q", restored.config.storageID, want)
	}
}

func TestAmneziaNodeValidationAndFormattingEdges(t *testing.T) {
	node := &amneziaNode{nodeName: "test"}
	if err := node.validateConnectionSecret(""); err == nil {
		t.Fatal("empty connection secret was accepted")
	}
	if err := node.validateConnectionSecret("connection"); err == nil {
		t.Fatal("connection secret was accepted without storage")
	}
	if err := node.validateGatewayPublicKeySecret(""); err != nil {
		t.Fatalf("empty gateway key secret error = %v", err)
	}
	if err := node.validateGatewayPublicKeySecret("gateway"); err == nil {
		t.Fatal("gateway key secret was accepted without storage")
	}
	node.secrets = &amneziaTestSecrets{values: map[string]string{
		"invalid-connection": "not a profile",
		"empty-gateway":      " ",
		"gateway":            "public-key",
	}}
	if err := node.validateConnectionSecret("invalid-connection"); err == nil {
		t.Fatal("invalid connection value was accepted")
	}
	if err := node.validateGatewayPublicKeySecret("empty-gateway"); err == nil {
		t.Fatal("empty gateway key value was accepted")
	}
	if err := node.validateGatewayPublicKeySecret("gateway"); err != nil {
		t.Fatalf("gateway key validation error = %v", err)
	}
	if got := node.currentNodeName(); got != "test" {
		t.Fatalf("currentNodeName = %q", got)
	}
	if err := formatRuntimeError("prefix", nil); err != nil {
		t.Fatalf("formatRuntimeError(nil) = %v", err)
	}
	if got := amneziaSubmittedFields(map[string]any{
		fieldEnabled: true, fieldConnectionSecret: "x", fieldServerCountryCode: "de",
		fieldConnectEvent: true, nodekit.TLSConfigFieldID: "tls", fieldGatewayURL: "url",
		fieldGatewayPublicKeySecret: "key", "unknown": true,
	}); got != "enabled,connectionSecret,serverCountryCode,connectEvent,tlsConfig,gatewayURL,gatewayPublicKeySecret" {
		t.Fatalf("amneziaSubmittedFields = %q", got)
	}
	if description := (AmneziaCtrlClass{}).LongDescription(); description == "" {
		t.Fatal("Amnezia class has an empty long description")
	}
}

func TestAmneziaNodeConfigCommitBranches(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(128))
	t.Cleanup(w.Close)
	class := AmneziaCtrlClass{}
	raw, err := class.NewNode(nil)
	if err != nil {
		t.Fatal(err)
	}
	node := raw.(*amneziaNode)
	node.config.connectionSecret = "connection"
	if _, err := w.AddNode(node, NodeTypeAmneziaCtrl, "Amnezia"); err != nil {
		t.Fatal(err)
	}
	if err := node.commitConfig(map[string]any{fieldServerCountryCode: "invalid"}); err != nil {
		t.Fatal(err)
	}
	if node.formError == "" {
		t.Fatal("invalid config did not set a form error")
	}
	if err := node.commitConfig(map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if node.formError != "" {
		t.Fatalf("unchanged config form error = %q", node.formError)
	}
	if err := node.commitConfig(map[string]any{fieldEnabled: false}); err != nil {
		t.Fatal(err)
	}
	if node.config.enabled {
		t.Fatal("enabled config did not change")
	}
	menuID := pasta.NodeMenuID(node.ID)
	_ = node.OnFormularMsg(formular.FormApplyMessage{MessageBase: formular.MessageBase{MenuID: "wrong"}, BlockID: "config"})
	_ = node.OnFormularMsg(formular.FormApplyMessage{MessageBase: formular.MessageBase{MenuID: menuID}, BlockID: "wrong"})
	_ = node.OnFormularMsg(formular.FormApplyMessage{MessageBase: formular.MessageBase{MenuID: menuID}, BlockID: "config", Values: map[string]any{fieldEnabled: false}})
	_ = node.OnFormularMsg(formular.FieldValidateMessage{MessageBase: formular.MessageBase{MenuID: "wrong"}})
	_ = node.OnFormularMsg(formular.ButtonPressMessage{MessageBase: formular.MessageBase{MenuID: "wrong"}})
	_ = node.OnInbox(pasta.InboxMessage{Payload: "ignored"})
	_ = node.OnInbox(pasta.InboxMessage{Payload: storage.SecretValueChanged{SecretNamePrev: "unrelated", SecretNameNew: "unrelated"}})
	node.validateConfigField(formular.FieldValidateMessage{
		Field: formular.FieldRef{FieldID: fieldGatewayPublicKeySecret}, Value: "",
	})
}

func amneziaMenuItem(block formular.Block, id string) (formular.Item, bool) {
	for _, item := range block.Items {
		if item.ID == id {
			return item, true
		}
	}
	return formular.Item{}, false
}
