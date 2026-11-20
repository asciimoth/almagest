package tornodes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	tor "github.com/asciimoth/tor-driver"
)

// These tests use the public engine switch API and fake only the Tor process.
// Links, output wrappers, workers, menus, saves, and restore use production code.
func TestTorDriverToggleLifecycleAndTraffic(t *testing.T) {
	test, node, receiver, payload := newTorToggleGraph(t)
	before, _ := test.e.Engine.NodeSnapshot(almagest.MainWorkspace, node)
	test.e.SubscribeMenus(node)
	if _, ok := test.e.MenuItem(node, torSettingsBlockID, "enabled"); ok {
		t.Fatal("old Enabled menu switch is still present")
	}

	for cycle := 0; cycle < 3; cycle++ {
		driver := test.factory.waitDriver(t, cycle)
		assertTorToggleTraffic(t, payload.Network)
		setTorTestOn(t, test, node, true) // Repeating the current value is a no-op.
		if got := test.factory.count(); got != cycle+1 {
			t.Fatalf("repeated On started %d drivers", got)
		}
		setTorTestOn(t, test, node, false)
		waitTorUnavailablePayload(t, receiver.Events)
		eventuallyTor(t, func() bool { return driver.closed.Load() }, "Off closes Tor")
		if nodekit.NetworkIsReady(payload.Network) {
			t.Fatal("Off retained a ready output wrapper")
		}
		if got := test.nodeLabel(node); got != "disabled" {
			t.Fatalf("Off label = %q", got)
		}
		after, _ := test.e.Engine.NodeSnapshot(almagest.MainWorkspace, node)
		if !reflect.DeepEqual(before.LeftPorts, after.LeftPorts) || !reflect.DeepEqual(before.RightPorts, after.RightPorts) {
			t.Fatal("switching changed port identities")
		}
		for _, port := range append(append([]uint64(nil), before.LeftPorts...), before.RightPorts...) {
			state, ok := test.e.Engine.PortSnapshot(almagest.MainWorkspace, port)
			if !ok || len(state.Links) != 1 {
				t.Fatalf("Off removed port %d or its link", port)
			}
		}
		setTorTestOn(t, test, node, false)
		if err := test.e.Engine.Trigger(almagest.MainWorkspace, node); err != nil {
			t.Fatal(err)
		}
		sendTorToggleForm(t, test, node, formular.ButtonPressMessage{
			MessageBase: formular.MessageBase{Type: formular.MessageButtonPress, MenuID: pasta.NodeMenuID(node)},
			BlockID:     torControlBlockID, ButtonID: torRestartButtonID,
		})
		if got := test.factory.count(); got != cycle+1 {
			t.Fatalf("restart while Off started %d drivers", got)
		}
		networktest.AssertNoEvent(t, receiver.Events)
		setTorTestOn(t, test, node, true)
		test.factory.waitDriver(t, cycle+1)
		payload = networktest.ReceivePayload(t, receiver.Events)
		eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "On restores readiness")
	}
	assertTorToggleTraffic(t, payload.Network)
	last := test.factory.waitDriver(t, 3)
	test.e.Engine.RemoveNode(almagest.MainWorkspace, node)
	eventuallyTor(t, func() bool { return last.closed.Load() }, "node deletion closes enabled runtime")
}

func TestTorDriverToggleRestoreMigration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		legacy any
		want   bool
	}{
		{name: "default", want: true},
		{name: "legacy on", legacy: true, want: true},
		{name: "legacy off", legacy: false},
		{name: "invalid legacy", legacy: "false", want: true},
		{name: "saved on", fields: map[string]any{"On": true}, want: true},
		{name: "saved off", fields: map[string]any{"On": false}},
		{name: "On wins over legacy off", fields: map[string]any{"On": true}, legacy: false, want: true},
		{name: "Off wins over legacy on", fields: map[string]any{"On": false}, legacy: true},
		{name: "invalid On falls back", fields: map[string]any{"On": "false"}, legacy: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{"Class": NodeTypeTorDriver, "Links": []string{"out -> [outside] Network"}}
			for key, value := range tc.fields {
				fields[key] = value
			}
			if tc.legacy != nil {
				fields[torDriverConfigurationField] = map[string]any{"enabled": tc.legacy}
			}
			cfg := configer.NewMemory(map[string]any{"nodes": map[string]any{
				"tor": fields, "outside": map[string]any{"Class": "almagest/MockNetwork"},
			}})
			test := newTorTestEngineWithConfig(t, cfg)
			node, ok := test.e.Engine.NodeByName(almagest.MainWorkspace, "tor")
			if !ok {
				t.Fatal("restored Tor node is missing")
			}
			assertTorTestOn(t, test, node, tc.want)
			if tc.want {
				test.factory.waitDriver(t, 0)
				eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "restored On starts")
			} else if test.factory.count() != 0 || test.nodeLabel(node) != "disabled" {
				t.Fatal("restored Off started Tor")
			}
			if err := test.e.Engine.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			if value, err := cfg.Get(configer.Path{"nodes", "tor", "On"}); err != nil || value != tc.want {
				t.Fatalf("saved On = %v, %v", value, err)
			}
			if _, err := cfg.Get(configer.Path{"nodes", "tor", torDriverConfigurationField, "enabled"}); err == nil {
				t.Fatal("save retained configuration.enabled")
			}
			setTorTestOn(t, test, node, true)
			test.factory.waitDriver(t, 0)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "restored input is usable")
			if got := test.factory.count(); got != 1 {
				t.Fatalf("restore and enable started %d Tor drivers, want 1", got)
			}
		})
	}
}

func TestTorDriverToggleSaveRestoreUndoAndPaste(t *testing.T) {
	test, node, _, _ := newTorToggleGraph(t)
	setTorTestOn(t, test, node, false)
	eventuallyTor(t, func() bool { return test.factory.driverClosed(0) }, "Off closes original driver")
	applyTorToggleSettings(t, test, node, 23)
	cfg := configer.NewMemory(nil)
	if err := test.e.Engine.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	restored := newTorTestEngineWithConfig(t, cfg)
	restoredNode, ok := restored.e.Engine.NodeByName(almagest.MainWorkspace, "tor-toggle")
	if !ok {
		t.Fatal("saved node is missing")
	}
	assertTorTestOn(t, restored, restoredNode, false)
	if got := restored.factory.count(); got != 0 {
		t.Fatalf("restoring Off started %d drivers", got)
	}
	setTorTestOn(t, restored, restoredNode, true)
	driver := restored.factory.waitDriver(t, 0)
	eventuallyTor(t, func() bool { return restored.nodeLabel(restoredNode) == "up" }, "restored links become ready")
	if driver.config.MaxProxyConnections != 23 {
		t.Fatal("save/restore lost settings made while Off")
	}

	clip := test.e.Engine.Copy(almagest.MainWorkspace, []uint64{node})
	test.e.Engine.RemoveNode(almagest.MainWorkspace, node)
	test.e.Engine.Undo(almagest.MainWorkspace)
	assertTorTestOn(t, test, node, false)
	ids := test.e.Engine.Paste(almagest.MainWorkspace, clip)
	if len(ids) != 1 {
		t.Fatalf("pasted nodes = %v", ids)
	}
	assertTorTestOn(t, test, ids[0], false)
	if got := test.factory.count(); got != 1 {
		t.Fatalf("Undo/Paste of Off nodes started %d drivers", got)
	}
	setTorTestOn(t, test, ids[0], true)
	pasted := test.factory.waitDriver(t, 1)
	eventuallyTor(t, func() bool { return test.nodeLabel(ids[0]) == "waiting for Network" }, "pasted node starts without input")
	if pasted.config.MaxProxyConnections != 23 {
		t.Fatal("Paste lost settings")
	}
	if err := test.e.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	eventuallyTor(t, func() bool { return pasted.closed.Load() }, "engine shutdown closes pasted runtime")
}

func TestTorDriverToggleUsesChangesWhileOff(t *testing.T) {
	test, node, receiver, _ := newTorToggleGraph(t)
	first := test.factory.waitDriver(t, 0)
	setTorTestOn(t, test, node, false)
	waitTorUnavailablePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return first.closed.Load() }, "Off closes original runtime")
	for link := range test.e.Engine.LinksByNodes(almagest.MainWorkspace, node, mustTorTestNode(t, test, "toggle-out")) {
		test.e.Engine.RemoveLink(almagest.MainWorkspace, link)
	}
	out := test.e.AddNode("almagest/MockNetwork", "replacement-out")
	test.e.MustAddTypedLinkByPortName(links.TypeNetwork, out, "left", "Network", node, "right", torOutboundPortName)
	applyTorToggleSettings(t, test, node, 31)
	// Rich menu parsers reject stale fields. An old client cannot change On.
	applyTorToggleForm(t, test, node, torSettingsBlockID, map[string]any{"enabled": true, torFieldMaxProxyConnections: 99})
	assertTorTestOn(t, test, node, false)
	if got := savedTorConfig(t, test, node).Driver.MaxProxyConnections; got != 31 {
		t.Fatalf("stale form changed config to %d", got)
	}
	// Repair the rejected form while Off, then change the output configuration.
	applyTorToggleSettings(t, test, node, 32)
	applyTorToggleForm(t, test, node, torNetworksBlockID, map[string]any{
		torFieldNetworks: []formular.ArrayElementValue{
			{ID: "default", Template: "network", Values: map[string]any{
				"name": "default", "circuits": "connection", "isolateDestinationAddress": false, "isolateDestinationPort": false,
			}},
			{ID: "extra", Template: "network", Values: map[string]any{
				"name": "extra", "circuits": "default", "isolateDestinationAddress": false, "isolateDestinationPort": false,
			}},
		},
	})
	if !test.hasPort(node, "left", "Network extra") || test.factory.count() != 1 {
		t.Fatal("Off did not update ports without starting Tor")
	}
	setTorTestOn(t, test, node, true)
	second := test.factory.waitDriver(t, 1)
	payload := networktest.ReceivePayload(t, receiver.Events)
	assertTorToggleTraffic(t, payload.Network)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "On applies latest outbound")
	second.mu.Lock()
	defer second.mu.Unlock()
	if second.config.MaxProxyConnections != 32 || second.deps.Outbound == nil || len(second.networkConfigs) != 2 || second.networkConfigs[0].Circuits != tor.IsolateEachConnection {
		t.Fatal("On did not use settings made while Off")
	}
}

func TestTorDriverToggleSerializesSlowClose(t *testing.T) {
	test, node, receiver, _ := newTorToggleGraph(t)
	first := test.factory.waitDriver(t, 0)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	first.closeHook = func() { close(entered); <-release }
	setTorTestOn(t, test, node, false)
	waitTorSignal(t, entered, "slow Tor close")
	waitTorUnavailablePayload(t, receiver.Events)
	applyTorToggleSettings(t, test, node, 41)
	// Several desired states arrive while the old process still owns its slot.
	setTorTestOn(t, test, node, true)
	setTorTestOn(t, test, node, false)
	applyTorToggleSettings(t, test, node, 42)
	setTorTestOn(t, test, node, true)
	if got := test.factory.count(); got != 1 {
		t.Fatalf("started %d drivers before previous close completed", got)
	}
	once.Do(func() { close(release) })
	second := test.factory.waitDriver(t, 1)
	networktest.ReceivePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "latest On converges after close")
	if !first.closed.Load() || second.config.MaxProxyConnections != 42 || test.factory.count() != 2 {
		t.Fatal("queued switch work used an obsolete config or overlapped runtimes")
	}
}

func TestTorDriverToggleDuringStartup(t *testing.T) {
	for _, ignoreCancellation := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancellable", true: "late success"}[ignoreCancellation], func(t *testing.T) {
			test := newTorTestEngine(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			test.factory.startEntered, test.factory.startRelease = entered, release
			test.factory.startIgnoreCancellation = ignoreCancellation
			node := test.e.AddNode(NodeTypeTorDriver, "startup-toggle")
			waitTorSignal(t, entered, "Tor start")
			first := test.factory.waitDriver(t, 0)
			setTorTestOn(t, test, node, false)
			applyTorToggleSettings(t, test, node, 51)
			once.Do(func() { close(release) })
			eventuallyTor(t, func() bool { return first.closed.Load() }, "canceled startup closes its partial driver")
			if got := test.nodeLabel(node); got != "disabled" || test.factory.count() != 1 {
				t.Fatalf("late startup changed disabled state to %q", got)
			}
			setTorTestOn(t, test, node, true)
			second := test.factory.waitDriver(t, 1)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" }, "On starts a fresh driver")
			if second.config.MaxProxyConnections != 51 {
				t.Fatal("late startup overwrote newer desired config")
			}
		})
	}
}

func TestTorDriverToggleRejectsStaleRuntimeMessages(t *testing.T) {
	test, node, receiver, _ := newTorToggleGraph(t)
	setTorTestOn(t, test, node, false)
	waitTorUnavailablePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return test.factory.driverClosed(0) }, "Off closes runtime")
	applyTorToggleSettings(t, test, node, 61)
	messages := []pasta.InboxMessage{
		{ReceiverNode: node, Payload: torStarted{generation: 1, nodeName: "tor-toggle", config: defaultTorDriverConfig(), runtimeID: 1}},
		{ReceiverNode: node, Payload: torDriverEvent{runtimeID: 1, event: tor.BootstrapEvent{Progress: 100}}},
		{ReceiverNode: node, Payload: torDriverEvent{runtimeID: 1, event: tor.TerminalEvent{}}},
		{ReceiverNode: node, Payload: torServiceEvent{runtimeID: 1, name: "old", event: tor.PublicationEvent{State: tor.PublicationPublished}}},
		{ReceiverNode: node, Payload: torOutboundResult{runtimeID: 1, outboundRevision: 1, ready: true, state: tor.OutboundState{Available: true}}},
		{ReceiverNode: node, Payload: torOutboundResult{runtimeID: 1, outboundRevision: 1, err: errors.New("late failure")}},
	}
	if !test.e.Engine.SendInboxesAndWait(almagest.MainWorkspace, messages) {
		t.Fatal("stale message delivery failed")
	}
	if test.nodeLabel(node) != "disabled" || savedTorConfig(t, test, node).Driver.MaxProxyConnections != 61 {
		t.Fatal("stale runtime message changed Off state or desired config")
	}
	networktest.AssertNoEvent(t, receiver.Events)
	setTorTestOn(t, test, node, true)
	test.factory.waitDriver(t, 1)
	networktest.ReceivePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "new runtime becomes ready")
	if !test.e.Engine.SendInboxesAndWait(almagest.MainWorkspace, messages[1:]) {
		t.Fatal("stale message delivery failed")
	}
	if test.nodeLabel(node) != "up" {
		t.Fatal("old runtime event changed replacement readiness")
	}
	networktest.AssertNoEvent(t, receiver.Events)
}

func TestTorDriverToggleCancelsReadiness(t *testing.T) {
	test := newTorTestEngine(t)
	entered, canceled := make(chan struct{}), make(chan struct{})
	var enterOnce, cancelOnce sync.Once
	test.factory.waitReadyHook = func(ctx context.Context, _ int32) error {
		enterOnce.Do(func() { close(entered) })
		<-ctx.Done()
		cancelOnce.Do(func() { close(canceled) })
		return ctx.Err()
	}
	node := test.e.AddNode(NodeTypeTorDriver, "blocked-readiness")
	first := test.factory.waitDriver(t, 0)
	out := test.e.AddNode("almagest/MockNetwork", "out")
	test.e.MustAddTypedLinkByPortName(links.TypeNetwork, out, "left", "Network", node, "right", torOutboundPortName)
	waitTorSignal(t, entered, "readiness waiter starts")
	setTorTestOn(t, test, node, false)
	waitTorSignal(t, canceled, "Off cancels readiness")
	eventuallyTor(t, func() bool { return first.closed.Load() }, "Off closes bootstrapping driver")
	if test.nodeLabel(node) != "disabled" {
		t.Fatal("canceled readiness changed Off label")
	}
}

func TestTorDriverToggleFailureAndRecovery(t *testing.T) {
	test, node, receiver, _ := newTorToggleGraph(t)
	setTorTestOn(t, test, node, false)
	waitTorUnavailablePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return test.factory.driverClosed(0) }, "Off closes runtime")
	applyTorToggleForm(t, test, node, torServicesBlockID, torToggleServiceForm())
	test.factory.mu.Lock()
	test.factory.newServiceError = errors.New("service creation failed")
	test.factory.mu.Unlock()
	setTorTestOn(t, test, node, true)
	failed := test.factory.waitDriver(t, 1)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "error" && failed.closed.Load() }, "startup failure closes partial runtime")
	assertTorTestOn(t, test, node, true)
	if test.secrets.SecretCount() != 0 {
		t.Fatal("failed startup leaked a generated key")
	}
	networktest.AssertNoEvent(t, receiver.Events)
	setTorTestOn(t, test, node, false)
	test.factory.mu.Lock()
	test.factory.newServiceError = nil
	test.factory.mu.Unlock()
	setTorTestOn(t, test, node, true)
	test.factory.waitDriver(t, 2)
	networktest.ReceivePayload(t, receiver.Events)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "On recovers from failed startup")
	if test.secrets.SecretCount() != 1 {
		t.Fatal("recovery did not retain exactly one service key")
	}
}

func TestTorDriverToggleChecksPersistenceOnEnable(t *testing.T) {
	cfg := configer.NewMemory(map[string]any{"nodes": map[string]any{"tor": map[string]any{
		"Class": NodeTypeTorDriver, "On": false, "configuration": map[string]any{
			"services": []any{map[string]any{"name": "service", "ports": []any{80}}},
		},
	}}})
	test := newTorTestEngineWithConfig(t, cfg, almagest.WithNodeConfigChangeCallback(nil))
	node := mustTorTestNode(t, test, "tor")
	assertTorTestOn(t, test, node, false)
	setTorTestOn(t, test, node, true)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "error" }, "enable rejects keys without persistence")
	if test.factory.count() != 0 || test.secrets.SecretCount() != 0 {
		t.Fatal("enable created a driver or key without persistence")
	}
	setTorTestOn(t, test, node, false)
	applyTorToggleForm(t, test, node, torServicesBlockID, map[string]any{torFieldServices: []formular.ArrayElementValue{}})
	setTorTestOn(t, test, node, true)
	test.factory.waitDriver(t, 0)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" }, "repaired node starts")
}

func newTorToggleGraph(t *testing.T) (*torTestEngine, uint64, *networktest.Receiver, links.NetworkPayload) {
	t.Helper()
	test := newTorTestEngine(t)
	node := test.e.AddNode(NodeTypeTorDriver, "tor-toggle")
	test.factory.waitDriver(t, 0)
	out := test.e.AddNode("almagest/MockNetwork", "toggle-out")
	test.e.MustAddTypedLinkByPortName(links.TypeNetwork, out, "left", "Network", node, "right", torOutboundPortName)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "Tor becomes ready")
	receiverNode := test.e.AddNode(torReceiverNodeType, "receiver")
	receiver := test.receivers.wait(t, 0)
	test.e.MustAddTypedLinkByPortName(links.TypeNetwork, node, "left", "Network default", receiverNode, "right", "Network")
	return test, node, receiver, networktest.ReceivePayload(t, receiver.Events)
}

func setTorTestOn(t *testing.T, test *torTestEngine, node uint64, on bool) {
	t.Helper()
	if err := test.e.Engine.SetNodeOn(almagest.MainWorkspace, node, on); err != nil {
		t.Fatal(err)
	}
	assertTorTestOn(t, test, node, on)
}

func assertTorTestOn(t *testing.T, test *torTestEngine, node uint64, on bool) {
	t.Helper()
	snapshot, ok := test.e.Engine.NodeSnapshot(almagest.MainWorkspace, node)
	if !ok || snapshot.Placeholder || snapshot.On == nil || *snapshot.On != on {
		t.Fatalf("node %d switch = %#v, present %t, want %t", node, snapshot, ok, on)
	}
}

func mustTorTestNode(t *testing.T, test *torTestEngine, name string) uint64 {
	t.Helper()
	node, ok := test.e.Engine.NodeByName(almagest.MainWorkspace, name)
	if !ok {
		t.Fatalf("node %q is missing", name)
	}
	return node
}

func applyTorToggleSettings(t *testing.T, test *torTestEngine, node uint64, limit int) {
	t.Helper()
	applyTorToggleForm(t, test, node, torSettingsBlockID, map[string]any{torFieldMaxProxyConnections: limit})
}

func applyTorToggleForm(t *testing.T, test *torTestEngine, node uint64, block string, values map[string]any) {
	t.Helper()
	sendTorToggleForm(t, test, node, formular.FormApplyMessage{
		MessageBase: formular.MessageBase{Type: formular.MessageFormApply, MenuID: pasta.NodeMenuID(node)},
		BlockID:     block, Values: values,
	})
}

func sendTorToggleForm(t *testing.T, test *torTestEngine, node uint64, message any) {
	t.Helper()
	if !test.e.Engine.SendNodeFormularMsgAndWait(almagest.MainWorkspace, node, message) {
		t.Fatal("form delivery failed")
	}
}

func torToggleServiceForm() map[string]any {
	return map[string]any{torFieldServices: []formular.ArrayElementValue{{ID: "service", Template: "service", Values: map[string]any{
		"name": "service", "ports": "80", "maxStreams": 0, "maxStreamsPolicy": "default", "keySecret": "", "authorizedClients": "",
	}}}}
}

// assertTorToggleTraffic checks bytes on a published detached output. It uses
// the fake driver's in-memory network and requires no host sockets or Tor relay.
func assertTorToggleTraffic(t *testing.T, network gonnect.Network) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	listener, err := network.Listen(ctx, "tcp", "127.0.0.1:18080")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	result := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			result <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		_, writeErr := io.WriteString(conn, "Tor switch traffic")
		result <- writeErr
	}()
	conn, err := network.Dial(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err = conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	if err != nil || strings.TrimSpace(string(data)) != "Tor switch traffic" {
		t.Fatalf("traffic = %q, %v", data, err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
}

func TestTorDriverToggleSecretLifecycle(t *testing.T) {
	for _, service := range []bool{true, false} {
		t.Run(map[bool]string{true: "service", false: "authorization"}[service], func(t *testing.T) {
			test := newTorTestEngine(t)
			node := test.e.AddNode(NodeTypeTorDriver, "secret-toggle")
			test.factory.waitDriver(t, 0)
			setTorTestOn(t, test, node, false)
			eventuallyTor(t, func() bool { return test.factory.driverClosed(0) }, "Off closes initial runtime")
			stored, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			defer once.Do(func() { close(release) })
			hook := func() { close(stored); <-release }
			test.factory.mu.Lock()
			if service {
				test.factory.afterServiceSecret = hook
			} else {
				test.factory.beforeAddClientAuth = hook
			}
			test.factory.mu.Unlock()
			if service {
				applyTorToggleForm(t, test, node, torServicesBlockID, torToggleServiceForm())
			} else {
				applyTorToggleForm(t, test, node, torClientAuthBlockID, map[string]any{
					torFieldClientAuthorizations: []formular.ArrayElementValue{{ID: "auth", Template: "authorization", Values: map[string]any{
						"address": testOnionAddress(), "name": "client", "privateKeySecret": "",
					}}},
				})
			}
			if test.secrets.SecretCount() != 0 || test.factory.count() != 1 {
				t.Fatal("editing Off generated a key or started Tor")
			}
			setTorTestOn(t, test, node, true)
			waitTorSignal(t, stored, "startup generates a pending key")
			partial := test.factory.waitDriver(t, 1)
			if test.secrets.SecretCount() != 1 {
				t.Fatal("startup did not generate a pending key")
			}
			setTorTestOn(t, test, node, false)
			once.Do(func() { close(release) })
			eventuallyTor(t, func() bool { return partial.closed.Load() && test.secrets.SecretCount() == 0 }, "Off discards canceled startup key")
			test.factory.mu.Lock()
			test.factory.afterServiceSecret, test.factory.beforeAddClientAuth = nil, nil
			test.factory.mu.Unlock()
			setTorTestOn(t, test, node, true)
			active := test.factory.waitDriver(t, 2)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" && test.secrets.SecretCount() == 1 }, "fresh startup retains exactly one key")
			assertTorSavedSelectors(t, test, node, service, !service)
			saved := savedTorConfig(t, test, node)
			selector := torToggleSelector(saved, service)
			value, ok := test.secrets.SecretValue(selector)
			if !ok {
				t.Fatal("saved key is missing")
			}
			setTorTestOn(t, test, node, false)
			eventuallyTor(t, func() bool { return active.closed.Load() }, "Off closes keyed runtime")
			if test.secrets.SecretCount() != 1 {
				t.Fatal("Off deleted a saved key")
			}
			// Secret selectors can be renamed while Off without creating a driver.
			renameTorTestSecret(t, test, "secret-toggle", selector, "renamed-key")
			if !test.e.Engine.SendInboxesAndWait(almagest.MainWorkspace, []pasta.InboxMessage{{ReceiverNode: node, Payload: storage.SecretValueChanged{
				SecretNamePrev: selector, SecretNameNew: "renamed-key",
			}}}) {
				t.Fatal("secret change delivery failed")
			}
			if test.factory.count() != 3 || torToggleSelector(savedTorConfig(t, test, node), service) != "renamed-key" {
				t.Fatal("secret rename started Tor or failed to update the saved selector")
			}
			setTorTestOn(t, test, node, true)
			test.factory.waitDriver(t, 3)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" }, "On reuses renamed key")
			current, ok := test.secrets.SecretValue("renamed-key")
			if !ok || current != value || test.secrets.SecretCount() != 1 {
				t.Fatal("On replaced the saved private key")
			}
		})
	}
}

func TestTorDriverToggleDuringSecretPersistence(t *testing.T) {
	for _, persistErr := range []error{nil, errors.New("save failed")} {
		name := "success"
		if persistErr != nil {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			requests := make(chan torPersistenceRequest, 4)
			test := newTorTestEngineWithOptions(t, almagest.WithNodeConfigChangeCallback(func(node uint64) <-chan error {
				result := make(chan error, 1)
				requests <- torPersistenceRequest{node: node, result: result}
				return result
			}))
			node := test.e.AddNode(NodeTypeTorDriver, "persist-toggle")
			test.factory.waitDriver(t, 0)
			applyTorToggleForm(t, test, node, torServicesBlockID, torToggleServiceForm())
			active := test.factory.waitDriver(t, 1)
			request := waitTorPersistenceRequest(t, requests)
			selector := savedTorConfig(t, test, node).Services[0].KeySecret
			setTorTestOn(t, test, node, false)
			eventuallyTor(t, func() bool { return active.closed.Load() }, "Off closes runtime while save is pending")
			if test.secrets.SecretCount() != 1 {
				t.Fatal("Off deleted the pending durable-save key")
			}
			request.result <- persistErr
			if persistErr == nil {
				eventuallyTor(t, func() bool {
					_, pending, _ := test.secrets.RecoverGeneratedSecret(torServiceSecretOwner(torServiceKeyName("service")), "persist-toggle")
					return pending.Value == ""
				}, "save commits the key while Off")
				if test.secrets.SecretCount() != 1 || savedTorConfig(t, test, node).Services[0].KeySecret != selector {
					t.Fatal("successful save while Off lost its key or selector")
				}
			} else {
				eventuallyTor(t, func() bool { return test.secrets.SecretCount() == 0 }, "failed save discards key while Off")
				if savedTorConfig(t, test, node).Services[0].KeySecret != "" {
					t.Fatal("failed save retained the deleted selector")
				}
			}
			assertTorTestOn(t, test, node, false)
			if test.nodeLabel(node) != "disabled" || test.factory.count() != 2 {
				t.Fatal("save completion changed Off state")
			}
		})
	}
}

func torToggleSelector(config TorDriverConfig, service bool) string {
	if service {
		return config.Services[0].KeySecret
	}
	return config.ClientAuthorizations[0].PrivateKeySecret
}

func TestTorDriverToggleRecoversRuntimeFaults(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "latched outbound", true: "terminal driver"}[terminal], func(t *testing.T) {
			test, node, receiver, _ := newTorToggleGraph(t)
			first := test.factory.waitDriver(t, 0)
			if terminal {
				first.events <- tor.TerminalEvent{}
			} else {
				state := first.outbound()
				first.setOutboundAvailable(false)
				first.events <- tor.OutboundEvent{Generation: state.Generation, Latched: true}
			}
			waitTorUnavailablePayload(t, receiver.Events)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "error" }, "runtime fault is visible")
			setTorTestOn(t, test, node, false)
			setTorTestOn(t, test, node, true)
			test.factory.waitDriver(t, 1)
			payload := networktest.ReceivePayload(t, receiver.Events)
			eventuallyTor(t, func() bool { return test.nodeLabel(node) == "up" }, "Off/On rearms faulted runtime")
			if !first.closed.Load() || test.factory.count() != 2 {
				t.Fatal("fault recovery reused failed driver or started extra drivers")
			}
			assertTorToggleTraffic(t, payload.Network)
		})
	}
}

func TestTorDriverToggleRejectsInvalidSettingsWhileOff(t *testing.T) {
	test := newTorTestEngine(t)
	node := test.e.AddNode(NodeTypeTorDriver, "invalid-toggle")
	test.factory.waitDriver(t, 0)
	setTorTestOn(t, test, node, false)
	eventuallyTor(t, func() bool { return test.factory.driverClosed(0) }, "Off closes driver")
	applyTorToggleSettings(t, test, node, 65)
	for _, invalid := range []any{-1, 65537, "invalid"} {
		applyTorToggleForm(t, test, node, torSettingsBlockID, map[string]any{torFieldMaxProxyConnections: invalid})
		assertTorTestOn(t, test, node, false)
		if test.nodeLabel(node) != "disabled" || test.factory.count() != 1 || savedTorConfig(t, test, node).Driver.MaxProxyConnections != 65 {
			t.Fatalf("invalid Off edit %v changed saved settings, runtime, or switch", invalid)
		}
	}
	applyTorToggleSettings(t, test, node, 66)
	setTorTestOn(t, test, node, true)
	driver := test.factory.waitDriver(t, 1)
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" }, "repaired settings start")
	if driver.config.MaxProxyConnections != 66 {
		t.Fatal("On did not apply repaired settings")
	}
}

func TestTorDriverToggleMigratesLegacyClipboard(t *testing.T) {
	for _, legacy := range []any{nil, true, false} {
		name := "default"
		if legacy != nil {
			name = map[bool]string{true: "on", false: "off"}[legacy.(bool)]
		}
		t.Run(name, func(t *testing.T) {
			test := newTorTestEngine(t)
			node := test.e.AddNode(NodeTypeTorDriver, "legacy-clipboard")
			test.factory.waitDriver(t, 0)
			var clip map[string]any
			if err := json.Unmarshal([]byte(test.e.Engine.Copy(almagest.MainWorkspace, []uint64{node})), &clip); err != nil {
				t.Fatal(err)
			}
			// Old clipboard entries have no native switch metadata and store
			// the menu toggle inside the node's configuration object.
			entry := clip["nodes"].([]any)[0].(map[string]any)
			delete(entry, "on")
			config := entry["config"].(map[string]any)
			delete(config, "On")
			if legacy != nil {
				config[torDriverConfigurationField] = map[string]any{
					"enabled": legacy,
				}
			}
			data, err := json.Marshal(clip)
			if err != nil {
				t.Fatal(err)
			}
			ids := test.e.Engine.Paste(almagest.MainWorkspace, string(data))
			if len(ids) != 1 {
				t.Fatalf("legacy Paste returned %v", ids)
			}
			on := legacy != false
			assertTorTestOn(t, test, ids[0], on)
			if on {
				test.factory.waitDriver(t, 1)
			} else if test.factory.count() != 1 {
				t.Fatal("pasting legacy Off started Tor")
			}
		})
	}
}

func TestTorDriverToggleWaitsForFailedPersistenceCleanup(t *testing.T) {
	requests := make(chan torPersistenceRequest, 4)
	test := newTorTestEngineWithOptions(t, almagest.WithNodeConfigChangeCallback(func(node uint64) <-chan error {
		result := make(chan error, 1)
		requests <- torPersistenceRequest{node: node, result: result}
		return result
	}))
	node := test.e.AddNode(NodeTypeTorDriver, "failed-save-toggle")
	test.factory.waitDriver(t, 0)
	applyTorToggleForm(t, test, node, torServicesBlockID, torToggleServiceForm())
	active := test.factory.waitDriver(t, 1)
	request := waitTorPersistenceRequest(t, requests)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	active.closeHook = func() { close(entered); <-release }
	request.result <- errors.New("save failed")
	waitTorSignal(t, entered, "failed-save runtime cleanup")
	setTorTestOn(t, test, node, false)
	setTorTestOn(t, test, node, true)
	if test.factory.count() != 2 {
		t.Fatal("On started Tor before failed-save cleanup completed")
	}
	once.Do(func() { close(release) })
	replacement := test.factory.waitDriver(t, 2)
	request = waitTorPersistenceRequest(t, requests)
	request.result <- nil
	eventuallyTor(t, func() bool { return test.nodeLabel(node) == "waiting for Network" }, "replacement starts after failed-save cleanup")
	if !active.closed.Load() || replacement.closed.Load() || test.secrets.SecretCount() != 1 {
		t.Fatal("failed-save cleanup closed the replacement or lost its key")
	}
}
