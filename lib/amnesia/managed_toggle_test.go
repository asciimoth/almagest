package amnesianodes

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	wgoamnesia "github.com/asciimoth/wgo/amnesia"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
)

// Restore through Pasta so the test covers both its class defaults and the
// migration hook. Save back into the same config to catch stale legacy keys.
func TestManagedAmnesiaSwitchRestore(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		on     bool
	}{
		{"default on", nil, true},
		{"legacy off", map[string]any{fieldEnabled: false}, false},
		{"legacy on", map[string]any{fieldEnabled: true}, true},
		{"native off wins", map[string]any{"On": false, fieldEnabled: true}, false},
		{"native on wins", map[string]any{"On": true, fieldEnabled: false}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{"Class": NodeTypeAmnesia}
			for key, value := range tc.fields {
				fields[key] = value
			}
			cfg := configer.NewMemory(map[string]any{"vpn": fields})
			for round := 0; round < 2; round++ {
				class := &recordingManagedAmnesiaClass{}
				w, err := pasta.WorkspaceFromConfig([]pasta.NodeClass{class}, cfg, logging.NewDebugLogFactory(8))
				if err != nil {
					t.Fatal(err)
				}
				node := class.onlyNode(t)
				snap, _ := w.NodeSnapshot(node.ID)
				if snap.On == nil || *snap.On != tc.on || node.on != tc.on {
					t.Fatalf("round %d: switch=%v runtime requested=%v", round, snap.On, node.on)
				}
				if err := w.SaveConfig(cfg); err != nil {
					t.Fatal(err)
				}
				if _, err := cfg.Get(configer.Path{"vpn", fieldEnabled}); err == nil {
					t.Fatal("saved legacy enabled key")
				}
				if on, ok := configer.BoolAt(cfg, configer.Path{"vpn", "On"}); !ok || on != tc.on {
					t.Fatalf("saved On=(%v,%v)", on, ok)
				}
				w.Close()
			}
		})
	}
}

func managedSwitchWorkspace(t *testing.T, factory ClientFactory) (*pasta.Workspace, *managedAmnesiaNode, *managedAmnesiaLinkPeer) {
	t.Helper()
	spawner := &managedAmnesiaLifecycleSpawner{}
	runtime := managedAmnesiaLifecycleRuntime{
		kv: managedAmnesiaKVManager{store: newAmnesiaMemoryKV()}, spawner: spawner,
		secrets: &amnesiaTestSecrets{values: map[string]string{"connection-secret": amnesiaTestActivationKey(t, "8f2c41d7a693b5e0")}},
	}
	class := &recordingManagedAmnesiaClass{base: AmnesiaClass{Runtime: runtime, NewClient: factory}}
	cfg := managedAmnesiaEnabledLifecycleConfig("vpn")
	if err := cfg.Set(configer.Path{"vpn", "On"}, false); err != nil {
		t.Fatal(err)
	}
	w, err := pasta.WorkspaceFromConfig([]pasta.NodeClass{class}, cfg, logging.NewDebugLogFactory(128))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close(); spawner.wait() })
	node := class.onlyNode(t)
	peer := attachManagedAmnesiaInputs(t, w, node)
	spawner.wait()
	return w, node, peer
}

func TestManagedAmnesiaSwitchLifecycle(t *testing.T) {
	recorder := &managedAmnesiaClientRecorder{t: t, peerKey: amnesiaTestPrivateKey(t).PublicKey()}
	w, node, peer := managedSwitchWorkspace(t, recorder.factory)
	set := func(on bool) {
		t.Helper()
		if err := w.SetNodeOn(node.ID, on); err != nil {
			t.Fatal(err)
		}
	}
	apply := func(country string) {
		w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
			MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)},
			BlockID:     "config",
			Values:      map[string]any{fieldServerCountryCode: country, fieldEnabled: true},
		})
	}
	apply("de")
	set(false)
	if len(recorder.options) != 0 || node.on {
		t.Fatal("attached inputs or obsolete menu field activated the disabled VPN")
	}
	set(true)
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "up")
	waitManagedAmnesiaTunConfig(t, w, peer, func(c nodekit.TunConfig) bool { return len(c.Addrs) > 0 }, "assigned profile")
	oldDNS := node.dnsProvider
	if !dnsnodes.DNSIsReady(oldDNS) {
		t.Fatal("running VPN has no DNS resolver")
	}
	uuid := node.installationUUID
	if uuid == "" || len(recorder.negotiations) != 1 || recorder.negotiations[0].ServerCountryCode != "de" {
		t.Fatal("initial On did not use the edited config")
	}
	set(true)
	set(false)
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "disabled")
	waitManagedAmnesiaTunConfig(t, w, peer, func(c nodekit.TunConfig) bool { return len(c.Addrs) == 0 && c.DNS == "" && c.MTU == 0 }, "withdrawn profile")
	if dnsnodes.DNSIsReady(oldDNS) {
		t.Fatal("Off left the old DNS resolver available")
	}
	if node.runtimeDevice != nil || node.runtimeClient != nil || node.runtimeConfig != nil || node.runtimeReady || node.dnsProvider != nil || len(node.profileStatus.addresses) != 0 {
		t.Fatal("Off retained VPN resources or published profile")
	}
	apply("nl")
	set(true)
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "up")
	if len(recorder.privateKeys) != 2 || recorder.negotiations[1].ServerCountryCode != "nl" || node.installationUUID != uuid {
		t.Fatal("restart did not reuse the installation and reconnect with the new country")
	}

	// Hold the worker lock across both transitions so the Off worker cannot
	// tear down the old device before the final On supersedes its generation.
	func() {
		node.managedMu.Lock()
		defer node.managedMu.Unlock()
		set(false)
		set(true)
	}()
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "up")
	if len(recorder.privateKeys) != 3 || node.installationUUID != uuid {
		t.Fatal("rapid Off/On reused an old VPN session or lost the installation UUID")
	}
}

type blockedSwitchImport struct {
	started chan context.Context
	release chan struct{}
	Client
}

func (c *blockedSwitchImport) ImportNonInteractive(ctx context.Context, input string, options wgoamnesia.NegotiationOptions) (*wgoamnesia.Profile, error) {
	c.started <- ctx
	<-c.release
	return c.Client.ImportNonInteractive(ctx, input, options)
}

// Return a successful profile after cancellation. It must never publish
// readiness or satisfy the next On with the cancelled import.
func TestManagedAmnesiaSwitchOffDuringImport(t *testing.T) {
	recorder := &managedAmnesiaClientRecorder{t: t, peerKey: amnesiaTestPrivateKey(t).PublicKey()}
	block := &blockedSwitchImport{started: make(chan context.Context, 1), release: make(chan struct{})}
	w, node, _ := managedSwitchWorkspace(t, func(options wgoamnesia.ClientOptions) (Client, error) {
		c, err := recorder.factory(options)
		if block.Client == nil {
			block.Client = c
			return block, err
		}
		return c, err
	})
	release := sync.OnceFunc(func() { close(block.release) })
	defer release()
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	var ctx context.Context
	select {
	case ctx = <-block.started:
	case <-time.After(time.Second):
		t.Fatal("import did not start")
	}
	oldGeneration := node.generation.Load()
	if err := w.SetNodeOn(node.ID, false); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("Off did not cancel import")
	}
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "stopping")
	release()
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "disabled")
	w.SendInbox(pasta.InboxMessage{ReceiverNode: node.ID, Payload: managedAmnesiaRetry{generation: oldGeneration}})
	w.SendInbox(pasta.InboxMessage{ReceiverNode: node.ID, Payload: managedAmnesiaRuntimeResult{generation: oldGeneration, ready: true}})
	if node.runtimeReady || node.runtimeConfig != nil || node.runtimeClient != nil || len(recorder.options) != 1 {
		t.Fatal("late completion or retry revived the disabled session")
	}
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "up")
	if len(recorder.options) != 2 {
		t.Fatal("On failed to import a fresh profile")
	}
}

// A worker quota can be exhausted while the VPN is active. Switching Off must
// release the device even when the runtime cannot schedule another worker.
func TestManagedAmnesiaSwitchOffWithoutSpawner(t *testing.T) {
	recorder := &managedAmnesiaClientRecorder{t: t, peerKey: amnesiaTestPrivateKey(t).PublicKey()}
	w, node, _ := managedSwitchWorkspace(t, recorder.factory)
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "up")
	w.Lock()
	node.WorkerSpawner = nil
	err := w.SetNodeOnLocked(node.ID, false)
	w.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	waitManagedAmnesiaNodeLabel(t, w, node.ID, "disabled")
	node.managedMu.Lock()
	defer node.managedMu.Unlock()
	if node.runtimeClient != nil || node.runtimeDevice != nil {
		t.Fatal("Off reported disabled with a live VPN")
	}
}

// A CAPTCHA answer from a previous session must not resume that import after
// the user has switched the VPN Off and requested a fresh connection.
func TestManagedAmnesiaSwitchDropsPausedImport(t *testing.T) {
	w, node, _ := managedSwitchWorkspace(t, func(wgoamnesia.ClientOptions) (Client, error) { return &captchaTestClient{}, nil })
	challenge := testAmnesiaCaptchaPrompt(t, 1, 1).request
	var sessions []*recordingCaptchaImportSession
	node.startImport = func(Client, string, wgoamnesia.NegotiationOptions) (managedAmnesiaImportSession, error) {
		session := &recordingCaptchaImportSession{next: wgoamnesia.Step{State: wgoamnesia.NegotiationAwaitingInteraction, Interaction: &challenge}}
		sessions = append(sessions, session)
		return session, nil
	}
	for i := 0; i < 2; i++ {
		if err := w.SetNodeOn(node.ID, true); err != nil {
			t.Fatal(err)
		}
		waitManagedAmnesiaNodeLabel(t, w, node.ID, "waiting for captcha")
		oldDialog := node.captchaPrompt.dialogID
		if err := w.SetNodeOn(node.ID, false); err != nil {
			t.Fatal(err)
		}
		waitManagedAmnesiaNodeLabel(t, w, node.ID, "disabled")
		snap, _ := w.NodeSnapshot(node.ID)
		if len(snap.Popups) != 0 || node.captchaPrompt != nil || node.runtimeImport != nil {
			t.Fatal("Off retained CAPTCHA or paused import")
		}
		w.SendNodeFormularMsg(node.ID, formular.DialogResponseMessage{
			MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)}, DialogID: oldDialog, Value: "late answer",
		})
		if len(sessions) != i+1 || len(sessions[i].responses) != 0 || node.captchaResponse != nil {
			t.Fatal("late CAPTCHA response resumed a cancelled import")
		}
	}
}
