package amnezianodes

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/nodekit"
)

const testManagedVLESSUUID = "f157a9e3-b461-446d-a0a6-30b5a055361a"

func TestManagedAmneziaSwitchProtocol(t *testing.T) {
	recorder := &managedAmneziaClientRecorder{t: t, peerKey: amneziaTestPrivateKey(t).PublicKey()}
	w, node, _ := managedSwitchWorkspace(t, recorder.factory)
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	installation := node.installationUUID
	for i, useVLESS := range []bool{false, true, false} {
		apply := func() {
			w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
				MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)}, BlockID: "config",
				Values: map[string]any{fieldUseVLESS: useVLESS},
			})
		}
		apply()
		waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
		apply() // An equivalent form must not rotate either credential.
		waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
		if useVLESS != (node.stopVLESS != nil) || useVLESS == (node.runtimeDevice != nil) {
			t.Fatal("expected only the selected data plane")
		}
		want := wgoamnezia.ServiceProtocolAWG
		if useVLESS {
			want = wgoamnezia.ServiceProtocolVLESS
		}
		if node.installationUUID != installation || len(recorder.options) != i+1 || len(recorder.negotiations) != i+1 || recorder.negotiations[i].ServiceProtocol != want {
			t.Fatalf("expected one %s import for transition %d with the original installation", want, i)
		}
		cfg := configer.NewMemory(map[string]any{})
		if err := w.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		if configer.Bool(cfg, configer.Path{"vpn", fieldUseVLESS}, false) != useVLESS {
			t.Fatal("saved protocol differs from menu")
		}
		w.Lock()
		menu := node.menuBlocks()
		status := node.statusBlock()
		w.Unlock()
		for _, field := range []string{"profileMTU", "carrierMaxUDP", "mtuSource", "rxBytes", "txBytes"} {
			if _, shown := amneziaMenuItem(status, field); shown == useVLESS {
				t.Errorf("unexpected visibility for %s with useVLESS=%t", field, useVLESS)
			}
		}
		if strings.Contains(fmt.Sprint(cfg.Snapshot(), menu), testManagedVLESSUUID) {
			t.Fatal("VLESS UUID exposed in config or menu")
		}
	}
}

func TestManagedAmneziaVLESSRapidRelink(t *testing.T) {
	recorder := &managedAmneziaClientRecorder{t: t}
	w, node, _ := managedSwitchWorkspace(t, recorder.factory)
	w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
		MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)}, BlockID: "config",
		Values: map[string]any{fieldUseVLESS: true},
	})
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	old := node.netLink
	link, ok := w.LinkSnapshot(old)
	if !ok {
		t.Fatal("missing network link")
	}
	replacement := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	t.Cleanup(func() { _ = replacement.Close() })
	// Let the replacement arrive before the unlink worker can run.
	func() {
		node.managedMu.Lock()
		defer node.managedMu.Unlock()
		w.RemoveLink(old)
		next, _, err := w.AddLink(link.LeftPort, link.RightPort)
		if err != nil {
			t.Fatal(err)
		}
		w.EmitEvent(link.LeftPortNode, next, links.NetworkPayload{Network: replacement})
	}()
	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	if len(recorder.negotiations) != 2 || node.runtimeNetwork != replacement {
		t.Fatal("explicit network unlink did not retire the previous VLESS registration")
	}
}

func TestManagedAmneziaVLESSIgnoresCarrierMTU(t *testing.T) {
	recorder := &managedAmneziaClientRecorder{
		t: t, dnsByCountry: map[string][]string{"nl": {"10.20.0.1"}},
	}
	w, node, _ := managedSwitchWorkspace(t, recorder.factory)
	w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
		MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)}, BlockID: "config",
		Values: map[string]any{fieldUseVLESS: true},
	})
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	generation := node.generation.Load()
	provider := links.NewLayer3DatagramMTUProvider(1500, true, false, links.MTUConstraint{})
	w.Lock()
	resolver := node.dnsProvider
	err := node.OnEvent(pasta.Event{
		ReceiverPort: node.netp, Link: node.netLink,
		Payload: links.NetworkPayload{Network: node.network, DatagramMTU: provider},
	}, nodekit.TypeNetwork, nil, "right")
	w.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	provider.SetMTU(1300, true, false, links.MTUConstraint{})
	waitManagedAmneziaLifecycle(t, func() bool {
		w.Lock()
		defer w.Unlock()
		return node.networkMTURevision == provider.Revision()
	}, "carrier limit was not recorded")
	w.Lock()
	defer w.Unlock()
	if node.generation.Load() != generation || !node.runtimeReady || node.dnsProvider != resolver || !dnsnodes.DNSIsReady(resolver) {
		t.Fatal("UDP limit interrupted VLESS or its DNS output")
	}
}

func testAmneziaVLESSGuest(t *testing.T) string {
	t.Helper()
	guest, err := wgoamnezia.EncodeVPNPayload(map[string]any{
		"dns1": "10.20.0.1", "dns2": "2001:db8::53", "name": "guest",
		"containers": []any{map[string]any{"container": "amnezia-xray", "xray": map[string]any{
			"last_config": fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":%q}]}]}}]}`, testManagedVLESSUUID),
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return guest
}

// Exercise wgo's real guest decoder, including the DNS metadata outside
// xray.last_config. A guest import must never contact the service.
func TestManagedAmneziaVLESSGuest(t *testing.T) {
	guest := testAmneziaVLESSGuest(t)
	var clientCreates int
	raw, err := (AmneziaClass{NewClient: func(opts wgoamnezia.ClientOptions) (Client, error) {
		clientCreates++
		return wgoamnezia.NewClient(opts)
	}}).NewNode(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := raw.(*managedAmneziaNode)
	log := logging.NewDebugLogFactory(32)
	n.Logger = log.NodeLogger(1, NodeTypeAmnezia)
	n.secrets = &amneziaTestSecrets{values: map[string]string{"guest": guest}}
	network := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = network.Close() })
	spawner := &managedAmneziaLifecycleSpawner{}
	// Gonnect's nested event pumps finish when the graph source closes.
	t.Cleanup(spawner.wait)
	source, _ := newManagedAmneziaLifecycleTun(t)
	t.Cleanup(n.stopRuntime)
	req := managedAmneziaRuntimeRequest{
		on: true, ctx: t.Context(), tun: source, tunLinked: true,
		network: network, networkLinked: true,
		config: managedAmneziaConfig{connectionSecret: "guest"},
	}
	req.generation = n.generation.Add(1)
	mismatch, ok := n.reconcile(req)
	if !ok || mismatch.err == nil || !strings.Contains(mismatch.err.Error(), "Turn on Use VLESS") ||
		clientCreates != 0 || n.runtimeClient != nil || n.hasDataPlaneLocked() {
		t.Fatal("protocol mismatch did not stop the import with actionable feedback")
	}
	req.config.useVLESS = true
	prepared := runManagedAmneziaReconcile(t, n, &req)
	if !prepared.prepared || prepared.format != wgoamnezia.InputFormatSelfHostedKey ||
		!slices.Equal(prepared.profile.dns, []string{"10.20.0.1", "2001:db8::53"}) ||
		!slices.Equal(prepared.profile.allowedIPs, []string{"0.0.0.0/0", "::/0"}) ||
		!n.markRuntimeTunConfigured(prepared.runtimeID) {
		t.Fatal("guest did not prepare dual-stack TUN and DNS")
	}
	req.tun = &invalidateAndFailMTUTun{Tun: source}
	req.generation = n.generation.Add(1)
	broken, ok := n.reconcile(req)
	if !ok || broken.err == nil || broken.ready || n.hasDataPlaneLocked() || n.runtimeID != prepared.runtimeID {
		t.Fatal("unusable TUN became ready or lost the profile")
	}
	req.tun = source
	// Fail after the forwarder has taken ownership of the detached TUN.
	// The graph's TUN and the imported profile must still be reusable.
	req.generation = n.generation.Add(1)
	failed, ok := n.reconcile(req)
	if !ok || !errors.Is(failed.err, nodekit.ErrWorkerSpawnerUnavailable) || failed.ready ||
		n.hasDataPlaneLocked() || n.runtimeID != prepared.runtimeID || !nodekit.TunIsReady(source) {
		t.Fatal("partial activation did not release just the data plane")
	}
	n.WorkerSpawner = spawner
	// Lose the source after DNS has attached but before startup completes.
	lost, closeLost := newManagedAmneziaLifecycleTun(t)
	req.tun = lost
	bind := n.runtimeVLESS
	n.runtimeVLESS = func(network links.NetworkCloser) (links.NetworkCloser, error) {
		closeLost()
		return bind(network)
	}
	waiting := runManagedAmneziaReconcile(t, n, &req)
	if !waiting.waitingForTun || waiting.ready || waiting.dns != nil || n.hasDataPlaneLocked() || n.runtimeID != prepared.runtimeID {
		t.Fatal("TUN loss during activation did not preserve just the registration")
	}
	n.runtimeVLESS = bind
	req.tun = source
	active := runManagedAmneziaReconcile(t, n, &req)
	if !active.ready || !dnsnodes.DNSIsReady(active.dns) {
		t.Fatal("VLESS did not publish DNS")
	}
	observer := n.runtimeTunObserver
	req.networkMTURevision++
	runManagedAmneziaReconcile(t, n, &req)
	if n.runtimeTunObserver != observer {
		t.Fatal("carrier UDP MTU change replaced VLESS")
	}
	// A failed installed attachment can become unusable while its source
	// still reports ready. Reconcile must request an attachment before retrying.
	if err := observer.Close(); err != nil {
		t.Fatal(err)
	}
	if !nodekit.TunIsReady(source) {
		t.Fatal("closing the observer closed the graph TUN")
	}
	failedAttachment := runManagedAmneziaReconcile(t, n, &req)
	if !failedAttachment.waitingForTun || failedAttachment.ready || n.hasDataPlaneLocked() || n.runtimeID != prepared.runtimeID {
		t.Fatal("reconcile reused a failed attachment instead of waiting for the TUN provider")
	}
	active = runManagedAmneziaReconcile(t, n, &req)
	if !active.ready || !dnsnodes.DNSIsReady(active.dns) || n.runtimeTunObserver == observer {
		t.Fatal("fresh attachment did not restore VLESS and DNS")
	}
	observer = n.runtimeTunObserver
	req.network = nil
	gap := runManagedAmneziaReconcile(t, n, &req)
	if !gap.waitingForNetwork || n.hasDataPlaneLocked() || dnsnodes.DNSIsReady(active.dns) {
		t.Fatal("carrier gap left a live data plane")
	}
	req.network = network
	if !runManagedAmneziaReconcile(t, n, &req).ready || n.runtimeID != prepared.runtimeID || n.runtimeTunObserver == observer {
		t.Fatal("carrier recovery did not reuse guest profile")
	}
	req.network = nil
	req.networkLinked = false
	runManagedAmneziaReconcile(t, n, &req)
	if n.hasDataPlaneLocked() || n.runtimeConfig != nil || !nodekit.TunIsReady(source) {
		t.Fatal("unlink did not release only owned resources")
	}
	if strings.Contains(drainAmneziaCaptchaLogs(log), testManagedVLESSUUID) {
		t.Fatal("logged guest UUID")
	}
}

func TestManagedAmneziaRejectsUnsupportedVLESSProfile(t *testing.T) {
	for _, tc := range []struct{ network, security, raw string }{
		{"unknown", "", `{}`},
		{"tcp", "", `{"dns1":"not an IP"}`},
		{"raw", "unsupported", `{}`},
		{"tcp", "reality", `{}`}, // Missing public key.
	} {
		n := &managedAmneziaNode{}
		profile := &wgoamnezia.Profile{
			VLESS: &wgoamnezia.VLESSConfig{
				Address: "127.0.0.1", Port: 443, UUID: testManagedVLESSUUID,
				Network: tc.network, Security: tc.security,
			},
			RawConfig: json.RawMessage(tc.raw),
		}
		req := managedAmneziaRuntimeRequest{config: managedAmneziaConfig{useVLESS: true}}
		result, ok := n.prepareImportedProfileLocked(req, managedAmneziaRuntimeResult{}, nil, nil,
			[32]byte{}, wgoamnezia.InputFormatSelfHostedKey, profile, false)
		if !ok || result.err == nil || result.prepared || n.runtimeConfig != nil || n.runtimeVLESS != nil {
			t.Fatalf("invalid VLESS profile reached TUN configuration: %+v", tc)
		}
	}
}

func TestManagedAmneziaSwitchProtocolDuringCaptcha(t *testing.T) {
	w, node, _ := managedSwitchWorkspace(t, func(wgoamnezia.ClientOptions) (Client, error) {
		return &captchaTestClient{}, nil
	})
	challenge := testAmneziaCaptchaPrompt(t, 1, 1).request
	var protocols []string
	var sessions []*recordingCaptchaImportSession
	node.startImport = func(_ Client, _ string, opts wgoamnezia.NegotiationOptions) (managedAmneziaImportSession, error) {
		session := &recordingCaptchaImportSession{
			next: wgoamnezia.Step{State: wgoamnezia.NegotiationAwaitingInteraction, Interaction: &challenge},
			resume: []wgoamnezia.Step{{
				State: wgoamnezia.NegotiationComplete,
				Profile: &wgoamnezia.Profile{VLESS: &wgoamnezia.VLESSConfig{
					Address: "127.0.0.1", Port: 443, UUID: testManagedVLESSUUID,
				}},
			}},
		}
		protocols = append(protocols, opts.ServiceProtocol)
		sessions = append(sessions, session)
		return session, nil
	}
	if err := w.SetNodeOn(node.ID, true); err != nil {
		t.Fatal(err)
	}
	waitManagedAmneziaNodeLabel(t, w, node.ID, "waiting for captcha")
	oldDialog := node.captchaPrompt.dialogID
	menu := formular.MessageBase{MenuID: pasta.NodeMenuID(node.ID)}
	w.SendNodeFormularMsg(node.ID, formular.FormApplyMessage{
		MessageBase: menu, BlockID: "config", Values: map[string]any{fieldUseVLESS: true},
	})
	waitManagedAmneziaNodeLabel(t, w, node.ID, "waiting for captcha")
	newDialog := node.captchaPrompt.dialogID
	if oldDialog == newDialog || !slices.Equal(protocols, []string{wgoamnezia.ServiceProtocolAWG, wgoamnezia.ServiceProtocolVLESS}) {
		t.Fatal("protocol switch reused a paused WireGuard import")
	}
	w.SendNodeFormularMsg(node.ID, formular.DialogResponseMessage{
		MessageBase: menu, DialogID: oldDialog, Value: "stale",
	})
	w.SendNodeFormularMsg(node.ID, formular.DialogResponseMessage{
		MessageBase: menu, DialogID: newDialog, Value: "current",
	})
	waitManagedAmneziaNodeLabel(t, w, node.ID, "up")
	if len(sessions) != 2 || len(sessions[0].responses) != 0 || len(sessions[1].responses) != 1 ||
		sessions[1].responses[0].CaptchaSolution != "current" || node.stopVLESS == nil {
		t.Fatal("only the current CAPTCHA may start VLESS")
	}
}
