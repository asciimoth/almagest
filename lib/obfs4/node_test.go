package obfs4

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	networknodes "github.com/asciimoth/almagest/lib/network"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
)

// Use the same node-name access check as the daemon store.
type testSecrets struct {
	nodekit.Runtime
	records map[string]secretRecord
	failAt  int
}
type secretRecord struct {
	value nodekit.Secret
	owner string
}

func (s *testSecrets) WorkerSpawner(uint64) nodekit.WorkerSpawner     { return nil }
func (s *testSecrets) ObserveNodeSnapshot(uint64, pasta.NodeSnapshot) {}
func (s *testSecrets) SecretsStorage() nodekit.SecretsStorage         { return s }
func (s *testSecrets) GetSecret(key, owner string) (nodekit.Secret, error) {
	r, ok := s.records[key]
	if !ok || owner != r.owner {
		return nodekit.Secret{}, nodekit.ErrSecretAccessDenied
	}
	return r.value, nil
}
func (s *testSecrets) NewSecret(sec nodekit.Secret, owner string) (string, error) {
	if s.records == nil {
		s.records = map[string]secretRecord{}
	}
	index := len(s.records) + 1
	if index == s.failAt {
		return "", errors.New("storage unavailable")
	}
	key := fmt.Sprintf("generated-%d", index)
	s.records[key] = secretRecord{sec, owner}
	return key, nil
}

func (c *config) generateIdentity() {
	for _, p := range c.parts() {
		*p.value = randomHex(p.size)
	}
}

func TestServerLinkAndConfigLifecycle(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(10))
	defer w.Close()
	store := &testSecrets{}
	for _, cl := range []pasta.NodeClass{class{runtime: store, server: true}, networknodes.MockNetworkClass{}} {
		if err := w.AddNodeClass(cl); err != nil {
			t.Fatal(err)
		}
	}
	source, err := w.AddNodeByClass(networknodes.NodeTypeMockNetwork, "wire")
	if err != nil {
		t.Fatal(err)
	}
	server, err := w.AddNodeByClass("almagest/Obfs4Server", "transport")
	if err != nil {
		t.Fatal(err)
	}
	sink := networktest.NewReceiver(32)
	if _, err = w.AddNode(sink, "test/Receiver", "sink"); err != nil {
		t.Fatal(err)
	}
	ports := testkit.MustNodeSnapshot(t, w, server)
	if _, _, err = w.AddLink(ports.LeftPorts[0], sink.In); err != nil {
		t.Fatal(err)
	}
	networktest.AssertNoEvent(t, sink.Events)
	attach := func() uint64 {
		t.Helper()
		id, _, err := w.AddLink(testkit.MustNodeSnapshot(t, w, source).LeftPorts[0], ports.RightPorts[0])
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	saved := func() config {
		t.Helper()
		cfg := configer.NewMemory(map[string]any{})
		if err := w.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		sub, err := cfg.Get(configer.Path{"transport"})
		if err != nil {
			t.Fatal(err)
		}
		return readConfig(configer.NewMemory(sub.(map[string]any)))
	}
	link := attach()
	payload := networktest.ReceivePayload(t, sink.Events)
	stored := saved()
	if stored.material != (identity{}) || len(store.records) != 3 {
		t.Fatal("new server did not save three secret references")
	}
	for _, part := range stored.parts() {
		if _, err := part.read(store, "transport", *part.key); err != nil {
			t.Fatalf("generated %s: %v", part.field, err)
		}
	}
	apply := func(mode int) {
		w.SendNodeFormularMsg(server, formular.FormApplyMessage{MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(server)}, BlockID: "config", Values: map[string]any{"iatMode": mode}})
	}
	apply(-1)
	apply(0)
	if saved() != stored || !links.NetworkIsReady(payload.Network) {
		t.Fatal("invalid or equivalent apply changed the active server")
	}
	apply(1)
	next := networktest.ReceivePayload(t, sink.Events)
	if links.NetworkIsReady(payload.Network) {
		t.Fatal("old network survived config change")
	}
	w.RemoveLink(link)
	if links.NetworkIsReady(next.Network) {
		t.Fatal("old network survived detach")
	}
	attach()
	next = networktest.ReceivePayload(t, sink.Events)
	if !links.NetworkIsReady(next.Network) {
		t.Fatal("replacement unavailable")
	}
	stored.iat = 1
	if saved() != stored {
		t.Fatal("identity changed on reconnect")
	}
	// Selecting an equivalent secret must keep existing connections usable.
	store.records["copy"] = store.records[stored.selectors.PrivateKey]
	w.SendNodeFormularMsg(server, formular.FormApplyMessage{
		MessageBase: formular.MessageBase{MenuID: pasta.NodeMenuID(server)},
		BlockID:     "config", Values: map[string]any{"privateKeySecret": "copy"},
	})
	stored.selectors.PrivateKey = "copy"
	if saved() != stored || !links.NetworkIsReady(next.Network) {
		t.Fatal("equivalent secret replaced the active listener network")
	}
	privateKey := stored.selectors.PrivateKey
	original := store.records[privateKey]
	notify := func(prev, next string) {
		w.SendInbox(pasta.InboxMessage{ReceiverNode: server, Payload: nodekit.SecretValueChanged{SecretNamePrev: prev, SecretNameNew: next}})
	}
	const key = "renamed"
	store.records[key] = original
	delete(store.records, privateKey)
	notify(privateKey, key)
	stored.selectors.PrivateKey = key
	if saved() != stored || !links.NetworkIsReady(next.Network) {
		t.Fatal("rename did not preserve active listener network")
	}
	store.records[key] = secretRecord{nodekit.Secret{Value: "invalid hex"}, original.owner}
	notify(key, key)
	if links.NetworkIsReady(next.Network) {
		t.Fatal("invalid secret left old network active")
	}
	store.records[key] = original
	notify(key, key)
	next = networktest.ReceivePayload(t, sink.Events)
	if !links.NetworkIsReady(next.Network) {
		t.Fatal("repair did not restore network")
	}
	store.records[key] = secretRecord{original.value, "another node"}
	notify(key, key)
	if links.NetworkIsReady(next.Network) {
		t.Fatal("revoked secret left old network active")
	}
}

func TestInlineIdentityMigration(t *testing.T) {
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	defer w.Close()
	store := &testSecrets{}
	if err := w.AddNodeClass(class{runtime: store, server: true}); err != nil {
		t.Fatal(err)
	}
	id, err := w.AddNodeByClass("almagest/Obfs4Server", "bridge")
	if err != nil {
		t.Fatal(err)
	}
	legacy := config{}
	legacy.generateIdentity()
	n := node{Base: nodekit.Base{Runtime: store, W: w, ID: id}, server: true}
	w.Lock()
	migrated, transport, err := n.configure(legacy)
	w.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	n.config = migrated
	n.transport = transport
	original, err := legacy.buildServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert := original.server.certificate
	got := transport.server.certificate
	if got != cert || migrated.selectors.PrivateKey == "" {
		t.Fatal("migration changed the bridge certificate")
	}
	cfg := configer.NewMemory(map[string]any{"privateKey": legacy.material.PrivateKey, "drbgSeed": legacy.material.Seed, "nodeID": legacy.material.NodeID})
	if err = n.OnSave(cfg); err != nil {
		t.Fatal(err)
	}
	if restored := readConfig(cfg); restored != (config{selectors: migrated.selectors}) {
		t.Fatal("saved config contains inline identity")
	}
	menu, err := json.Marshal(n.block(nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{legacy.material.PrivateKey, legacy.material.Seed} {
		if strings.Contains(string(menu), raw) {
			t.Fatal("menu contains private material")
		}
	}
	w.Lock()
	restored, _, err := n.configure(readConfig(cfg))
	w.Unlock()
	if err != nil || restored != migrated {
		t.Fatal("saved identity did not resolve on restore", err)
	}
}

func TestGenerateOnlyMissingSecrets(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		t.Run(fmt.Sprintf("supplied_%03b", mask), func(t *testing.T) {
			n, store := newTestServer(t)
			cfg := config{}
			for i, p := range cfg.parts() {
				if mask&(1<<i) != 0 {
					*p.key = p.field
					store.records[p.field] = secretRecord{nodekit.Secret{Value: strings.Repeat("ab", p.size)}, "bridge"}
				}
			}
			resolved, _, err := n.configure(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(store.records) != 3 {
				t.Fatalf("got %d secret records", len(store.records))
			}
			for i, p := range resolved.parts() {
				sec, err := p.read(store, "bridge", *p.key)
				if err != nil || sec != *p.value {
					t.Fatalf("unusable %s: %v", p.field, err)
				}
				if mask&(1<<i) != 0 && (*p.key != p.field || sec != strings.Repeat("ab", p.size)) {
					t.Fatalf("supplied %s was replaced", p.field)
				}
			}
			reloaded, _, err := n.configure(config{selectors: resolved.selectors})
			if err != nil || reloaded != resolved || len(store.records) != 3 {
				t.Fatalf("reload changed secrets: %v", err)
			}
		})
	}
}

// configure runs under the workspace lock and resolves access using the node name.
func newTestServer(t *testing.T) (*node, *testSecrets) {
	t.Helper()
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(8))
	t.Cleanup(w.Close)
	id, err := w.AddNode(networktest.NewReceiver(1), "test/Receiver", "bridge")
	if err != nil {
		t.Fatal(err)
	}
	store := &testSecrets{records: map[string]secretRecord{}}
	w.Lock()
	t.Cleanup(w.Unlock)
	return &node{Base: nodekit.Base{Runtime: store, W: w, ID: id}, server: true}, store
}

func TestPartialSecretCreationRetry(t *testing.T) {
	n, store := newTestServer(t)
	store.failAt = 2
	partial, _, err := n.configure(config{})
	if err == nil || len(store.records) != 1 || partial.selectors.NodeID == "" {
		t.Fatal("lost partial allocation")
	}
	store.failAt = 0
	retried, _, err := n.configure(partial)
	if err != nil || len(store.records) != 3 || retried.selectors.NodeID != partial.selectors.NodeID {
		t.Fatal("retry did not reuse the first secret", err)
	}
}

func TestBundledSecretMigration(t *testing.T) {
	n, store := newTestServer(t)
	cfg := config{}
	cfg.generateIdentity()
	data, err := json.Marshal(cfg.material)
	if err != nil {
		t.Fatal(err)
	}
	store.records["previous"] = secretRecord{nodekit.Secret{Value: string(data)}, "bridge"}
	resolved, _, err := n.configure(config{legacySecret: "previous"})
	if err != nil || resolved.material != cfg.material || resolved.legacySecret != "" || len(store.records) != 4 {
		t.Fatal("failed to migrate previous identity", err)
	}
	for _, p := range resolved.parts() {
		v, err := p.read(store, "bridge", *p.key)
		if err != nil || v != *p.value {
			t.Fatalf("migration failed for %s: %v", p.field, err)
		}
	}
}

func TestInvalidSelectedSecretDoesNotGenerate(t *testing.T) {
	n, store := newTestServer(t)
	cfg := config{selectors: identity{Seed: "selected"}}
	for _, record := range []secretRecord{
		{nodekit.Secret{Value: strings.Repeat("de", 24)}, "other"},
		{nodekit.Secret{Value: "malformed"}, "bridge"},
	} {
		store.records["selected"] = record
		got, _, err := n.configure(cfg)
		if err == nil || got != cfg || len(store.records) != 1 {
			t.Fatal("invalid selected secret replaced or other secrets created")
		}
	}
}

func TestReplayHistorySurvivesReconfiguration(t *testing.T) {
	n, _ := newTestServer(t)
	initial, first, err := n.configure(config{})
	if err != nil {
		t.Fatal(err)
	}
	n.config, n.transport = initial, first
	var token [16]byte
	if !first.server.replayFilter.Accept(10, 10, token) {
		t.Fatal("first handshake rejected")
	}

	initial.iat = 1
	_, second, err := n.configure(initial)
	if err != nil {
		t.Fatal(err)
	}
	if second.server.replayFilter.Accept(10, 10, token) {
		t.Fatal("IAT change discarded replay history")
	}
}

func TestConfigMenuMarksInvalidField(t *testing.T) {
	for _, tc := range []struct {
		server bool
		cfg    config
		field  string
	}{
		{false, config{cert: "invalid"}, "cert"},
		{false, config{iat: 3}, "iatMode"},
		{true, config{iat: -1}, "iatMode"},
	} {
		n := node{server: tc.server, config: tc.cfg}
		var err error
		if tc.server {
			_, err = tc.cfg.buildServer(nil)
		} else {
			_, err = tc.cfg.buildClient()
		}
		for _, item := range n.block(err).Items {
			if (item.Status == formular.StatusError) != (item.ID == tc.field) {
				t.Fatalf("field %q has status %q for invalid %s", item.ID, item.Status, tc.field)
			}
		}
	}
}
