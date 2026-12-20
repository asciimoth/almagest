package amnezianodes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"sync"
	"testing"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
)

func TestFreshAmneziaNodesUseDistinctStorageIDs(t *testing.T) {
	for _, test := range []struct {
		name  string
		class interface {
			ClassName() string
			NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error)
		}
		storageID func(pasta.Node) string
	}{
		{
			name:  "managed",
			class: AmneziaClass{},
			storageID: func(raw pasta.Node) string {
				return raw.(*managedAmneziaNode).config.storageID
			},
		},
		{
			name:  "controller",
			class: AmneziaCtrlClass{},
			storageID: func(raw pasta.Node) string {
				return raw.(*amneziaNode).config.storageID
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := pasta.NewWorkspace(logging.NewDebugLogFactory(128))
			t.Cleanup(func() { w.Close() })
			var storageIDs []string
			for _, name := range []string{"Fresh Amnezia A", "Fresh Amnezia B"} {
				raw, err := test.class.NewNode(nil)
				if err != nil {
					t.Fatalf("create %s: %v", name, err)
				}
				if _, err := w.AddNode(raw, test.class.ClassName(), name); err != nil {
					t.Fatalf("add %s: %v", name, err)
				}
				storageID := test.storageID(raw)
				if storageID != amneziaStorageID(name) {
					t.Fatalf("%s storage ID = %q, want node-name namespace", name, storageID)
				}
				storageIDs = append(storageIDs, storageID)
			}
			if storageIDs[0] == storageIDs[1] {
				t.Fatalf("fresh %s Amnezia nodes share storage ID %q", test.name, storageIDs[0])
			}
		})
	}
}

func TestAmneziaInstallationUUIDAndProxyCacheUseKVStorage(t *testing.T) {
	manager := amneziaStorageTestManager{store: newAmneziaMemoryKV()}
	store, err := amneziaNodeStore(t.Context(), manager, amneziaStorageID("Amnezia"), "Amnezia")
	if err != nil {
		t.Fatal(err)
	}
	fallback := ""
	uuid, persistent, err := loadOrCreateInstallationUUID(context.Background(), store, &fallback)
	if err != nil {
		t.Fatalf("create installation UUID: %v", err)
	}
	if !persistent || len(uuid) != 36 {
		t.Fatalf("UUID = %q persistent=%t", uuid, persistent)
	}
	again, persistent, err := loadOrCreateInstallationUUID(context.Background(), store, &fallback)
	if err != nil || !persistent || again != uuid {
		t.Fatalf("second UUID = %q persistent=%t err=%v, want %q", again, persistent, err, uuid)
	}
	if err := store.View(context.Background(), func(tx storage.KVReadTx) error {
		value, found, getErr := tx.Get(installationUUIDKey)
		if getErr != nil || !found || !value.Hidden || !value.String || value.Owner != "Amnezia" {
			t.Fatalf("stored UUID = %#v found=%t err=%v", value, found, getErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect UUID: %v", err)
	}

	cache := newKVProxyCache(store)
	want := []byte("encrypted proxy response")
	if err := cache.Store(context.Background(), "secret cache key", want); err != nil {
		t.Fatalf("store proxy cache: %v", err)
	}
	got, found, err := cache.Load(context.Background(), "secret cache key")
	if err != nil || !found || !bytes.Equal(got, want) {
		t.Fatalf("load proxy cache = %q found=%t err=%v", got, found, err)
	}
	if _, found, err := cache.Load(context.Background(), "other key"); err != nil || found {
		t.Fatalf("missing proxy cache found=%t err=%v", found, err)
	}
	if err := store.Subtree("proxy_cache").View(context.Background(), func(tx storage.KVReadTx) error {
		value, found, getErr := tx.Get(proxyCacheStorageKey("secret cache key"))
		if getErr != nil || !found || value.Owner != "Amnezia" {
			t.Fatalf("stored proxy cache = %#v found=%t err=%v", value, found, getErr)
		}
		return nil
	}); err != nil {
		t.Fatalf("inspect proxy cache: %v", err)
	}
}

func TestAmneziaReusesLegacyRegistrationStorage(t *testing.T) {
	manager := amneziaStorageTestManager{store: newAmneziaMemoryKV()}
	const name = "existing VPN"
	id := amneziaStorageID(name)
	legacy := manager.store.Subtree("nodes", "amnesia", id).OwnedBy(name)
	var fallback string
	want, _, err := loadOrCreateInstallationUUID(t.Context(), legacy, &fallback)
	if err != nil {
		t.Fatal(err)
	}
	store, err := amneziaNodeStore(t.Context(), manager, id, name)
	if err != nil {
		t.Fatal(err)
	}
	got, persistent, err := loadOrCreateInstallationUUID(t.Context(), store, &fallback)
	if err != nil || !persistent || got != want {
		t.Fatalf("restored UUID = %q, persistent = %t, error = %v, want %q", got, persistent, err, want)
	}
}

type amneziaStorageTestManager struct {
	store *amneziaMemoryKV
}

func (m amneziaStorageTestManager) DefaultStore() storage.KVStore { return m.store }
func (m amneziaStorageTestManager) PluginStore(name string) storage.KVStore {
	return m.store.Subtree("plugins", name)
}

func TestAmneziaInstallationUUIDHasStableEphemeralFallback(t *testing.T) {
	fallback := ""
	first, persistent, err := loadOrCreateInstallationUUID(context.Background(), nil, &fallback)
	if err != nil || persistent || first == "" {
		t.Fatalf("first fallback UUID = %q persistent=%t err=%v", first, persistent, err)
	}
	second, persistent, err := loadOrCreateInstallationUUID(context.Background(), nil, &fallback)
	if err != nil || persistent || second != first {
		t.Fatalf("second fallback UUID = %q persistent=%t err=%v, want %q", second, persistent, err, first)
	}
}

func TestAmneziaStorageIDIsStableForNodeName(t *testing.T) {
	first := amneziaStorageID("Amnezia Service")
	if len(first) != sha256.Size*2 {
		t.Fatalf("storage ID length = %d, want %d", len(first), sha256.Size*2)
	}
	if again := amneziaStorageID("Amnezia Service"); again != first {
		t.Fatalf("second storage ID = %q, want %q", again, first)
	}
	if other := amneziaStorageID("Other Amnezia"); other == first {
		t.Fatal("different node names produced the same storage ID")
	}
	if !validAmneziaStorageID(first) || validAmneziaStorageID("not-a-storage-id") {
		t.Fatal("storage ID validation did not accept only a valid digest")
	}
}

type amneziaMemoryKV struct {
	shared *amneziaMemoryKVData
	path   []string
	owner  string
}

type amneziaMemoryKVData struct {
	mu     sync.RWMutex
	values map[string]storage.KValue
}

func newAmneziaMemoryKV() *amneziaMemoryKV {
	return &amneziaMemoryKV{shared: &amneziaMemoryKVData{values: make(map[string]storage.KValue)}}
}

func (s *amneziaMemoryKV) Subtree(path ...string) storage.KVStore {
	return &amneziaMemoryKV{shared: s.shared, path: append(append([]string(nil), s.path...), path...), owner: s.owner}
}

func (s *amneziaMemoryKV) OwnedBy(owner string) storage.KVStore {
	return &amneziaMemoryKV{shared: s.shared, path: append([]string(nil), s.path...), owner: owner}
}

func (s *amneziaMemoryKV) View(ctx context.Context, fn func(storage.KVReadTx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.shared.mu.RLock()
	defer s.shared.mu.RUnlock()
	return fn(amneziaMemoryKVReadTx{store: s})
}

func (s *amneziaMemoryKV) Update(ctx context.Context, fn func(storage.KVWriteTx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	return fn(amneziaMemoryKVTx{store: s})
}

type amneziaMemoryKVTx struct {
	store *amneziaMemoryKV
}

type amneziaMemoryKVReadTx struct {
	store *amneziaMemoryKV
}

func (tx amneziaMemoryKVReadTx) Exists() bool {
	if len(tx.store.path) == 0 {
		return true
	}
	prefix := strings.Join(tx.store.path, "\x00") + "\x00"
	for key := range tx.store.shared.values {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}
func (tx amneziaMemoryKVReadTx) Owner() (string, error) { return tx.store.owner, nil }

func (tx amneziaMemoryKVReadTx) Get(key string) (*storage.KValue, bool, error) {
	return amneziaMemoryGet(tx.store, key)
}

func (amneziaMemoryKVReadTx) ForEachValue(func(string, storage.KValue) error) error { return nil }
func (amneziaMemoryKVReadTx) ForEachSubtree(func(string) error) error               { return nil }

func (tx amneziaMemoryKVReadTx) Subtree(path ...string) storage.KVReadTx {
	return amneziaMemoryKVReadTx{store: tx.store.Subtree(path...).(*amneziaMemoryKV)}
}

func (tx amneziaMemoryKVTx) Exists() bool           { return true }
func (tx amneziaMemoryKVTx) Owner() (string, error) { return tx.store.owner, nil }

func (tx amneziaMemoryKVTx) Get(key string) (*storage.KValue, bool, error) {
	return amneziaMemoryGet(tx.store, key)
}

func amneziaMemoryGet(store *amneziaMemoryKV, key string) (*storage.KValue, bool, error) {
	value, found := store.shared.values[amneziaMemoryKey(store, key)]
	if !found {
		return nil, false, nil
	}
	copy := value.Clone()
	return &copy, true, nil
}

func (amneziaMemoryKVTx) ForEachValue(func(string, storage.KValue) error) error { return nil }
func (amneziaMemoryKVTx) ForEachSubtree(func(string) error) error               { return nil }

func (tx amneziaMemoryKVTx) Subtree(path ...string) storage.KVWriteTx {
	return amneziaMemoryKVTx{store: tx.store.Subtree(path...).(*amneziaMemoryKV)}
}

func (amneziaMemoryKVTx) Ensure() error { return nil }

func (tx amneziaMemoryKVTx) Set(key string, value storage.KValue) error {
	value.Owner = tx.store.owner
	tx.store.shared.values[tx.key(key)] = value.Clone()
	return nil
}

func (tx amneziaMemoryKVTx) Delete(key string) error {
	delete(tx.store.shared.values, tx.key(key))
	return nil
}

func (tx amneziaMemoryKVTx) Drop() error {
	prefix := strings.Join(tx.store.path, "\x00")
	for key := range tx.store.shared.values {
		if key == prefix || strings.HasPrefix(key, prefix+"\x00") {
			delete(tx.store.shared.values, key)
		}
	}
	return nil
}

func (tx amneziaMemoryKVTx) key(key string) string {
	return amneziaMemoryKey(tx.store, key)
}

func amneziaMemoryKey(store *amneziaMemoryKV, key string) string {
	return strings.Join(append(append([]string(nil), store.path...), key), "\x00")
}
