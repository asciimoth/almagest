package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/httpe2etest"
	"github.com/asciimoth/configer/configer"
)

func TestSocksOverObfs4Example(t *testing.T) {
	const example = "046-socks-over-obfs4"
	store, err := openExampleStore("../../examples")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.readManifest(example); err != nil {
		t.Fatalf("read example manifest: %v", err)
	}
	data, err := os.ReadFile(filepath.Join("../../examples", example, "config.hujson"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEditableConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	// Open a copy so the bundled database remains read-only.
	database, err := os.ReadFile(filepath.Join("../../examples", example, "files", "kv.db"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kv.db")
	if err = os.WriteFile(path, database, 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := openKVManager(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Close() }()
	secrets := e2etest.NewSecretsStorage()
	for _, field := range []string{"nodeIDSecret", "privateKeySecret", "drbgSeedSecret"} {
		key := configer.String(cfg, configer.Path{"nodes", "Server transport", field}, "")
		secret, err := manager.GetSecret(key, "Server transport")
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if _, err := manager.GetSecret(key, "Client transport"); err == nil {
			t.Fatalf("client can read %s", field)
		}
		secrets.SetSecret(key, secret, "Server transport")
	}
	e := e2etest.NewNodeE2EWithConfigAndSecrets(t, cfg, secrets)
	nodeID := func(name string) uint64 {
		t.Helper()
		id, ok := e.Engine.NodeByName("main", name)
		if !ok {
			t.Fatalf("missing node %q", name)
		}
		return id
	}
	client := nodeID("HTTP Client")
	server := nodeID("HTTP Server")
	obfsClient := nodeID("Client transport")
	obfsServer := nodeID("Server transport")
	e.SubscribeMenus(client, server, obfsClient, obfsServer)
	e.WaitNodeLabel(obfsServer, "ready")
	e.WaitNodeLabel(obfsClient, "ready")
	http := httpe2etest.NewHTTPOps(e)
	http.WaitServerListening(server, "127.0.0.1:8080")
	http.AssertClientRequestReturns(client, "SOCKS over obfs4", 10*time.Second)
}
