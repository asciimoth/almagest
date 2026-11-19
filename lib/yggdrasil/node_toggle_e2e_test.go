package yggdrasilnodes_test

import (
	"testing"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	ygg "github.com/asciimoth/almagest/lib/yggdrasil"
	"github.com/asciimoth/configer/configer"
)

// The switch must stop a live mesh, retain graph links and its secret, and
// apply settings edited while Off when the same node starts again.
func TestYggdrasilToggleLifecycleAndTraffic(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	carrier := e.AddNode("almagest/MockNetwork", "carrier")
	p := makePair(e, "", carrier, carrier, "127.0.0.1", true)
	p.http()
	secret := field(e, p.a, "config", "privateKeySecret")
	for range 2 {
		setYggdrasilOn(e, p.a, false)
		e.WaitNodeLabel(p.a, "disabled")
		if got := field(e, p.a, "status", "address"); got != "" {
			t.Fatalf("disabled node publishes address %q", got)
		}
		if _, ok := e.Engine.NodeSnapshot(workspace, p.a); !ok {
			t.Fatal("disabled node was removed")
		}
		apply(e, p.a, "config", map[string]any{"peers": "invalid"})
		if got := field(e, p.a, "config", "peers"); got == "invalid" {
			t.Fatal("invalid edit was accepted while Off")
		}
		// A stale menu event cannot turn the Pasta switch back on.
		apply(e, p.a, "config", map[string]any{"enabled": true})
		e.WaitNodeLabel(p.a, "disabled")
		setYggdrasilOn(e, p.a, true)
		e.WaitNodeLabel(p.a, "up")
		if got := address(e, p.a); got != p.addrA {
			t.Fatalf("switch changed identity: %q", got)
		}
		if got := field(e, p.a, "config", "privateKeySecret"); got != secret {
			t.Fatalf("switch changed secret: %q", got)
		}
		p.check()
	}
}

// A burst of switch updates can replace an unprocessed Off update. The final
// Off state must win, and the next On must reconnect through the saved graph.
func TestYggdrasilToggleRapidUpdatesAndOffLinkChanges(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	carrier := e.AddNode("almagest/MockNetwork", "carrier")
	p := makePair(e, "rapid-", carrier, carrier, "127.0.0.1", false)
	p.http()
	peer := field(e, p.a, "config", "peers")
	for range 3 {
		setYggdrasilOn(e, p.a, false)
		setYggdrasilOn(e, p.a, true)
		setYggdrasilOn(e, p.a, false)
	}
	e.WaitNodeLabel(p.a, "disabled")
	e.Engine.RemoveLink(workspace, p.netLink)
	apply(e, p.a, "config", map[string]any{"peers": ""})
	if got := field(e, p.a, "config", "peers"); got != "" {
		t.Fatalf("Off edit did not apply: %q", got)
	}
	p.netLink = e.MustAddTypedLinkByPortName(links.TypeNetwork, carrier, "left", "Network", p.a, "right", "default")
	apply(e, p.a, "config", map[string]any{"peers": peer})
	setYggdrasilOn(e, p.a, true)
	e.WaitNodeLabel(p.a, "up")
	if got := address(e, p.a); got != p.addrA {
		t.Fatalf("rapid switch changed identity: %q", got)
	}
	p.check()
}

func TestYggdrasilToggleMigratesLegacyOff(t *testing.T) {
	cfg := configer.NewMemory(map[string]any{"nodes": map[string]any{
		"legacy": map[string]any{"Class": ygg.NodeTypeYggdrasil, "enabled": false},
	}})
	e := e2etest.NewNodeE2EWithConfig(t, cfg)
	id, ok := e.Engine.NodeByName(workspace, "legacy")
	if !ok {
		t.Fatal("legacy node missing")
	}
	e.SubscribeMenus(id)
	e.WaitNodeLabel(id, "disabled")
	if got := field(e, id, "status", "address"); got != "" {
		t.Fatalf("legacy Off node started runtime: %q", got)
	}
	if _, ok := e.MenuItem(id, "config", "enabled"); ok {
		t.Fatal("legacy toggle remains in menu")
	}
	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	if configer.Bool(saved, configer.Path{"nodes", "legacy", "On"}, true) {
		t.Fatal("legacy Off state was lost")
	}
	if _, err := saved.Get(configer.Path{"nodes", "legacy", "enabled"}); err == nil {
		t.Fatal("legacy menu field was saved")
	}
	setYggdrasilOn(e, id, true)
	if got := address(e, id); got == "" {
		t.Fatal("legacy node did not start")
	}
}

// Saved Off state must not start a runtime during restore. Its ports, links,
// identity, and settings must still be ready when the switch turns On.
func TestYggdrasilToggleSaveRestore(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	id := e.AddNode(ygg.NodeTypeYggdrasil, "saved")
	e.SubscribeMenus(id)
	original := address(e, id)
	apply(e, id, "config", map[string]any{"networks": "onion=*.onion", "peers": "tls://peer.example:443"})
	setYggdrasilOn(e, id, false)
	e.WaitNodeLabel(id, "disabled")
	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	if got := configer.Bool(saved, configer.Path{"nodes", "saved", "On"}, true); got {
		t.Fatal("saved switch is On")
	}
	if _, err := saved.Get(configer.Path{"nodes", "saved", "enabled"}); err == nil {
		t.Fatal("saved legacy menu toggle")
	}
	restored := e2etest.NewNodeE2EWithConfigAndSecrets(t, saved, e.Secrets)
	node, ok := restored.Engine.NodeByName(workspace, "saved")
	if !ok {
		t.Fatal("restored node missing")
	}
	restored.SubscribeMenus(node)
	restored.WaitNodeLabel(node, "disabled")
	if got := field(restored, node, "status", "address"); got != "" {
		t.Fatalf("Off restore started mesh: %q", got)
	}
	for _, name := range []string{"default", "onion"} {
		_ = restored.NodePort(node, "right", name)
	}
	if got := field(restored, node, "config", "peers"); got != "tls://peer.example:443" {
		t.Fatalf("settings were lost: %q", got)
	}
	setYggdrasilOn(restored, node, true)
	if got := address(restored, node); got != original {
		t.Fatalf("restored identity = %q, want %q", got, original)
	}
}
