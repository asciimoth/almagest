package tunnodes

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/tuntest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/gonnect/sysnet"
	sysnetdebug "github.com/asciimoth/gonnect/sysnet/debug"
	"github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

func TestSystemTunTogglePreservesGraphAndConfig(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		for _, dynamic := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/dynamic=%t", class, dynamic), func(t *testing.T) {
				f := newTunToggleFixture(t, class, dynamic)
				f.apply(map[string]any{"name": "toggle-tun", "tunAddrs": "10.88.0.2/32", "tunRoutes": "10.90.0.0/16", "mtu": 1400})
				if class == NodeTypeDefaultTun {
					f.apply(map[string]any{"strict": true, "dnsIP": "10.88.0.2", "include": []formular.ArrayElementValue{{Values: map[string]any{"type": "uid", "rule": "1000"}}}})
				}
				receiver, receiverID, link := f.attach()
				f.w.EmitEvent(receiverID, link, TunConfig{Addrs: []string{"fd00::88/128"}, MTU: 1280})
				before := tuntest.ReceivePayload(t, receiver.Events)
				entry := f.entry()
				builds := f.sys.builds
				graph := testkit.MustNodeSnapshot(t, f.w, f.id)
				f.assertEnabled(true)
				for range 3 {
					f.apply(map[string]any{"enabled": false})
					if got := testkit.MustNodeSnapshot(t, f.w, f.id).Label; got != "disabled" {
						t.Fatalf("label = %q", got)
					}
					f.assertEnabled(false)
					f.assertAbsent()
					select {
					case p := <-receiver.Events:
						if p.Tun != nil {
							t.Fatal("disable emitted a live TUN")
						}
					default:
						t.Fatal("disable did not emit unavailable TUN")
					}
					if TunIsReady(before.Tun) {
						t.Fatal("old output is still ready")
					}
					if _, err := entry.Tun.MTU(); err == nil {
						t.Fatal("system TUN is still open")
					}
					current := testkit.MustNodeSnapshot(t, f.w, f.id)
					if !reflect.DeepEqual(graph.RightPorts, current.RightPorts) {
						t.Fatal("disable changed graph ports")
					}
					if _, _, ok := f.w.LinkByPorts(receiver.In, graph.RightPorts[0]); !ok {
						t.Fatal("disable removed link")
					}
					// Repeated off, config propagation, and requests must not restart sysnet.
					f.apply(map[string]any{"enabled": false})
					f.w.EmitEvent(receiverID, link, TunConfig{Addrs: []string{"fd00::88/128"}, MTU: 1280})
					f.w.EmitEvent(receiverID, link, std.RequestValue{})
					tuntest.AssertNoEvent(t, receiver.Events)
					if f.sys.builds != builds {
						t.Fatal("disabled node attempted a build")
					}
					f.apply(map[string]any{"enabled": true})
					before = tuntest.ReceivePayload(t, receiver.Events)
					restored := f.entry()
					if !reflect.DeepEqual(restored.Config, entry.Config) {
						t.Fatalf("config changed: %#v -> %#v", entry.Config, restored.Config)
					}
					entry = restored
					builds++
					if f.sys.builds != builds {
						t.Fatalf("builds = %d, want %d", f.sys.builds, builds)
					}
					f.apply(map[string]any{"enabled": true})
					tuntest.AssertNoEvent(t, receiver.Events)
					if f.sys.builds != builds {
						t.Fatal("repeated enable rebuilt TUN")
					}
				}
				f.apply(map[string]any{"enabled": false})
				f.w.RemoveNode(f.id)
				f.assertAbsent()
			})
		}
	}
}

func TestSystemTunToggleTracksChangesWhileDisabled(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		t.Run(class, func(t *testing.T) {
			f := newTunToggleFixture(t, class, false)
			f.apply(map[string]any{"name": "toggle-tun"})
			first, firstID, oldLink := f.attach()
			f.w.EmitEvent(firstID, oldLink, TunConfig{Addrs: []string{"10.1.0.2/32"}})
			_ = tuntest.ReceivePayload(t, first.Events)
			f.apply(map[string]any{"enabled": false})
			builds := f.sys.builds
			f.w.RemoveLink(oldLink)
			second, secondID, link := f.attach()
			tuntest.AssertNoEvent(t, second.Events)
			f.w.EmitEvent(firstID, oldLink, TunConfig{Addrs: []string{"10.99.0.2/32"}})
			f.w.EmitEvent(secondID, link, TunConfig{Addrs: []string{"10.2.0.2/32"}, Routes: []string{"10.3.0.0/16"}, MTU: 1280})
			f.apply(map[string]any{"tunAddrs": "fd00::2/128", "mtu": 1400})
			f.assertAbsent()
			f.assertEnabled(false)
			if f.sys.builds != builds {
				t.Fatal("disabled changes created a TUN")
			}
			f.apply(map[string]any{"enabled": true})
			_ = tuntest.ReceivePayload(t, second.Events)
			entry := f.entry()
			if want := []string{"fd00::2/128", "10.2.0.2/32"}; !reflect.DeepEqual(entry.Config.TunAddrs, want) {
				t.Fatalf("addresses = %v", entry.Config.TunAddrs)
			}
			if want := []string{"10.3.0.0/16"}; !reflect.DeepEqual(entry.Config.TunRoutes, want) {
				t.Fatalf("routes = %v", entry.Config.TunRoutes)
			}
			if entry.Config.MTU != 1280 {
				t.Fatalf("MTU = %d", entry.Config.MTU)
			}
		})
	}
}

func TestSystemTunToggleFailureAndInvalidConfig(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		t.Run(class, func(t *testing.T) {
			f := newTunToggleFixture(t, class, false)
			f.apply(map[string]any{"name": "toggle-tun"})
			receiver, _, _ := f.attach()
			_ = tuntest.ReceivePayload(t, receiver.Events)
			// Turning off must work even with invalid desired configuration.
			f.apply(map[string]any{"enabled": false, "mtu": -1})
			f.assertAbsent()
			f.apply(map[string]any{"enabled": true})
			f.assertAbsent()
			if label := testkit.MustNodeSnapshot(t, f.w, f.id).Label; label != "invalid config" && label != "disabled" {
				t.Fatalf("invalid enable label = %q", label)
			}
			f.apply(map[string]any{"enabled": false, "mtu": 1400})
			f.sys.buildErr = errors.New("injected build failure")
			f.apply(map[string]any{"enabled": true})
			f.assertAbsent()
			if got := testkit.MustNodeSnapshot(t, f.w, f.id).Label; got != "error" {
				t.Fatalf("failed enable label = %q", got)
			}
			f.apply(map[string]any{"enabled": false})
			f.assertEnabled(false)
			testkit.AssertReadonlyMenuFieldValue(t, f.menu, f.id, "effective", "error", "")
			f.sys.buildErr = nil
			f.apply(map[string]any{"enabled": true})
			_ = tuntest.ReceivePayload(t, receiver.Events)
			if f.entry().Config.MTU != 1400 {
				t.Fatal("recovery lost desired MTU")
			}
		})
	}
}

func TestSystemTunEnabledConfigCompatibility(t *testing.T) {
	t.Run("disabled startup", testSystemTunDisabledStartup)
	for _, class := range []interface {
		ClassName() string
		NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error)
	}{TunClass{}, DefaultTunClass{}} {
		t.Run(class.ClassName(), func(t *testing.T) {
			for _, value := range []any{nil, true, false} {
				cfg := configer.NewMemory(nil)
				if value != nil {
					if err := cfg.Set(configer.Path{"enabled"}, value); err != nil {
						t.Fatal(err)
					}
				}
				node, err := class.NewNode(cfg)
				if err != nil {
					t.Fatal(err)
				}
				saved := configer.NewMemory(nil)
				if err := node.OnSave(saved); err != nil {
					t.Fatal(err)
				}
				if got := configer.Bool(saved, configer.Path{"enabled"}, false); got != (value != false) {
					t.Fatalf("enabled for %v = %v", value, got)
				}
			}
		})
	}
}

func TestDefaultTunToggleClearsWarningsAndKeepsDNS(t *testing.T) {
	f := newTunToggleFixture(t, NodeTypeDefaultTun, false)
	f.sys.DefaultTunWarningsHook = func(sysnet.DefaultTun) []sysnet.Warning { return []sysnet.Warning{sysnet.Warning("toggle-warning")} }
	f.apply(map[string]any{"name": "toggle-tun", "tunRoutes": "10.1.0.0/16"})
	// Observe DNS installation through the real debug sysnet close path.
	var installed dns.Interface
	f.sys.SetDNSHook = func(provider dns.Interface) error { installed = provider; return nil }
	if err := f.w.AddNodeClass(dnsnodes.OutDNSClass{Runtime: tunTestRuntime{ctx: context.Background(), sys: f.sys}}); err != nil {
		t.Fatal(err)
	}
	provider, err := f.w.AddNodeByClass("almagest/OutDns", "dns")
	if err != nil {
		t.Fatal(err)
	}
	dnsPort := testkit.MustNodeSnapshot(t, f.w, provider).LeftPorts[0]
	nodePort := testkit.MustNodeSnapshot(t, f.w, f.id).RightPorts[1]
	link, _, err := f.w.AddLink(dnsPort, nodePort)
	if err != nil {
		t.Fatal(err)
	}
	old := installed
	if old == nil {
		t.Fatal("DNS provider was not installed")
	}
	if len(testkit.MustNodeSnapshot(t, f.w, f.id).Popups) == 0 {
		t.Fatal("missing warning")
	}
	f.apply(map[string]any{"enabled": false})
	if installed != nil {
		t.Fatal("system DNS was not cleared")
	}
	if len(testkit.MustNodeSnapshot(t, f.w, f.id).Popups) != 0 {
		t.Fatal("disabled node retained warning")
	}
	f.apply(map[string]any{"enabled": true})
	if installed != old {
		t.Fatal("enable lost connected DNS provider")
	}
	if len(testkit.MustNodeSnapshot(t, f.w, f.id).Popups) == 0 {
		t.Fatal("enable did not restore warning")
	}
	f.apply(map[string]any{"enabled": false})
	f.w.RemoveLink(link)
	f.apply(map[string]any{"enabled": true})
	if installed != nil {
		t.Fatal("enable restored removed DNS provider")
	}
	// A DNS shutdown error must not prevent the system TUN from closing.
	f.sys.SetDNSHook = func(dns.Interface) error { return errors.New("injected DNS failure") }
	f.apply(map[string]any{"enabled": false})
	f.assertAbsent()
}

type tunToggleSystem struct {
	*sysnetdebug.System
	builds    int
	buildErr  error
	autoAddrs bool
}

func (s *tunToggleSystem) BuildTun(opts sysnet.TunOpts) (tun.Tun, error) {
	s.builds++
	if s.buildErr != nil {
		return nil, s.buildErr
	}
	if s.autoAddrs && len(opts.TunAddrs) == 0 {
		opts.TunAddrs = []string{fmt.Sprintf("10.88.0.%d/32", s.builds)}
	}
	return s.System.BuildTun(opts)
}
func (s *tunToggleSystem) BuildDefaultTun(opts sysnet.DefaultTunOpts) (sysnet.DefaultTun, error) {
	s.builds++
	if s.buildErr != nil {
		return nil, s.buildErr
	}
	if current, ok := s.GetDefaultTunPeer(); ok {
		_ = current.Tun.Close()
	}
	if s.autoAddrs && len(opts.TunAddrs) == 0 {
		opts.TunAddrs = []string{fmt.Sprintf("10.88.0.%d/32", s.builds)}
	}
	return s.System.BuildDefaultTun(opts)
}

// Validation here checks options for a replacement, so the current device's
// name must not count as a conflicting device name.
func (s *tunToggleSystem) CheckTunOpts(opts sysnet.TunOpts) sysnet.ValidationReport {
	if _, ok := s.GetTunPeer(opts.Name); ok {
		opts.Name = ""
	}
	return s.System.CheckTunOpts(opts)
}
func (s *tunToggleSystem) CheckDefaultTunOpts(opts sysnet.DefaultTunOpts) sysnet.ValidationReport {
	if _, ok := s.GetTunPeer(opts.Name); ok {
		opts.Name = ""
	}
	return s.System.CheckDefaultTunOpts(opts)
}

type tunToggleFixture struct {
	t     *testing.T
	w     *pasta.Workspace
	sys   *tunToggleSystem
	id    uint64
	class string
	menu  *formular.MenuSnapshotState
}

func newTunToggleFixture(t *testing.T, class string, dynamic bool) *tunToggleFixture {
	t.Helper()
	sys := &tunToggleSystem{System: &sysnetdebug.System{DisableDynTun: !dynamic, DisableDynDefaultTun: !dynamic}}
	t.Cleanup(func() { _ = sys.Close() })
	w := pasta.NewWorkspace(logging.NewDebugLogFactory(1024))
	t.Cleanup(w.Close)
	runtime := tunTestRuntime{ctx: context.Background(), sys: sys}
	var c pasta.NodeClass = TunClass{Runtime: runtime}
	if class == NodeTypeDefaultTun {
		c = DefaultTunClass{Runtime: runtime}
	}
	if err := w.AddNodeClass(c); err != nil {
		t.Fatal(err)
	}
	menu, sub := testkit.SubscribeMenuState(t, w)
	id, err := w.AddNodeByClass(class, "toggle")
	if err != nil {
		t.Fatal(err)
	}
	w.SubscribeNodeMenu(id, sub)
	return &tunToggleFixture{t: t, w: w, sys: sys, id: id, class: class, menu: menu}
}
func (f *tunToggleFixture) apply(values map[string]any) {
	f.t.Helper()
	f.w.SendNodeFormularMsg(f.id, formular.FormApplyMessage{MessageBase: formular.MessageBase{Type: formular.MessageFormApply, MenuID: pasta.NodeMenuID(f.id)}, BlockID: "config", Values: values})
}
func (f *tunToggleFixture) attach() (*tuntest.Receiver, uint64, uint64) {
	f.t.Helper()
	receiver := tuntest.NewReceiver(32)
	id, err := f.w.AddNode(receiver, "test/Receiver", "")
	if err != nil {
		f.t.Fatal(err)
	}
	link, _, err := f.w.AddLink(receiver.In, testkit.MustNodeSnapshot(f.t, f.w, f.id).RightPorts[0])
	if err != nil {
		f.t.Fatal(err)
	}
	return receiver, id, link
}
func (f *tunToggleFixture) entry() sysnetdebug.TunEntry {
	f.t.Helper()
	entry, ok := f.sys.GetTunPeer("toggle-tun")
	if !ok {
		f.t.Fatal("system TUN missing")
	}
	return entry
}
func (f *tunToggleFixture) assertAbsent() {
	f.t.Helper()
	if _, ok := f.sys.GetTunPeer("toggle-tun"); ok {
		f.t.Fatal("disabled TUN still exists in sysnet")
	}
	if f.class == NodeTypeDefaultTun {
		if _, ok := f.sys.GetDefaultTunPeer(); ok {
			f.t.Fatal("default routing still exists")
		}
	}
}
func (f *tunToggleFixture) assertEnabled(want bool) {
	f.t.Helper()
	snapshot, ok := f.menu.Snapshot(pasta.NodeMenuID(f.id))
	if !ok {
		f.t.Fatal("menu missing")
	}
	field, ok := testkit.FindItem(testkit.MustFindBlock(f.t, snapshot, "config"), "enabled")
	if !ok || field.Field == nil || field.Readonly || field.Inactive || field.Value != want {
		f.t.Fatalf("enabled toggle = %#v, want %v", field, want)
	}
}

func TestSystemTunTogglePreservesBackendAllocatedAddresses(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		t.Run(class, func(t *testing.T) {
			f := newTunToggleFixture(t, class, true)
			f.sys.autoAddrs = true
			f.apply(map[string]any{"enabled": false})
			f.apply(map[string]any{"enabled": true, "name": "toggle-tun"})
			before := f.entry().Config.TunAddrs
			if len(before) == 0 {
				t.Fatal("test backend did not allocate addresses")
			}
			for range 3 {
				f.apply(map[string]any{"enabled": false})
				f.assertAbsent()
				f.apply(map[string]any{"enabled": true})
				if after := f.entry().Config.TunAddrs; !reflect.DeepEqual(after, before) {
					t.Fatalf("allocated addresses changed: %v -> %v", before, after)
				}
			}
			f.apply(map[string]any{"enabled": false})
			f.apply(map[string]any{"tunAddrs": "10.99.0.2/32"})
			f.apply(map[string]any{"enabled": true})
			if got := f.entry().Config.TunAddrs; !reflect.DeepEqual(got, []string{"10.99.0.2/32"}) {
				t.Fatalf("cached addresses overrode explicit configuration: %v", got)
			}
		})
	}
}

func testSystemTunDisabledStartup(t *testing.T) {
	sys := &tunToggleSystem{System: &sysnetdebug.System{}, buildErr: errors.New("must not build while disabled")}
	t.Cleanup(func() { _ = sys.Close() })
	runtime := tunTestRuntime{ctx: context.Background(), sys: sys}
	cfg := configer.NewMemory(map[string]any{
		"regular": map[string]any{"Class": NodeTypeTun, "enabled": false, "mtu": -1},
		"default": map[string]any{"Class": NodeTypeDefaultTun, "enabled": false, "mtu": -1},
	})
	w, err := pasta.WorkspaceFromConfig([]pasta.NodeClass{TunClass{Runtime: runtime}, DefaultTunClass{Runtime: runtime}}, cfg, logging.NewDebugLogFactory(1024))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	if sys.builds != 0 {
		t.Fatalf("disabled restore attempted %d builds", sys.builds)
	}
	for _, name := range []string{"regular", "default"} {
		id, ok := w.NodeIDByName(name)
		if !ok {
			t.Fatalf("disabled node %q missing", name)
		}
		if got := testkit.MustNodeSnapshot(t, w, id).Label; got != "disabled" {
			t.Fatalf("label = %q", got)
		}
	}
}
