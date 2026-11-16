package tunnodes_test

import (
	"reflect"
	"testing"

	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

func TestSystemTunToggleE2ESaveRestore(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		t.Run(class, func(t *testing.T) {
			e := NewNodeE2E(t)
			node := e.AddNode(class, "toggle")
			spoofer := e.AddNode(NodeTypeSpoofer, "consumer")
			applyTunE2ETestConfig(t, e.Engine, node, "saved-toggle")
			e.MustAddTypedLinkByPortName(TypeTun, spoofer, "left", "Tun", node, "right", "Tun")
			toggleSystemTunE2E(e, node, false)
			e.WaitNodeLabel(node, "disabled")
			if _, ok := e.DebugSystem.GetTunPeer("saved-toggle"); ok {
				t.Fatal("disabled interface still exists")
			}
			cfg := configer.NewMemory(nil)
			if err := e.Engine.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			restored := newNodeE2EWithConfig(t, cfg)
			restoredNode := testkit.NodeIDByName(t, restored.Engine, E2EWorkspace, "toggle")
			restored.WaitNodeLabel(restoredNode, "disabled")
			if _, ok := restored.DebugSystem.GetTunPeer("saved-toggle"); ok {
				t.Fatal("restore created disabled interface")
			}
			if _, ok := restored.DebugSystem.GetDefaultTunPeer(); ok {
				t.Fatal("restore created disabled default routing")
			}
			toggleSystemTunE2E(restored, restoredNode, true)
			entry, ok := restored.DebugSystem.GetTunPeer("saved-toggle")
			if !ok {
				t.Fatal("enable did not create saved interface")
			}
			if !reflect.DeepEqual(entry.Config.TunAddrs, []string{"10.100.0.2/32"}) || !reflect.DeepEqual(entry.Config.TunRoutes, []string{"10.101.0.0/16"}) || entry.Config.MTU != 1250 {
				t.Fatalf("restored configuration = %#v", entry.Config)
			}
			snapshot, ok := restored.Engine.NodeSnapshot(E2EWorkspace, restoredNode)
			if !ok || len(snapshot.RightPorts) == 0 {
				t.Fatal("restored node missing")
			}
			assertPortLinkCount(t, restored, snapshot.RightPorts[0], 1)
		})
	}
}

func TestDefaultTunToggleE2ERestoresHTTPFlow(t *testing.T) {
	f := setupDefaultTunSpooferE2E(t)
	f.assertDefaultTunSpooferRequestWorks()
	before := f.defaultTunPeer().Config
	for range 2 {
		toggleSystemTunE2E(f.NodeE2E, f.defaultTun, false)
		f.WaitNodeLabel(f.defaultTun, "disabled")
		f.WaitNodeLabel(f.spoofer, "waiting for tun")
		if _, ok := f.DebugSystem.GetDefaultTunPeer(); ok {
			t.Fatal("default routing survives disable")
		}
		if _, err := f.defaultTunSpooferHTTPGet(); err == nil {
			t.Fatal("HTTP request succeeded through disabled TUN")
		}
		toggleSystemTunE2E(f.NodeE2E, f.defaultTun, true)
		f.waitDefaultTunSpooferReady()
		if after := f.defaultTunPeer().Config; !reflect.DeepEqual(before, after) {
			t.Fatalf("toggle changed config: %#v -> %#v", before, after)
		}
		f.p2p.Stop()
		f.attachDebugDefaultTunPeer()
		f.assertDefaultTunSpooferRequestWorks()
	}
}

func toggleSystemTunE2E(e *NodeE2E, node uint64, enabled bool) {
	e.Engine.SendNodeFormularMsg(E2EWorkspace, node, formular.FormApplyMessage{
		MessageBase: FormMessageBase(formular.MessageFormApply, node), BlockID: "config", Values: map[string]any{"enabled": enabled},
	})
}

func TestSystemTunToggleE2ERestoresPackets(t *testing.T) {
	for _, class := range []string{NodeTypeTun, NodeTypeDefaultTun} {
		t.Run(class, func(t *testing.T) {
			e, _, sinks := newTunJoinerE2E(t)
			node := e.AddNode(class, "toggle")
			applyTunE2ETestConfig(t, e.Engine, node, "packet-toggle")
			sink := e.AddNode(testTunSinkNodeType, "sink")
			e.MustAddTypedLinkByPortName(TypeTun, sink, "left", "Tun", node, "right", "Tun")
			packet := testIPv4Packet([4]byte{10, 100, 0, 1}, [4]byte{10, 100, 0, 2})
			for range 3 {
				entry, ok := e.DebugSystem.GetTunPeer("packet-toggle")
				if !ok {
					t.Fatal("missing system TUN")
				}
				output := sinks.tun(t, sink)
				assertTunPacketTransferred(t, entry.Peer, output, packet)
				assertTunPacketTransferred(t, output, entry.Peer, packet)
				toggleSystemTunE2E(e, node, false)
				e.WaitNodeLabel(node, "disabled")
				if _, ok := e.DebugSystem.GetTunPeer("packet-toggle"); ok {
					t.Fatal("disabled system TUN remains")
				}
				toggleSystemTunE2E(e, node, true)
			}
		})
	}
}
