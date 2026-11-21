package networknodes

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

func TestRemapperKeepsWrapperOnNetworkMetadataUpdate(t *testing.T) {
	w := newRemapperTestWorkspace(t)
	sourceID, source := addNetworkMetadataNode(t, w, remapperTestNetworkSourceNodeType, "source")
	_, remapper := addNetworkMetadataNode(t, w, NodeTypeRemapper, "remapper")
	in := addNetworkMetadataLink(t, w, source.LeftPorts[0], remapper.RightPorts[0])
	receiver := networktest.NewReceiver(8)
	if _, err := w.AddNode(receiver, "test/NetworkReceiver", "receiver"); err != nil {
		t.Fatal(err)
	}
	out := addNetworkMetadataLink(t, w, remapper.LeftPorts[0], receiver.In)
	initial := networktest.ReceivePayload(t, receiver.Events)

	w.EmitEvent(sourceID, in, links.NetworkMetadata{AddrHints: []string{"192.0.2.1", "bind.test"}})
	update := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, update.Metadata.AddrHints, []string{"192.0.2.1", "bind.test"})
	if !SameNetworkInstance(initial.Network, update.Network) || !NetworkIsReady(initial.Network) {
		t.Fatal("metadata update replaced the remapper wrapper")
	}

	w.EmitEvent(receiver.ID, out, std.RequestValue{})
	reply := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, reply.Metadata.AddrHints, update.Metadata.AddrHints)

	w.RemoveLink(in)
	assertUnavailableMetadataNetwork(t, receiver.Events)
	addNetworkMetadataLink(t, w, source.LeftPorts[0], remapper.RightPorts[0])
	reconnected := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, reconnected.Metadata.AddrHints, nil)
}

func TestNetworkRouterMergesAndClearsBackendMetadata(t *testing.T) {
	w := newNetworkRouterTestWorkspace(t)
	routerID, router := addNetworkMetadataNode(t, w, NodeTypeNetworkRouter, "router")
	w.SendNodeFormularMsg(routerID, formular.FormApplyMessage{
		MessageBase: testkit.FormMessageBase(formular.MessageFormApply, routerID),
		BlockID:     NetworkRouterConfigBlockID,
		Values:      map[string]any{NetworkRouterRulesField: "DIAL\nADDR_S routed.example\nAND\nSLOT 2\n\nTRUE\nSLOT 1"},
	})
	slot1ID, slot1 := addNetworkMetadataNode(t, w, NodeTypeMockNetwork, "backend-1")
	slot2ID, slot2 := addNetworkMetadataNode(t, w, NodeTypeMockNetwork, "backend-2")
	link2 := addNetworkMetadataLink(t, w, slot2.LeftPorts[0], networkRouterRightPort(t, w, routerID, "slot 2"))
	link1 := addNetworkMetadataLink(t, w, slot1.LeftPorts[0], networkRouterRightPort(t, w, routerID, "slot 1"))
	w.EmitEvent(slot1ID, link1, links.NetworkMetadata{})
	w.EmitEvent(slot2ID, link2, links.NetworkMetadata{AddrHints: []string{"bind.test", "192.0.2.2"}})

	receiver := networktest.NewReceiver(8)
	if _, err := w.AddNode(receiver, "test/NetworkReceiver", "receiver"); err != nil {
		t.Fatal(err)
	}
	addNetworkMetadataLink(t, w, router.LeftPorts[0], receiver.In)
	initial := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, initial.Metadata.AddrHints, []string{"bind.test", "192.0.2.2"})

	w.EmitEvent(slot1ID, link1, links.NetworkMetadata{AddrHints: []string{"192.0.2.1", "bind.test"}})
	merged := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, merged.Metadata.AddrHints, []string{"192.0.2.1", "bind.test", "192.0.2.2"})
	if !SameNetworkInstance(initial.Network, merged.Network) || !NetworkIsReady(initial.Network) {
		t.Fatal("metadata update replaced the router wrapper")
	}

	w.EmitEvent(slot2ID, link2, NetworkPayload{})
	available := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, available.Metadata.AddrHints, []string{"192.0.2.1", "bind.test"})

	w.RemoveLink(link1)
	detached := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, detached.Metadata.AddrHints, nil)
}

func TestSnifferMergesBackendMetadataWithoutReplacingWrapper(t *testing.T) {
	w := newSnifferTestWorkspace(t)
	nodeID, node := addNetworkMetadataNode(t, w, NodeTypeSniffer, "sniffer")
	applySnifferRules(t, w, nodeID, "SNIFF HTTP URL:/two\nSLOT 2\n\nTRUE\nSLOT 1")
	slot1ID, slot1 := addNetworkMetadataNode(t, w, NodeTypeMockNetwork, "backend-1")
	slot2ID, slot2 := addNetworkMetadataNode(t, w, NodeTypeMockNetwork, "backend-2")
	link2 := addNetworkMetadataLink(t, w, slot2.LeftPorts[0], snifferRightPort(t, w, nodeID, "slot 2"))
	link1 := addNetworkMetadataLink(t, w, slot1.LeftPorts[0], snifferRightPort(t, w, nodeID, "slot 1"))
	w.EmitEvent(slot1ID, link1, links.NetworkMetadata{})
	w.EmitEvent(slot2ID, link2, links.NetworkMetadata{AddrHints: []string{"bind.test", "192.0.2.2"}})

	receiver := networktest.NewReceiver(8)
	if _, err := w.AddNode(receiver, "test/NetworkReceiver", "receiver"); err != nil {
		t.Fatal(err)
	}
	addNetworkMetadataLink(t, w, node.LeftPorts[0], receiver.In)
	initial := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, initial.Metadata.AddrHints, []string{"bind.test", "192.0.2.2"})

	w.EmitEvent(slot1ID, link1, links.NetworkMetadata{AddrHints: []string{"192.0.2.1", "bind.test"}})
	merged := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, merged.Metadata.AddrHints, []string{"192.0.2.1", "bind.test", "192.0.2.2"})
	if !SameNetworkInstance(initial.Network, merged.Network) || !NetworkIsReady(initial.Network) {
		t.Fatal("metadata update replaced the sniffer wrapper")
	}

	w.RemoveLink(link1)
	assertUnavailableMetadataNetwork(t, receiver.Events)
	addNetworkMetadataLink(t, w, slot1.LeftPorts[0], snifferRightPort(t, w, nodeID, "slot 1"))
	reconnected := networktest.ReceivePayload(t, receiver.Events)
	testkit.AssertStringSlice(t, reconnected.Metadata.AddrHints, []string{"127.0.0.1", "::1", "bind.test", "192.0.2.2"})
}

func addNetworkMetadataNode(t *testing.T, w *pasta.Workspace, class, name string) (uint64, pasta.NodeSnapshot) {
	t.Helper()
	id, err := w.AddNodeByClass(class, name)
	if err != nil {
		t.Fatal(err)
	}
	return id, testkit.MustNodeSnapshot(t, w, id)
}

func addNetworkMetadataLink(t *testing.T, w *pasta.Workspace, from, to uint64) uint64 {
	t.Helper()
	link, _, err := w.AddLink(from, to)
	if err != nil {
		t.Fatal(err)
	}
	return link
}

func assertUnavailableMetadataNetwork(t *testing.T, events <-chan NetworkPayload) {
	t.Helper()
	select {
	case payload := <-events:
		if payload.Network != nil || len(payload.Metadata.AddrHints) != 0 {
			t.Fatalf("unavailable payload = %#v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for unavailable network")
	}
}

type countedRouterBackend struct {
	NetworkCloser
	closes atomic.Int32
}

func (n *countedRouterBackend) Close() error {
	n.closes.Add(1)
	return n.NetworkCloser.Close()
}

func TestNetworkRouterClosesReplacedBackendOnce(t *testing.T) {
	w := newNetworkRouterTestWorkspace(t)
	router, _ := addNetworkMetadataNode(t, w, NodeTypeNetworkRouter, "router")
	sourceID, source := addNetworkMetadataNode(t, w, NodeTypeMockNetwork, "source")
	link := addNetworkMetadataLink(t, w, source.LeftPorts[0], networkRouterRightPort(t, w, router, "slot 1"))
	backend := &countedRouterBackend{NetworkCloser: gonnect.NewLoopbackNetwork()}
	w.EmitEvent(sourceID, link, NetworkPayload{Network: backend})
	w.EmitEvent(sourceID, link, links.NetworkMetadata{AddrHints: []string{"bind.test"}})
	if got := backend.closes.Load(); got != 0 {
		t.Fatalf("metadata update closed the backend %d times", got)
	}
	w.EmitEvent(sourceID, link, NetworkPayload{})
	if got := backend.closes.Load(); got != 1 {
		t.Fatalf("withdrawal closed the backend %d times", got)
	}
}
