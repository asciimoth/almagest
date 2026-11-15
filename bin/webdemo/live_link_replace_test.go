package webdemo

import (
	"testing"

	"github.com/asciimoth/almagest/bin/api"
	almagest "github.com/asciimoth/almagest/lib"
)

func TestLiveBackendAddLinkReplacing(t *testing.T) {
	b, persistence := newTestLiveBackend(t)
	var providers []uint64
	for range 2 {
		id, err := b.engine.AddNode(almagest.MainWorkspace, "almagest/MockNetwork", "")
		if err != nil {
			t.Fatal(err)
		}
		node, _ := b.engine.NodeSnapshot(almagest.MainWorkspace, id)
		providers = append(providers, node.LeftPorts[0])
	}
	id, err := b.engine.AddNode(almagest.MainWorkspace, "almagest/HttpClient", "")
	if err != nil {
		t.Fatal(err)
	}
	consumer, _ := b.engine.NodeSnapshot(almagest.MainWorkspace, id)
	port := consumer.RightPorts[0]
	old, _, err := b.engine.AddLink(almagest.MainWorkspace, providers[0], port)
	if err != nil {
		t.Fatal(err)
	}
	for _, replace := range []bool{false, true} {
		response := liveCall(t, b, api.SurfaceEngine, string(api.MethodEngineAddLink), api.AddLinkRequest{
			Workspace: almagest.MainWorkspace, PortA: providers[1], PortB: port, ReplaceOccupied: replace,
		})
		if (response.Error != nil) == replace {
			t.Fatalf("replace=%t: response error=%v", replace, response.Error)
		}
		if _, exists := b.engine.LinkSnapshot(almagest.MainWorkspace, old); exists == replace {
			t.Fatalf("replace=%t: old link exists=%t", replace, exists)
		}
	}
	// The demo must persist the replacement, not just update its live graph.
	reloaded, _ := newTestLiveBackendWithPersistence(t, persistence)
	snapshot, _ := reloaded.engine.WorkspaceSnapshot(almagest.MainWorkspace)
	if len(snapshot.Links) != 1 {
		t.Fatalf("persisted links = %d, want 1", len(snapshot.Links))
	}
	provider, _ := b.engine.PortSnapshot(almagest.MainWorkspace, providers[1])
	want, _ := b.engine.NodeSnapshot(almagest.MainWorkspace, provider.Node)
	for _, link := range snapshot.Links {
		if snapshot.Nodes[link.LeftPortNode].Name != want.Name {
			t.Fatal("reload restored the old provider")
		}
	}
}
