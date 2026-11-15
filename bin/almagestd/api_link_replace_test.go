package main

import (
	"context"
	"testing"

	"github.com/asciimoth/configer/configer"
	sysnetdebug "github.com/asciimoth/gonnect/sysnet/debug"

	"github.com/asciimoth/almagest/bin/api"
	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/logging"
)

func TestEngineAPIAddLinkReplacing(t *testing.T) {
	e, err := almagest.BuildEngine(context.Background(), configer.NewMemory(nil), logging.NewDebugLogFactory(16),
		&sysnetdebug.System{}, nil, nil, nil, nil, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	session := (&AdminAPI{}).newAPISession(e, nil, nil)
	defer session.close()

	ports := make([]uint64, 0, 3)
	for range 3 {
		id, addErr := e.AddNode(almagest.MainWorkspace, "pasta/StringUpper", "")
		if addErr != nil {
			t.Fatal(addErr)
		}
		node, _ := e.NodeSnapshot(almagest.MainWorkspace, id)
		if len(ports) == 0 {
			ports = append(ports, node.LeftPorts[0])
		} else {
			ports = append(ports, node.RightPorts[0])
		}
	}
	old, _, err := e.AddLink(almagest.MainWorkspace, ports[0], ports[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, replace := range []bool{false, true} {
		request := mustRequest(t, "link", api.SurfaceEngine, string(api.MethodEngineAddLink), api.AddLinkRequest{
			Workspace: almagest.MainWorkspace, PortA: ports[0], PortB: ports[2], ReplaceOccupied: replace,
		})
		response, callErr := session.handleMessage(request)
		if callErr != nil || (response.Error != nil) == replace {
			t.Fatalf("replace=%t: response error=%v, call error=%v", replace, response.Error, callErr)
		}
		if _, exists := e.LinkSnapshot(almagest.MainWorkspace, old); exists == replace {
			t.Fatalf("replace=%t: old link exists=%t", replace, exists)
		}
		if e.PortsConnected(almagest.MainWorkspace, ports[0], ports[2]) != replace {
			t.Fatalf("replace=%t: wrong new connection state", replace)
		}
	}
}
