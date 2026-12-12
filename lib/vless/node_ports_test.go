package vless_test

import (
	"errors"
	"testing"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
)

func TestVLESSNodeLinkCardinality(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	client := e.AddNode(vless.NodeTypeVlessClient, "client")
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	first := e.LeftPort(e.AddNode("almagest/OutNetwork", "first"), "Network")
	second := e.LeftPort(e.AddNode("almagest/OutNetwork", "second"), "Network")

	for _, input := range []struct {
		node uint64
		port string
	}{{client, "out"}, {server, "listen"}, {server, "proxy"}, {server, "fallback"}} {
		t.Run(input.port, func(t *testing.T) {
			port := e.RightPort(input.node, input.port)
			link := e.MustAddTypedLinkByPorts(links.TypeNetwork, first, port)
			if _, _, err := e.Engine.AddLink(almagest.MainWorkspace, second, port); !errors.Is(err, pasta.ErrLinkDup) {
				t.Fatalf("second link returned %v, want %v", err, pasta.ErrLinkDup)
			}
			got, ok := e.Engine.PortSnapshot(almagest.MainWorkspace, port)
			if !ok || len(got.Links) != 1 || got.Links[0] != link {
				t.Fatalf("link rejection changed port links: %v", got.Links)
			}
			e.Engine.RemoveLink(almagest.MainWorkspace, link)
			e.MustAddTypedLinkByPorts(links.TypeNetwork, second, port)
		})
	}

	// The client's output can feed multiple consumers from the same port.
	network := e.LeftPort(client, "Network")
	e.MustAddTypedLinkByPorts(links.TypeNetwork, network, e.RightPort(e.AddNode(vless.NodeTypeVlessClient, "consumer"), "out"))
	e.MustAddTypedLinkByPorts(links.TypeNetwork, network, e.RightPort(e.AddNode(vless.NodeTypeVlessServer, "other consumer"), "proxy"))
	got, ok := e.Engine.PortSnapshot(almagest.MainWorkspace, network)
	if !ok || len(got.Links) != 2 {
		t.Fatalf("client output has %d links, want 2", len(got.Links))
	}
}

func TestVLESSServerRemovesUnusedRoutePort(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	e.Secrets.SetSecret("peer", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "server")
	applyConfig(e, server, map[string]any{
		"address": "127.0.0.1:0", "tlsEnabled": false, "vlessRoute": true, "routes": "0, 65535",
		"users": []formular.ArrayElementValue{{ID: "peer", Template: "user", Values: map[string]any{"uuidSecret": "peer"}}},
	})
	keep := e.RightPort(server, "route 0")
	remove := e.RightPort(server, "route 65535")

	applyConfig(e, server, map[string]any{"routes": "0"})
	if _, ok := e.Engine.PortSnapshot(almagest.MainWorkspace, remove); ok {
		t.Fatal("unlinked port for a removed route stayed in the graph")
	}
	if got := e.RightPort(server, "route 0"); got != keep {
		t.Fatalf("remaining route port changed from %d to %d", keep, got)
	}
	applyConfig(e, server, map[string]any{"routes": "0, 65535"})
	restored := e.RightPort(server, "route 65535")
	source := e.LeftPort(e.AddNode("almagest/OutNetwork", "route network"), "Network")
	e.MustAddTypedLinkByPorts(links.TypeNetwork, source, restored)
}
