package networknodes_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	networknodes "github.com/asciimoth/almagest/lib/network"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

func TestPortMappingLifecycle(t *testing.T) {
	const workspace = e2etest.E2EWorkspace
	e := e2etest.NewNodeE2E(t)
	node := e.AddNode(networknodes.NodeTypePortMapping, "mapping")
	edge := e.AddNode("almagest/LogNetwork", "edge")
	carrier := e.AddNode(networknodes.NodeTypeOutNetwork, "carrier")
	connect := func(from, to uint64) uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, from, "right", "Network", to, "left", "Network")
	}
	connect(node, edge)
	upstream := connect(edge, carrier)
	e.WaitNodeLabel(node, "waiting for ports")
	apply := func(values map[string]any) {
		e.Engine.SendNodeFormularMsgAndWait(workspace, node, formular.FormApplyMessage{MessageBase: e2etest.FormMessageBase(formular.MessageFormApply, node), BlockID: "config", Values: values})
	}
	on := func(enabled bool) {
		t.Helper()
		if err := e.Engine.SetNodeOn(workspace, node, enabled); err != nil {
			t.Fatal(err)
		}
	}
	const bind = "127.0.0.1:18443"
	// Hold the port across configuration to force a bind failure and retry.
	conflict, err := e.DebugSystem.OutNet().ListenTCP(t.Context(), "tcp", bind)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conflict.Close() }()
	apply(map[string]any{"listenPort": 18443, "targetPort": 18444})
	e.WaitNodeLabel(node, "listen failed")
	_ = conflict.Close()
	e.WaitNodeLabel(node, "tcp "+bind)
	dial := func() net.Conn {
		t.Helper()
		c, err := e.DebugSystem.OutNet().Dial(t.Context(), "tcp", bind)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	expectClosed := func(c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		var timeout net.Error
		if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
			t.Fatalf("connection still open: %v", err)
		}
	}
	// The local service may start after the mapping. A failed client must
	// not bring down the listener.
	expectClosed(dial())
	server, err := e.DebugSystem.LocalNet().ListenTCP(t.Context(), "tcp", "127.0.0.1:18444")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	session := func() (net.Conn, net.Conn) {
		t.Helper()
		client := dial()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		service, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = service.Close() })
		return client, service
	}
	client, service := session()
	apply(map[string]any{"protocol": "tcp", "listenHost": ""})
	apply(map[string]any{"targetPort": -1, "listenPort": 9})
	if _, err := service.Write([]byte("test")); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "test" {
		t.Fatalf("existing session after equivalent and invalid edits: %q, %v", buf, err)
	}

	// Removing the upstream link sends an unavailable payload while the
	// mapping's own graph link remains in place.
	e.Engine.RemoveLink(workspace, upstream)
	e.WaitNodeLabel(node, "waiting for network")
	expectClosed(client)
	expectClosed(service)
	on(false)
	e.WaitNodeLabel(node, "disabled")
	connect(edge, carrier)
	apply(map[string]any{"protocol": "udp"})
	for range 3 {
		on(true)
		on(false)
	}
	e.WaitNodeLabel(node, "disabled")
	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	if configer.Bool(saved, configer.Path{"nodes", "mapping", "On"}, true) || configer.String(saved, configer.Path{"nodes", "mapping", "protocol"}, "") != "udp" {
		t.Fatal("save lost protocol or off state")
	}
	on(true)
	e.WaitNodeLabel(node, "udp "+bind)
	if c, err := e.DebugSystem.OutNet().Dial(t.Context(), "tcp", bind); err == nil {
		_ = c.Close()
		t.Fatal("TCP remained active in UDP mode")
	}
	apply(map[string]any{"protocol": "tcp"})
	e.WaitNodeLabel(node, "tcp "+bind)
	client, service = session()
	e.Engine.RemoveNode(workspace, node)
	expectClosed(client)
	expectClosed(service)
}

func TestPortMappingRejectsInvalidConfiguration(t *testing.T) {
	for _, values := range []map[string]any{{"protocol": "both"}, {"listenPort": 65536}, {"targetPort": 1.5}, {"targetPort": -1}, {"targetHost": 42}} {
		t.Run(fmt.Sprint(values), func(t *testing.T) {
			if _, err := (networknodes.PortMappingClass{}).NewNode(configer.NewMemory(values)); err == nil {
				t.Fatal("invalid mapping accepted")
			}
		})
	}
}
