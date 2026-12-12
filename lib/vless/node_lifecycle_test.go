package vless_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/httpe2etest"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
)

func TestVLESSNodeLifecycle(t *testing.T) {
	const workspace = almagest.MainWorkspace
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("peer", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "client", "server")
	sys := e2etest.NewDebugSystem()
	logs := logging.NewDebugLogFactory(128)
	rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil,
		[]pasta.NodeClass{rc}, e2etest.NewTestDebugPool(t), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("close engine: %v", err)
		}
	})
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	carrier := e.AddNode("almagest/OutNetwork", "carrier")
	sink := e.AddNode(rc.ClassName(), "sink")
	spawn := func(class, name string) uint64 {
		t.Helper()
		node := e.AddNode(class, name)
		engine.Undo(workspace)
		if _, ok := engine.NodeSnapshot(workspace, node); ok {
			t.Fatalf("undo spawn left %s in the workspace", name)
		}
		engine.Redo(workspace)
		if snapshot, ok := engine.NodeSnapshot(workspace, node); !ok || snapshot.Placeholder || snapshot.Class != class {
			t.Fatalf("redo spawn did not restore %s as %s", name, class)
		}
		return node
	}
	server := spawn(vless.NodeTypeVlessServer, "server")
	client := spawn(vless.NodeTypeVlessClient, "client")
	address := fmt.Sprintf("127.0.0.1:%d", e2etest.TestPort())
	applyConfig(e, server, map[string]any{
		"address": address, "tlsEnabled": false,
		"users": []formular.ArrayElementValue{{ID: "one", Template: "user", Values: map[string]any{"uuidSecret": "peer"}}},
	})
	applyConfig(e, client, map[string]any{"address": address, "tlsEnabled": false, "uuidSecret": "peer"})
	e.WaitNodeLabel(server, "waiting for listen")
	e.WaitNodeLabel(client, "waiting for out")

	target, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close() //nolint:errcheck
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	carrierPort := e.LeftPort(carrier, "Network")
	graphLinks := []struct {
		name       string
		owner      uint64
		from, to   uint64
		waitingFor string
		id         uint64
	}{
		{name: "server listen", owner: server, from: carrierPort, to: e.RightPort(server, "listen"), waitingFor: "waiting for listen"},
		{name: "server proxy", owner: server, from: carrierPort, to: e.RightPort(server, "proxy"), waitingFor: "waiting for proxy"},
		{name: "client out", owner: client, from: carrierPort, to: e.RightPort(client, "out"), waitingFor: "waiting for out"},
		{name: "client Network", owner: client, from: e.LeftPort(client, "Network"), to: e.RightPort(sink, "Network")},
	}
	for i := range graphLinks {
		link := &graphLinks[i]
		link.id = e.MustAddTypedLinkByPorts(links.TypeNetwork, link.from, link.to)
	}

	connect := func(output links.NetworkPayload, step string) net.Conn {
		t.Helper()
		e.WaitNodeLabel(server, address)
		e.WaitNodeLabel(client, address)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		conn, err := output.Network.Dial(ctx, "tcp", target.Addr().String())
		if err != nil {
			t.Fatalf("%s: dial echo target: %v", step, err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("%s: set echo deadline: %v", step, err)
		}
		if _, err := io.WriteString(conn, "ping"); err != nil {
			t.Fatalf("%s: write echo request: %v", step, err)
		}
		var data [4]byte
		if _, err := io.ReadFull(conn, data[:]); err != nil || string(data[:]) != "ping" {
			t.Fatalf("%s: echo reply = %q, err = %v", step, data, err)
		}
		return conn
	}
	requireListenerStopped := func() {
		t.Helper()
		e2etest.Eventually(t, func() bool {
			conn, err := sys.OutNetwork.Dial(t.Context(), "tcp", address)
			if err == nil {
				_ = conn.Close()
			}
			return err != nil
		}, "server listener to close")
	}

	output := networktest.ReceivePayload(t, rc.receiver.Events)
	conn := connect(output, "after initial link additions")
	for i := range graphLinks {
		link := &graphLinks[i]
		engine.RemoveLink(workspace, link.id)
		if _, ok := engine.LinkSnapshot(workspace, link.id); ok {
			t.Fatalf("removed %s link still exists", link.name)
		}
		if link.waitingFor != "" {
			e.WaitNodeLabel(link.owner, link.waitingFor)
		}
		requireClosedConnection(t, conn)
		if link.owner == server {
			requireListenerStopped()
		} else if links.NetworkIsReady(output.Network) {
			t.Fatalf("client output still available after removing %s link", link.name)
		}
		link.id = e.MustAddTypedLinkByPorts(links.TypeNetwork, link.from, link.to)
		if link.owner == client {
			output = networktest.ReceivePayload(t, rc.receiver.Events)
		}
		conn = connect(output, "after readding "+link.name)
	}

	for _, node := range []struct {
		id   uint64
		name string
	}{{client, "client"}, {server, "server"}} {
		assertDeleted := func() {
			t.Helper()
			if _, ok := engine.NodeSnapshot(workspace, node.id); ok {
				t.Fatalf("deleted %s still exists", node.name)
			}
			for _, link := range graphLinks {
				if _, ok := engine.LinkSnapshot(workspace, link.id); ok != (link.owner != node.id) {
					t.Fatalf("unexpected presence of %s link after deleting %s", link.name, node.name)
				}
			}
			requireClosedConnection(t, conn)
			if node.id == server {
				requireListenerStopped()
			} else if links.NetworkIsReady(output.Network) {
				t.Fatal("client output still available after deleting the client")
			}
		}
		undoDelete := func() {
			t.Helper()
			engine.Undo(workspace)
			for _, link := range graphLinks {
				if _, ok := engine.LinkSnapshot(workspace, link.id); !ok {
					t.Fatalf("undo delete of %s did not restore %s link", node.name, link.name)
				}
			}
			if node.id == client {
				output = networktest.ReceivePayload(t, rc.receiver.Events)
			}
			conn = connect(output, "after undoing deletion of "+node.name)
		}
		engine.RemoveNode(workspace, node.id)
		assertDeleted()
		undoDelete()
		engine.Redo(workspace)
		assertDeleted()
		undoDelete()
	}
}

func TestVLESSNodesRejectInvalidLiveEdits(t *testing.T) {
	graph := newVLESSStack()
	address := graph.addVLESS(t, "carrier", "carrier", "service", stackLoopback, "raw", "")
	target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())
	e := graph.start(t)
	client, server := stackNode(e, "VLESS client"), stackNode(e, "VLESS server")
	httpClient, httpServer := stackNode(e, "HTTP client"), stackNode(e, "HTTP server")
	e.SubscribeMenus(client, server, httpClient, httpServer)
	waitVLESSStack(e, address)
	httpOps := httpe2etest.NewHTTPOps(e)
	httpOps.WaitServerListening(httpServer, target)
	httpOps.WaitClientReady(httpClient)
	probe := func() {
		t.Helper()
		previous := httpOps.ServerLogCount(httpServer, "GET /stack")
		httpOps.AssertClientRequestReturns(httpClient, t.Name(), 3*time.Second)
		httpOps.WaitServerLogCountAbove(httpServer, "GET /stack", previous)
	}
	probe()

	for _, validation := range []struct {
		node              uint64
		field, value, err string
	}{
		{client, "address", "bad-address", "host and numeric port"},
		{client, "echConfigList", "invalid base64", "base64 ECHConfigList"},
		{server, "echKeySecret", "missing", "ECH key secret unavailable"},
	} {
		e.SendNodeFormularMsg(almagest.MainWorkspace, validation.node, formular.FieldValidateMessage{
			MessageBase: e2etest.FormMessageBase(formular.MessageFieldValidate, validation.node),
			Field:       formular.FieldRef{BlockID: "config", FieldID: validation.field},
			Value:       validation.value,
		})
		e2etest.Eventually(t, func() bool {
			item, ok := e.MenuItem(validation.node, "config", validation.field)
			return ok && item.Field != nil && strings.Contains(item.StatusText, validation.err)
		}, "validation error for %s containing %q", validation.field, validation.err)
	}

	for _, edit := range []struct {
		name   string
		node   uint64
		values map[string]any
		want   string
	}{
		{"client recipient", client, map[string]any{"address": "bad-address"}, "host and numeric port"},
		{"client UUID", client, map[string]any{"uuidSecret": "missing"}, "UUID secret unavailable"},
		{"server UUID", server, map[string]any{"users": []formular.ArrayElementValue{{
			ID: "peer", Template: "user", Values: map[string]any{"uuidSecret": "missing"},
		}}}, "check the UUID secret"},
		{"server decryption key", server, map[string]any{
			"decryption": "mlkem768x25519plus.native.0s", "decryptionSecret": "missing",
		}, "VLESS decryption key unavailable"},
	} {
		applyConfig(e, edit.node, edit.values)
		e2etest.Eventually(t, func() bool {
			item, ok := e.MenuItem(edit.node, "config", "configError")
			return ok && strings.Contains(item.Text, edit.want)
		}, "%s config error containing %q", edit.name, edit.want)
		waitVLESSStack(e, address)
		probe()
	}

	applyConfig(e, client, map[string]any{"shareLabel": "updated client"})
	applyConfig(e, server, map[string]any{"users": []formular.ArrayElementValue{{
		ID: "peer", Template: "user", Values: map[string]any{"name": "Updated peer", "uuidSecret": "vless-stack-uuid"},
	}}})
	for _, node := range []uint64{client, server} {
		e2etest.Eventually(t, func() bool {
			_, found := e.MenuItem(node, "config", "configError")
			return !found
		}, "config error to clear for node %d", node)
	}
	probe()
}
