package vless_test

import (
	"encoding/json"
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
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func requireClosedConnection(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil {
		t.Fatal("old connection remained open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("old connection timed out instead of closing")
	}
}

func applyConfig(e *e2etest.NodeE2E, node uint64, values map[string]any) {
	e.T.Helper()
	if !e.Engine.SendNodeFormularMsgAndWait("main", node, formular.FormApplyMessage{
		MessageBase: e2etest.FormMessageBase(formular.MessageFormApply, node), BlockID: "config", Values: values,
	}) {
		e.T.Fatal("config form was not delivered")
	}
}

func TestUserRevocationAndListenerLifecycle(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	network := e.DebugSystem.OutNetwork
	occupied, err := network.Listen(t.Context(), "tcp", "127.0.0.1:18888")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close() //nolint:errcheck
	address := occupied.Addr().String()
	target, err := network.Listen(t.Context(), "tcp", "127.0.0.1:18889")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close() //nolint:errcheck
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	transport := e.AddNode("almagest/OutNetwork", "transport")
	e.SubscribeMenus(server)
	id1, id2 := uuid.Must(uuid.NewV4()).String(), uuid.Must(uuid.NewV4()).String()
	set := func(k, id, owner string) { e.Secrets.SetSecret(k, storage.Secret{Value: id}, owner) }
	set("one", id1, "server")
	set("two", id2, "server")
	apply := func(values map[string]any) {
		applyConfig(e, server, values)
	}
	rows := []formular.ArrayElementValue{{ID: "first", Template: "user", Values: map[string]any{"name": "user one", "uuidSecret": "one"}}, {ID: "second", Template: "user", Values: map[string]any{"name": "user two", "uuidSecret": "two"}}}
	apply(map[string]any{"address": address, "tlsEnabled": false, "udpEnabled": true, "users": rows})
	link := func(port string) uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, transport, "left", "Network", server, "right", port)
	}
	link("listen")
	e.WaitNodeLabel(server, "waiting for proxy")
	proxy := link("proxy")
	e2etest.Eventually(t, func() bool {
		s, _ := e.Engine.NodeSnapshot("main", server)
		return strings.Contains(s.Label, "address already in use")
	}, "bind failure")
	_ = occupied.Close()
	e.WaitNodeLabel(server, address)
	dial := func(id string) net.Conn {
		c, err := network.Dial(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		client, err := wire.NewClient(id, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := client.DialConn(c, M.ParseSocksaddr(target.Addr().String()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	roundTrip := func(c net.Conn) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
			t.Fatal("echo", err)
		}
	}
	a, b := dial(id1), dial(id2)
	roundTrip(a)
	roundTrip(b)
	apply(map[string]any{"users": rows})
	rows[0].Values["name"] = "renamed device"
	apply(map[string]any{"users": []formular.ArrayElementValue{rows[1], rows[0]}})
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(server, "config", "users")
		return ok && len(item.Elements) == 2 && item.Elements[0].ID == "second" &&
			item.Elements[1].Items[0].Value == "renamed device"
	}, "user rows reflect the display edit")
	roundTrip(b)
	apply(map[string]any{"flow": "xtls-rprx-vision", "tlsEnabled": false})
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(server, "config", "configError")
		return ok && strings.Contains(item.Text, "unsupported VLESS flow")
	}, "unsupported flow reported in the form")
	roundTrip(a)
	notify := func(old, new string) {
		if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: storage.SecretValueChanged{SecretNamePrev: old, SecretNameNew: new}}}) {
			t.Fatal("inbox closed")
		}
	}
	// Changing another node's access must not interrupt either active user.
	e.Secrets.SetSecret("one", storage.Secret{Value: id1}, "server", "other")
	notify("one", "one")
	e.WaitNodeLabel(server, address)
	roundTrip(a)
	roundTrip(b)
	// Replacing a valid UUID with another valid UUID changes the active table
	// even though the user count stays the same.
	rotated := uuid.Must(uuid.NewV4()).String()
	set("one", rotated, "server")
	notify("one", "one")
	e.WaitNodeLabel(server, address)
	requireClosedConnection(t, a)
	requireClosedConnection(t, dial(id1))
	a = dial(rotated)
	roundTrip(a)
	issue := func(rowID, reason string) {
		e2etest.Eventually(t, func() bool {
			users, ok := e.MenuItem(server, "config", "users")
			if !ok {
				return false
			}
			for _, r := range users.Elements {
				if r.ID == rowID {
					if reason == "" {
						return r.Items[1].StatusText == ""
					}
					return strings.Contains(r.Items[1].StatusText, reason)
				}
			}
			return false
		}, "row %s error %s", rowID, reason)
	}
	// Revoke one secret during traffic. The second user can reconnect.
	set("one", rotated, "other")
	notify("one", "one")
	issue("first", "unavailable")
	e.WaitNodeLabel(server, address)
	requireClosedConnection(t, a)
	requireClosedConnection(t, dial(rotated))
	roundTrip(dial(id2))
	set("one", id2, "server")
	notify("one", "one")
	issue("first", "duplicate")
	issue("second", "duplicate")
	e.WaitNodeLabel(server, "no usable UUID secrets")
	validateFirst := func(selector string) {
		e.SendNodeFormularMsg("main", server, formular.FieldValidateMessage{
			MessageBase: e2etest.FormMessageBase(formular.MessageFieldValidate, server),
			Field: formular.FieldRef{BlockID: "config", FieldID: "uuidSecret",
				ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: "first"}}},
			Value: selector,
		})
	}
	set("replacement", id1, "server")
	validateFirst("replacement")
	issue("first", "")
	validateFirst("one")
	issue("first", "duplicate")
	set("one", "invalid-secret-value", "server")
	notify("one", "one")
	issue("first", "canonical")
	e.WaitNodeLabel(server, address)
	if err := e.Engine.RenameNode("main", server, "renamed"); err != nil {
		t.Fatal(err)
	}
	e.Secrets.RenameNodeReferences("server", "renamed")
	set("new", id1, "renamed")
	e.Secrets.DeleteSecret("one")
	notify("one", "new")
	issue("first", "")
	e.WaitNodeLabel(server, address)
	roundTrip(dial(id1))
	targetUDP, err := network.ListenUDP(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetUDP.Close() //nolint:errcheck
	carrier, err := network.Dial(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close() //nolint:errcheck
	udpClient, _ := wire.NewClient(id1, "", nil)
	packets, err := udpClient.DialEarlyPacketConn(carrier, M.ParseSocksaddr(targetUDP.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = packets.Write([]byte("active")); err != nil {
		t.Fatal(err)
	}
	_ = targetUDP.SetReadDeadline(time.Now().Add(time.Second))
	var data [16]byte
	if n, _, err := targetUDP.ReadFrom(data[:]); err != nil || string(data[:n]) != "active" {
		t.Fatal("active UDP relay", err)
	}
	e.Engine.RemoveLink("main", proxy)
	requireClosedConnection(t, carrier)
	e.WaitNodeLabel(server, "waiting for proxy")
	// With an omitted host, publish the endpoint selected by the Network.
	apply(map[string]any{"address": ":18888"})
	link("proxy")
	e.WaitNodeLabel(server, address)
	active := dial(id1)
	roundTrip(active)
	// This engine has no local CA. Reject the TLS edit before it disrupts traffic.
	apply(map[string]any{"tlsEnabled": true})
	roundTrip(active)
	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(saved.Snapshot())
	if !strings.Contains(string(raw), `"uuidSecret":"new"`) {
		t.Fatal("lost selector rename")
	}
	menu, _ := json.Marshal(e.Menu(server))
	all := string(raw) + string(menu) + fmt.Sprint(e.LogFactory.Drain())
	for _, secret := range []string{id1, id2, rotated, "invalid-secret-value"} {
		if strings.Contains(all, secret) {
			t.Fatal("credential exposed")
		}
	}
}

type receiver struct {
	*networktest.Receiver
	workspace *pasta.Workspace
}

func (r *receiver) OnInit(w *pasta.Workspace, log pasta.Logger, id uint64, class string, data *pasta.NodeInitData, replaced, placeholder, constructed, restored bool) error {
	r.workspace = w
	return r.Receiver.OnInit(w, log, id, class, data, replaced, placeholder, constructed, restored)
}

type receiverClass struct{ receiver *receiver }

func (receiverClass) ClassName() string        { return "test/VlessReceiver" }
func (receiverClass) ShortDescription() string { return "Network receiver" }
func (receiverClass) LongDescription() string  { return "Receives a Network for the VLESS client test." }
func (receiverClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: links.TypeNetwork}
}
func (c receiverClass) NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error) {
	return c.receiver, nil
}

func TestClientWithdrawsLiveOutput(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	id := uuid.Must(uuid.NewV4())
	secrets.SetSecret("credential", storage.Secret{Value: id.String()}, "client")
	sys := e2etest.NewDebugSystem()
	logs := logging.NewDebugLogFactory(128)
	rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	source := e.AddNode("almagest/OutNetwork", "source")
	client := e.AddNode(vless.NodeTypeVlessClient, "client")
	receiver := e.AddNode(rc.ClassName(), "receiver")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", client, "right", "out")
	link := e.MustAddTypedLinkByPortName(links.TypeNetwork, client, "left", "Network", receiver, "right", "Network")
	listener, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:18081")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	apply := func(v map[string]any) {
		applyConfig(e, client, v)
	}
	apply(map[string]any{"uuidSecret": "credential", "address": listener.Addr().String(), "tlsEnabled": false})
	output := networktest.ReceivePayload(t, rc.receiver.Events)
	// A routing node can request its next wrapper before it closes the last
	// one. Delayed cleanup must leave the new route usable.
	std.Request(rc.receiver.workspace, receiver, link)
	refreshed := networktest.ReceivePayload(t, rc.receiver.Events)
	_ = output.Close()
	if !links.NetworkIsReady(refreshed.Network) {
		t.Fatal("closing the previous route closed the refreshed network")
	}
	output = refreshed
	dial := func(output links.NetworkPayload, want uuid.UUID) net.Conn {
		t.Helper()
		c, err := output.Network.Dial(t.Context(), "tcp", "private.test:80")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		peer, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		req, err := wire.ReadRequest(peer)
		if err != nil || req.UUID != want {
			t.Fatal("client sent incorrect identity")
		}
		return peer
	}
	peer := dial(output, id)
	notify := func(old, next string) {
		t.Helper()
		if !engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: client, Payload: storage.SecretValueChanged{
			SecretNamePrev: old, SecretNameNew: next,
		}}}) {
			t.Fatal("inbox closed")
		}
	}
	secrets.DeleteSecret("credential")
	secrets.SetSecret("renamed", storage.Secret{Value: id.String()}, "client")
	notify("credential", "renamed")
	if !links.NetworkIsReady(output.Network) {
		t.Fatal("renaming the credential withdrew the active network")
	}
	rotated := uuid.Must(uuid.NewV4())
	secrets.SetSecret("renamed", storage.Secret{Value: rotated.String()}, "client")
	notify("renamed", "renamed")
	requireClosedConnection(t, peer)
	output = networktest.ReceivePayload(t, rc.receiver.Events)
	peer = dial(output, rotated)
	apply(map[string]any{"tlsEnabled": false, "serverName": "inactive.test"})
	apply(map[string]any{"tlsEnabled": false, "security": "reality"})
	if !links.NetworkIsReady(output.Network) {
		t.Fatal("unchanged or invalid edit withdrew output")
	}
	apply(map[string]any{"tlsEnabled": true, "serverName": "carrier.test"})
	replacement := networktest.ReceivePayload(t, rc.receiver.Events)
	if links.NetworkIsReady(output.Network) {
		t.Fatal("old output usable after TLS change")
	}
	requireClosedConnection(t, peer)
	dialDone := make(chan error, 1)
	go func() {
		c, err := replacement.Network.Dial(t.Context(), "tcp", "private.test:80")
		if c != nil {
			_ = c.Close()
		}
		dialDone <- err
	}()
	blocked, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close() //nolint:errcheck
	var b [1]byte
	if _, err = io.ReadFull(blocked, b[:]); err != nil || b[0] != 22 {
		t.Fatal("missing TLS handshake")
	}
	secrets.DeleteSecret("renamed")
	notify("renamed", "renamed")
	e.WaitNodeLabel(client, "UUID secret unavailable")
	select {
	case err = <-dialDone:
		if err == nil {
			t.Fatal("revoked client completed handshake")
		}
	case <-time.After(time.Second):
		t.Fatal("revocation left a blocked dial")
	}
	if links.NetworkIsReady(replacement.Network) {
		t.Fatal("unusable client retained output")
	}
}
