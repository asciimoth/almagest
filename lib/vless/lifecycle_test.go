package vless_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func requireClosedConnection(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil {
		t.Fatal("old connection remained open")
	} else if gonnect.IsTimeout(err) {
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

func TestServerStartsWithRestoredProxyRouter(t *testing.T) {
	nodes := map[string]any{
		"Backend":   map[string]any{"Class": "almagest/MockNetwork"},
		"Transport": map[string]any{"Class": "almagest/OutNetwork"},
		"Router": map[string]any{"Class": "almagest/NetworkRouter",
			"Links": []string{"slot 1 -> [Backend] Network", "slot 2 -> [Transport] Network"},
			"rules": "DIAL\nADDR_S 127.0.0.1\nAND\nSLOT 2\n\nTRUE\nSLOT 1"},
	}
	secrets := e2etest.NewSecretsStorage()
	addresses := make(map[string]string)
	for i := range 3 {
		name, addr := fmt.Sprintf("Server %d", i), fmt.Sprintf("127.0.0.1:%d", 18880+i)
		addresses[name] = addr
		secrets.SetSecret(name, storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, name)
		nodes[name] = map[string]any{"Class": vless.NodeTypeVlessServer, "address": addr, "tlsEnabled": false,
			"Links": []string{"listen -> [Transport] Network", "proxy -> [Router] Network"},
			"users": []any{map[string]any{"id": "one", "uuidSecret": name}}}
	}
	e := e2etest.NewNodeE2EWithConfigAndSecrets(t, configer.NewMemory(map[string]any{"nodes": nodes}), secrets)
	for name, addr := range addresses {
		id := testkit.NodeIDByName(t, e.Engine, "main", name)
		e.WaitNodeLabel(id, addr)
		c, err := e.DebugSystem.OutNetwork.Dial(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	// Force a router outage without removing the servers' proxy links.
	address := addresses["Server 0"]
	pending, err := e.DebugSystem.OutNetwork.Dial(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close() //nolint:errcheck
	router := testkit.NodeIDByName(t, e.Engine, "main", "Router")
	for _, slot := range []string{"slot 1", "slot 2"} {
		port, ok := e.Engine.PortSnapshot("main", e.NodePort(router, "right", slot))
		if !ok || len(port.Links) != 1 {
			t.Fatalf("missing router backend on %s", slot)
		}
		e.Engine.RemoveLink("main", port.Links[0])
	}
	server := testkit.NodeIDByName(t, e.Engine, "main", "Server 0")
	e.WaitNodeLabel(server, "waiting for proxy")
	requireClosedConnection(t, pending)
	testkit.Eventually(t, func() bool {
		c, err := e.DebugSystem.OutNetwork.Dial(t.Context(), "tcp", address)
		if err != nil {
			return true
		}
		_ = c.Close()
		return false
	}, "listener closes while the proxy is unavailable")
	backend := testkit.NodeIDByName(t, e.Engine, "main", "Backend")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, backend, "left", "Network", router, "right", "slot 1")
	e.WaitNodeLabel(server, address)
	c, err := e.DebugSystem.OutNetwork.Dial(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal("server did not reopen its listener", err)
	}
	_ = c.Close()
}

func TestVLESSWildcardListenerFollowsNetworkHints(t *testing.T) {
	for _, tt := range []struct{ name, transport, address, preferred, alternate string }{
		{"omitted_host", "raw", ":0", "127.0.0.1", "::1"},
		{"ipv4", "kcp", "0.0.0.0:00", "127.0.0.1", "::1"},
		{"ipv6_expanded", "raw", "[0:0:0:0:0:0:0:0]:0", "::1", "127.0.0.1"},
		{"ipv4_mapped", "kcp", "[::ffff:0.0.0.0]:0", "127.0.0.1", "::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sys := e2etest.NewDebugSystem()
			sys.OutNetwork = gonnect.NewLoopbackNetwork()
			secrets := e2etest.NewSecretsStorage()
			secrets.SetSecret("credential", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "server")
			logs := logging.NewDebugLogFactory(128)
			rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(1)}}
			engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close() //nolint:errcheck
			e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
			e.AddNode(rc.ClassName(), "receiver")
			source := e.AddNode("almagest/OutNetwork", "source")
			server := e.AddNode(vless.NodeTypeVlessServer, "server")
			applyConfig(e, server, map[string]any{
				"address": tt.address, "network": tt.transport, "tlsEnabled": false,
				"users": []formular.ArrayElementValue{{ID: "peer", Template: "user", Values: map[string]any{"uuidSecret": "credential"}}},
			})
			link := e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", server, "right", "listen")
			e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", server, "right", "proxy")
			waitHost := func(want string) {
				t.Helper()
				testkit.Eventually(t, func() bool {
					node, ok := e.NodeSnapshot("main", server)
					host, port, err := net.SplitHostPort(node.Label)
					return ok && err == nil && host == want && port != "" && port != "0"
				}, "%s listener to report a bound port on %s", tt.transport, want)
			}
			setHints := func(hints ...string) {
				rc.receiver.workspace.EmitEvent(source, link, links.NetworkMetadata{AddrHints: hints})
			}
			waitHost(tt.preferred)
			setHints(tt.alternate)
			waitHost(tt.alternate)
			setHints()
			waitHost(tt.preferred)
			setHints(tt.alternate)
			waitHost(tt.alternate)
			setHints(tt.alternate, tt.preferred)
			waitHost(tt.preferred)
		})
	}
}

func TestVLESSRouteCredentialLifecycle(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	network := e.DebugSystem.OutNetwork
	target, err := network.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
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
	address := fmt.Sprintf("127.0.0.1:%d", e2etest.TestPort())
	const (
		first    = "f1a8af42-d999-5000-a509-d8231912322a"
		variant  = "f1a8af42-d999-38b2-a509-d8231912322a"
		second   = "cfa9b519-395c-4631-9b23-a230dd549987"
		conflict = "f1a8af42-d999-0001-a509-d8231912322a"
	)
	set := func(selector, id, owner string) {
		e.Secrets.SetSecret(selector, storage.Secret{Value: id}, owner)
	}
	set("first", first, "server")
	set("second", second, "server")
	set("conflict", conflict, "server")
	rows := func(selector string) []formular.ArrayElementValue {
		return []formular.ArrayElementValue{
			{ID: "first", Template: "user", Values: map[string]any{"uuidSecret": "first"}},
			{ID: "second", Template: "user", Values: map[string]any{"uuidSecret": selector}},
		}
	}
	applyConfig(e, server, map[string]any{"address": address, "tlsEnabled": false, "users": rows("conflict")})
	link := func(port string) uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, transport, "left", "Network", server, "right", port)
	}
	link("listen")
	link("proxy")
	e.WaitNodeLabel(server, address)
	dial := func(id string) net.Conn {
		t.Helper()
		raw, err := network.Dial(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		conn := wire.NewConn(raw, uuid.Must(uuid.FromString(id)), vmess.CommandTCP, M.ParseSocksaddr(target.Addr().String()), "")
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		return conn
	}
	echo := func(c net.Conn) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
			t.Fatalf("echo = %q, %v", b[:], err)
		}
	}
	waitFormError := func() {
		t.Helper()
		e2etest.Eventually(t, func() bool {
			item, ok := e.MenuItem(server, "config", "configError")
			return ok && strings.Contains(item.Text, "check the UUID secret")
		}, "ambiguous route accounts rejected")
	}
	applyConfig(e, server, map[string]any{"vlessRoute": true, "routes": "14514"})
	waitFormError()
	echo(dial(first))
	echo(dial(conflict))
	applyConfig(e, server, map[string]any{"vlessRoute": true, "routes": "14514", "users": rows("second")})
	e.WaitNodeLabel(server, address)
	router := e.AddNode("almagest/NetworkRouter", "route router")
	applyConfig(e, router, map[string]any{"rules": "TRUE\nSLOT 1"})
	routeLink := e.MustAddTypedLinkByPortName(links.TypeNetwork, router, "left", "Network", server, "right", "route 14514")
	e.WaitNodeLabel(server, "waiting for route")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, transport, "left", "Network", router, "right", "slot 1")
	e.WaitNodeLabel(server, address)
	echo(dial(variant))

	applyConfig(e, server, map[string]any{"vlessRoute": false})
	e.WaitNodeLabel(server, address)
	e.Engine.RemoveLink("main", routeLink)
	e.Engine.Undo("main")
	port, ok := e.Engine.PortSnapshot("main", e.NodePort(server, "right", "route 14514"))
	if !ok || len(port.Links) != 1 || port.Links[0] != routeLink {
		t.Fatal("Undo did not restore the inactive route link")
	}

	applyConfig(e, server, map[string]any{"vlessRoute": true})
	e.WaitNodeLabel(server, address)
	active := dial(variant)
	echo(active)
	applyConfig(e, server, map[string]any{"routes": "14514, 14514"})
	echo(active)

	applyConfig(e, server, map[string]any{"users": rows("conflict")})
	waitFormError()
	echo(active)
	echo(dial(second))
	notify := func(selector string) {
		t.Helper()
		if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: storage.SecretValueChanged{SecretNamePrev: selector, SecretNameNew: selector}}}) {
			t.Fatal("inbox closed")
		}
	}
	set("second", conflict, "server")
	notify("second")
	e.WaitNodeLabel(server, "no usable UUID secrets")
	requireClosedConnection(t, active)

	set("second", second, "server")
	notify("second")
	e.WaitNodeLabel(server, address)
	active = dial(variant)
	echo(active)
	set("first", first, "other")
	notify("first")
	e.WaitNodeLabel(server, address)
	requireClosedConnection(t, active)
	rejected := dial(variant)
	_, _ = rejected.Write([]byte("x"))
	requireClosedConnection(t, rejected)
	echo(dial(second))

	set("first", first, "server")
	notify("first")
	e.WaitNodeLabel(server, address)
	active = dial(variant)
	echo(active)
	e.Engine.RemoveLink("main", routeLink)
	e.WaitNodeLabel(server, address)
	requireClosedConnection(t, active)
	unlinked := dial(variant)
	_, _ = unlinked.Write([]byte("x"))
	requireClosedConnection(t, unlinked)
	echo(dial(second))
	link("route 14514")
	e.WaitNodeLabel(server, address)
	echo(dial(variant))

	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	if err := e.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	logs := logging.NewDebugLogFactory(64)
	restored, err := almagest.BuildEngine(t.Context(), saved, logs, e.DebugSystem, nil, nil, e.Secrets, nil, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	restoredE := e2etest.NewNodeE2EFromEngine(t, restored, logs, e.DebugSystem, e.Secrets)
	restoredServer := testkit.NodeIDByName(t, restored, "main", "server")
	restoredE.WaitNodeLabel(restoredServer, address)
	port, ok = restored.PortSnapshot("main", restoredE.NodePort(restoredServer, "right", "route 14514"))
	if !ok || len(port.Links) != 1 {
		t.Fatal("saved configuration did not restore the route link")
	}
	echo(dial(variant))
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
	id1, id2 := uuid.Must(uuid.NewV4()).String(), "5783a3e7-e373-51cd-8642-c83782b807c5"
	set := func(k, id, owner string) { e.Secrets.SetSecret(k, storage.Secret{Value: id}, owner) }
	set("one", id1, "server")
	set("two", "我爱🍉老师1314", "server")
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
	draft := formular.ArrayElementValue{ID: "new-device", Template: "user", Values: map[string]any{"name": "New device"}}
	apply(map[string]any{"users": append(rows, draft)})
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(server, "config", "users")
		return ok && len(item.Elements) == 3 && item.Elements[2].Items[1].StatusText == ""
	}, "a saved draft can wait for UUID generation")
	roundTrip(a)
	apply(map[string]any{"users": rows})
	roundTrip(b)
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
	const invalidID = "invalid-secret-value-over-30-bytes"
	set("one", invalidID, "server")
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
	for _, secret := range []string{id1, id2, rotated, "我爱🍉老师1314", invalidID} {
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

type clientTLSStore struct{ *testkit.TLSConfigStorage }

func (s clientTLSStore) GetClientConfig(name, node string) (tls.Config, error) {
	if name == "legacy" {
		return tls.Config{MaxVersion: tls.VersionTLS12}, nil
	}
	return s.TLSConfigStorage.GetClientConfig(name, node)
}

func TestClientWithdrawsLiveOutput(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	id := uuid.Must(uuid.FromString("feb54431-301b-52bb-a6dd-e1e93e81bb9e"))
	secrets.SetSecret("credential", storage.Secret{Value: "example"}, "client")
	sys := e2etest.NewDebugSystem()
	logs := logging.NewDebugLogFactory(128)
	rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
	policies := clientTLSStore{testkit.NewTLSConfigStorage(map[string]string{"default": "", "legacy": ""})}
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, policies, []pasta.NodeClass{rc}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	source := e.AddNode("almagest/OutNetwork", "source")
	client := e.AddNode(vless.NodeTypeVlessClient, "client")
	e.SubscribeMenus(client)
	receiver := e.AddNode(rc.ClassName(), "receiver")
	outLink := e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", client, "right", "out")
	link := e.MustAddTypedLinkByPortName(links.TypeNetwork, client, "left", "Network", receiver, "right", "Network")
	listener, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:18081")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	apply := func(v map[string]any) {
		applyConfig(e, client, v)
	}
	// A provider can report a readiness change on the same Network instance.
	upstream := gonnect.DetachNetwork(sys.OutNetwork, nil, nil)
	emit := func() { rc.receiver.workspace.EmitEvent(source, outLink, links.NetworkPayload{Network: upstream}) }
	emit()
	apply(map[string]any{"uuidSecret": "credential", "address": listener.Addr().String(), "tlsEnabled": false})
	output := networktest.ReceivePayload(t, rc.receiver.Events)
	if err := upstream.Down(); err != nil {
		t.Fatal(err)
	}
	emit()
	e.WaitNodeLabel(client, "waiting for out")
	if links.NetworkIsReady(output.Network) {
		t.Fatal("client retained its output while the carrier was down")
	}
	if err := upstream.Up(); err != nil {
		t.Fatal(err)
	}
	emit()
	output = networktest.ReceivePayload(t, rc.receiver.Events)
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
	rotated := uuid.Must(uuid.FromString("5783a3e7-e373-51cd-8642-c83782b807c5"))
	secrets.SetSecret("renamed", storage.Secret{Value: "我爱🍉老师1314"}, "client")
	notify("renamed", "renamed")
	requireClosedConnection(t, peer)
	output = networktest.ReceivePayload(t, rc.receiver.Events)
	peer = dial(output, rotated)
	apply(map[string]any{"tlsEnabled": false, "serverName": "inactive.test"})
	apply(map[string]any{"tlsEnabled": false, "security": "reality"})
	for profile, fields := range map[string]map[string]any{
		"V2Ray QUIC": {"tlsEnabled": true, "network": "quic", "tlsConfig": "legacy"},
		"Vision":     {"tlsEnabled": true, "flow": wire.FlowVision, "tlsConfig": "legacy"},
	} {
		apply(fields)
		e2etest.Eventually(t, func() bool {
			item, ok := e.MenuItem(client, "config", "configError")
			return ok && strings.Contains(item.Text, "TLS 1.3 for "+profile)
		}, "incompatible TLS policy reported before replacing the client")
	}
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

func TestRealityKeyRotationAndProxyReplacement(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	network := e.DebugSystem.OutNetwork
	target, err := network.Listen(t.Context(), "tcp", "127.0.0.1:18890")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close() //nolint:errcheck
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	carrier := e.AddNode("almagest/OutNetwork", "network")
	e.Secrets.SetSecret("one", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "server")
	setKey := func() string {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key := base64.RawURLEncoding.EncodeToString(k.Bytes())
		e.Secrets.SetSecret("relay-key", storage.Secret{Value: key}, "server")
		return key
	}
	firstKey := setKey()
	address := "127.0.0.1:18891"
	applyConfig(e, server, map[string]any{
		"address": address, "serverName": "relay.test", "security": "reality", "shortId": "aB",
		"realityTarget": target.Addr().String(), "privateKeySecret": "relay-key",
		"users": []formular.ArrayElementValue{{
			ID: "one", Template: "user", Values: map[string]any{"uuidSecret": "one", "flow": "xtls-rprx-vision"},
		}},
	})
	link := func(port string) uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, carrier, "left", "Network", server, "right", port)
	}
	link("listen")
	proxy := link("proxy")
	open := func() (net.Conn, net.Conn) {
		t.Helper()
		e.WaitNodeLabel(server, address)
		raw, err := network.Dial(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		accepted := make(chan net.Conn, 1)
		go func() { c, _ := target.Accept(); accepted <- c }()
		select {
		case backend := <-accepted:
			if backend == nil {
				t.Fatal("target listener closed")
			}
			t.Cleanup(func() { _ = backend.Close() })
			return raw, backend
		case <-time.After(2 * time.Second):
			t.Fatal("missing handshake target dial")
			return nil, nil
		}
	}
	notifyKeyChange := func(selector string) {
		t.Helper()
		change := storage.SecretValueChanged{SecretNamePrev: selector, SecretNameNew: selector}
		if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: change}}) {
			t.Fatal("inbox closed")
		}
	}
	raw, backend := open()
	// Both spellings encode the same eight-byte, zero-padded short ID.
	applyConfig(e, server, map[string]any{"shortId": "Ab0000"})
	e.WaitNodeLabel(server, address)
	_ = raw.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := raw.Write([]byte{22}); err != nil {
		t.Fatalf("equivalent short ID closed the carrier: %v", err)
	}
	_ = backend.SetReadDeadline(time.Now().Add(time.Second))
	var first [1]byte
	if _, err := io.ReadFull(backend, first[:]); err != nil || first[0] != 22 {
		t.Fatalf("handshake stopped after equivalent short ID edit: %v", err)
	}
	applyConfig(e, server, map[string]any{"shortId": "ac"})
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	raw, backend = open()
	secondKey := setKey()
	notifyKeyChange("relay-key")
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	raw, backend = open()
	e.Engine.RemoveLink("main", proxy)
	e.WaitNodeLabel(server, "waiting for proxy")
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	link("proxy")
	raw, backend = open()
	e.Secrets.SetSecret("relay-key", storage.Secret{Value: secondKey}, "other")
	notifyKeyChange("relay-key")
	e.WaitNodeLabel(server, "REALITY private key unavailable")
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	if c, err := network.Dial(t.Context(), "tcp", address); err == nil {
		_ = c.Close()
		t.Fatal("listener accepted a connection after key access was revoked")
	}
	e.Secrets.SetSecret("relay-key", storage.Secret{Value: secondKey}, "server")
	notifyKeyChange("relay-key")
	open()
	// Revoke the seed with the X25519 key and UUID still available.
	seed := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	e.Secrets.SetSecret("signer", storage.Secret{Value: seed}, "server")
	applyConfig(e, server, map[string]any{"mldsa65SeedSecret": "signer"})
	raw, backend = open()
	seed = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{10}, 32))
	e.Secrets.SetSecret("signer", storage.Secret{Value: seed}, "server")
	notifyKeyChange("signer")
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	raw, backend = open()
	e.Secrets.SetSecret("signer", storage.Secret{Value: seed}, "other")
	notifyKeyChange("signer")
	e.WaitNodeLabel(server, "ML-DSA-65 seed unavailable")
	requireClosedConnection(t, raw)
	requireClosedConnection(t, backend)
	if c, err := network.Dial(t.Context(), "tcp", address); err == nil {
		_ = c.Close()
		t.Fatal("listener accepted a connection after seed access was revoked")
	}
	e.Secrets.SetSecret("signer", storage.Secret{Value: seed}, "server")
	notifyKeyChange("signer")
	open()
	saved := configer.NewMemory(nil)
	if err := e.Engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(saved.Snapshot())
	if strings.Contains(string(snapshot), seed) || strings.Contains(string(snapshot), firstKey) || strings.Contains(string(snapshot), secondKey) || !strings.Contains(string(snapshot), "relay-key") {
		t.Fatal("incorrect REALITY key persistence")
	}
}

func TestStreamProfileReplacement(t *testing.T) {
	for _, profile := range []string{"raw-http", "ws", "grpc", "xhttp", "stream-up", "packet-up", "auto", "encrypted", "encrypted-resumed", "encrypted-xhttp-vision", "xray", "yamux"} {
		t.Run(profile, func(t *testing.T) {
			secrets := e2etest.NewSecretsStorage()
			secrets.SetSecret("credential", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "client", "server")
			sys := e2etest.NewDebugSystem()
			logs := logging.NewDebugLogFactory(128)
			rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
			engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, nil, true)
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close() //nolint:errcheck
			e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
			source := e.AddNode("almagest/OutNetwork", "carrier")
			server := e.AddNode(vless.NodeTypeVlessServer, "server")
			client := e.AddNode(vless.NodeTypeVlessClient, "client")
			receiver := e.AddNode(rc.ClassName(), "receiver")
			addr := "127.0.0.1:18892"
			target, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:18893")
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
			clientConfig := map[string]any{"address": addr, "tlsEnabled": false, "uuidSecret": "credential"}
			serverConfig := map[string]any{"address": addr, "tlsEnabled": false, "users": []formular.ArrayElementValue{{ID: "one", Template: "user", Values: map[string]any{"uuidSecret": "credential"}}}}
			resumed := profile == "encrypted-resumed" || profile == "encrypted-xhttp-vision"
			if profile == "encrypted-xhttp-vision" {
				clientConfig["flow"] = "xtls-rprx-vision"
				serverConfig["users"].([]formular.ArrayElementValue)[0].Values["flow"] = "xtls-rprx-vision"
				for _, c := range []map[string]any{clientConfig, serverConfig} {
					c["network"] = "xhttp"
					c["host"] = "relay.test"
					c["path"] = "/stream"
				}
			}
			var privatePrefix, publicPrefix string
			if profile == "encrypted-resumed" {
				// Keep the first key while rotating the final key.
				x, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				privatePrefix = base64.RawURLEncoding.EncodeToString(x.Bytes()) + "."
				publicPrefix = base64.RawURLEncoding.EncodeToString(x.PublicKey().Bytes()) + "."
			}
			rotate := func() string {
				if resumed {
					k, err := mlkem.GenerateKey768()
					if err != nil {
						t.Fatal(err)
					}
					private := privatePrefix + base64.RawURLEncoding.EncodeToString(k.Bytes())
					public := publicPrefix + base64.RawURLEncoding.EncodeToString(k.EncapsulationKey().Bytes())
					secrets.SetSecret("private", storage.Secret{Value: private}, "server")
					return "mlkem768x25519plus.random.0rtt." + public
				}
				k, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				secrets.SetSecret("private", storage.Secret{Value: base64.RawURLEncoding.EncodeToString(k.Bytes())}, "server")
				return "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
			}
			switch profile {
			case "encrypted", "encrypted-resumed", "encrypted-xhttp-vision":
				clientConfig["encryption"] = rotate()
				serverConfig["decryption"] = "mlkem768x25519plus.native.0s"
				if resumed {
					serverConfig["decryption"] = "mlkem768x25519plus.random.60s"
				}
				serverConfig["decryptionSecret"] = "private"
			case "xray", "yamux":
				clientConfig["muxProtocol"] = profile
				serverConfig["muxProtocol"] = profile
			case "raw-http":
				for _, c := range []map[string]any{clientConfig, serverConfig} {
					c["headerType"] = "http"
					c["host"] = "relay.test"
					c["path"] = "/stream"
				}
			default:
				for _, c := range []map[string]any{clientConfig, serverConfig} {
					c["udpEnabled"] = true
					c["network"] = profile
					if profile == "auto" || profile == "stream-up" || profile == "packet-up" {
						c["network"] = "xhttp"
						c["xhttpMode"] = profile
						c["downloadHost"] = "down.test"
						c["downloadPath"] = "/down"
					}
					c["host"] = "relay.test"
					c["serviceName"] = "Graph"
					c["path"] = "/stream"
				}
			}
			if profile == "auto" {
				clientConfig["maxConcurrency"] = "4"
				clientConfig["hMaxRequestTimes"] = "2-3"
			}
			if profile == "grpc" {
				clientConfig["serviceName"] = "/graph/Many"
				clientConfig["grpcMode"] = "multi"
				serverConfig["serviceName"] = "/graph/One|Many"
			}
			attach := func(n uint64, port string) uint64 {
				return e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", n, "right", port)
			}
			attach(server, "listen")
			attach(server, "proxy")
			e.MustAddTypedLinkByPortName(links.TypeNetwork, client, "left", "Network", receiver, "right", "Network")
			link := attach(client, "out")
			applyConfig(e, server, serverConfig)
			e.WaitNodeLabel(server, addr)
			applyConfig(e, client, clientConfig)
			out := networktest.ReceivePayload(t, rc.receiver.Events)
			dial := func() (net.Conn, error) { return out.Network.Dial(t.Context(), "tcp", target.Addr().String()) }
			connect := func() net.Conn {
				t.Helper()
				e.WaitNodeLabel(server, addr)
				c, err := dial()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = c.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				var b [2]byte
				if _, err = io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ok" {
					t.Fatal("echo failed", err)
				}
				return c
			}
			a, b := connect(), connect()
			if profile == "auto" {
				applyConfig(e, client, map[string]any{"xhttpMode": "packet-up"})
			}
			if profile == "grpc" {
				applyConfig(e, server, map[string]any{"grpcMode": "multi"})
			}
			// An application can time out while waiting for data, then
			// extend the deadline and continue on the same connection.
			var reply [2]byte
			_ = a.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := a.Read(reply[:]); !gonnect.IsTimeout(err) {
				t.Fatalf("idle read deadline: %v", err)
			}
			_ = a.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := a.Write([]byte("go")); err != nil {
				t.Fatal("write after read deadline", err)
			}
			if _, err := io.ReadFull(a, reply[:]); err != nil || string(reply[:]) != "go" {
				t.Fatalf("reply after read deadline = %q, %v", reply, err)
			}
			var pending chan error
			if clientConfig["udpEnabled"] == true {
				udp, err := sys.OutNetwork.ListenUDP(t.Context(), "udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close() //nolint:errcheck
				packets, err := out.Network.PacketDial(t.Context(), "udp4", udp.LocalAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer packets.Close() //nolint:errcheck
				if _, err = packets.Write([]byte("active")); err != nil {
					t.Fatal(err)
				}
				_ = udp.SetReadDeadline(time.Now().Add(3 * time.Second))
				var buf [16]byte
				if n, _, err := udp.ReadFrom(buf[:]); err != nil || string(buf[:n]) != "active" {
					t.Fatal("UDP relay", err)
				}
				pending = make(chan error, 1)
				go func() { _, err := packets.Read(make([]byte, 1)); pending <- err }()
			}
			e.Engine.RemoveLink("main", link)
			if pending != nil {
				select {
				case err := <-pending:
					if err == nil {
						t.Fatal("packet read succeeded after out link removal")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("packet read blocked after out link removal")
				}
			}
			requireClosedConnection(t, a)
			requireClosedConnection(t, b)
			attach(client, "out")
			out = networktest.ReceivePayload(t, rc.receiver.Events)
			a = connect()
			if profile == "raw-http" {
				applyConfig(e, server, map[string]any{"headerType": "none"})
				requireClosedConnection(t, a)
				applyConfig(e, client, map[string]any{"headerType": "none"})
				out = networktest.ReceivePayload(t, rc.receiver.Events)
				connect()
			}
			if profile == "grpc" {
				applyConfig(e, server, map[string]any{"serviceName": "/graph/One|Batch"})
				requireClosedConnection(t, a)
				e.WaitNodeLabel(server, addr)
				if old, err := dial(); err == nil {
					defer old.Close() //nolint:errcheck
					requireClosedConnection(t, old)
				}
				applyConfig(e, client, map[string]any{"serviceName": "/graph/Batch"})
				out = networktest.ReceivePayload(t, rc.receiver.Events)
				connect()
			}
			if profile == "encrypted" || resumed {
				notifyKeyChange := func() {
					t.Helper()
					if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: storage.SecretValueChanged{SecretNamePrev: "private", SecretNameNew: "private"}}}) {
						t.Fatal("missing secret change")
					}
				}
				next := rotate()
				notifyKeyChange()
				requireClosedConnection(t, a)
				e.WaitNodeLabel(server, addr)
				requireRejected := func() {
					t.Helper()
					c, err := dial()
					if err == nil {
						defer c.Close() //nolint:errcheck
						if !resumed {
							t.Fatal("full handshake accepted the old key")
						}
						// A resumed dial can send its request before the
						// server rejects the ticket. Read the response.
						_ = c.SetReadDeadline(time.Now().Add(time.Second))
						_, err = c.Read(reply[:])
					}
					if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatal("expected the server to reject the connection", err)
					}
				}
				requireRejected()
				applyConfig(e, client, map[string]any{"encryption": next})
				out = networktest.ReceivePayload(t, rc.receiver.Events)
				c := connect()
				if resumed {
					// Keep the key and disable tickets on the server. It closes
					// the next resumed request without a rejection record.
					applyConfig(e, server, map[string]any{"decryption": "mlkem768x25519plus.random.0s"})
					requireClosedConnection(t, c)
					e.WaitNodeLabel(server, addr)
					requireRejected()
					c = connect()
				}
				if profile == "encrypted-resumed" {
					secret, err := secrets.GetSecret("private", "server")
					if err != nil {
						t.Fatal(err)
					}
					secrets.SetSecret("private", storage.Secret{Value: secret.Value + "."}, "server")
					notifyKeyChange()
					requireClosedConnection(t, c)
					e.WaitNodeLabel(server, "invalid VLESS decryption key")
					requireRejected()
					secrets.SetSecret("private", secret, "server")
					notifyKeyChange()
					connect()
				}
			}
		})
	}
}

func TestRealityVisionXUDPReplacement(t *testing.T) {
	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("peer", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "client", "server")
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secrets.SetSecret("key", storage.Secret{Value: base64.RawURLEncoding.EncodeToString(key.Bytes())}, "server")
	sys := e2etest.NewDebugSystem()
	logs := logging.NewDebugLogFactory(128)
	rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	backend, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:18890")
	if err != nil {
		t.Fatal(err)
	}
	site := httptest.NewUnstartedServer(nil)
	_ = site.Listener.Close()
	site.Listener = backend
	site.StartTLS()
	defer site.Close()
	target, err := sys.OutNetwork.ListenUDP(t.Context(), "udp4", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close() //nolint:errcheck

	carrier := e.AddNode("almagest/OutNetwork", "carrier")
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	client := e.AddNode(vless.NodeTypeVlessClient, "client")
	sink := e.AddNode(rc.ClassName(), "sink")
	address := "127.0.0.1:18891"
	applyConfig(e, server, map[string]any{"address": address, "serverName": "relay.test", "security": "reality",
		"privateKeySecret": "key", "realityTarget": backend.Addr().String(), "udpEnabled": true,
		"users": []formular.ArrayElementValue{{ID: "one", Template: "user", Values: map[string]any{"uuidSecret": "peer", "flow": wire.FlowVision}}}})
	applyConfig(e, client, map[string]any{"address": address, "serverName": "relay.test", "security": "reality",
		"publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), "udpEnabled": true,
		"packetEncoding": "xudp", "uuidSecret": "peer", "flow": wire.FlowVision + "-udp443"})
	linkProxy := func() uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, carrier, "left", "Network", server, "right", "proxy")
	}
	proxy := linkProxy()
	e.MustAddTypedLinkByPortName(links.TypeNetwork, carrier, "left", "Network", server, "right", "listen")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, client, "left", "Network", sink, "right", "Network")
	linkClient := func() uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, carrier, "left", "Network", client, "right", "out")
	}
	route := linkClient()
	// Use the first published output, as an application can dial immediately.
	var out links.NetworkPayload
	select {
	case out = <-rc.receiver.Events:
		if out.Network == nil {
			t.Fatal("client published an empty initial output")
		}
	case <-time.After(time.Second):
		t.Fatal("client did not publish its network")
	}
	connect := func() net.Conn {
		t.Helper()
		e.WaitNodeLabel(server, address)
		conn, err := out.Network.Dial(t.Context(), "udp", target.LocalAddr().String())
		if err != nil {
			t.Fatal("dial packet target", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = target.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = conn.Write([]byte("ping")); err != nil {
			t.Fatal("write ping", err)
		}
		var data [16]byte
		n, from, err := target.ReadFrom(data[:])
		if err != nil || string(data[:n]) != "ping" {
			t.Fatal("target did not receive ping", err)
		}
		if _, err = target.WriteTo([]byte("pong"), from); err != nil {
			t.Fatal(err)
		}
		n, err = conn.Read(data[:])
		if err != nil || string(data[:n]) != "pong" {
			t.Fatal("client did not receive pong", err)
		}
		return conn
	}
	current := connect()
	e.Engine.RemoveLink("main", proxy)
	e.WaitNodeLabel(server, "waiting for proxy")
	_ = current.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := current.Read(make([]byte, 1)); err == nil {
		t.Fatal("read succeeded after server proxy removal")
	}
	linkProxy()
	current = connect()
	e.Engine.RemoveLink("main", route)
	e.WaitNodeLabel(client, "waiting for out")
	requireClosedConnection(t, current)
	linkClient()
	out = networktest.ReceivePayload(t, rc.receiver.Events)
	current = connect()
	secrets.SetSecret("peer", storage.Secret{Value: uuid.Must(uuid.NewV4()).String()}, "client", "server")
	changeCredential := func(node uint64) {
		t.Helper()
		if !engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: node, Payload: storage.SecretValueChanged{SecretNamePrev: "peer"}}}) {
			t.Fatal("credential change was not delivered")
		}
	}
	changeCredential(client)
	requireClosedConnection(t, current)
	changeCredential(server)
	out = networktest.ReceivePayload(t, rc.receiver.Events)
	connect()
}
