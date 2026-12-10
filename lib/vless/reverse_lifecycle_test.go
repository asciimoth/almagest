package vless_test

import (
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestReverseNetworkLifecycle(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	network := e.DebugSystem.OutNetwork
	listener, err := e.DebugSystem.LocalNet().Listen(t.Context(), "tcp", "127.0.0.1:18908")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	const target = "service.test:8080"
	const portal = "127.0.0.1:18907"
	server := e.AddNode(vless.NodeTypeVlessServer, "portal")
	bridge := e.AddNode(vless.NodeTypeVlessClient, "bridge")
	transport := e.AddNode("almagest/OutNetwork", "transport")
	mapping := e.AddNode("almagest/PortMapping", "mapping")
	applyConfig(e, mapping, map[string]any{"listenHost": "service.test", "listenPort": 8080, "targetPort": 18908})
	isolated := e.AddNode("almagest/MockNetwork", "isolated")
	identities := map[string]string{}
	var rows []formular.ArrayElementValue
	for _, role := range []string{"access", "bridge", ""} {
		key := "secret-" + role
		id := uuid.Must(uuid.NewV4()).String()
		identities[role] = id
		owners := []string{"portal"}
		if role == "bridge" {
			owners = append(owners, "bridge")
		}
		e.Secrets.SetSecret(key, storage.Secret{Value: id}, owners...)
		rows = append(rows, formular.ArrayElementValue{ID: key, Template: "user", Values: map[string]any{"uuidSecret": key, "reverseRole": role}})
	}
	applyConfig(e, server, map[string]any{"users": rows, "address": portal, "tlsEnabled": false})
	applyConfig(e, bridge, map[string]any{"uuidSecret": "secret-bridge", "reverseEnabled": true, "address": portal, "tlsEnabled": false})
	attach := func(source, node uint64, port string) uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", node, "right", port)
	}
	attach(transport, server, "listen")
	attach(isolated, server, "proxy")
	publish := func() uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, bridge, "left", "Reverse", mapping, "right", "Network")
	}
	serviceLink := publish()
	// Services can listen before the transport exists.
	e.WaitNodeLabel(mapping, "tcp "+target)
	carrier := attach(transport, bridge, "out")
	e.WaitNodeLabel(server, portal)
	dial := func(role string) net.Conn {
		raw, err := network.Dial(t.Context(), "tcp", portal)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		client, err := wire.NewClient(identities[role], "", nil)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := client.DialConn(raw, M.ParseSocksaddr(target))
		if err != nil {
			return raw
		}
		return conn
	}
	echo := func() net.Conn {
		t.Helper()
		e.WaitNodeLabel(mapping, "tcp "+target)
		e.WaitNodeLabel(bridge, "reverse bridge connected")
		c := dial("access")
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err := c.Write([]byte("ok")); err != nil {
			t.Fatal("first write to ready bridge", err)
		}
		var data [2]byte
		if _, err := io.ReadFull(c, data[:]); err != nil || string(data[:]) != "ok" {
			t.Fatalf("first response from ready bridge: %q, %v", data, err)
		}
		return c
	}
	active := echo()
	// A valid access or forward credential cannot register a carrier.
	for _, id := range []string{identities["access"], identities[""], uuid.Must(uuid.NewV4()).String()} {
		raw, err := network.Dial(t.Context(), "tcp", portal)
		if err != nil {
			t.Fatal(err)
		}
		var header [19]byte
		identity := uuid.Must(uuid.FromString(id))
		copy(header[1:17], identity[:])
		header[18] = 4
		if _, err = raw.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		requireClosedConnection(t, raw)
		_ = raw.Close()
	}
	for _, role := range []string{"", "bridge"} {
		c := dial(role)
		_, _ = c.Write([]byte("no"))
		requireClosedConnection(t, c)
	}
	e.Engine.RemoveLink("main", carrier)
	e.WaitNodeLabel(bridge, "waiting for out")
	requireClosedConnection(t, active)
	e.WaitNodeLabel(mapping, "tcp "+target)
	attach(transport, bridge, "out")
	active = echo()
	e.Engine.RemoveLink("main", serviceLink)
	e.WaitNodeLabel(mapping, "waiting for network")
	requireClosedConnection(t, active)
	c := dial("access")
	_, _ = c.Write([]byte("no"))
	requireClosedConnection(t, c)
	publish()
	active = echo()
	applyConfig(e, bridge, map[string]any{"reverseEnabled": false})
	e.WaitNodeLabel(mapping, "waiting for network")
	requireClosedConnection(t, active)
	applyConfig(e, bridge, map[string]any{"reverseEnabled": true})
	active = echo()
	rows[0].Values["reverseRole"] = ""
	applyConfig(e, server, map[string]any{"users": rows})
	requireClosedConnection(t, active)
	e.WaitNodeLabel(server, portal)
	c = dial("access")
	_, _ = c.Write([]byte("no"))
	requireClosedConnection(t, c)
}

func TestReversePortOnLegacyPaste(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	const clipboard = `{"version":1,"nodes":[{"id":1,"class":"almagest/VlessClient",
 "config":{"reverseTarget":"old.service:80"},
 "left_ports":[{"id":2,"name":"Network","types":["almagest/network"]}],
 "right_ports":[{"id":3,"name":"out","types":["almagest/network"]},
                {"id":4,"name":"services","types":["almagest/network"]}]}]}`
	ids := e.Engine.Paste("main", clipboard)
	if len(ids) != 1 {
		t.Fatal("failed to paste client")
	}
	n, ok := e.Engine.NodeSnapshot("main", ids[0])
	if !ok || len(n.RightPorts) != 2 || len(n.LeftPorts) != 2 {
		t.Fatal("unexpected restored client ports", n)
	}
	e.NodePort(ids[0], "left", "Reverse")
	e.NodePort(ids[0], "right", "out")
	e.NodePort(ids[0], "right", "Bootstrap DNS")
	saved := savedShareNode(t, e.Engine, n.Name)
	if saved["reverseEnabled"] != true || saved["reverseTarget"] != nil {
		t.Fatal("legacy bridge settings did not migrate")
	}
}

func TestReverseBridgeRevocation(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	const service = "service.test:8080"
	const address = "127.0.0.1:18909"
	server := e.AddNode(vless.NodeTypeVlessServer, "portal")
	transport := e.AddNode("almagest/OutNetwork", "transport")
	isolated := e.AddNode("almagest/MockNetwork", "isolated")
	link := func(source uint64, output string, dest uint64, input string) {
		e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", output, dest, "right", input)
	}
	var rows []formular.ArrayElementValue
	var accessIDs [2]string
	var bridges [2]uint64
	var revokedID string
	for slot := range bridges {
		tag := strconv.Itoa(slot)
		name, access := "bridge-"+tag, "access-"+tag
		bridgeID := uuid.Must(uuid.NewV4()).String()
		if slot == 0 {
			revokedID = bridgeID
		}
		accessIDs[slot] = uuid.Must(uuid.NewV4()).String()
		e.Secrets.SetSecret(name, storage.Secret{Value: bridgeID}, "portal", name)
		e.Secrets.SetSecret(access, storage.Secret{Value: accessIDs[slot]}, "portal")
		rows = append(rows,
			formular.ArrayElementValue{ID: name, Template: "user", Values: map[string]any{"uuidSecret": name, "reverseRole": "bridge", "reverseTag": tag}},
			formular.ArrayElementValue{ID: access, Template: "user", Values: map[string]any{"uuidSecret": access, "reverseRole": "access", "reverseTag": tag}},
		)
		port := 18910 + slot
		listener, err := e.DebugSystem.LocalNet().Listen(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close() //nolint:errcheck
					var request [1]byte
					for {
						if _, err := io.ReadFull(conn, request[:]); err != nil {
							return
						}
						if _, err := conn.Write([]byte(tag)); err != nil {
							return
						}
					}
				}()
			}
		}()
		bridges[slot] = e.AddNode(vless.NodeTypeVlessClient, name)
		mapping := e.AddNode("almagest/PortMapping", "mapping-"+tag)
		applyConfig(e, bridges[slot], map[string]any{"uuidSecret": name, "reverseEnabled": true, "address": address, "tlsEnabled": false})
		applyConfig(e, mapping, map[string]any{"listenHost": "service.test", "listenPort": 8080, "targetPort": port})
		link(bridges[slot], "Reverse", mapping, "Network")
		e.WaitNodeLabel(mapping, "tcp "+service)
	}
	applyConfig(e, server, map[string]any{"users": rows, "address": address, "tlsEnabled": false})
	link(transport, "Network", server, "listen")
	link(isolated, "Network", server, "proxy")
	e.WaitNodeLabel(server, address)
	for _, bridge := range bridges {
		link(transport, "Network", bridge, "out")
		e.WaitNodeLabel(bridge, "reverse bridge connected")
	}
	dial := func(slot int) net.Conn {
		t.Helper()
		raw, err := e.DebugSystem.OutNetwork.Dial(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		client, err := wire.NewClient(accessIDs[slot], "", nil)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := client.DialEarlyConn(raw, M.ParseSocksaddr(service))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	exchange := func(conn net.Conn, want string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("?")); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != want {
			t.Fatalf("reply %q, want %q, error %v", reply, want, err)
		}
	}
	first, second := dial(0), dial(1)
	exchange(first, "0")
	exchange(second, "1")
	setBridgeOwners := func(owners ...string) {
		t.Helper()
		e.Secrets.SetSecret("bridge-0", storage.Secret{Value: revokedID}, owners...)
		if !e.Engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: storage.SecretValueChanged{SecretNamePrev: "bridge-0", SecretNameNew: "bridge-0"}}}) {
			t.Fatal("secret update was not delivered")
		}
	}
	setBridgeOwners("bridge-0")
	requireClosedConnection(t, first)
	unavailable := dial(0)
	_, _ = unavailable.Write([]byte("?"))
	requireClosedConnection(t, unavailable)
	exchange(second, "1")

	e.WaitNodeLabel(bridges[0], "connecting reverse bridge")
	setBridgeOwners("portal", "bridge-0")
	e.WaitNodeLabel(bridges[0], "reverse bridge connected")
	first = dial(0)
	exchange(first, "0")
	exchange(second, "1")

	// Remove the bridge row while its access row still names the same tag.
	rows = rows[1:]
	applyConfig(e, server, map[string]any{"users": rows})
	requireClosedConnection(t, first)
	unavailable = dial(0)
	_, _ = unavailable.Write([]byte("?"))
	requireClosedConnection(t, unavailable)
	exchange(second, "1")

	rows[0].Values["reverseTag"] = "1"
	applyConfig(e, server, map[string]any{"users": rows})
	exchange(dial(0), "1")
	exchange(second, "1")
}
