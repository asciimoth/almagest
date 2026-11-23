package vless_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFallbackPortOnLegacyPaste(t *testing.T) {
	e := e2etest.NewNodeE2E(t)
	// Clipboards save the actual ports that existed when the node was copied.
	const clipboard = `{"version":1,"nodes":[{"id":1,"class":"almagest/VlessServer",
		"right_ports":[{"id":2,"name":"listen","types":["almagest/network"]},
		               {"id":3,"name":"proxy","types":["almagest/network"]}]}]}`
	ids := e.Engine.Paste("main", clipboard)
	if len(ids) != 1 {
		t.Fatalf("pasted %d servers, want one", len(ids))
	}
	source := e.AddNode("almagest/OutNetwork", "source")
	for _, port := range []string{"listen", "proxy", "fallback"} {
		e.MustAddTypedLinkByPortName(links.TypeNetwork, source, "left", "Network", ids[0], "right", port)
	}
}

func TestFallbackNetworkLifecycle(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	policies := testkit.NewTLSConfigStorage(nil)
	policies.SetLocalCA(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	secrets := e2etest.NewSecretsStorage()
	identity := uuid.Must(uuid.NewV4()).String()
	secrets.SetSecret("peer", storage.Secret{Value: identity}, "server")
	sys := e2etest.NewDebugSystem()
	logs := logging.NewDebugLogFactory(128)
	engine, err := almagest.BuildEngine(t.Context(), nil, logs, sys, nil, nil, secrets, policies, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	const address = "127.0.0.1:18893"
	target, err := sys.OutNetwork.Listen(t.Context(), "tcp", "127.0.0.1:18894")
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
			go func() { defer func() { _ = c.Close() }(); _, _ = io.Copy(c, c) }()
		}
	}() //nolint:errcheck
	server := e.AddNode(vless.NodeTypeVlessServer, "server")
	transport := e.AddNode("almagest/OutNetwork", "transport")
	backend := e.AddNode("almagest/OutNetwork", "fallback network")
	e.SubscribeMenus(server)
	row := formular.ArrayElementValue{ID: "web", Template: "fallback", Values: map[string]any{"dest": "127.0.0.1:18894"}}
	applyConfig(e, server, map[string]any{"address": address, "serverName": "fallback.test", "users": []formular.ArrayElementValue{{ID: "peer", Template: "user", Values: map[string]any{"uuidSecret": "peer"}}}, "fallbacks": []formular.ArrayElementValue{row}})
	e.MustAddTypedLinkByPortName(links.TypeNetwork, transport, "left", "Network", server, "right", "listen")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, transport, "left", "Network", server, "right", "proxy")
	e.WaitNodeLabel(server, "waiting for fallback")
	attach := func() uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, backend, "left", "Network", server, "right", "fallback")
	}
	fallback := attach()
	e.WaitNodeLabel(server, address)
	dial := func(authenticated bool) net.Conn {
		t.Helper()
		raw, err := sys.OutNetwork.Dial(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		secure := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: "fallback.test"})
		if err := secure.HandshakeContext(t.Context()); err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
		var conn net.Conn = secure
		if authenticated {
			client, _ := wire.NewClient(identity, "", nil)
			conn, err = client.DialConn(secure, M.ParseSocksaddr("127.0.0.1:18894"))
			if err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { _ = raw.Close() })
		return conn
	}
	roundTrip := func(c net.Conn) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("echo")); err != nil {
			t.Fatal(err)
		}
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "echo" {
			t.Fatal("echo", err)
		}
	}
	a, b := dial(false), dial(true)
	roundTrip(a)
	roundTrip(b)
	// A stable service and cosmetic row changes must retain active traffic.
	row.ID = "renamed"
	applyConfig(e, server, map[string]any{"fallbacks": []formular.ArrayElementValue{row}})
	roundTrip(a)
	roundTrip(b)
	applyConfig(e, server, map[string]any{"tlsEnabled": false})
	e2etest.Eventually(t, func() bool {
		item, ok := e.MenuItem(server, "config", "configError")
		return ok && strings.Contains(item.Text, "fallback routing requires")
	}, "incompatible edit rejected")
	roundTrip(a)
	e.Engine.RemoveLink("main", fallback)
	e.WaitNodeLabel(server, "waiting for fallback")
	requireClosedConnection(t, a)
	requireClosedConnection(t, b)
	// Clearing the last rule restores ordinary VLESS service without a
	// fallback link. Link changes must leave that service running.
	applyConfig(e, server, map[string]any{"fallbacks": []formular.ArrayElementValue{}})
	e.WaitNodeLabel(server, address)
	b = dial(true)
	roundTrip(b)
	fallback = attach()
	roundTrip(b)
	e.Engine.RemoveLink("main", fallback)
	roundTrip(b)
	attach()
	applyConfig(e, server, map[string]any{"fallbacks": []formular.ArrayElementValue{row}})
	requireClosedConnection(t, b)
	e.WaitNodeLabel(server, address)
	a = dial(false)
	roundTrip(a)
	// Config replacement closes fallback sessions, even with the same service.
	row.Values["xver"] = 1
	applyConfig(e, server, map[string]any{"fallbacks": []formular.ArrayElementValue{row}})
	requireClosedConnection(t, a)
	e.WaitNodeLabel(server, address)
	row.Values["xver"] = 0
	applyConfig(e, server, map[string]any{"fallbacks": []formular.ArrayElementValue{row}})
	e.WaitNodeLabel(server, address)
	a = dial(false)
	roundTrip(a)
	pending, err := sys.OutNetwork.Dial(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close() //nolint:errcheck
	secrets.SetSecret("peer", storage.Secret{Value: identity}, "other")
	notify := func() {
		t.Helper()
		if !engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: server, Payload: storage.SecretValueChanged{SecretNamePrev: "peer", SecretNameNew: "peer"}}}) {
			t.Fatal("secret change not delivered")
		}
	}
	notify()
	e.WaitNodeLabel(server, "no usable UUID secrets")
	requireClosedConnection(t, a)
	requireClosedConnection(t, pending)
	secrets.SetSecret("peer", storage.Secret{Value: identity}, "server")
	notify()
	e.WaitNodeLabel(server, address)
	uri, err := vless.RunShareAction(engine, "vless_export", vless.ShareAction{Node: server, ShareOptions: vless.ShareOptions{Endpoint: "peer.test:443", Row: "peer"}})
	if err != nil || !strings.HasPrefix(uri, "vless://") || strings.Contains(uri, "18894") {
		t.Fatal("server fallback settings blocked client share export", err)
	}
	saved := configer.NewMemory(nil)
	if err := engine.SaveConfig(saved); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(saved.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"fallbacks"`) || strings.Contains(string(raw), identity) {
		t.Fatal("incorrect fallback persistence")
	}
	// Restore the full graph, including the fallback port and rules.
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	restoredLogs := logging.NewDebugLogFactory(64)
	restored, err := almagest.BuildEngine(t.Context(), saved, restoredLogs, sys, nil, nil, secrets, policies, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close() //nolint:errcheck
	restoredE := e2etest.NewNodeE2EFromEngine(t, restored, restoredLogs, sys, secrets)
	restoredE.WaitNodeLabel(testkit.NodeIDByName(t, restored, "main", "server"), address)
	roundTrip(dial(false))
	roundTrip(dial(true))
}
