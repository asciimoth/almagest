package socksnodes_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/testkit/sockstest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/socksgo"
	"github.com/asciimoth/socksgo/protocol"
)

const testNativeNetworkNodeType = "test/NativeNetwork"

type socksServerE2E struct {
	*NodeE2E
}

func TestSocksServerE2EConnect(t *testing.T) {
	e := newNativeSocksServerE2E(t)
	out := e.AddNode(testNativeNetworkNodeType, "native")
	socksPort := httpTestPort()
	httpPort := httpTestPort()
	server := e.addHTTPServer("target", httpPort)
	socks := e.addSocksServer("socks", socksPort, nil)
	e.SubscribeMenus(server, socks)

	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", server, "right", "Network")
	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", socks, "right", "listen")
	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", socks, "right", "proxy")

	e.waitSocksLog(socks, fmt.Sprintf("socks listening on 127.0.0.1:%d", socksPort))
	body := e.waitSocksHTTPGet(socksPort, httpPort, nil)
	if body != "Debug http server response" {
		t.Fatalf("response body = %q, want debug response", body)
	}
	e.AssertDebugLog(NodeTypeSocksServer, "connect")
}

func TestSocksServerE2EUserPassAuth(t *testing.T) {
	e := newNativeSocksServerE2E(t)
	out := e.AddNode(testNativeNetworkNodeType, "native")
	socksPort := httpTestPort()
	httpPort := httpTestPort()
	server := e.addHTTPServer("target", httpPort)
	socks := e.addSocksServer("socks", socksPort, []sockstest.User{
		{ID: "user-1", Username: "alice", Password: "secret"},
		{ID: "user-2", Username: "alice", Password: "alternate"},
	})
	e.SubscribeMenus(server, socks)

	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", server, "right", "Network")
	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", socks, "right", "listen")
	e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", socks, "right", "proxy")
	e.waitSocksLog(socks, fmt.Sprintf("socks listening on 127.0.0.1:%d", socksPort))

	e.waitSocksHTTPGetFailure(socksPort, httpPort, (&protocol.AuthMethods{}).Add(&protocol.PassAuthMethod{User: "alice", Pass: "wrong"}))
	body := e.waitSocksHTTPGet(socksPort, httpPort, (&protocol.AuthMethods{}).Add(&protocol.PassAuthMethod{User: "alice", Pass: "secret"}))
	if body != "Debug http server response" {
		t.Fatalf("response body = %q, want debug response", body)
	}
	body = e.waitSocksHTTPGet(socksPort, httpPort, (&protocol.AuthMethods{}).Add(&protocol.PassAuthMethod{User: "alice", Pass: "alternate"}))
	if body != "Debug http server response" {
		t.Fatalf("response body = %q, want debug response", body)
	}
}

func TestSocksServerFormRejectsSamePlainAndWebSocketAddress(t *testing.T) {
	e := newSocksServerE2E(t)
	socksPort := httpTestPort()
	socks := e.addSocksServer("socks", socksPort, nil)
	e.SubscribeMenus(socks)

	e.Engine.SendNodeFormularMsg(E2EWorkspace, socks, formular.FormApplyMessage{
		MessageBase: FormMessageBase(formular.MessageFormApply, socks),
		BlockID:     "config",
		Values: map[string]any{
			"socksHost": "127.0.0.1",
			"socksPort": socksPort,
			"wsHost":    "127.0.0.1",
			"wsPort":    socksPort,
			"wsPath":    "/ws",
		},
	})

	Eventually(t, func() bool {
		item, ok := e.MenuItem(socks, "config", "socksPort")
		return ok && item.Field != nil && item.Status == formular.StatusError
	}, "same listen address validation")
	e.AssertNodeLabel(socks, fmt.Sprintf("127.0.0.1:%d", socksPort))
}

func TestSocksServerFieldValidationReportsStatus(t *testing.T) {
	e := newSocksServerE2E(t)
	socksPort := httpTestPort()
	socks := e.addSocksServer("socks", socksPort, nil)
	e.SubscribeMenus(socks)

	e.Engine.SendNodeFormularMsg(E2EWorkspace, socks, formular.FieldValidateMessage{
		MessageBase: formular.MessageBase{
			Type:            formular.MessageFieldValidate,
			MenuID:          pasta.NodeMenuID(socks),
			MenuGeneration:  1,
			BlockGeneration: 1,
		},
		Field: formular.FieldRef{BlockID: "config", FieldID: "socksPort"},
		Value: socksPort,
	})

	Eventually(t, func() bool {
		item, ok := e.MenuItem(socks, "config", "socksPort")
		return ok && item.Field != nil && item.Status == formular.StatusOK
	}, "socks port validation status")
}

func newSocksServerE2E(t *testing.T) *socksServerE2E {
	t.Helper()
	return &socksServerE2E{NodeE2E: NewNodeE2E(t)}
}

func newNativeSocksServerE2E(t *testing.T) *socksServerE2E {
	t.Helper()
	pool := newE2ETestDebugPool(t)
	logf := NewDebugLogFactory(16384)
	engine, err := BuildEngine(
		context.Background(),
		configer.NewMemory(nil),
		logf,
		newE2EDebugSystem(),
		nil,
		nil, nil,
		nil,

		[]pasta.NodeClass{testNativeNetworkClass{}},
		pool,
		true)

	if err != nil {
		t.Fatalf("BuildEngine error = %v, want nil", err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("engine.Close error = %v, want nil", err)
		}
	})
	return &socksServerE2E{NodeE2E: NewNodeE2EFromEngine(t, engine, logf, nil, nil)}
}

type testNativeNetworkClass struct{}

func (testNativeNetworkClass) ClassName() string        { return testNativeNetworkNodeType }
func (testNativeNetworkClass) ShortDescription() string { return "Native network" }
func (testNativeNetworkClass) LongDescription() string  { return "Test-only native network source." }
func (testNativeNetworkClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, InitialPorts: []pasta.Port{NetworkPort("left", "Network")}}
}
func (testNativeNetworkClass) NewNode(configer.Config, ...*pasta.NodeClassState) (pasta.Node, error) {
	return &testNativeNetworkNode{}, nil
}

type testNativeNetworkNode struct {
	pasta.BasicNode
	w    *pasta.Workspace
	id   uint64
	port uint64
	net  gonnect.Network
}

func (n *testNativeNetworkNode) OnInit(w *pasta.Workspace, _ pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.w = w
	n.id = id
	n.net = gonnect.DefaultNetwork(nil)
	if restored != nil && len(restored.LeftPorts) > 0 {
		n.port = restored.LeftPorts[0]
	}
	if err := n.w.SetNodePrimaryLocked(n.id, TypeNetwork); err != nil {
		return err
	}
	return n.w.SetNodeLabelLocked(n.id, "native")
}

func (n *testNativeNetworkNode) OnReady() error {
	n.sendAll()
	return nil
}

func (n *testNativeNetworkNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	if port != n.port || portDirection != "left" || linkType != TypeNetwork {
		return pasta.LinkTypeErr(linkType)
	}
	return nil
}

func (n *testNativeNetworkNode) OnLinkAdd(link, port uint64, linkType, portDirection string) error {
	if port == n.port && portDirection == "left" && linkType == TypeNetwork {
		n.sendToLink(link)
	}
	return nil
}

func (n *testNativeNetworkNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.port && receiverPortDirection == "left" && linkType == TypeNetwork {
		n.sendToLink(event.Link)
	}
	return nil
}

func (n *testNativeNetworkNode) sendAll() {
	snapshot, ok := n.w.PortSnapshotLocked(n.port)
	if !ok {
		return
	}
	for _, link := range snapshot.Links {
		n.sendToLink(link)
	}
}

func (n *testNativeNetworkNode) sendToLink(link uint64) {
	wrapper := gonnect.DetachNetwork(n.net, nil, nil)
	BindNetworkResource(n.w, n.id, link, wrapper)
	n.w.EmitEventLocked(n.id, link, NetworkPayload{Network: wrapper})
}

func (e *socksServerE2E) addHTTPServer(name string, port int) uint64 {
	e.T.Helper()
	id := e.AddNode(NodeTypeHTTPServer, name)
	e.Engine.SendNodeFormularMsg(E2EWorkspace, id, formular.FormApplyMessage{
		MessageBase: FormMessageBase(formular.MessageFormApply, id),
		BlockID:     "listen",
		Values: map[string]any{
			"host": "127.0.0.1",
			"port": port,
		},
	})
	e.WaitNodeLabel(id, fmt.Sprintf("127.0.0.1:%d", port))
	return id
}

func (e *socksServerE2E) addSocksServer(name string, port int, users []sockstest.User) uint64 {
	e.T.Helper()
	id := e.AddNode(NodeTypeSocksServer, name)
	values := map[string]any{
		"socksHost": "127.0.0.1",
		"socksPort": port,
		"wsHost":    "",
		"wsPort":    0,
		"wsPath":    "/socks",
	}
	if users != nil {
		values["users"] = sockstest.ServerUserValues(users)
	}
	e.Engine.SendNodeFormularMsg(E2EWorkspace, id, formular.FormApplyMessage{
		MessageBase: FormMessageBase(formular.MessageFormApply, id),
		BlockID:     "config",
		Values:      values,
	})
	e.WaitNodeLabel(id, fmt.Sprintf("127.0.0.1:%d", port))
	return id
}

func (e *socksServerE2E) waitSocksLog(socks uint64, wantPart string) {
	e.T.Helper()
	Eventually(e.T, func() bool {
		item, ok := e.MenuItem(socks, "logs", "worker")
		if !ok {
			return false
		}
		for _, line := range item.Logs {
			if strings.Contains(line.Text, wantPart) {
				return true
			}
		}
		return false
	}, "socks log containing %q", wantPart)
}

func (e *socksServerE2E) waitSocksHTTPGet(socksPort, httpPort int, auth *protocol.AuthMethods) string {
	e.T.Helper()
	var body string
	var err error
	deadline := time.Now().Add(10 * time.Second)
	for {
		body, err = socksHTTPGet(socksPort, httpPort, auth)
		if err == nil {
			return body
		}
		if time.Now().After(deadline) {
			e.T.Fatalf("timed out waiting for socks HTTP GET via %d to %d, last error: %v", socksPort, httpPort, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *socksServerE2E) waitSocksHTTPGetFailure(socksPort, httpPort int, auth *protocol.AuthMethods) {
	e.T.Helper()
	Eventually(e.T, func() bool {
		_, err := socksHTTPGet(socksPort, httpPort, auth)
		return err != nil && !strings.Contains(err.Error(), "connection refused")
	}, "socks HTTP GET failure via %d to %d", socksPort, httpPort)
}

func socksHTTPGet(socksPort, httpPort int, auth *protocol.AuthMethods) (string, error) {
	client := &socksgo.Client{
		SocksVersion:     "5",
		ProxyAddr:        fmt.Sprintf("127.0.0.1:%d", socksPort),
		Auth:             auth,
		Filter:           func(_, _ string) bool { return false },
		HandshakeTimeout: 500 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
	if err != nil {
		return "", err
	}
	defer conn.Close() //nolint:errcheck
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", httpPort); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close() //nolint:errcheck
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func TestSocksProxyDefaultListenHostBind(t *testing.T) {
	for _, class := range []string{NodeTypeSocksServer, NodeTypeLocalProxy} {
		t.Run(class, func(t *testing.T) {
			e := newLocalProxyE2E(t)
			port := httpTestPort()
			node := e.AddNode(class, "socks")
			e.SubscribeMenus(node)
			out := e.AddNode("almagest/OutNetwork", "out")
			e.MustAddTypedLinkByPortName(TypeNetwork, out, "left", "Network", node, "right", "proxy")
			client := &socksgo.Client{
				SocksVersion: "5", ProxyAddr: fmt.Sprintf("127.0.0.1:%d", port),
				Filter: func(_, _ string) bool { return false },
				Dialer: e.sys.LocalNet().Dial,
			}
			if class == NodeTypeSocksServer {
				native := e.AddNode(testNativeNetworkNodeType, "listen")
				e.MustAddTypedLinkByPortName(TypeNetwork, native, "left", "Network", node, "right", "listen")
				client.Dialer = nil
			}
			e.Engine.SendNodeFormularMsg(E2EWorkspace, node, formular.FormApplyMessage{
				MessageBase: FormMessageBase(formular.MessageFormApply, node), BlockID: "config",
				Values: map[string]any{"socksHost": "127.0.0.1", "socksPort": port, "defaultListenHost": "::"},
			})
			e.waitSocksLog(node, "socks listening on "+client.ProxyAddr)
			for _, tc := range []struct{ request, wantHost string }{
				{"0.0.0.0:0", "::1"},
				{"127.0.0.1:0", "127.0.0.1"},
			} {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				ln, err := client.Listen(ctx, "tcp", tc.request)
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				addr := ln.Addr().String()
				if err := ln.Close(); err != nil {
					t.Fatal(err)
				}
				host, port, err := net.SplitHostPort(addr)
				if err != nil || host != tc.wantHost || port == "0" {
					t.Fatalf("BIND %s returned %s, want host %s and an assigned port", tc.request, addr, tc.wantHost)
				}
			}
			item, ok := e.MenuItem(node, "config", "defaultListenHost")
			if !ok || item.Value != "::" {
				t.Fatalf("configured menu value = %v, want ::", item.Value)
			}
		})
	}
}
