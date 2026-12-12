package vless_test

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	debugnodes "github.com/asciimoth/almagest/lib/debug"
	httpnodes "github.com/asciimoth/almagest/lib/http"
	networknodes "github.com/asciimoth/almagest/lib/network"
	socksnodes "github.com/asciimoth/almagest/lib/socks"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/httpe2etest"
	tunnodes "github.com/asciimoth/almagest/lib/tun"
	"github.com/asciimoth/almagest/lib/vless"
	wireguardnodes "github.com/asciimoth/almagest/lib/wireguard"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	wgdevice "github.com/asciimoth/wgo/device"
	"github.com/gofrs/uuid/v5"
)

const (
	stackLoopback = "127.0.0.1"
	stackClientIP = "10.38.0.1"
	stackServerIP = "10.38.0.2"
)

func TestHTTPOverVLESSNodes(t *testing.T) {
	for _, transport := range []string{"raw", "ws", "xhttp"} {
		t.Run(transport, func(t *testing.T) {
			graph := newVLESSStack()
			address := graph.addVLESS(t, "carrier", "carrier", "service", stackLoopback, transport, "")
			target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())

			e := graph.start(t)
			waitVLESSStack(e, address)
			checkStackHTTP(e, target, t.Name())
		})
	}
}

func TestNestedVLESSNodes(t *testing.T) {
	for _, tc := range []struct{ outer, outerEncoding, inner, innerEncoding string }{
		{outer: "raw", inner: "raw", innerEncoding: "native"},
		{outer: "ws", inner: "xhttp", innerEncoding: "xudp"},
		// mKCP needs the outer pair to relay UDP even for the HTTP request.
		{outer: "raw", outerEncoding: "xudp", inner: "kcp", innerEncoding: "packetaddr"},
		{outer: "ws", outerEncoding: "packetaddr", inner: "kcp", innerEncoding: "native"},
	} {
		t.Run(tc.inner+"_over_"+tc.outer, func(t *testing.T) {
			graph := newVLESSStack()
			outer := graph.addVLESSPair(t, "outer", "carrier", "carrier", "transit", stackLoopback, tc.outer, tc.outerEncoding)
			inner := graph.addVLESSPair(t, "inner", "outer client", "transit", "service", stackLoopback, tc.inner, tc.innerEncoding)
			target := graph.addHTTP("inner client", "service", stackLoopback, t.Name())
			udpPort := graph.addUDPPing("inner client", "service", t.Name())

			e := graph.start(t)
			waitVLESSPair(e, "outer", outer)
			waitVLESSPair(e, "inner", inner)
			checkStackHTTP(e, target, t.Name())
			checkStackUDPPing(e, udpPort, t.Name())
		})
	}
}

func TestSOCKSOverVLESSNodes(t *testing.T) {
	for _, gost := range []bool{false, true} {
		name := "connect"
		if gost {
			name = "gost_udp_tunnel"
		}
		t.Run(name, func(t *testing.T) {
			graph := newVLESSStack()
			// GOST carries UDP inside its SOCKS control stream. The VLESS
			// leg only needs to carry TCP in both cases.
			address := graph.addVLESS(t, "carrier", "carrier", "transit", stackLoopback, "ws", "")
			socksPort := graph.addSOCKS("VLESS client", "transit", "service", gost)
			target := graph.addHTTP("SOCKS client", "service", stackLoopback, t.Name())
			var udpPort int
			if gost {
				udpPort = graph.addUDPPing("SOCKS client", "service", t.Name())
			}

			e := graph.start(t)
			waitVLESSStack(e, address)
			waitStackSOCKS(e, socksPort)
			checkStackHTTP(e, target, t.Name())
			if gost {
				checkStackUDPPing(e, udpPort, t.Name())
			}
		})
	}
}

func TestVLESSOverSOCKSNodes(t *testing.T) {
	for _, tc := range []struct {
		name, transport string
		gost            bool
	}{
		{name: "tcp_connect", transport: "raw"},
		{name: "mkcp_udp_associate", transport: "kcp"},
		{name: "mkcp_gost_udp_tunnel", transport: "kcp", gost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := newVLESSStack()
			socksPort := graph.addSOCKS("carrier", "carrier", "transit", tc.gost)
			address := graph.addVLESS(t, "SOCKS client", "transit", "service", stackLoopback, tc.transport, "")
			target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())

			e := graph.start(t)
			waitStackSOCKS(e, socksPort)
			waitVLESSStack(e, address)
			checkStackHTTP(e, target, t.Name())
		})
	}
}

func TestWireGuardOverVLESSNodes(t *testing.T) {
	for _, tc := range []struct {
		transport, encoding string
	}{
		{transport: "raw", encoding: "xudp"},
		{transport: "ws", encoding: "packetaddr"},
	} {
		t.Run(tc.transport+"/"+tc.encoding, func(t *testing.T) {
			graph := newVLESSStack()
			address := graph.addVLESS(t, "carrier", "carrier", "transit", stackLoopback, tc.transport, tc.encoding)
			graph.addWireGuard(t, "VLESS client", "transit")
			target := graph.addHTTP("client VTun", "server VTun", stackServerIP, t.Name())

			e := graph.start(t)
			waitVLESSStack(e, address)
			waitStackWireGuard(e)
			checkStackHTTP(e, target, t.Name())
		})
	}
}

func TestVLESSOverWireGuardNodes(t *testing.T) {
	for _, transport := range []string{"raw", "kcp"} {
		t.Run(transport, func(t *testing.T) {
			graph := newVLESSStack()
			graph.addWireGuard(t, "carrier", "carrier")
			address := graph.addVLESS(t, "client VTun", "server VTun", "service", stackServerIP, transport, "")
			target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())

			e := graph.start(t)
			waitStackWireGuard(e)
			waitVLESSStack(e, address)
			checkStackHTTP(e, target, t.Name())
		})
	}
}

// Each segment has its own socket namespace, so a dial only reaches the
// application or the next proxy through the links in the graph.
type vlessStack struct {
	nodes   map[string]any
	secrets *e2etest.SecretsStorage
}

func newVLESSStack() *vlessStack {
	return &vlessStack{
		nodes: map[string]any{
			"carrier": map[string]any{"Class": networknodes.NodeTypeMockNetwork},
			"transit": map[string]any{"Class": networknodes.NodeTypeMockNetwork},
			"service": map[string]any{"Class": networknodes.NodeTypeMockNetwork},
		},
		secrets: e2etest.NewSecretsStorage(),
	}
}

func (g *vlessStack) start(t *testing.T) *e2etest.NodeE2E {
	t.Helper()
	e := e2etest.NewNodeE2EWithConfigAndSecrets(t, configer.NewMemory(map[string]any{"nodes": g.nodes}), g.secrets)
	t.Cleanup(func() {
		if t.Failed() {
			entries := e.LogFactory.Drain()
			for _, entry := range entries[max(0, len(entries)-30):] {
				t.Logf("%s %s", entry.Source.NodeClass, entry.Message)
			}
		}
	})
	return e
}

func (g *vlessStack) addVLESS(t *testing.T, clientCarrier, serverCarrier, proxy, host, transport, packetEncoding string) string {
	t.Helper()
	return g.addVLESSPair(t, "VLESS", clientCarrier, serverCarrier, proxy, host, transport, packetEncoding)
}

func (g *vlessStack) addVLESSPair(t *testing.T, name, clientCarrier, serverCarrier, proxy, host, transport, packetEncoding string) string {
	t.Helper()
	address := stackAddress(host, e2etest.TestPort())
	id, err := uuid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	clientName, serverName := name+" client", name+" server"
	secret := strings.ToLower(name) + "-stack-uuid"
	g.secrets.SetSecret(secret, storage.Secret{Value: id.String()}, clientName, serverName)
	client := map[string]any{
		"Class": vless.NodeTypeVlessClient, "Links": []string{stackNetworkLink("out", clientCarrier)},
		"address": address, "network": transport, "tlsEnabled": false, "uuidSecret": secret,
	}
	server := map[string]any{
		"Class":   vless.NodeTypeVlessServer,
		"Links":   []string{stackNetworkLink("listen", serverCarrier), stackNetworkLink("proxy", proxy)},
		"address": address, "network": transport, "tlsEnabled": false,
		"users": []any{map[string]any{"id": "peer", "uuidSecret": secret}},
	}
	if transport == "ws" || transport == "xhttp" {
		client["host"], server["host"] = "relay.test", "relay.test"
		client["path"], server["path"] = "/relay", "/relay"
	}
	if packetEncoding != "" {
		client["udpEnabled"], server["udpEnabled"] = true, true
		client["packetEncoding"] = packetEncoding
	}
	g.nodes[clientName] = client
	g.nodes[serverName] = server
	return address
}

func (g *vlessStack) addSOCKS(clientCarrier, serverCarrier, proxy string, gost bool) int {
	port := e2etest.TestPort()
	proxyURL := "socks5://" + stackAddress(stackLoopback, port)
	if gost {
		proxyURL += "?gost"
	}
	g.nodes["SOCKS client"] = map[string]any{
		"Class": socksnodes.NodeTypeSocksClient, "Links": []string{stackNetworkLink("out", clientCarrier)},
		"proxyURL": proxyURL,
	}
	g.nodes["SOCKS server"] = map[string]any{
		"Class":     socksnodes.NodeTypeSocksServer,
		"Links":     []string{stackNetworkLink("listen", serverCarrier), stackNetworkLink("proxy", proxy)},
		"socksHost": stackLoopback, "socksPort": port,
		"commands": map[string]any{"cmdUDPAssoc": !gost, "cmdGostUDPTun": gost, "cmdGostMuxBind": gost},
	}
	return port
}

func (g *vlessStack) addWireGuard(t *testing.T, clientCarrier, serverCarrier string) {
	t.Helper()
	clientKey, err := wgdevice.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := wgdevice.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	const clientSecret, serverSecret = "stack-wg-client", "stack-wg-server"
	g.secrets.SetSecret(clientSecret, storage.Secret{Value: clientKey.Base64()}, "WireGuard client")
	g.secrets.SetSecret(serverSecret, storage.Secret{Value: serverKey.Base64()}, "WireGuard server")
	port := e2etest.TestPort()
	// The client uses an ephemeral UDP socket. The server learns its
	// endpoint from the handshake, including when VLESS relays the datagrams.
	g.nodes["WireGuard client"] = map[string]any{
		"Class": wireguardnodes.NodeTypeWireGuard, "Links": []string{stackNetworkLink("Network", clientCarrier)},
		"privateKeySecret": clientSecret,
		"peers": []any{map[string]any{
			"id": "server", "publicKey": serverKey.PublicKey().Base64(), "allowedIPs": stackServerIP + "/32",
			"endpoint": stackAddress(stackLoopback, port),
		}},
	}
	g.nodes["WireGuard server"] = map[string]any{
		"Class": wireguardnodes.NodeTypeWireGuard, "Links": []string{stackNetworkLink("Network", serverCarrier)},
		"privateKeySecret": serverSecret, "listenPort": port,
		"peers": []any{map[string]any{
			"id": "client", "publicKey": clientKey.PublicKey().Base64(), "allowedIPs": stackClientIP + "/32",
		}},
	}
	g.nodes["client VTun"] = map[string]any{
		"Class": tunnodes.NodeTypeVTun, "Links": []string{"Tun -> [WireGuard client] Tun"}, "localAddrs": stackClientIP + "/24",
	}
	g.nodes["server VTun"] = map[string]any{
		"Class": tunnodes.NodeTypeVTun, "Links": []string{"Tun -> [WireGuard server] Tun"}, "localAddrs": stackServerIP + "/24",
	}
}

func (g *vlessStack) addHTTP(clientNetwork, serverNetwork, host, response string) string {
	port := e2etest.TestPort()
	address := stackAddress(host, port)
	g.nodes["HTTP server"] = map[string]any{
		"Class": httpnodes.NodeTypeHTTPServer, "Links": []string{stackNetworkLink("Network", serverNetwork)},
		"host": host, "port": port, "response": response,
	}
	g.nodes["HTTP client"] = map[string]any{
		"Class": httpnodes.NodeTypeHTTPClient, "Links": []string{stackNetworkLink("Network", clientNetwork)},
		"url": "http://" + address + "/stack",
	}
	return address
}

func (g *vlessStack) addUDPPing(clientNetwork, serverNetwork, payload string) int {
	port := e2etest.TestPort()
	g.nodes["UDP server"] = map[string]any{
		"Class": debugnodes.NodeTypeUDPPingServer, "Links": []string{stackNetworkLink("Network", serverNetwork)},
		"network": "udp4", "socket_mode": "listen", "local_host": stackLoopback, "local_port": port,
	}
	g.nodes["UDP client"] = map[string]any{
		"Class": debugnodes.NodeTypeUDPPingClient, "Links": []string{stackNetworkLink("Network", clientNetwork)},
		"network": "udp4", "socket_mode": "dial", "local_host": "0.0.0.0", "local_port": 0,
		"remote_host": stackLoopback, "remote_port": port,
		"payload": payload, "timeout_ms": 3000,
	}
	return port
}

func stackAddress(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func stackNetworkLink(port, node string) string {
	return fmt.Sprintf("%s -> [%s] Network", port, node)
}

func stackNode(e *e2etest.NodeE2E, name string) uint64 {
	e.T.Helper()
	return testkit.NodeIDByName(e.T, e.Engine, e2etest.E2EWorkspace, name)
}

func waitVLESSStack(e *e2etest.NodeE2E, address string) {
	e.T.Helper()
	waitVLESSPair(e, "VLESS", address)
}

func waitVLESSPair(e *e2etest.NodeE2E, name, address string) {
	e.T.Helper()
	e.WaitNodeLabel(stackNode(e, name+" server"), address)
	e.WaitNodeLabel(stackNode(e, name+" client"), address)
}

func waitStackSOCKS(e *e2etest.NodeE2E, port int) {
	e.T.Helper()
	server := stackNode(e, "SOCKS server")
	e.SubscribeMenus(server)
	httpe2etest.NewHTTPOps(e).WaitSocksLog(server, "socks listening on "+stackAddress(stackLoopback, port))
}

func waitStackWireGuard(e *e2etest.NodeE2E) {
	e.T.Helper()
	e.WaitNodeLabel(stackNode(e, "WireGuard server"), "up")
	e.WaitNodeLabel(stackNode(e, "WireGuard client"), "up")
}

func checkStackHTTP(e *e2etest.NodeE2E, address, response string) {
	e.T.Helper()
	client, server := stackNode(e, "HTTP client"), stackNode(e, "HTTP server")
	e.SubscribeMenus(client, server)
	h := httpe2etest.NewHTTPOps(e)
	h.WaitServerListening(server, address)
	h.WaitClientReady(client)
	h.AssertClientRequestReturns(client, response, 20*time.Second)
	h.WaitServerLog(server, "GET /stack")
}

func checkStackUDPPing(e *e2etest.NodeE2E, port int, payload string) {
	e.T.Helper()
	client := stackNode(e, "UDP client")
	e.WaitNodeLabel(stackNode(e, "UDP server"), "udp4/listen "+stackAddress(stackLoopback, port))
	e.WaitNodeLabel(client, "ready")
	e.SendNodeFormularMsg(e2etest.E2EWorkspace, client, formular.ButtonPressMessage{
		MessageBase: e2etest.FormMessageBase(formular.MessageButtonPress, client),
		BlockID:     "config", ButtonID: "send",
	})
	e.WaitNodeLabel(client, "ok")
	e.AssertDebugLog(debugnodes.NodeTypeUDPPingClient, "complete: pong:"+payload)
}
