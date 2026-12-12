package vless_test

import (
	"testing"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	networknodes "github.com/asciimoth/almagest/lib/network"
	socksnodes "github.com/asciimoth/almagest/lib/socks"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/dnse2etest"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/formular"
)

func TestDNSOverVLESSNodes(t *testing.T) {
	for _, tc := range []struct{ transport, encoding string }{
		{transport: "raw", encoding: "native"},
		{transport: "ws", encoding: "xudp"},
		{transport: "xhttp", encoding: "packetaddr"},
	} {
		t.Run(tc.transport+"/"+tc.encoding, func(t *testing.T) {
			const name, ip = "stack.test.", "192.0.2.31"
			graph := newVLESSStack()
			address := graph.addVLESS(t, "carrier", "carrier", "service", stackLoopback, tc.transport, tc.encoding)
			port := e2etest.TestPort()
			dnsAddr := stackAddress(stackLoopback, port)
			graph.nodes["static DNS"] = map[string]any{
				"Class": dnsnodes.NodeTypeStaticDNS, "records": name + " A " + ip,
			}
			graph.nodes["DNS server"] = map[string]any{
				"Class":   dnsnodes.NodeTypeDNSServer,
				"Links":   []string{stackNetworkLink("Network", "service"), "DNS -> [static DNS] DNS"},
				"network": "udp4", "host": stackLoopback, "port": port,
			}
			graph.nodes["DNS client"] = map[string]any{
				"Class": dnsnodes.NodeTypeDNSClient, "Links": []string{stackNetworkLink("Network", "VLESS client")},
				"servers": []string{"udp://" + dnsAddr}, "requestTimeoutMS": 3000,
			}
			graph.nodes["DNS query"] = map[string]any{
				"Class": dnsnodes.NodeTypeDNSQuery, "Links": []string{"DNS -> [DNS client] DNS"},
				"name": name, "type": "A",
			}

			e := graph.start(t)
			waitVLESSStack(e, address)
			e.WaitNodeLabel(stackNode(e, "DNS server"), "listening "+dnsAddr)
			e.WaitNodeLabel(stackNode(e, "DNS client"), "1 DNS server")
			query := stackNode(e, "DNS query")
			e.SubscribeMenus(query)
			dns := dnse2etest.NewDNSOps(e)
			dns.WaitReady(query)
			dns.SendRequest(query)
			dns.WaitResponse(query, "NOERROR", name, ip)
		})
	}
}

func TestShadowsocksOverVLESSNodes(t *testing.T) {
	for _, tc := range []struct{ transport, encoding, cipher string }{
		{transport: "raw", encoding: "native", cipher: "aes-256-gcm"},
		{transport: "ws", encoding: "xudp", cipher: "chacha20-ietf-poly1305"},
	} {
		t.Run(tc.transport+"/"+tc.encoding, func(t *testing.T) {
			graph := newVLESSStack()
			address := graph.addVLESS(t, "carrier", "carrier", "transit", stackLoopback, tc.transport, tc.encoding)
			ssAddress := graph.addShadowsocks("VLESS client", "transit", "service", tc.cipher)
			target := graph.addHTTP("Shadowsocks client", "service", stackLoopback, t.Name())
			udpPort := graph.addUDPPing("Shadowsocks client", "service", t.Name())

			e := graph.start(t)
			waitVLESSStack(e, address)
			waitStackShadowsocks(e, ssAddress)
			checkStackHTTP(e, target, t.Name())
			checkStackUDPPing(e, udpPort, t.Name())
		})
	}
}

func TestVLESSOverShadowsocksNodes(t *testing.T) {
	for _, transport := range []string{"raw", "kcp"} {
		t.Run(transport, func(t *testing.T) {
			graph := newVLESSStack()
			ssAddress := graph.addShadowsocks("carrier", "carrier", "transit", "aes-256-gcm")
			address := graph.addVLESS(t, "Shadowsocks client", "transit", "service", stackLoopback, transport, "native")
			target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())
			udpPort := graph.addUDPPing("VLESS client", "service", t.Name())

			e := graph.start(t)
			waitStackShadowsocks(e, ssAddress)
			waitVLESSStack(e, address)
			checkStackHTTP(e, target, t.Name())
			checkStackUDPPing(e, udpPort, t.Name())
		})
	}
}

func TestVLESSOverObfs4Nodes(t *testing.T) {
	graph := newVLESSStack()
	graph.addObfs4("carrier", "carrier", 0)
	address := graph.addVLESS(t, "obfs4 client", "obfs4 server", "service", stackLoopback, "raw", "")
	target := graph.addHTTP("VLESS client", "service", stackLoopback, t.Name())

	e := graph.start(t)
	configureStackObfs4(e)
	waitVLESSStack(e, address)
	checkStackHTTP(e, target, t.Name())
}

func TestObfs4OverVLESSNodes(t *testing.T) {
	graph := newVLESSStack()
	address := graph.addVLESS(t, "carrier", "carrier", "transit", stackLoopback, "xhttp", "")
	graph.addObfs4("VLESS client", "transit", 1)
	target := graph.addHTTP("obfs4 client", "obfs4 server", stackLoopback, t.Name())

	e := graph.start(t)
	waitVLESSStack(e, address)
	configureStackObfs4(e)
	checkStackHTTP(e, target, t.Name())
}

func TestVLESSNodesWithNetworkRouter(t *testing.T) {
	graph := newVLESSStack()
	graph.nodes["router"] = map[string]any{
		"Class": networknodes.NodeTypeNetworkRouter,
		"Links": []string{stackNetworkLink("slot 1", "transit"), stackNetworkLink("slot 2", "service")},
		"rules": "TCP\nSLOT 1\n\nUDP\nSLOT 2",
	}
	address := graph.addVLESS(t, "carrier", "carrier", "router", stackLoopback, "raw", "xudp")
	target := graph.addHTTP("VLESS client", "transit", stackLoopback, t.Name())
	udpPort := graph.addUDPPing("VLESS client", "service", t.Name())

	e := graph.start(t)
	waitVLESSStack(e, address)
	checkStackHTTP(e, target, t.Name())
	checkStackUDPPing(e, udpPort, t.Name())
}

func (g *vlessStack) addShadowsocks(clientCarrier, serverCarrier, proxy, cipher string) string {
	const secret = "shadowsocks-stack-password"
	g.secrets.SetSecret(secret, storage.Secret{Value: "stack-test-password"}, "Shadowsocks client", "Shadowsocks server")
	address := stackAddress(stackLoopback, e2etest.TestPort())
	g.nodes["Shadowsocks client"] = map[string]any{
		"Class": socksnodes.NodeTypeShadowsocksClient, "Links": []string{stackNetworkLink("out", clientCarrier)},
		"address": address, "method": cipher, "passwordSecret": secret, "tcp": true, "udp": true,
	}
	g.nodes["Shadowsocks server"] = map[string]any{
		"Class":   socksnodes.NodeTypeShadowsocksServer,
		"Links":   []string{stackNetworkLink("listen", serverCarrier), stackNetworkLink("proxy", proxy)},
		"address": address, "method": cipher, "passwordSecret": secret, "tcp": true, "udp": true,
	}
	return address
}

func waitStackShadowsocks(e *e2etest.NodeE2E, address string) {
	e.T.Helper()
	e.WaitNodeLabel(stackNode(e, "Shadowsocks server"), address)
	e.WaitNodeLabel(stackNode(e, "Shadowsocks client"), address)
}

func (g *vlessStack) addObfs4(clientCarrier, serverCarrier string, iatMode int) {
	g.nodes["obfs4 client"] = map[string]any{
		"Class": "almagest/Obfs4Client", "Links": []string{stackNetworkLink("out", clientCarrier)}, "iatMode": iatMode,
	}
	g.nodes["obfs4 server"] = map[string]any{
		"Class": "almagest/Obfs4Server", "Links": []string{stackNetworkLink("out", serverCarrier)}, "iatMode": iatMode,
	}
}

func configureStackObfs4(e *e2etest.NodeE2E) {
	e.T.Helper()
	client, server := stackNode(e, "obfs4 client"), stackNode(e, "obfs4 server")
	e.SubscribeMenus(server)
	e.WaitNodeLabel(server, "ready")
	var cert string
	testkit.Eventually(e.T, func() bool {
		item, ok := e.MenuItem(server, "config", "cert")
		cert, _ = formular.StringValue(item.Value)
		return ok && cert != ""
	}, "generated obfs4 certificate")
	applyConfig(e, client, map[string]any{"cert": cert})
	e.WaitNodeLabel(client, "ready")
}
