package vless_test

import (
	"strings"
	"sync/atomic"
	"testing"

	almagest "github.com/asciimoth/almagest/lib"
	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/configer/configer"
	gonnectdns "github.com/asciimoth/gonnect/dns"
	"github.com/asciimoth/pasta/pasta"
	"github.com/miekg/dns"
)

type bootstrapDNSWithReadiness struct {
	gonnectdns.Interface
	up atomic.Bool
}

func (d *bootstrapDNSWithReadiness) IsUp() (bool, error) { return d.up.Load(), nil }
func (*bootstrapDNSWithReadiness) Close() error          { return nil }

func TestVLESSBootstrapDNSLinkLifecycle(t *testing.T) {
	const address = "127.0.0.1:443"
	sys := e2etest.NewDebugSystem()
	packet, err := sys.OutNetwork.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	resolverURL := "udp://" + packet.LocalAddr().String()
	queries := make(chan dns.Question, 8)
	resolver := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if len(q.Question) == 1 {
			queries <- q.Question[0]
		}
		if err := w.WriteMsg(new(dns.Msg).SetReply(q)); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan error, 1)
	started := make(chan struct{})
	resolver.NotifyStartedFunc = func() { close(started) }
	go func() { done <- resolver.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-done:
		_ = packet.Close()
		t.Fatalf("start DNS server: %v", err)
	}
	t.Cleanup(func() {
		if err := resolver.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	secrets := e2etest.NewSecretsStorage()
	secrets.SetSecret("peer", storage.Secret{Value: "00112233-4455-4677-8899-aabbccddeeff"}, "client")
	logs := logging.NewDebugLogFactory(128)
	rc := receiverClass{&receiver{Receiver: networktest.NewReceiver(32)}}
	cfg := configer.NewMemory(map[string]any{"nodes": map[string]any{
		"carrier":  map[string]any{"Class": "almagest/MockNetwork"},
		"out":      map[string]any{"Class": "almagest/OutNetwork"},
		"resolver": map[string]any{"Class": dnsnodes.NodeTypeDNSClient, "servers": resolverURL},
		"client": map[string]any{"Class": vless.NodeTypeVlessClient, "address": address, "serverName": "inner.test",
			"uuidSecret": "peer", "echConfigList": "config.test+bootstrap-dns",
			"Links": []string{"out -> [carrier] Network", "Bootstrap DNS -> [resolver] DNS"}},
	}})
	engine, err := almagest.BuildEngine(t.Context(), cfg, logs, sys, nil, nil, secrets, nil, []pasta.NodeClass{rc}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close() //nolint:errcheck
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, secrets)
	client := testkit.NodeIDByName(t, engine, "main", "client")
	upstream := testkit.NodeIDByName(t, engine, "main", "out")
	dnsNode := testkit.NodeIDByName(t, engine, "main", "resolver")
	sink := e.AddNode(rc.ClassName(), "sink")
	e.MustAddTypedLinkByPortName(links.TypeNetwork, client, "left", "Network", sink, "right", "Network")
	e.WaitNodeLabel(client, "waiting for Bootstrap DNS")
	networktest.AssertNoEvent(t, rc.receiver.Events)
	connectResolver := func() uint64 {
		return e.MustAddTypedLinkByPortName(links.TypeNetwork, upstream, "left", "Network", dnsNode, "right", "Network")
	}
	dial := func(output links.NetworkPayload, name string) {
		t.Helper()
		conn, err := output.Network.Dial(t.Context(), "tcp", "destination.test:80")
		if err == nil {
			_ = conn.Close()
			t.Fatal("dial succeeded without an ECH config")
		}
		if !strings.Contains(err.Error(), "no usable ECH config list") {
			t.Fatalf("dial error = %v", err)
		}
		select {
		case question := <-queries:
			if question != (dns.Question{Name: name, Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}) {
				t.Fatalf("DNS question = %+v", question)
			}
		default:
			t.Fatal("dial did not send an HTTPS DNS query")
		}
	}
	dnsTransport := connectResolver()
	// MockNetwork is isolated from OutNetwork, which hosts the DNS server.
	first := networktest.ReceivePayload(t, rc.receiver.Events)
	dial(first, "config.test.")
	engine.RemoveLink("main", dnsTransport)
	e.WaitNodeLabel(client, "waiting for Bootstrap DNS")
	if links.NetworkIsReady(first.Network) {
		t.Fatal("the client kept its output when the DNS provider became unavailable")
	}
	dnsTransport = connectResolver()
	second := networktest.ReceivePayload(t, rc.receiver.Events)
	dial(second, "config.test.")
	port, ok := engine.PortSnapshot("main", e.NodePort(client, "right", "Bootstrap DNS"))
	if !ok || len(port.Links) != 1 {
		t.Fatal("the restored Bootstrap DNS port has no resolver link")
	}
	engine.RemoveLink("main", port.Links[0])
	e.WaitNodeLabel(client, "waiting for Bootstrap DNS")
	if links.NetworkIsReady(second.Network) {
		t.Fatal("the client kept its output after the DNS link was removed")
	}
	bootstrapLink := e.MustAddTypedLinkByPortName(dnsnodes.TypeDNS, dnsNode, "left", "DNS", client, "right", "Bootstrap DNS")
	dial(networktest.ReceivePayload(t, rc.receiver.Events), "config.test.")

	// An explicit resolver URL uses the carrier. Give that route access to the
	// DNS server while leaving the dedicated DNS path attached.
	carrierPort, ok := engine.PortSnapshot("main", e.NodePort(client, "right", "out"))
	if !ok || len(carrierPort.Links) != 1 {
		t.Fatal("the restored out port has no carrier link")
	}
	engine.RemoveLink("main", carrierPort.Links[0])
	e.WaitNodeLabel(client, "waiting for out")
	applyConfig(e, client, map[string]any{"echConfigList": "legacy.test+" + resolverURL})
	e.MustAddTypedLinkByPortName(links.TypeNetwork, upstream, "left", "Network", client, "right", "out")
	legacy := networktest.ReceivePayload(t, rc.receiver.Events)
	dial(legacy, "legacy.test.")
	engine.RemoveLink("main", dnsTransport)
	e.WaitNodeLabel(client, address)
	if !links.NetworkIsReady(legacy.Network) {
		t.Fatal("the unused DNS provider invalidated the URL-based runtime")
	}
	dial(legacy, "legacy.test.")

	// A separate XHTTP download can require the DNS port on its own.
	applyConfig(e, client, map[string]any{
		"network": "xhttp", "host": "inner.test", "xhttpMode": "stream-up", "alpn": "h2", "echConfigList": "",
		"downloadSecurity": "tls", "downloadServerName": "download.test", "downloadECHConfigList": "bootstrap-dns",
	})
	e.WaitNodeLabel(client, "waiting for Bootstrap DNS")
	if links.NetworkIsReady(legacy.Network) {
		t.Fatal("previous output survived the switch to download ECH discovery")
	}
	connectResolver()
	e.WaitNodeLabel(client, address)
	if output := networktest.ReceivePayload(t, rc.receiver.Events); !links.NetworkIsReady(output.Network) {
		t.Fatal("download ECH discovery did not restore the output")
	}

	// A provider may keep its DNS object while reporting changes in readiness.
	readyDNS := &bootstrapDNSWithReadiness{}
	emit := func(up bool) {
		readyDNS.up.Store(up)
		rc.receiver.workspace.EmitEvent(dnsNode, bootstrapLink, dnsnodes.DNSPayload{DNS: readyDNS})
	}
	emit(true)
	output := networktest.ReceivePayload(t, rc.receiver.Events)
	emit(true)
	networktest.AssertNoEvent(t, rc.receiver.Events)
	emit(false)
	e.WaitNodeLabel(client, "waiting for Bootstrap DNS")
	if links.NetworkIsReady(output.Network) {
		t.Fatal("the client kept its output when the same resolver went down")
	}
	emit(true)
	if output := networktest.ReceivePayload(t, rc.receiver.Events); !links.NetworkIsReady(output.Network) {
		t.Fatal("the client did not recover when the same resolver came back up")
	}
}
