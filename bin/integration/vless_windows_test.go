//go:build windows && winintegration

package integration_test

import (
	"bytes"
	"fmt"
	"strconv"
	"testing"

	"github.com/asciimoth/almagest/bin/api"
	"github.com/asciimoth/formular"
)

func TestWindowsNestedVLESSLifecycle(t *testing.T) {
	const fixture = "local_nested_vless"
	ports := reservePorts(t, 2443, 3443, 3444, 8080, 19091)
	config := readBatch1Fixture(t, fixture, "alm.hujson")
	// Use native loopback for WebSocket. The inner listener and targets stay
	// on separate mock networks reachable only through their VLESS servers.
	config = setBatch1NodeValues(t, config, "Carrier", map[string]any{"Class": "almagest/OutNetwork"})
	config = rewriteBatch1Ports(t, config, ports)
	pipe := batch2Pipe("nested-vless")
	d := newWindowsDaemon(t, newPrivateWindowsTestDir(t), pipe, config, batch1ProtectedConfig(t, fixture, pipe))
	d.start()
	defer d.stop()

	outer := fmt.Sprintf("127.0.0.1:%d", ports[2443])
	inner := fmt.Sprintf("127.0.0.1:%d", ports[3443])
	httpListen := fmt.Sprintf("listening on 127.0.0.1:%d", ports[8080])
	udpListen := fmt.Sprintf("udp4/listen 127.0.0.1:%d", ports[19091])
	checkTraffic := func(innerAddress string) {
		t.Helper()
		waitBatch2NodeLabel(t, d, "Outer Server", outer)
		waitBatch2NodeLabel(t, d, "Outer Client", outer)
		waitBatch2NodeLabel(t, d, "Inner Server", innerAddress)
		waitBatch2NodeLabel(t, d, "Inner Client", innerAddress)
		waitFor(t, httpListen, func() bool { return bytes.Contains([]byte(d.readLog()), []byte(httpListen)) })
		waitBatch2NodeLabel(t, d, "UDP Server", udpListen)
		assertWindowsVLESSRequest(t, d, "HTTP Client", "request", "200 OK", "nested VLESS response", "")
		assertWindowsVLESSRequest(t, d, "UDP Client", "config", "ok", "pong:nested-vless", "")
	}
	checkTraffic(inner)

	unlinkWindowsVLESSCarrier(t, d)
	waitBatch2NodeLabel(t, d, "Outer Client", "waiting for out")
	waitBatch2NodeLabel(t, d, "Inner Client", "waiting for out")
	assertWindowsVLESSRequest(t, d, "HTTP Client", "request", "fail", "", "network is not ready")
	assertWindowsVLESSRequest(t, d, "UDP Client", "config", "fail", "", "network is not ready")

	// Both peers must use the latest profile when the outer link returns.
	inner = fmt.Sprintf("127.0.0.1:%d", ports[3444])
	profile := fmt.Sprintf(`{"config":{"address":%q,"network":"grpc","host":"inner.test","serviceName":"NestedRelay"}}`, inner)
	d.cliJSON("graph", "apply-menu", "--name", "Inner Server", "--json", profile)
	waitBatch2NodeLabel(t, d, "Inner Server", inner)
	d.cliJSON("graph", "apply-menu", "--name", "Inner Client", "--json", profile)
	waitBatch2NodeLabel(t, d, "Inner Client", "waiting for out")
	linkNamedPorts(t, d, "Outer Client", "right", "out", "Carrier", "left", "Network")
	checkTraffic(inner)

	d.stop()
	d.start()
	checkTraffic(inner)
}

func unlinkWindowsVLESSCarrier(t *testing.T, d *windowsDaemon) {
	t.Helper()
	snapshot := decodeCLI[api.WorkspaceSnapshotResponse](t, d.cliJSON("engine", "workspace-snapshot")).Snapshot
	for id, link := range snapshot.Links {
		if snapshot.Nodes[link.RightPortNode].Name == "Outer Client" && snapshot.Ports[link.RightPort].Name == "out" &&
			snapshot.Nodes[link.LeftPortNode].Name == "Carrier" && snapshot.Ports[link.LeftPort].Name == "Network" {
			d.cliJSON("graph", "delete-link", "--id", strconv.FormatUint(id, 10))
			return
		}
	}
	t.Fatal("outer VLESS client carrier link is missing")
}

func assertWindowsVLESSRequest(t *testing.T, d *windowsDaemon, node, block, status, response, requestError string) {
	t.Helper()
	waitBatch2NodeLabel(t, d, node, "ready")
	// Send once so retries cannot hide a failed first request.
	d.cliJSON("graph", "click-menu-button", "--name", node, "--block", block, "--button", "send")
	waitFor(t, node+" request result", func() bool {
		menu := decodeCLI[formular.MenuSnapshotMessage](t, d.cliJSON("graph", "menu", "--name", node))
		for _, block := range menu.Blocks {
			if block.ID != "result" {
				continue
			}
			values := make(map[string]any, len(block.Items))
			for _, item := range block.Items {
				if item.Field != nil {
					values[item.ID] = item.Value
				} else {
					values[item.ID] = item.Text
				}
			}
			switch values["status"] {
			case "Status: ready", "Status: running...":
				return false
			}
			if values["status"] != "Status: "+status || values["response"] != response || values["error"] != requestError {
				t.Fatalf("%s result = %v, want status %q, response %q, error %q\ndaemon log:\n%s",
					node, values, status, response, requestError, d.readLog())
			}
			return true
		}
		return false
	})
}
