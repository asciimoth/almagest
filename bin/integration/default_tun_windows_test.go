//go:build windows && winintegration

package integration_test

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The target is outside every tunnel subnet. A request to a peer in the
// tunnel's own subnet cannot detect a missing default route.
func TestWindowsDefaultTunHostRoutingAndCleanup(t *testing.T) {
	requireBatch3Privilege(t)
	const prefix = "almroutecheck"
	const target = "203.0.113.17"
	// Keep a foreign persistent default route throughout the test, as in the
	// report. Its high metric leaves the VM's working gateway preferred.
	gateway := defaultTunPowerShell(t, `
$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
$bytes = ([Net.IPAddress]::Parse($r.NextHop)).GetAddressBytes()
$bytes[3] = 254
$gateway = ([Net.IPAddress]::new($bytes)).ToString()
New-NetRoute -InterfaceIndex $r.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop $gateway -RouteMetric 9256 | Out-Null
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop $gateway -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
$gateway
`)
	t.Cleanup(func() {
		defaultTunPowerShell(t, fmt.Sprintf(`foreach ($store in 'PersistentStore','ActiveStore') {
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop '%s' -PolicyStore $store -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
}`, gateway))
	})
	before := defaultTunHostState(t)
	pipe := batch2Pipe("default-route")
	d := newWindowsDaemon(t, newPrivateWindowsTestDir(t), pipe, `{}`, nativeProtectedConfig(pipe, prefix))
	d.start()
	t.Cleanup(d.stop)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", d.readLog())
		}
	})
	configPath := filepath.Join(d.root, "default-route.hujson")
	for _, address := range []string{"", "198.18.241.1/32", "198.18.242.1/24"} {
		t.Run("address="+address, func(t *testing.T) {
			config := fmt.Sprintf(`{"nodes":{
				"DefaultTun":{"Class":"almagest/DefaultTun","Links":["Tun -> [Spoofer] Tun"],"tunAddrs":%q},
				"Spoofer":{"Class":"almagest/Spoofer","Links":["Network -> [Mock] Network"]},
				"Mock":{"Class":"almagest/MockNetwork"},
				"HTTP":{"Class":"almagest/HttpServer","Links":["Network -> [Mock] Network"],"host":%q,"port":18439,"response":"default-route-only"}
			}}`, address, target)
			writePrivateWindowsFile(t, configPath, []byte(config))
			d.cliJSON("config", "apply", configPath)
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			waitBatch2NodeLabel(t, d, "Spoofer", "forwarding")
			defaultTunPowerShell(t, fmt.Sprintf(`
$a = @(Get-NetAdapter | Where-Object Name -Like '%s*')
if ($a.Count -ne 1) { throw "expected one tunnel: $a" }
$r = @(Get-NetRoute -InterfaceIndex $a[0].ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop)
if ($r.Count -ne 1) { throw "expected one default route: $r" }
$best = @(Find-NetRoute -RemoteIPAddress '%s' -ErrorAction Stop)
if (@($best | Where-Object InterfaceIndex -NE $a[0].ifIndex).Count) { throw "target bypasses tunnel: $best" }
`, prefix, target))
			wantBatch3Curl(t, "http://"+target+":18439/routed", "default-route-only")
			// Rebuild the native source while graph consumers remain attached.
			d.cliJSON("graph", "apply-menu", "--name", "DefaultTun", "--json",
				`{"config":{"mtu":1370}}`)
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			wantBatch3Curl(t, "http://"+target+":18439/rebuilt", "default-route-only")
			// Stop with an active default route, then restore the saved graph.
			d.stop()
			wantDefaultTunHostState(t, before)
			d.start()
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			wantBatch3Curl(t, "http://"+target+":18439/restarted", "default-route-only")
			d.cliJSON("graph", "delete-node", "--name", "DefaultTun")
			wantDefaultTunHostState(t, before)
			if output, err := batch3CurlOutput("http://" + target + ":18439/deleted"); err == nil {
				t.Fatalf("deleted DefaultTun still carries host traffic: %s", output)
			}
		})
		if t.Failed() {
			break
		}
	}
	d.stop()
	if after := defaultTunHostState(t); after != before {
		t.Fatalf("host state changed after shutdown:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestWindowsDefaultTunSetupFailureCleanup(t *testing.T) {
	requireBatch3Privilege(t)
	before := defaultTunHostState(t)
	// DNS setup follows native adapter/address creation. A wildcard socket
	// forces a real bind failure at that point, after setup has changed the OS.
	listen := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			// Winsock defines SO_EXCLUSIVEADDRUSE as the complement of
			// SO_REUSEADDR. Without it, a specific-address bind can coexist.
			optionErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, ^windows.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return optionErr
	}}
	blocker, err := listen.ListenPacket(context.Background(), "udp4", "0.0.0.0:53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Close() })
	if probe, probeErr := net.ListenPacket("udp4", "127.0.0.1:53"); probeErr == nil {
		_ = probe.Close()
		t.Fatal("exclusive DNS fixture did not prevent a specific-address bind")
	}
	d := startBatch3Daemon(t, "dns-rollback", `{"nodes":{"DefaultTun":{"Class":"almagest/DefaultTun","tunAddrs":"198.18.240.1/32"}}}`)
	defer func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", d.readLog())
		}
	}()
	waitBatch2NodeLabel(t, d, "DefaultTun", "error")
	if log := d.readLog(); !strings.Contains(log, "bind") {
		t.Fatalf("expected DNS bind failure, got:\n%s", log)
	}
	wantDefaultTunHostState(t, before)
	d.cliJSON("graph", "delete-node", "--name", "DefaultTun")
	wantDefaultTunHostState(t, before)
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(d.root, "retry.hujson")
	writePrivateWindowsFile(t, configPath, []byte(`{"nodes":{"DefaultTun":{"Class":"almagest/DefaultTun","tunAddrs":"198.18.240.1/32"}}}`))
	d.cliJSON("config", "apply", configPath)
	waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
	d.cliJSON("graph", "delete-node", "--name", "DefaultTun")
	wantDefaultTunHostState(t, before)
}

func wantDefaultTunHostState(t *testing.T, before string) {
	t.Helper()
	var after string
	defer func() {
		if after != before {
			t.Logf("host state was not restored:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	}()
	waitFor(t, "host routes, addresses, metrics and DNS restored", func() bool {
		after = defaultTunHostState(t)
		return after == before
	})
}

func defaultTunPowerShell(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; "+script).CombinedOutput()
	if err != nil {
		t.Fatalf("inspect Windows host network: %v\n%s", err, output)
	}
	return strings.TrimSpace(strings.ReplaceAll(string(output), "\r", ""))
}

func defaultTunHostState(t *testing.T) string {
	t.Helper()
	// Do not compare lease lifetimes or counters. Include both route stores and
	// all interfaces so cleanup cannot hide changes to the physical network.
	return defaultTunPowerShell(t, `
$items = @(
Get-NetAdapter | ForEach-Object { 'adapter:{0}:{1}' -f $_.ifIndex,$_.InterfaceGuid }
foreach ($store in 'ActiveStore','PersistentStore') {
Get-NetRoute -PolicyStore $store | ForEach-Object { 'route:{0}:{1}:{2}:{3}:{4}' -f $store,$_.InterfaceIndex,$_.DestinationPrefix,$_.NextHop,$_.RouteMetric }
}
Get-NetIPAddress | ForEach-Object { 'address:{0}:{1}:{2}' -f $_.InterfaceIndex,$_.IPAddress,$_.PrefixLength }
Get-NetIPInterface | ForEach-Object { 'interface:{0}:{1}:{2}:{3}:{4}' -f $_.InterfaceIndex,$_.AddressFamily,$_.AutomaticMetric,$_.InterfaceMetric,$_.NlMtu }
Get-DnsClientServerAddress | ForEach-Object { 'dns:{0}:{1}:{2}' -f $_.InterfaceIndex,$_.AddressFamily,($_.ServerAddresses -join ',') }
)
$items | Sort-Object -Unique
`)
}
