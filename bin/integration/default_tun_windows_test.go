//go:build windows && winintegration

package integration_test

import (
	"context"
	"fmt"
	"io"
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
	const target4 = "203.0.113.17"
	const target6 = "2001:db8:ffff::17"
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
	for _, test := range []struct {
		name, address string
		targets       []string
	}{
		{"automatic", "", []string{target4}},
		{"ipv4-host", "198.18.241.1/32", []string{target4}},
		{"ipv4-subnet", "198.18.242.1/24", []string{target4}},
		{"ipv6-host", "fd42:241::1/128", []string{target6}},
		{"dual-stack", "198.18.241.1/32\nfd42:241::1/128", []string{target4, target6}},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := fmt.Sprintf(`{"nodes":{
				"DefaultTun":{"Class":"almagest/DefaultTun","Links":["Tun -> [Spoofer] Tun","DNS -> [DNS] DNS"],"tunAddrs":%q},
				"Spoofer":{"Class":"almagest/Spoofer","Links":["Network -> [Mock] Network"]},
				"Mock":{"Class":"almagest/MockNetwork"},
				"HTTP4":{"Class":"almagest/HttpServer","Links":["Network -> [Mock] Network"],"host":%q,"port":18439,"response":"default-route-only"},
				"HTTP6":{"Class":"almagest/HttpServer","Links":["Network -> [Mock] Network"],"host":%q,"port":18439,"response":"default-route-only"},
				"DNS":{"Class":"almagest/StaticDns","records":"route-%s.almagest.test A 203.0.113.17","ttl":1}
			}}`, test.address, target4, target6, test.name)
			writePrivateWindowsFile(t, configPath, []byte(config))
			d.cliJSON("config", "apply", configPath)
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			waitBatch2NodeLabel(t, d, "Spoofer", "forwarding")
			checkTraffic := func(stage string) {
				t.Helper()
				for _, target := range test.targets {
					wantDefaultTunRoute(t, prefix, target)
					wantBatch3Curl(t, "http://"+net.JoinHostPort(target, "18439")+"/"+stage, "default-route-only")
				}
				// Use the Windows resolver without an explicit server. A direct
				// query to the proxy would not test the installed DNS settings.
				defaultTunPowerShell(t, fmt.Sprintf(`
Clear-DnsClientCache
$r = @(Resolve-DnsName -Name 'route-%s.almagest.test' -Type A -DnsOnly -NoHostsFile -ErrorAction Stop)
if (@($r | Where-Object IPAddress -EQ '%s').Count -ne 1) { throw "managed DNS answer missing: $r" }
`, test.name, target4))
			}
			checkTraffic("routed")
			// Rebuild the native source while graph consumers remain attached.
			d.cliJSON("graph", "apply-menu", "--name", "DefaultTun", "--json",
				`{"config":{"mtu":1370}}`)
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			checkTraffic("rebuilt")
			// Stop with an active default route, then restore the saved graph.
			d.stop()
			wantDefaultTunHostState(t, before)
			d.start()
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			checkTraffic("restarted")
			// Process exit must also remove the transient adapter and its policy.
			d.kill()
			wantDefaultTunHostState(t, before)
			d.start()
			waitBatch2NodeLabel(t, d, "DefaultTun", "ready")
			checkTraffic("after-crash")
			d.cliJSON("graph", "delete-node", "--name", "DefaultTun")
			wantDefaultTunHostState(t, before)
			for _, target := range test.targets {
				if output, err := batch3CurlOutput("http://" + net.JoinHostPort(target, "18439") + "/deleted"); err == nil {
					t.Fatalf("deleted DefaultTun still carries host traffic: %s", output)
				}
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

func wantDefaultTunRoute(t *testing.T, prefix, target string) {
	t.Helper()
	family, destination := "IPv4", "0.0.0.0/0"
	if net.ParseIP(target).To4() == nil {
		family, destination = "IPv6", "::/0"
	}
	defaultTunPowerShell(t, fmt.Sprintf(`
$a = @(Get-NetAdapter | Where-Object Name -Like '%s*')
if ($a.Count -ne 1) { throw "expected one tunnel: $a" }
$r = @(Get-NetRoute -InterfaceIndex $a[0].ifIndex -DestinationPrefix '%s' -PolicyStore ActiveStore -ErrorAction Stop)
if ($r.Count -ne 1) { throw "expected one default route: $r" }
$i = Get-NetIPInterface -InterfaceIndex $a[0].ifIndex -AddressFamily %s
if ($i.AutomaticMetric -ne 'Disabled' -or $i.InterfaceMetric -ne 1 -or $r[0].RouteMetric -ne 1) { throw "unexpected default route metric: $r $i" }
if (@(Get-NetRoute -InterfaceIndex $a[0].ifIndex -PolicyStore PersistentStore -ErrorAction SilentlyContinue).Count) { throw 'tunnel routes must not persist' }
$best = @(Find-NetRoute -RemoteIPAddress '%s' -ErrorAction Stop)
if ($best.Count -eq 0 -or @($best | Where-Object InterfaceIndex -NE $a[0].ifIndex).Count) { throw "target bypasses tunnel: $best" }
`, prefix, destination, family, target))
}

func TestWindowsDefaultTunSetupFailureCleanup(t *testing.T) {
	requireBatch3Privilege(t)
	for _, network := range []string{"udp4", "tcp4"} {
		t.Run(network, func(t *testing.T) {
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
			var blocker io.Closer
			var err error
			if network == "udp4" {
				blocker, err = listen.ListenPacket(context.Background(), network, "0.0.0.0:53")
			} else {
				blocker, err = listen.Listen(context.Background(), network, "0.0.0.0:53")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = blocker.Close() })
			var probe io.Closer
			var probeErr error
			if network == "udp4" {
				probe, probeErr = net.ListenPacket(network, "127.0.0.1:53")
			} else {
				probe, probeErr = net.Listen(network, "127.0.0.1:53")
			}
			if probeErr == nil {
				_ = probe.Close()
				t.Fatal("exclusive DNS fixture did not prevent a specific-address bind")
			}
			d := startBatch3Daemon(t, "dns-rollback-"+network, `{"nodes":{"DefaultTun":{"Class":"almagest/DefaultTun","tunAddrs":"198.18.240.1/32"}}}`)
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
		})
	}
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
