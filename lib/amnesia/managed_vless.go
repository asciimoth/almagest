package amnesianodes

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/asciimoth/gonnect/dns"
	wgoamnesia "github.com/asciimoth/wgo/amnesia"

	networknodes "github.com/asciimoth/almagest/lib/network"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/vless"
)

// VLESS carries flows, so there is no peer-assigned interface address, route
// list or datagram ceiling. Give the graph a local dual-stack interface. Only
// the destination of each intercepted flow goes into the VLESS request.
func vlessProfileStatus(profile *wgoamnesia.Profile, country string) (amnesiaProfileStatus, error) {
	status := profileStatus(profile, country)
	status.addresses = []string{"198.18.0.1/32", "fd00:616c:6d61::1/128"}
	status.allowedIPs = []string{"0.0.0.0/0", "::/0"}
	status.mtu = 1500
	switch strings.ToLower(profile.VLESS.Network) {
	case "", "tcp", "raw":
	default:
		return status, errors.New("unsupported Amnezia VLESS transport, expected TCP")
	}
	// wgo only fills Interface.DNS on WireGuard imports. Read just the two
	// Amnezia DNS fields, never execute the embedded Xray routing document.
	if len(status.dns) == 0 && len(profile.RawConfig) != 0 {
		var metadata struct{ DNS1, DNS2 string }
		if err := json.Unmarshal(profile.RawConfig, &metadata); err != nil {
			return status, errors.New("invalid Amnezia DNS settings")
		}
		for _, value := range []string{metadata.DNS1, metadata.DNS2} {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			addr, err := netip.ParseAddr(value)
			if err != nil || addr.Zone() != "" {
				return status, errors.New("invalid Amnezia DNS server address")
			}
			status.dns = append(status.dns, addr.String())
		}
	}
	return status, nil
}

func prepareVLESSClient(v *wgoamnesia.VLESSConfig) (vless.RawClientFactory, error) {
	return vless.PrepareRawClient(v.UUID, vless.RawClientOptions{
		Address:    net.JoinHostPort(v.Address, strconv.Itoa(int(v.Port))),
		Encryption: v.Encryption, Flow: v.Flow, Security: v.Security,
		ServerName: v.ServerName, Fingerprint: v.Fingerprint, ALPN: v.ALPN,
		PinnedPeerCertSHA256: v.PinnedPeerCertSHA256, PublicKey: v.PublicKey, ShortID: v.ShortID,
	})
}

// activateVLESSLocked consumes a detached TUN, including its optional DNS
// injector. The forwarding stack lives until detach, not just until the next
// reconcile request cancels req.ctx. A failed start keeps the negotiated UUID.
func (n *managedAmnesiaNode) activateVLESSLocked(
	req managedAmnesiaRuntimeRequest,
	result managedAmnesiaRuntimeResult,
	device *nodekit.TunFailureObserver,
	resolver dns.Interface,
	tunGeneration uint64,
) (managedAmnesiaRuntimeResult, bool) {
	client, err := n.runtimeVLESS(req.network)
	if err != nil {
		_ = device.Close()
		return n.failPreparedActivationLocked(req, result, formatRuntimeError("configure VLESS client", err))
	}
	if err := executePreConnectActionsLogged(req.ctx, req.network, n.runtimeConfig.PreConnect, n.logDebugf); err != nil {
		_ = device.Close()
		_ = client.Close()
		return n.failPreparedActivationLocked(req, result, err)
	}
	if req.ctx.Err() != nil || req.generation != n.generation.Load() {
		_ = device.Close()
		_ = client.Close()
		return managedAmnesiaRuntimeResult{}, false
	}
	stop, err := networknodes.StartTunForwarder(n.Context(), n.WorkerSpawner, device, client, n.runtimeProfile.mtu, func(err error) {
		n.logDebugf("Amnesia VLESS forwarding failed: %v", err)
	})
	if err != nil {
		_ = client.Close()
		return n.failPreparedActivationLocked(req, result, formatRuntimeError("start VLESS forwarding", err))
	}
	n.stopVLESS = func() {
		stop()
		_ = client.Close()
	}
	// The forwarding stack reads packets only. Drain events so the shared
	// observer can also report terminal failures while traffic is idle.
	// Closing the forwarder closes the observer and ends this worker.
	if err := n.SpawnWorker("Amnesia VLESS TUN events", func() {
		for range device.Events() {
		}
	}); err != nil {
		return n.failPreparedActivationLocked(req, result, err)
	}
	n.runtimeTunObserver, n.runtimeTunGeneration = device, tunGeneration
	n.runtimeDNS = resolver
	return n.finishActivationLocked(req, result, false)
}
