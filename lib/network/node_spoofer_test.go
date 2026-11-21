package networknodes

import (
	"io"
	"testing"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	gonnecttun "github.com/asciimoth/gonnect/tun"
	"github.com/asciimoth/pasta/pasta"
)

func TestSpooferNodeStartsRebuildsAndStopsWithInputs(t *testing.T) {
	sourceTun, peerTun := gonnecttun.Pipe(1, defaultSpooferMTU, 0, 0)
	t.Cleanup(func() {
		_ = sourceTun.Close()
		_ = peerTun.Close()
	})
	network := gonnect.DetachNetwork(gonnect.NewLoopbackNetwork(), nil, nil)
	t.Cleanup(func() {
		_ = network.Close()
	})

	node := &spooferNode{
		config:         defaultSpooferConfig(),
		tun:            sourceTun,
		networkPayload: links.NetworkPayload{Network: network},
	}
	node.config.normalize()

	node.rebuildStack()
	first := node.runtime
	if first == nil {
		t.Fatal("Spoofer runtime = nil, want running stack")
	}

	if err := node.applyConfigForm(spooferRuntimeTestConfigValues()); err != nil {
		t.Fatalf("applyConfigForm: %v", err)
	}
	second := node.runtime
	if second == nil {
		t.Fatal("Spoofer runtime after form apply = nil, want running stack")
	}
	if second == first {
		t.Fatal("Spoofer form apply reused runtime, want rebuilt stack")
	}

	node.networkPayload.Network = nil
	node.rebuildStack()
	if node.runtime != nil {
		t.Fatal("Spoofer runtime after network detach != nil, want stopped")
	}
}

func TestSpooferIgnoresStaleTunFailure(t *testing.T) {
	source, peer := gonnecttun.Pipe(1, defaultSpooferMTU, 0, 0)
	t.Cleanup(func() {
		_ = source.Close()
		_ = peer.Close()
	})
	current := &spooferRuntime{}
	node := &spooferNode{
		tun:     source,
		tunLink: 23,
		runtime: current,
	}

	for _, failed := range []spooferTunFailed{
		{runtime: &spooferRuntime{}, link: 23, err: gonnecttun.ErrDetachedTunFailed},
		{runtime: current, link: 24, err: gonnecttun.ErrDetachedTunFailed},
		{runtime: current, link: 23, err: io.ErrShortBuffer},
	} {
		if err := node.OnInbox(pasta.InboxMessage{Payload: failed}); err != nil {
			t.Fatalf("OnInbox(%+v): %v", failed, err)
		}
		if node.tun != source || node.runtime != current {
			t.Fatal("stale failure stopped the current Spoofer runtime")
		}
	}
}

func spooferRuntimeTestConfigValues() map[string]any {
	return map[string]any{
		"mtu":                  1300,
		"queueLength":          64,
		"disableSACK":          true,
		"ttl":                  64,
		"icmpBurst":            8,
		"icmpLimit":            1.5,
		"tcpSendBufferSize":    4096,
		"tcpReceiveBufferSize": 4096,
		"congestionControlAlg": "",
		"disableNagle":         true,
		"disableTCPModRecBuff": true,
		"tcpKeepAlive":         true,
		"tcpKeepAliveIdle":     10,
		"tcpKeepAliveInterval": 5,
		"tcpKeepAliveCount":    3,
		"tcpForwardWnd":        1024,
		"tcpForwardAttempts":   16,
	}
}
