package vless

import (
	"context"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

type routeDialProbe struct{ dialNetwork }

func (routeDialProbe) Close() error { return nil }

func TestVLESSRouteConfig(t *testing.T) {
	base := defaults(true)
	next, err := base.withValues(map[string]any{"vlessRoute": true, "routes": "65535\n0\n14514\n0"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint16{0, 14514, 65535}; !next.vlessRoute || !slices.Equal(next.routes, want) {
		t.Fatalf("enabled = %v, routes = %v, want %v", next.vlessRoute, next.routes, want)
	}
	restored, err := base.withValues(next.values(), true)
	if err != nil || !next.sameRuntime(restored) {
		t.Fatalf("restored route config differs: %v", err)
	}
	for _, invalid := range []string{"-1", "65536", "0x38b2", "1.0"} {
		if _, err := base.withValues(map[string]any{"routes": invalid}, true); err == nil {
			t.Errorf("accepted invalid route %q", invalid)
		}
	}
}

func TestVLESSRouteRejectsBeforeDial(t *testing.T) {
	id := uuid.Must(uuid.FromString("f1a8af42-d999-5000-a509-d8231912322a"))
	variant := id
	variant[6], variant[7] = 0x38, 0xb2
	other := variant
	other[15] ^= 1
	for _, tc := range []struct {
		name        string
		mode        bool
		id          uuid.UUID
		flow        string
		linkedRoute bool
	}{
		{"wrong account", true, other, "", true},
		{"wrong flow", true, variant, visionFlow, true},
		{"exact matching", false, variant, "", true},
		{"unlinked route", true, variant, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := &routeDialProbe{dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
				t.Error("rejected request dialed a Network")
				return nil, gonnect.ErrUnsupported
			}}}
			routes := map[uint16]links.NetworkCloser{14514: nil}
			if tc.linkedRoute {
				routes[14514] = proxy
			}
			service := inbound{
				proxy: proxy, vlessRoute: tc.mode, routes: routes,
				users: map[uuid.UUID]account{accountKey(id, tc.mode): {}},
			}
			c, peer := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				service.serve(t.Context(), peer, time.Second)
			}()
			defer func() { _ = c.Close(); <-done }()
			_ = c.SetDeadline(time.Now().Add(time.Second))
			req := wire.Request{UUID: tc.id, Flow: tc.flow, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("target.test:80")}
			if err := wire.WriteRequest(c, req, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("rejected request ended with %v, want EOF", err)
			}
		})
	}
}

func TestVLESSRouteXUDPRecoveryUsesAccountAndRoute(t *testing.T) {
	firstProxy := gonnect.NewLoopbackNetwork()
	secondProxy := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = firstProxy.Close(); _ = secondProxy.Close() })
	server, id, _ := recoveryServer(t, firstProxy)
	server.vlessRoute = true
	server.routes = map[uint16]links.NetworkCloser{0: firstProxy, 65535: secondProxy}
	accountID := accountKey(id, true)
	server.users = map[uuid.UUID]account{accountID: {}}

	firstTarget := targetSocket(t, firstProxy, "udp4", "127.0.0.1:0")
	secondTarget := targetSocket(t, secondProxy, "udp4", firstTarget.LocalAddr().String())
	first := openRecoveryCarrier(t, server, accountID)
	first.write(t, recoveryRequest(1, firstTarget.LocalAddr(), "first route"))
	source := receive(t, firstTarget, "first route")

	secondID := accountID
	secondID[6], secondID[7] = 0xff, 0xff
	second := openRecoveryCarrier(t, server, secondID)
	second.write(t, recoveryRequest(1, secondTarget.LocalAddr(), "second route"))
	receive(t, secondTarget, "second route")

	first.drop(t)
	returning := openRecoveryCarrier(t, server, accountID)
	returning.write(t, recoveryRequest(3, firstTarget.LocalAddr(), "reconnected"))
	if next := receive(t, firstTarget, "reconnected"); next.String() != source.String() {
		t.Fatalf("first route reopened its socket from %v to %v", source, next)
	}
}
