package vless

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

func FuzzVLESSReversePacketSocket(f *testing.F) {
	for _, seed := range []struct {
		network, address string
		payload          []byte
		capacity         uint16
		mode             uint8
	}{
		{"udp", "127.0.0.1:0", []byte("request"), 3, 0},
		{"udp4", "192.0.2.1:53", []byte("request"), 8, 0},
		{"udp6", "[::1]:53", []byte("request"), 0, 0},
		{"udp6", "relay.test:53", []byte{}, 1, 0},
		{"udp", "[::]:0", []byte("query"), 10, 0},
		{"udp", ":0", []byte("query"), 10, 0},
		{"udp4", "127.0.0.1:65535", []byte("query"), 4, 0},
		{"udp4", "[::1]:53", []byte("bad family"), 4, 0},
		{"tcp", "127.0.0.1:53", []byte("bad network"), 4, 0},
		{"udp", "127.0.0.1:bad", []byte("bad port"), 4, 0},
		{"udp", "missing-port", []byte("missing port"), 4, 0},
		{"udp", "127.0.0.1:0", []byte("request"), 3, 1},
		{"udp", "127.0.0.1:0", []byte("request"), 3, 2},
		{"udp", "127.0.0.1:0", []byte("request"), 3, 3},
		{"udp", "127.0.0.1:0", []byte("request"), 3, 4},
		{"udp", "127.0.0.1:0", []byte("request"), 3, 5},
		{"udp4", "127.0.0.1:65535", []byte("request"), 3, 6},
	} {
		f.Add(seed.network, seed.address, seed.payload, seed.capacity, seed.mode)
	}
	f.Fuzz(func(t *testing.T, network, address string, payload []byte, capacity uint16, mode uint8) {
		if len(network)+len(address) > 1024 || len(payload) > 2048 {
			return
		}
		n := newReverseNetwork()
		service, err := n.ListenPacket(t.Context(), network, address)
		_, _, parseErr := reverseBindAddress(network, address)
		if want := isUDP(network) && parseErr == nil; (err == nil) != want {
			t.Fatalf("reverse bind = %v, parser = %v, network %q", err, parseErr, network)
		}
		if err != nil {
			return
		}
		defer service.Close() //nolint:errcheck
		dst, err := packetDestination("udp", service.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := n.packetUsesIPv6(dst), dst.IsIPv6() || dst.IsFqdn() && network == "udp6"; got != want {
			t.Fatalf("reverse packet destination %s uses IPv6 = %t, want %t", dst, got, want)
		}
		if service.RemoteAddr() != nil {
			t.Fatal("unconnected reverse packet socket has a remote address")
		}
		if _, err := service.Write(payload); !errors.Is(err, syscall.EDESTADDRREQ) {
			t.Fatalf("unaddressed reverse packet write = %v", err)
		}
		wrapped := newReverseNetwork()
		configured, err := wrapped.ListenPacketConfig(t.Context(), nil, network, address)
		if err != nil {
			t.Fatalf("reverse packet config bind = %v", err)
		}
		_ = configured.Close()
		udpSocket, err := wrapped.ListenUDP(t.Context(), network, address)
		if err != nil {
			t.Fatalf("reverse UDP bind = %v", err)
		}
		if _, err := wrapped.ListenUDP(t.Context(), network, udpSocket.LocalAddr().String()); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("duplicate reverse UDP bind = %v", err)
		}
		_ = udpSocket.Close()
		if _, err := wrapped.ListenUDPConfig(t.Context(), &gonnect.ListenConfig{Control: func(string, string, syscall.RawConn) error { return nil }}, network, address); !errors.Is(err, gonnect.ErrUnsupported) {
			t.Fatalf("reverse UDP config accepted a control callback: %v", err)
		}
		configuredUDP, err := wrapped.ListenUDPConfig(t.Context(), nil, network, address)
		if err != nil {
			t.Fatalf("reverse UDP config bind = %v", err)
		}
		_ = configuredUDP.Close()
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := n.ListenPacket(cancelled, network, service.LocalAddr().String()); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled reverse bind = %v", err)
		}
		if _, err := n.ListenPacketConfig(t.Context(), &gonnect.ListenConfig{Control: func(string, string, syscall.RawConn) error { return nil }}, network, address); !errors.Is(err, gonnect.ErrUnsupported) {
			t.Fatalf("reverse packet bind accepted an unsupported control callback: %v", err)
		}
		if _, err := n.ListenPacket(t.Context(), network, service.LocalAddr().String()); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("duplicate reverse bind = %v, want address in use", err)
		}
		switch mode % 7 {
		case 1:
			_ = service.Close()
			if _, _, err := service.ReadFrom(nil); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read from closed reverse socket = %v", err)
			}
			return
		case 2:
			_ = service.SetReadDeadline(time.Now().Add(-time.Second))
			if _, _, err := service.ReadFrom(nil); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expired reverse read = %v", err)
			}
			return
		case 3:
			if _, err := service.WriteTo(make([]byte, maxDatagram+1), service.LocalAddr()); !errors.Is(err, syscall.EMSGSIZE) {
				t.Fatalf("oversized reverse write = %v", err)
			}
			return
		case 4:
			if _, err := service.WriteTo(payload, nil); err == nil {
				t.Fatal("reverse socket accepted a missing destination")
			}
			return
		case 5:
			_ = service.SetWriteDeadline(time.Now().Add(-time.Second))
			if _, err := service.WriteTo(payload, service.LocalAddr()); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expired reverse write = %v", err)
			}
			return
		}
		if mode%7 == 6 {
			n.nextPeerPort = 65535
		}
		peerNetwork, peerAddress := "udp4", "127.0.0.1:0"
		host, _, _ := net.SplitHostPort(service.LocalAddr().String())
		if ip := net.ParseIP(host); network == "udp6" || ip != nil && ip.To4() == nil {
			peerNetwork, peerAddress = "udp6", "[::1]:0"
		}
		peer, err := n.bindPacket(t.Context(), peerNetwork, peerAddress, false)
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close() //nolint:errcheck
		deadline := time.Now().Add(time.Second)
		_ = peer.SetReadDeadline(deadline)
		_ = service.SetReadDeadline(deadline)
		if count, err := peer.WriteTo(payload, service.LocalAddr()); err != nil || count != len(payload) {
			t.Fatalf("reverse write = %d, %v", count, err)
		}
		buf := make([]byte, min(int(capacity), len(payload)+1))
		count, from, err := service.ReadFrom(buf)
		if err != nil || from == nil || from.String() != peer.LocalAddr().String() ||
			!bytes.Equal(buf[:count], payload[:min(len(buf), len(payload))]) {
			t.Fatalf("reverse read = %q from %v, %v", buf[:count], from, err)
		}
		if count, err := service.WriteTo(payload, from); err != nil || count != len(payload) {
			t.Fatalf("reverse reply = %d, %v", count, err)
		}
		reply := make([]byte, len(payload)+1)
		count, from, err = peer.ReadFrom(reply)
		if err != nil || from == nil || from.String() != service.LocalAddr().String() || !bytes.Equal(reply[:count], payload) {
			t.Fatalf("reverse peer reply = %q from %v, %v", reply[:count], from, err)
		}
	})
}
