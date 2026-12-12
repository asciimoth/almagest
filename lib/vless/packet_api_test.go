package vless

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/gonnect"
)

func TestClientListenPacketConfigRoundTrip(t *testing.T) {
	client, proxy, _ := packetFixture(t, "xudp")
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	ctx := t.Context()
	if conn, err := client.ListenPacketConfig(ctx, nil, "udp4", "127.0.0.1:53"); !errors.Is(err, gonnect.ErrUnsupported) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("fixed local bind returned %v", err)
	}
	control := &gonnect.ListenConfig{Control: func(_, _ string, _ syscall.RawConn) error {
		t.Error("virtual packet socket invoked OS socket control")
		return nil
	}}
	conn, err := client.ListenPacketConfig(ctx, control, "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	send(t, conn, target.LocalAddr(), "query")
	peer := receive(t, target, "query")
	send(t, target, peer, "reply")
	if from := receive(t, conn, "reply"); from.String() != target.LocalAddr().String() {
		t.Fatalf("reply source = %v, want %v", from, target.LocalAddr())
	}
}

func TestReverseUDPListenConfigAndDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		network := newReverseNetwork()
		ctx := t.Context()
		control := &gonnect.ListenConfig{Control: func(_, _ string, _ syscall.RawConn) error {
			t.Error("virtual packet socket invoked OS socket control")
			return nil
		}}
		if _, err := network.ListenPacketConfig(ctx, control, "udp4", ":0"); !errors.Is(err, gonnect.ErrUnsupported) {
			t.Fatalf("packet socket control returned %v", err)
		}
		if _, err := network.ListenUDPConfig(ctx, control, "udp4", ":0"); !errors.Is(err, gonnect.ErrUnsupported) {
			t.Fatalf("UDP socket control returned %v", err)
		}

		service, err := network.ListenUDPConfig(ctx, &gonnect.ListenConfig{}, "udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = service.Close() })
		peer, err := network.bindPacket(ctx, "udp4", ":0", false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		if peer.RemoteAddr() != nil {
			t.Fatalf("unconnected peer has remote address %v", peer.RemoteAddr())
		}
		if _, err := peer.Write([]byte("no target")); !errors.Is(err, syscall.EDESTADDRREQ) {
			t.Fatalf("unaddressed write returned %v", err)
		}
		if err := peer.SetDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		var buf [16]byte
		if _, err := peer.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expired read returned %v", err)
		}
		if _, err := peer.WriteTo([]byte("expired"), service.LocalAddr()); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expired write returned %v", err)
		}
		if err := peer.SetReadDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		send(t, peer, service.LocalAddr(), "query")
		from := receive(t, service, "query")
		if from.String() != peer.LocalAddr().String() {
			t.Fatalf("service saw peer %v, want %v", from, peer.LocalAddr())
		}
		send(t, service, from, "reply")
		if n, err := peer.Read(buf[:]); err != nil || string(buf[:n]) != "reply" {
			t.Fatalf("read after clearing deadline = %q, %v", buf[:n], err)
		}
		if err := peer.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Read(buf[:]); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed peer read returned %v", err)
		}
	})
}
