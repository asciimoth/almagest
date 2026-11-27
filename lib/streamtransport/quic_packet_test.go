package streamtransport

import (
	"net"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

func TestV2RayQUICPacketHeaders(t *testing.T) {
	// Fix the per-socket random ID to check the bytes sent to V2Fly.
	for _, tc := range []struct {
		header, first, second string
	}{
		{"srtp", "\xb5\xe8\x12\x35", "\xb5\xe8\x12\x36"},
		{"utp", "\x12\x34\x01\x00", "\x12\x34\x01\x00"},
		{"wechat-video", "\xa1\x08\x00\x00\x12\x35\x00\x10\x11\x18\x30\x22\x30", "\xa1\x08\x00\x00\x12\x36\x00\x10\x11\x18\x30\x22\x30"},
		{"dtls", "\x17\xfe\xfd\x12\x34\x00\x00\x00\x00\x00\x00\x00\x11", "\x17\xfe\xfd\x12\x34\x00\x00\x00\x00\x00\x01\x00\x22"},
		{"wireguard", "\x04\x00\x00\x00", "\x04\x00\x00\x00"},
	} {
		t.Run(tc.header, func(t *testing.T) {
			codec, err := (QUICPacketProfile{HeaderType: tc.header}).codec()
			if err != nil {
				t.Fatal(err)
			}
			conn := codec.wrap(nil).(*quicPacketConn)
			conn.id = 0x1234
			if tc.header == "srtp" || tc.header == "wechat-video" {
				conn.sequence = uint32(conn.id)
			}
			for _, want := range []string{tc.first, tc.second} {
				got := make([]byte, codec.headerSize)
				conn.writeHeader(got)
				if string(got) != want {
					t.Fatalf("header = %x, want %x", got, want)
				}
				if !conn.matchesHeader([]byte(want)) {
					t.Fatalf("peer header %x rejected", want)
				}
			}
		})
	}
}

func TestV2RayQUICPacketReadSkipsInvalidDatagrams(t *testing.T) {
	network := gonnect.NewLoopbackNetwork()
	listen := func() net.PacketConn {
		t.Helper()
		conn, err := network.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	wrap := func(conn net.PacketConn, key, header string) net.PacketConn {
		t.Helper()
		codec, err := (QUICPacketProfile{Security: "aes-128-gcm", Key: key, HeaderType: header}).codec()
		if err != nil {
			t.Fatal(err)
		}
		return codec.wrap(conn)
	}
	sender := listen()
	receiver := wrap(listen(), "test key", "srtp")
	correct := wrap(sender, "test key", "srtp")
	for _, tc := range []struct {
		conn net.PacketConn
		data string
	}{
		{sender, "short"},
		{wrap(sender, "wrong key", "srtp"), "bad 1"},
		{wrap(sender, "test key", "wireguard"), "bad 2"},
		{correct, "too large"},
		{correct, "valid"},
	} {
		if n, err := tc.conn.WriteTo([]byte(tc.data), receiver.LocalAddr()); err != nil || n != len(tc.data) {
			t.Fatalf("write %q = %d, %v", tc.data, n, err)
		}
	}
	packet := make([]byte, len("valid"))
	n, addr, err := receiver.ReadFrom(packet)
	if err != nil || string(packet[:n]) != "valid" || addr.String() != sender.LocalAddr().String() {
		t.Fatalf("read %q from %v: %v", packet[:n], addr, err)
	}
}
