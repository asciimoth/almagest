package streammux

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestReversePortalAddressedDatagrams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		portal, bridge := net.Pipe()
		defer portal.Close() //nolint:errcheck
		defer bridge.Close() //nolint:errcheck
		ctx := t.Context()
		var p ReversePortal
		go p.Serve(ctx, portal)

		open := make(chan net.PacketConn, 1)
		go ServeReverseBridgePackets(ctx, bridge, func(context.Context, string, string) (net.Conn, error) {
			t.Error("UDP unexpectedly dialed TCP")
			return nil, net.ErrClosed
		}, func(ctx context.Context, stream net.PacketConn) {
			select {
			case open <- stream:
				<-ctx.Done()
			case <-ctx.Done():
			}
		}, nil)

		dst := M.ParseSocksaddr("service.test:53")
		synctest.Wait()
		stream, err := p.DialPacket(ctx, dst)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close() //nolint:errcheck
		var peer net.PacketConn
		select {
		case peer = <-open:
		case <-time.After(3 * time.Second):
			t.Fatal("bridge did not accept the UDP association")
		}
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))

		if n, err := stream.Write([]byte("first")); n != len("first") || err != nil {
			t.Fatalf("write to the default target = %d, %v", n, err)
		}
		buf := make([]byte, 16)
		n, from, err := peer.ReadFrom(buf[:3])
		if err != nil || string(buf[:n]) != "fir" || from == nil || from.String() != dst.String() {
			t.Fatalf("short datagram read = %q from %v, %v", buf[:n], from, err)
		}

		reply := M.ParseSocksaddr("[2001:db8::2]:53").UDPAddr()
		if n, err := peer.WriteTo(nil, reply); n != 0 || err != nil {
			t.Fatalf("write empty datagram = %d, %v", n, err)
		}
		n, from, err = stream.ReadFrom(buf)
		if err != nil || n != 0 || from == nil || from.String() != reply.String() {
			t.Fatalf("empty datagram read = %d from %v, %v", n, from, err)
		}

		if n, err := peer.WriteTo([]byte("reply"), reply); n != len("reply") || err != nil {
			t.Fatalf("write reply = %d, %v", n, err)
		}
		if n, err := stream.Read(buf); err != nil || string(buf[:n]) != "reply" {
			t.Fatalf("read reply = %q, %v", buf[:n], err)
		}
	})
}
