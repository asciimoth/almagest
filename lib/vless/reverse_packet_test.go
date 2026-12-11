package vless

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestReverseUDPAlongsideTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bridgeID, accessID := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
		accounts := &reverseAccounts{ctx: ctx}
		accounts.replace(map[uuid.UUID]account{bridgeID: {Reverse: roleBridge}, accessID: {Reverse: roleAccess}})
		portal := accounts.lookup(bridgeID).portal
		network := newReverseNetwork()
		bind := func(family, address string) gonnect.PacketConn {
			t.Helper()
			socket, err := network.ListenPacket(ctx, family, address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = socket.Close() })
			return socket
		}
		dns, high := bind("udp", "127.0.0.1:53"), bind("udp", "reverse:20660")
		ip6 := bind("udp6", "[::1]:20660")
		host6 := bind("udp6", "ipv6.test:20660")
		listen, err := network.Listen(ctx, "tcp", high.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer listen.Close() //nolint:errcheck
		carrier, bridge := net.Pipe()
		go portal.Serve(ctx, carrier)
		go streammux.ServeReverseBridgePackets(ctx, bridge, network.connect, network.relayPackets, nil)
		synctest.Wait()
		tcp, err := portal.Dial(ctx, M.ParseSocksaddr(listen.Addr().String()))
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close() //nolint:errcheck
		service, err := listen.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close() //nolint:errcheck
		tcpExchange := func() {
			t.Helper()
			go func() { _, _ = service.Write([]byte("tcp")) }()
			var data [3]byte
			if _, err := io.ReadFull(tcp, data[:]); err != nil || string(data[:]) != "tcp" {
				t.Fatalf("TCP stream returned %q, %v", data, err)
			}
		}
		tcpExchange()

		access, server := net.Pipe()
		defer access.Close() //nolint:errcheck
		s := inbound{reverse: accounts, udpEnabled: true}
		go s.serve(ctx, server, handshakeTimeout)
		if err := wire.WriteRequest(access, wire.Request{UUID: accessID, Command: vmess.CommandMux}, nil); err != nil {
			t.Fatal(err)
		}
		reader := packetReader(access)
		var peer net.Addr
		services := []struct {
			socket  gonnect.PacketConn
			payload []byte
			ipv6    bool
		}{
			{dns, []byte{8, 1}, false},
			{high, bytes.Repeat([]byte("datagram"), 2048), false},
			{high, []byte{}, false},
			{ip6, []byte{1, 2, 3}, true},
			{host6, []byte{4, 5, 6}, true},
		}
		for i, test := range services {
			// Keep the association active across its original idle deadline.
			switch i {
			case 1:
				time.Sleep(packetIdleTimeout * 3 / 4)
			case 2:
				time.Sleep(packetIdleTimeout / 2)
			}
			socket, payload := test.socket, test.payload
			dst := M.ParseSocksaddr(socket.LocalAddr().String())
			status := byte(vmess.StatusKeep)
			if i == 0 {
				status = vmess.StatusNew
			}
			if _, err := writeFrame(access, "xudp", packetFrame{id: 4, status: status, destination: dst, payload: payload}); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, maxDatagram)
			count, from, err := socket.ReadFrom(data)
			if err != nil || !bytes.Equal(data[:count], payload) {
				t.Fatalf("datagram %d: size %d, error %v", i, count, err)
			}
			if i == 0 {
				peer = from
			} else if test.ipv6 {
				if !M.ParseSocksaddr(from.String()).IsIPv6() {
					t.Fatalf("IPv6 service got IPv4 source %s", from)
				}
			} else if from.String() != peer.String() {
				t.Fatalf("association changed source from %s to %s", peer, from)
			}
			if _, err := socket.WriteTo(payload, from); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				if err := wire.ReadResponse(access); err != nil {
					t.Fatal(err)
				}
			}
			reply, err := readFrame(reader, "xudp")
			if err != nil || reply.id != 4 || reply.destination != dst || reply.payload == nil || !bytes.Equal(reply.payload, payload) {
				t.Fatalf("datagram %d reply: id %d, source %s, size %d, error %v", i, reply.id, reply.destination, len(reply.payload), err)
			}
		}
		if _, err := writeFrame(access, "xudp", packetFrame{id: 4, status: vmess.StatusEnd}); err != nil {
			t.Fatal(err)
		}
		if end, err := readFrame(reader, "xudp"); err != nil || end.status != vmess.StatusEnd || end.id != 4 {
			t.Fatalf("UDP association did not end: %+v, %v", end, err)
		}
		synctest.Wait()
		network.mu.Lock()
		remaining := len(network.packets)
		network.mu.Unlock()
		if remaining != 4 {
			t.Fatalf("closed UDP association left %d graph sockets, want 4 service sockets", remaining)
		}
		tcpExchange()
	})
}
