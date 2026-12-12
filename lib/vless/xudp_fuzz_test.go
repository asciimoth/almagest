package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"testing/iotest"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func FuzzVLESSXUDPReplies(f *testing.F) {
	for mode := range uint8(8) {
		f.Add([]byte{0, 1, 2, 3}, mode, []byte("reply"), uint16(2))
	}
	f.Add([]byte{}, uint8(0), []byte{}, uint16(0))
	f.Add([]byte{3, 3}, uint8(1), []byte("reply"), uint16(32))

	f.Fuzz(func(t *testing.T, skip []byte, mode uint8, payload []byte, size uint16) {
		if len(skip) > 32 || len(payload) > 4096 {
			return
		}
		bound := M.ParseSocksaddr("backend.test:53")
		resolved := M.ParseSocksaddr("192.0.2.1:53")
		var wireData bytes.Buffer
		encode := func(frame packetFrame) {
			if _, err := writeFrame(&wireData, "xudp", frame); err != nil {
				t.Fatal(err)
			}
		}
		for _, code := range skip {
			switch code % 4 {
			case 0:
				wireData.Write([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0})
			case 1:
				encode(packetFrame{status: vmess.StatusKeep, destination: M.ParseSocksaddr("192.0.2.1:54"), payload: payload})
			case 2:
				encode(packetFrame{status: vmess.StatusKeep, destination: M.ParseSocksaddr("[2001:db8::1]:53"), payload: payload})
			case 3:
				wireData.Write([]byte{0, 4, 0, 0, vmess.StatusKeep, 0})
			}
		}

		frame := packetFrame{status: vmess.StatusKeep, destination: bound, payload: payload}
		var wantErr error
		wantAddr := bound
		useCachedAddr := false
		switch mode % 8 {
		case 1:
			frame.destination, wantAddr = resolved, resolved
		case 2, 3:
			frame.destination = M.Socksaddr{}
			if mode%8 == 2 {
				useCachedAddr, wantAddr = true, resolved
			} else {
				wantErr = errPacketFrame
			}
		case 4, 5:
			frame.status, frame.failed = vmess.StatusEnd, mode%8 == 5
			wantErr = errXUDPPeerEnd
		case 6:
			frame.id = 1
			wantErr = errPacketFrame
		case 7:
			frame.status = vmess.StatusNew
			wantErr = errPacketFrame
		}
		if frame.destination.IsValid() {
			encode(frame)
		} else {
			header := []byte{0, 4, 0, 0, vmess.StatusKeep, vmess.OptionData}
			wireData.Write(binary.BigEndian.AppendUint16(header, uint16(len(payload))))
			wireData.Write(payload)
		}
		encode(packetFrame{status: vmess.StatusKeep, destination: bound, payload: []byte("next")})

		carrier := newPacketCarrier(prefixConn{reader: iotest.OneByteReader(&wireData)})
		if useCachedAddr {
			carrier.first.Store(&resolved)
		}
		socket := &packetSocket{encoding: "xudp", network: "udp4", bound: bound}
		buffer := make([]byte, min(int(size), len(payload)+1))
		n, addr, err := socket.readDatagram(carrier, buffer)
		if wantErr != nil {
			if n != 0 || addr != nil || !errors.Is(err, wantErr) || errors.Is(err, net.ErrClosed) != frame.failed {
				t.Fatalf("control frame returned (%d, %v, %v), want %v", n, addr, err, wantErr)
			}
			return
		}
		if err != nil || addr == nil || addr.String() != wantAddr.String() ||
			n != min(len(buffer), len(payload)) || !bytes.Equal(buffer[:n], payload[:n]) {
			t.Fatalf("reply returned (%d, %v, %v), want %d bytes from %v", n, addr, err, min(len(buffer), len(payload)), wantAddr)
		}
		var next [4]byte
		n, addr, err = socket.readDatagram(carrier, next[:])
		if err != nil || addr == nil || addr.String() != bound.String() || n != len(next) || string(next[:]) != "next" {
			t.Fatalf("following datagram returned (%d, %v, %v)", n, addr, err)
		}
	})
}
