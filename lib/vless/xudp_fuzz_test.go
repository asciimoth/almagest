package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"testing"
	"testing/iotest"

	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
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

func FuzzVLESSXUDPAssociations(f *testing.F) {
	const (
		open byte = iota
		openWithData
		keep
		keepWithData
		end
		fail
		keepalive
		unknown
	)
	f.Add([]byte{keepWithData, keep, keepalive, end}, []byte("query"))
	f.Add([]byte{open, keepWithData, end, open, fail, keepWithData}, []byte("query"))
	f.Add([]byte{open, open, keepWithData}, []byte("unreachable"))
	f.Add([]byte{openWithData, keepWithData, unknown, keepWithData}, []byte{})
	full := make([]byte, maxMuxAssociations+1)
	for i := range full {
		full[i] = byte(i) << 3
	}
	f.Add(append(full, end, byte(maxMuxAssociations)<<3|open, byte(maxMuxAssociations)<<3|keepWithData), []byte("next"))
	f.Add([]byte{}, []byte{})

	controlStatus := [8]byte{
		keep: vmess.StatusKeep, end: vmess.StatusEnd, fail: vmess.StatusEnd,
		keepalive: vmess.StatusKeepAlive, unknown: 0xff,
	}
	f.Fuzz(func(t *testing.T, steps, payload []byte) {
		if len(steps) > 64 || len(payload) > 256 {
			return
		}
		destination := M.ParseSocksaddr("192.0.2.1:53")
		var request bytes.Buffer
		for _, step := range steps {
			id, operation := step>>3, step&7
			switch operation {
			case open, openWithData:
				var frame bytes.Buffer
				if _, err := writeFrame(&frame, "xudp", packetFrame{
					id: uint16(id), status: vmess.StatusNew, destination: destination, payload: payload,
				}); err != nil {
					t.Fatal(err)
				}
				data := frame.Bytes()
				if operation == open {
					data[5] = 0
					data = data[:2+int(binary.BigEndian.Uint16(data))]
				}
				request.Write(data)
			case keepWithData:
				request.Write([]byte{0, 4, 0, id, vmess.StatusKeep, vmess.OptionData})
				request.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload))))
				request.Write(payload)
			default:
				var flags byte
				if operation == fail {
					flags = vmess.OptionError
				}
				request.Write([]byte{0, 4, 0, id, controlStatus[operation], flags})
			}
		}

		// Every attempted datagram is rejected by the local packet network.
		// An opening without data can still reserve an ID until End.
		active := make(map[byte]bool)
		var wantReply []byte
		var wantCalls []inboundFuzzCall
	expectReplies:
		for _, step := range steps {
			id, operation := step>>3, step&7
			var flags byte
			switch operation {
			case open, openWithData:
				if active[id] {
					break expectReplies
				}
				if len(active) == maxMuxAssociations {
					flags = vmess.OptionError
					break
				}
				if operation == open {
					active[id] = true
					continue
				}
				wantCalls = append(wantCalls, inboundFuzzCall{"udp4", "0.0.0.0:0"})
				flags = vmess.OptionError
			case keepWithData:
				if active[id] {
					wantCalls = append(wantCalls, inboundFuzzCall{"udp4", "0.0.0.0:0"})
					delete(active, id)
				}
				flags = vmess.OptionError
			case end, fail:
				if !active[id] {
					continue
				}
				delete(active, id)
			case keep, keepalive:
				continue
			case unknown:
				break expectReplies
			}
			if len(wantReply) == 0 {
				wantReply = append(wantReply, wire.Version, 0)
			}
			wantReply = append(wantReply, 0, 4, 0, id, vmess.StatusEnd, flags)
		}

		carrier := &inboundFuzzConn{input: iotest.OneByteReader(&request)}
		proxy := &inboundFuzzProxy{}
		inbound{proxy: proxy}.servePackets(t.Context(), carrier, carrier, "xudp", destination, [16]byte{}, 0, nil)
		if !slices.Equal(proxy.calls, wantCalls) {
			t.Fatalf("packet calls = %v, want %v", proxy.calls, wantCalls)
		}
		if got := carrier.output.Bytes(); !bytes.Equal(got, wantReply) {
			t.Fatalf("association replies = %x, want %x", got, wantReply)
		}
	})
}
