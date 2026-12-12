package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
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

func FuzzVLESSPacketSocketReadFrom(f *testing.F) {
	encodings := [...]string{"native", "packetaddr", "xudp", singPacketEncoding}
	destination := M.ParseSocksaddr("192.0.2.1:53")
	var valid [len(encodings)][]byte
	for i, encoding := range encodings {
		frame := packetFrame{destination: destination, payload: []byte("reply")}
		if encoding == "xudp" {
			frame.status = vmess.StatusKeep
		}
		var wireData bytes.Buffer
		if _, err := writeFrame(&wireData, encoding, frame); err != nil {
			f.Fatal(err)
		}
		valid[i] = bytes.Clone(wireData.Bytes())
		f.Add(uint8(i), valid[i])
		f.Add(uint8(i), valid[i][:len(valid[i])-1])
	}
	f.Add(uint8(2), []byte{0, 4, 0, 0, vmess.StatusEnd, 0})
	f.Add(uint8(2), []byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0})
	f.Add(uint8(1), []byte{0xff, 0xff})
	f.Add(uint8(0), []byte{})
	f.Add(uint8(4), valid[0])  // cached read error
	f.Add(uint8(8), valid[0])  // closed carrier
	f.Add(uint8(14), []byte{}) // failed XUDP carrier with recovery
	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		if len(data) > 4096 {
			return
		}
		index := int(kind) % len(encodings)
		readMode := kind / 4 % 4
		run := func(input io.Reader, connectedRead bool) (int, string, []byte, error) {
			owner := &clientNetwork{}
			owner.packetCount.Store(1)
			carrier := newPacketCarrier(&inboundFuzzConn{input: input})
			socket := &packetSocket{
				owner: owner, carrier: carrier, idle: time.NewTimer(time.Hour),
				bound: destination, network: "udp4", encoding: encodings[index],
			}
			defer socket.Close() //nolint:errcheck
			switch readMode {
			case 1:
				socket.readErr = io.ErrUnexpectedEOF
			case 2:
				_ = socket.Close()
			case 3:
				if index == 2 {
					socket.recovery = newClientXUDPRecovery(t.Context())
					socket.recovery.readWait.Set(time.Now().Add(-time.Second))
				}
			}
			buf := make([]byte, 64)
			if connectedRead {
				n, err := socket.Read(buf)
				return n, "", bytes.Clone(buf[:n]), err
			}
			n, addr, err := socket.ReadFrom(buf)
			if err != nil {
				return n, "", bytes.Clone(buf[:n]), err
			}
			if addr == nil {
				t.Fatal("accepted a packet without a source address")
			}
			return n, addr.String(), bytes.Clone(buf[:n]), nil
		}
		n, addr, payload, err := run(bytes.NewReader(data), false)
		fragmentedN, fragmentedAddr, fragmentedPayload, fragmentedErr := run(iotest.OneByteReader(bytes.NewReader(data)), false)
		connectedN, _, connectedPayload, connectedErr := run(bytes.NewReader(data), true)
		if n != connectedN || !bytes.Equal(payload, connectedPayload) || (err == nil) != (connectedErr == nil) {
			t.Fatal("connected read changed packet socket acceptance or payload")
		}
		if n != fragmentedN || addr != fragmentedAddr || !bytes.Equal(payload, fragmentedPayload) ||
			(err == nil) != (fragmentedErr == nil) {
			t.Fatal("fragmentation changed packet socket acceptance or payload")
		}
		if readMode == 0 && bytes.Equal(data, valid[index]) && (err != nil || addr != destination.String() || string(payload) != "reply") {
			t.Fatalf("valid packet returned %q from %q: %v", payload, addr, err)
		}
	})
}

func FuzzVLESSPacketSocketWriteTo(f *testing.F) {
	encodings := [...]string{"native", "packetaddr", "xudp", singPacketEncoding}
	for _, address := range []string{
		"192.0.2.1:53", "[2001:db8::1]:53", "backend.test:53",
		"192.0.2.1:443", "192.0.2.1:0", "missing-port", "",
	} {
		for mode := range uint8(16) {
			f.Add(mode, address, []byte("query"))
		}
	}
	for mode := uint8(16); mode < 80; mode += 4 {
		f.Add(mode, "192.0.2.1:53", []byte("query"))
	}
	for failure := uint8(1); failure <= 4; failure++ {
		f.Add(failure<<4|2, "192.0.2.1:53", []byte("query"))
		f.Add(failure<<4|1, "192.0.2.1:53", []byte("query"))
	}
	f.Add(uint8(128), "192.0.2.1:53", []byte("large"))
	for _, mode := range []uint8{98, 124, 125, 126} {
		f.Add(mode, "192.0.2.1:53", []byte("query"))
	}
	f.Fuzz(func(t *testing.T, mode uint8, address string, payload []byte) {
		if len(address) > 512 || len(payload) > 4096 {
			return
		}
		if mode == 125 {
			payload = repeatFuzzPayload(payload, maxDatagram)
		} else if mode&128 != 0 {
			payload = repeatFuzzPayload(payload, maxDatagram+1)
		}
		encoding := encodings[mode%4]
		bound := M.Socksaddr{}
		if mode&4 != 0 || encoding == "native" {
			bound = M.ParseSocksaddr("192.0.2.1:53")
		}
		owner := &clientNetwork{}
		if mode&8 != 0 {
			owner.flow = visionFlow
		}
		if mode == 98 {
			owner.mux.Protocol = streammux.Smux
		}
		owner.packetCount.Store(1)
		raw := &packetWriteFuzzConn{inboundFuzzConn: inboundFuzzConn{input: bytes.NewReader(nil)}}
		switch (mode >> 4) % 5 {
		case 1:
			raw.fail = os.ErrDeadlineExceeded
		case 2:
			raw.max, raw.fail = 1, os.ErrDeadlineExceeded
		case 3:
			raw.max, raw.fail = 1, io.ErrClosedPipe
		case 4:
			raw.max, raw.short = 1, true
		}
		carrier := newPacketCarrier(raw)
		socket := &packetSocket{
			owner: owner, carrier: carrier, idle: time.NewTimer(time.Hour),
			bound: bound, network: "udp", encoding: encoding,
		}
		if encoding == "xudp" {
			socket.recovery = newClientXUDPRecovery(t.Context())
		}
		defer socket.Close() //nolint:errcheck
		if !bound.IsValid() {
			if _, err := socket.Write(payload); !errors.Is(err, gonnect.ErrUnsupported) {
				t.Fatalf("unconnected packet write = %v", err)
			}
			if _, err := socket.Read(nil); !errors.Is(err, gonnect.ErrUnsupported) {
				t.Fatalf("unconnected packet read = %v", err)
			}
		}
		if mode == 124 {
			socket.writeErr = io.ErrClosedPipe
		} else if mode == 126 {
			_ = socket.Close()
		}
		addr := &gonnect.NetAddr{Net: "udp", Addr: address}
		n, err := socket.WriteTo(payload, addr)
		if err != nil {
			if n != 0 || (raw.fail == nil && !raw.short && raw.output.Len() != 0) {
				t.Fatalf("rejected datagram wrote %d of %d bytes: %v", n, raw.output.Len(), err)
			}
			return
		}
		if raw.fail != nil || raw.short {
			t.Fatal("accepted a failed or partial carrier write")
		}
		if n != len(payload) {
			t.Fatalf("accepted datagram wrote %d of %d bytes", n, len(payload))
		}
		frame, err := readFrame(packetReader(bytes.NewReader(raw.output.Bytes())), encoding)
		if err != nil || !bytes.Equal(frame.payload, payload) {
			t.Fatalf("written datagram could not be decoded: %v", err)
		}
		if encoding == "xudp" && frame.status != vmess.StatusNew {
			t.Fatalf("first XUDP datagram has status %d", frame.status)
		}
	})
}

type packetWriteFuzzConn struct {
	inboundFuzzConn
	max   int
	fail  error
	short bool
}

func (c *packetWriteFuzzConn) Write(p []byte) (int, error) {
	if c.fail == nil && !c.short {
		return c.output.Write(p)
	}
	n := min(len(p), c.max)
	_, _ = c.output.Write(p[:n])
	return n, c.fail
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
	f.Add(append(full, end, byte(maxMuxAssociations)<<3, byte(maxMuxAssociations)<<3|keepWithData), []byte("next"))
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

// Exercise the public packet API through the client and server framing paths
// using the graph's in-memory network and no operating-system sockets.
func FuzzVLESSPacketRelayRoundTrip(f *testing.F) {
	for mode := range uint8(8) {
		f.Add(mode, "query", "reply", uint16(8))
		f.Add(mode, "", "", uint16(0))
		f.Add(mode, "query", "truncated reply", uint16(3))
	}
	f.Fuzz(func(t *testing.T, mode uint8, query, reply string, capacity uint16) {
		if len(query) > 4096 || len(reply) > 4096 {
			return
		}
		mode %= 8
		encoding := [8]string{"native", "packetaddr", "xudp", "packetaddr", "xudp", "native", "xudp", "packetaddr"}[mode]
		client, proxy, _ := packetFixture(t, encoding)
		backend := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		var socket gonnect.PacketConn
		var err error
		switch mode {
		case 0, 1, 2:
			socket, err = client.PacketDial(t.Context(), "udp4", backend.LocalAddr().String())
		case 3, 4:
			socket, err = client.ListenPacket(t.Context(), "udp4", "")
		case 5:
			socket, err = client.DialUDP(t.Context(), "udp4", "", backend.LocalAddr().String())
		default:
			socket, err = client.ListenUDP(t.Context(), "udp4", "")
		}
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close() //nolint:errcheck
		if err := socket.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if mode < 3 || mode == 5 {
			if n, err := socket.Write([]byte(query)); n != len(query) || err != nil {
				t.Fatalf("connected write = %d, %v, want %d bytes", n, err, len(query))
			}
		} else {
			send(t, socket, backend.LocalAddr(), query)
		}
		source := receive(t, backend, query)
		send(t, backend, source, reply)
		data := make([]byte, min(int(capacity), len(reply)+1))
		n, from, err := socket.ReadFrom(data)
		want := reply[:min(len(data), len(reply))]
		if err != nil || from == nil || from.String() != backend.LocalAddr().String() || string(data[:n]) != want {
			t.Fatalf("relay reply = %q from %v, %v, want %q from %v", data[:n], from, err, want, backend.LocalAddr())
		}
		// A truncated read consumes the whole datagram. It cannot leave a
		// suffix for the next read or poison the association.
		send(t, backend, source, "following")
		receive(t, socket, "following")
	})
}

func FuzzVLESSXUDPRecoveryScope(f *testing.F) {
	for scope := range uint8(4) {
		f.Add(scope, uint64(1), uint16(2), uint16(3), "first", "second")
	}
	f.Fuzz(func(t *testing.T, scope uint8, global uint64, firstID, nextID uint16, request, next string) {
		if len(request) > 1024 || len(next) > 1024 {
			return
		}
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, other := recoveryServer(t, proxy)
		server.vlessRoute = true
		user, other = accountKey(user, true), accountKey(other, true)
		server.users = map[uuid.UUID]account{user: {}, other: {}}
		backend := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		first := openRecoveryCarrier(t, server, user)

		frame := recoveryRequest(firstID, backend.LocalAddr(), request)
		binary.BigEndian.PutUint64(frame.globalID[:], max(global, 1))
		first.write(t, frame)
		source := receive(t, backend, request)

		// A second carrier cannot take an association from a live carrier.
		collision := openRecoveryCarrier(t, server, user)
		frame.id, frame.payload = nextID, []byte(next)
		collision.write(t, frame)
		collision.reply(t, nextID, vmess.StatusEnd, true, "")
		first.drop(t)

		// Reuse requires all three parts of the association's identity to match.
		returning := user
		switch scope % 4 {
		case 1:
			returning = other
		case 2:
			returning[7] = 1
		case 3:
			frame.globalID[0] ^= 0xff
			if frame.globalID == [8]byte{} {
				frame.globalID[7] = 1
			}
		}
		carrier := openRecoveryCarrier(t, server, returning)
		carrier.write(t, frame)
		addr := receive(t, backend, next)
		if (addr.String() == source.String()) != (scope%4 == 0) {
			t.Fatalf("scope %d sent from %v, original source was %v", scope%4, addr, source)
		}
		send(t, backend, addr, next)
		carrier.reply(t, nextID, vmess.StatusKeep, false, next)
	})
}
