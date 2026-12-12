package vless

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/packetaddr"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

func FuzzVLESSRequest(f *testing.F) {
	for _, req := range []wire.Request{
		{Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("backend.test:443"), Flow: wire.FlowVision},
		{Command: vmess.CommandUDP, Destination: M.ParseSocksaddr("[2001:db8::1]:53")},
		{Command: vmess.CommandMux},
	} {
		var encoded bytes.Buffer
		if err := wire.WriteRequest(&encoded, req, []byte("first payload")); err != nil {
			f.Fatal(err)
		}
		f.Add(encoded.Bytes())
		if req.Flow != "" {
			f.Add(encoded.Bytes()[:18])
			f.Add(encoded.Bytes()[:18+int(encoded.Bytes()[17])])
		}
	}
	f.Add(append(make([]byte, 18), commandReverse))
	f.Add(append(make([]byte, 18), 0xff))
	f.Add(append(make([]byte, 17), 1, 0x80, vmess.CommandTCP))
	f.Add([]byte{wire.Version})
	f.Add([]byte{})
	f.Add([]byte{wire.Version + 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		r := bytes.NewReader(data)
		req, err := readRequest(r)
		fragmented := iotest.OneByteReader(bytes.NewReader(data))
		got, fragmentedErr := readRequest(fragmented)
		if (err == nil) != (fragmentedErr == nil) {
			t.Fatalf("fragmentation changed request acceptance: %v, %v", err, fragmentedErr)
		}
		if err != nil {
			return
		}
		consumed := len(data) - r.Len()
		if consumed < 19 || req.Command != vmess.CommandTCP && req.Command != vmess.CommandUDP && req.Command != vmess.CommandMux && req.Command != commandReverse {
			t.Fatalf("accepted invalid request envelope: %+v, %d bytes", req, consumed)
		}
		if _, err := readRequest(bytes.NewReader(data[:consumed-1])); err == nil {
			t.Fatal("accepted a truncated request")
		}
		// The decoder must stop at the application data even when the
		// carrier delivers the request one byte at a time.
		if *got != *req {
			t.Fatalf("fragmented request = %+v, want %+v", got, req)
		}
		if suffix, err := io.ReadAll(fragmented); err != nil || !bytes.Equal(suffix, data[consumed:]) {
			t.Fatalf("fragmented request consumed application data: %v", err)
		}
	})
}

func FuzzVLESSAddons(f *testing.F) {
	flow := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), wire.FlowVision)
	seed := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), []byte("seed"))
	f.Add(append(bytes.Clone(flow), seed...))
	f.Add(append(bytes.Clone(flow), 0x0a, 1, 0xff))
	f.Add([]byte{0x0a, 0x80})
	f.Add([]byte{0x80})
	f.Add([]byte{0x10, 0x80})
	f.Add(protowire.AppendTag(nil, protowire.MaxValidNumber+1, protowire.VarintType))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 255 {
			return
		}
		if _, err := addonsFlow(data); err != nil {
			return
		}
		got, err := addonsFlow(append(bytes.Clone(data), flow...))
		if err != nil || got != wire.FlowVision {
			t.Fatalf("last flow = %q, %v", got, err)
		}
	})
}

var vlessPacketEncodings = [...]string{"none", "packetaddr", "xudp", singPacketEncoding}

func FuzzVLESSXUDPDestinationSerialization(f *testing.F) {
	for _, host := range []string{"", "relay.test", strings.Repeat("a", 255), strings.Repeat("a", 256), "bad\x00host", "bad\xffhost"} {
		f.Add(host)
	}
	f.Fuzz(func(t *testing.T, host string) {
		if len(host) > 512 {
			return
		}
		dst := M.Socksaddr{Fqdn: host, Port: 53}
		var encoded bytes.Buffer
		n, err := writeFrame(&encoded, "xudp", packetFrame{status: vmess.StatusNew, destination: dst, payload: []byte("query")})
		if err != nil {
			if n != 0 || encoded.Len() != 0 {
				t.Fatalf("failed XUDP serialization wrote %d bytes, %v", n, err)
			}
			return
		}
		if n != int64(encoded.Len()) {
			t.Fatalf("XUDP serialization length = %d, buffer length = %d", n, encoded.Len())
		}
		got, err := readFrame(packetReader(&encoded), "xudp")
		if err != nil || got.destination != dst || !bytes.Equal(got.payload, []byte("query")) {
			t.Fatalf("XUDP destination changed after serialization: %q, %v", got.destination, err)
		}
	})
}

func FuzzVLESSPacketFrame(f *testing.F) {
	for i, encoding := range vlessPacketEncodings {
		for _, destination := range []string{"192.0.2.1:53", "[2001:db8::1]:53", "backend.test:53"} {
			frame := packetFrame{
				id: 3, globalID: [8]byte{1, 2, 3}, status: vmess.StatusNew,
				destination: M.ParseSocksaddr(destination), payload: []byte("query"),
			}
			if encoding == "packetaddr" && !frame.destination.IsIP() {
				continue
			}
			var encoded bytes.Buffer
			if _, err := writeFrame(&encoded, encoding, frame); err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(i), encoded.Bytes())
		}
		f.Add(uint8(i), []byte{})
		f.Add(uint8(i), []byte{0, 4, 0})
	}
	for _, encoded := range [][]byte{
		{0, 3, 0, 0, vmess.StatusNew},
		{0, 4, 0, 0, vmess.StatusNew, 0},
		{0, 5, 0, 0, vmess.StatusNew, vmess.OptionData, vmess.NetworkUDP},
		{0, 4, 0, 0, vmess.StatusKeep, vmess.OptionError},
	} {
		f.Add(uint8(2), encoded)
	}
	f.Add(uint8(1), []byte{0, 1, 0xff})
	f.Add(uint8(3), []byte{3})
	f.Add(uint8(3), []byte{1, 192, 0, 2, 1, 0, 0, 0, 0})
	f.Add(uint8(2), []byte{0, 4, 0, 3, vmess.StatusEnd, vmess.OptionError})

	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		encoding := vlessPacketEncodings[int(kind)%len(vlessPacketEncodings)]
		base := bytes.NewReader(data)
		reader := packetReader(base)
		frame, err := readFrame(reader, encoding)
		if err != nil {
			return
		}
		consumed := len(data) - base.Len() - reader.Buffered()
		if consumed < 2 || len(frame.payload) > consumed {
			t.Fatalf("%s: consumed %d bytes for a %d-byte payload", encoding, consumed, len(frame.payload))
		}
		frame.payload = bytes.Clone(frame.payload)
		if _, err := readFrame(packetReader(bytes.NewReader(data[:consumed-1])), encoding); err == nil {
			t.Fatalf("%s: accepted a truncated frame", encoding)
		}
		fragmented := packetReader(iotest.OneByteReader(bytes.NewReader(data)))
		got, err := readFrame(fragmented, encoding)
		if err != nil || !samePacketFrame(got, frame) {
			t.Fatalf("%s: frame changed with fragmented delivery: %v", encoding, err)
		}
	})
}

func samePacketFrame(a, b packetFrame) bool {
	return a.id == b.id && a.globalID == b.globalID && a.status == b.status && a.failed == b.failed &&
		a.destination == b.destination && bytes.Equal(a.payload, b.payload)
}

func FuzzVLESSPacketRoundTrip(f *testing.F) {
	for i := range vlessPacketEncodings {
		f.Add(uint8(i), "192.0.2.1:53", []byte("query"), uint16(3), uint64(1), uint8(0), uint32(1), uint32(0))
		f.Add(uint8(i), "[2001:db8::1]:65535", []byte{}, uint16(0), uint64(0), uint8(1), uint32(13), uint32(0))
	}
	f.Add(uint8(2), "backend.test:53", []byte("query"), uint16(65535), uint64(42), uint8(0), uint32(25), uint32(0))
	f.Add(uint8(2), "", []byte{}, uint16(1), uint64(0), uint8(2), uint32(5), uint32(0))
	f.Add(uint8(2), "", []byte{}, uint16(2), uint64(0), uint8(3), uint32(0), uint32(0))
	f.Add(uint8(3), "backend.test:443", []byte("query"), uint16(0), uint64(0), uint8(0), uint32(10), uint32(0))
	f.Add(uint8(1), "backend.test:53", []byte("query"), uint16(0), uint64(0), uint8(0), uint32(0), uint32(0))
	f.Add(uint8(1), "192.0.2.1:53", []byte{'x'}, uint16(0), uint64(0), uint8(0), uint32(0), uint32(maxDatagram))
	f.Add(uint8(2), "192.0.2.1:53", []byte{'x'}, uint16(0), uint64(0), uint8(0), uint32(0), uint32(maxDatagram))
	f.Add(uint8(2), "not-an-address", []byte{}, uint16(0), uint64(0), uint8(0), uint32(0), uint32(0))
	f.Add(uint8(3), "not-an-address", []byte{}, uint16(0), uint64(0), uint8(0), uint32(0), uint32(0))

	f.Fuzz(func(t *testing.T, kind uint8, address string, payload []byte, id uint16, globalID uint64, mode uint8, split, minSize uint32) {
		if len(address) > 512 || len(payload) > maxDatagram+1 {
			return
		}
		payload = repeatFuzzPayload(payload, int(minSize%(maxDatagram+2)))
		encoding := vlessPacketEncodings[int(kind)%len(vlessPacketEncodings)]
		want := packetFrame{payload: payload}
		if encoding == "xudp" {
			want.id = id
			switch mode % 4 {
			case 0:
				want.status = vmess.StatusNew
				binary.BigEndian.PutUint64(want.globalID[:], globalID)
			case 1:
				want.status = vmess.StatusKeep
			default:
				want.status = vmess.StatusEnd
				want.failed = mode%4 == 3
				want.payload = nil
			}
		}
		if encoding != "none" && want.status != vmess.StatusEnd {
			var err error
			want.destination, err = parseDestination("udp", address)
			if err != nil {
				var encoded bytes.Buffer
				if n, err := writeFrame(&encoded, encoding, want); err == nil || n != 0 || encoded.Len() != 0 {
					t.Fatalf("%s: wrote an invalid destination: %d bytes, %v", encoding, n, err)
				}
				return
			}
		}
		limit := maxDatagram
		if encoding == "packetaddr" {
			limit -= packetaddr.AddressSerializer.AddrPortLen(want.destination)
		}
		var encoded bytes.Buffer
		n, err := writeFrame(&encoded, encoding, want)
		if len(want.payload) > limit || (encoding == "packetaddr" && !want.destination.IsIP()) {
			if !errors.Is(err, errPacketFrame) || n != 0 || encoded.Len() != 0 {
				t.Fatalf("%s: rejected datagram wrote %d bytes, got %v", encoding, n, err)
			}
			return
		}
		if err != nil || n == 0 || n != int64(encoded.Len()) {
			t.Fatalf("%s: wrote %d bytes (buffer has %d), got %v", encoding, n, encoded.Len(), err)
		}

		// Follow the frame with a sentinel to detect a read that consumes
		// bytes from the next frame, including after a deadline.
		const suffix = "next frame"
		encoded.WriteString(suffix)
		carrier := &interruptedReader{source: bytes.NewReader(encoded.Bytes()), beforeTimeout: int(split % uint32(n))}
		reader := packetReader(carrier)
		if _, err := readFrame(reader, encoding); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: interrupted frame returned %v", encoding, err)
		}
		got, err := readFrame(reader, encoding)
		if err != nil || !samePacketFrame(got, want) {
			t.Fatalf("%s: frame changed after deadline (status %d, id %d, destination %v, payload size %d): %v",
				encoding, got.status, got.id, got.destination, len(got.payload), err)
		}
		if remaining, err := io.ReadAll(reader); err != nil || string(remaining) != suffix {
			t.Fatalf("%s: frame decoder did not preserve the suffix: %v", encoding, err)
		}
	})
}

// repeatFuzzPayload lets small corpus entries exercise large frame boundaries.
func repeatFuzzPayload(payload []byte, size int) []byte {
	if len(payload) == 0 || len(payload) >= size {
		return payload
	}
	return bytes.Repeat(payload, 1+(size-1)/len(payload))[:size]
}

// interruptedReader injects one deadline after beforeTimeout bytes.
type interruptedReader struct {
	source        io.Reader
	beforeTimeout int
}

func (r *interruptedReader) Read(p []byte) (int, error) {
	if r.beforeTimeout < 0 {
		return r.source.Read(p)
	}
	if r.beforeTimeout == 0 {
		r.beforeTimeout = -1
		return 0, os.ErrDeadlineExceeded
	}
	n, err := r.source.Read(p[:min(len(p), r.beforeTimeout)])
	r.beforeTimeout -= n
	return n, err
}

func TestVLESSPacketFrameLengthBoundary(t *testing.T) {
	for _, encoding := range vlessPacketEncodings {
		t.Run(encoding, func(t *testing.T) {
			dst := M.ParseSocksaddr("192.0.2.1:53")
			limit := maxDatagram
			if encoding == "packetaddr" {
				limit -= packetaddr.AddressSerializer.AddrPortLen(dst)
			}
			frame := packetFrame{id: 7, status: vmess.StatusNew, destination: dst, payload: bytes.Repeat([]byte("x"), limit)}
			if encoding != "xudp" {
				frame.id, frame.status = 0, 0
			}
			if encoding == "none" {
				frame.destination = M.Socksaddr{}
			}
			var encoded bytes.Buffer
			n, err := writeFrame(&encoded, encoding, frame)
			if err != nil || int64(encoded.Len()) != n {
				t.Fatalf("write at limit: %d, %v", n, err)
			}

			r := packetReader(&encoded)
			got, err := readFrame(r, encoding)
			if err != nil || !samePacketFrame(got, frame) {
				t.Fatalf("frame at limit changed on round trip: %v", err)
			}
			if _, err := readFrame(r, encoding); !errors.Is(err, io.EOF) {
				t.Fatalf("error after full frame = %v, want EOF", err)
			}

			frame.payload = append(frame.payload, 'x')
			if n, err := writeFrame(&encoded, encoding, frame); !errors.Is(err, errPacketFrame) || n != 0 || encoded.Len() != 0 {
				t.Fatalf("oversized frame wrote %d bytes, err %v", n, err)
			}
		})
	}
}

func FuzzVLESSResponse(f *testing.F) {
	for _, seed := range [][]byte{
		{wire.Version, 0, 'o', 'k'},
		{wire.Version, 3, 0x0a, 1, 'f', 'o', 'k'},
		{wire.Version, 3, 0x0a, 1, 0xff, 'o', 'k'},
		{wire.Version, 2, 0x0a},
		{wire.Version + 1, 0},
		{},
	} {
		f.Add(seed, uint16(1))
	}
	f.Add([]byte{wire.Version, 3, 0x0a, 1, 'f', 'o', 'k'}, uint16(4))
	addons := protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), make([]byte, 252))
	f.Add(append([]byte{wire.Version, uint8(len(addons))}, addons...), uint16(1+len(addons)))
	f.Fuzz(func(t *testing.T, data []byte, split uint16) {
		if len(data) > 16<<10 {
			return
		}
		conn := &responseConn{reader: bufio.NewReader(iotest.OneByteReader(bytes.NewReader(data)))}
		err := wire.ReadResponse(conn)
		if len(data) > 0 && data[0] != wire.Version && !errors.Is(err, errInvalidResponseVersion) {
			t.Fatalf("wrong version returned %v", err)
		}
		if err != nil {
			if conn.headerReady {
				t.Fatalf("response failed after the header was accepted: %v", err)
			}
			return
		}
		got, err := io.ReadAll(conn)
		if err != nil || len(data) < 2 || len(data) < 2+int(data[1]) || !bytes.Equal(got, data[2+int(data[1]):]) {
			t.Fatalf("response decoder returned the wrong application bytes: %v", err)
		}
		carrier := &interruptedReader{source: bytes.NewReader(data), beforeTimeout: int(split) % (2 + int(data[1]))}
		conn = &responseConn{reader: bufio.NewReader(carrier)}
		if err := wire.ReadResponse(conn); !errors.Is(err, os.ErrDeadlineExceeded) || conn.headerReady {
			t.Fatalf("interrupted response returned %v, header ready = %t", err, conn.headerReady)
		}
		if err := wire.ReadResponse(conn); err != nil {
			t.Fatalf("response could not be retried: %v", err)
		}
		if retried, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, retried) {
			t.Fatalf("response retry changed application bytes: %v", err)
		}
	})
}

func FuzzVLESSMuxCarrier(f *testing.F) {
	udp := []byte{0, 5, 0, 0, vmess.StatusNew, vmess.OptionData, vmess.NetworkUDP}
	tcp := []byte{0, 5, 0, 0, vmess.StatusNew, 0, vmess.NetworkTCP}
	f.Add(udp)
	f.Add(tcp)
	pooledUDP := bytes.Clone(udp)
	pooledUDP[3] = 1
	f.Add(append([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0}, pooledUDP...))
	f.Add(append([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, vmess.OptionData, 0, 1, 'p'}, tcp...))
	f.Add([]byte{0, 5, 0, 1, vmess.StatusNew})
	f.Add([]byte{0, 3})
	f.Add([]byte{0, 4, 0, 0, vmess.StatusNew, 0})
	f.Add(udp[:6])
	f.Add(append(bytes.Clone(udp[:6]), 0xff))
	f.Add([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, vmess.OptionData})
	f.Add([]byte{0, 4, 0, 0, vmess.StatusKeep, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		conn := prefixConn{reader: bytes.NewReader(data)}
		parsed, pooled, err := muxCarrier(conn)
		fragmented := prefixConn{reader: iotest.OneByteReader(bytes.NewReader(data))}
		next, fragmentedPooled, fragmentedErr := muxCarrier(fragmented)
		if (err == nil) != (fragmentedErr == nil) {
			t.Fatalf("fragmentation changed carrier acceptance: %v, %v", err, fragmentedErr)
		}
		if err != nil {
			return
		}
		if pooled != fragmentedPooled {
			t.Fatal("fragmentation changed the mux carrier type")
		}
		got, err := io.ReadAll(parsed)
		if err != nil || !bytes.HasSuffix(data, got) || len(got) < 7 || got[4] != vmess.StatusNew {
			t.Fatalf("mux sniffing failed to preserve the opening frame: %v", err)
		}
		wantPooled := got[6] == vmess.NetworkTCP || binary.BigEndian.Uint16(got[2:4]) != 0
		if pooled != wantPooled {
			t.Fatalf("mux carrier pooled = %t, want %t", pooled, wantPooled)
		}
		// Only complete keepalives can be discarded before replaying New.
		if offset := len(data) - len(got); offset > 0 {
			skipped := packetReader(bytes.NewReader(data[:offset]))
			for {
				frame, err := readFrame(skipped, "xudp")
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil || frame.status != vmess.StatusKeepAlive {
					t.Fatalf("mux sniffing discarded data other than a keepalive: %v", err)
				}
			}
		}
		replayed, err := io.ReadAll(next)
		if err != nil || !bytes.Equal(got, replayed) {
			t.Fatalf("fragmentation changed the replayed mux data: %v", err)
		}
	})
}

func FuzzVLESSVisionPadding(f *testing.F) {
	prefix := [16]byte{1, 2, 3}
	for _, data := range [][]byte{
		{visionPaddingContinue, 0, 0, 0, 1, 0, visionPaddingContinue, 0, 0, 0, 0, visionPaddingEnd, 0, 1, 0, 0, 'x', 'y'},
		{visionPaddingContinue, 0, 0, 0, 0, visionPaddingContinue, 0, 0, 0, 2, 'x'},
		{visionPaddingDirect, 0, 0, 0, 0, 'x'},
		{visionPaddingEnd, 0, 1, 0},
		{visionPaddingEnd, 0, 0, 0, 2, 0},
		{},
	} {
		f.Add(true, append(bytes.Clone(prefix[:]), data...))
		f.Add(false, append(bytes.Clone(prefix[:]), data...))
	}
	f.Add(false, []byte{0})
	f.Fuzz(func(t *testing.T, direct bool, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		read := func(reader io.Reader) ([]byte, error) {
			conn := &visionPeerConn{
				Conn: prefixConn{reader: reader}, prefix: prefix[:], allowDirectRead: direct,
			}
			var one [1]byte
			if n, err := conn.Read(one[:0]); n != 0 || err != nil {
				t.Fatalf("empty Vision read = %d, %v", n, err)
			}
			payload, err := io.ReadAll(conn)
			if err != nil {
				if n, next := conn.Read(one[:]); n != 0 || next != err {
					t.Fatalf("Vision read after failure = %d, %v, want %v", n, next, err)
				}
			}
			return payload, err
		}
		got, err := read(bytes.NewReader(data))
		fragmented, fragmentedErr := read(iotest.OneByteReader(bytes.NewReader(data)))
		// A UUID mismatch may return a shorter matching prefix depending on
		// where a read ends. A complete matching UUID has no such ambiguity.
		if bytes.HasPrefix(data, prefix[:]) &&
			((err == nil) != (fragmentedErr == nil) || !bytes.Equal(got, fragmented)) {
			t.Fatalf("fragmentation changed the Vision stream: %v, %v", err, fragmentedErr)
		}
	})
}

func FuzzVLESSFallbackPath(f *testing.F) {
	for _, seed := range []string{
		"GET /probe HTTP/1.1\r\n", "POST /probe?x=1 HTTP/1.1\r\n", "OPTIONS * HTTP/1.1\r\n", "",
		"GET /unterminated\r\n", "GET /" + strings.Repeat("x", 58) + " HTTP/1.1\r\n",
		"GET /" + strings.Repeat("x", 59) + " HTTP/1.1\r\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			return
		}
		if path := fallbackPath([]byte(data)); path != "" &&
			(!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "? \r\n") || !strings.Contains(data[:min(len(data), 64)], path)) {
			t.Fatalf("invalid fallback path %q", path)
		}
	})
}
