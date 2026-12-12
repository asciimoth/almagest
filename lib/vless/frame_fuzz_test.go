package vless

import (
	"bufio"
	"bytes"
	"errors"
	"io"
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
	}
	f.Add(append(make([]byte, 18), commandReverse))
	f.Add([]byte{})
	f.Add([]byte{wire.Version + 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		req, err := readRequest(r)
		if err != nil {
			return
		}
		consumed := len(data) - r.Len()
		if consumed < 19 || req.Command != vmess.CommandTCP && req.Command != vmess.CommandUDP && req.Command != vmess.CommandMux && req.Command != commandReverse {
			t.Fatalf("accepted invalid request envelope: %+v, %d bytes", req, consumed)
		}
		// The decoder must stop at the application data even when the
		// carrier delivers the request one byte at a time.
		fragmented := iotest.OneByteReader(bytes.NewReader(data))
		got, err := readRequest(fragmented)
		if err != nil || *got != *req {
			t.Fatalf("fragmented request = %+v, %v, want %+v", got, err, req)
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
	f.Add(uint8(2), []byte{0, 4, 0, 3, vmess.StatusEnd, vmess.OptionError})

	f.Fuzz(func(t *testing.T, kind uint8, data []byte) {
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
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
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
	})
}

func FuzzVLESSMuxCarrier(f *testing.F) {
	f.Add([]byte{0, 5, 0, 0, vmess.StatusNew, vmess.OptionData, vmess.NetworkUDP})
	f.Add([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0, 0, 5, 0, 1, vmess.StatusNew, 0, vmess.NetworkTCP})
	f.Add([]byte{0, 5, 0, 1, vmess.StatusNew})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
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
		{visionPaddingDirect, 0, 0, 0, 0, 'x'},
		{visionPaddingEnd, 0, 1, 0},
		{},
	} {
		f.Add(true, append(bytes.Clone(prefix[:]), data...))
		f.Add(false, append(bytes.Clone(prefix[:]), data...))
	}
	f.Add(false, []byte{0})
	f.Fuzz(func(t *testing.T, direct bool, data []byte) {
		read := func(reader io.Reader) ([]byte, error) {
			conn := &visionPeerConn{
				Conn: prefixConn{reader: reader}, prefix: prefix[:], allowDirectRead: direct,
			}
			return io.ReadAll(conn)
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
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		if path := fallbackPath([]byte(data)); path != "" &&
			(!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "? \r\n") || !strings.Contains(data[:min(len(data), 64)], path)) {
			t.Fatalf("invalid fallback path %q", path)
		}
	})
}
