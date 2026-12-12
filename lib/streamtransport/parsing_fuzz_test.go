package streamtransport

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

func FuzzGRPCHunk(f *testing.F) {
	for _, multi := range []bool{false, true} {
		var encoded bytes.Buffer
		if _, err := (hunkWriter{dest: &encoded, multi: multi}).Write(bytes.Repeat([]byte("hunk"), 2049)); err != nil {
			f.Fatal(err)
		}
		f.Add(multi, encoded.Bytes())
		f.Add(multi, []byte{0, 0, 0, 0, 0})
		f.Add(multi, []byte{0, 0, 0, 0, 3, 0x0a, 2, 1})
		f.Add(multi, []byte{1, 0, 0, 0, 0})
	}
	f.Add(true, []byte{0, 0, 0, 0, 8, 0x10, 1, 0x0a, 1, 'a', 0x0a, 1, 'b'})
	f.Fuzz(func(t *testing.T, multi bool, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		got, err := io.ReadAll(&hunkReader{source: bytes.NewReader(data), multi: multi})
		fragmented, fragmentedErr := io.ReadAll(&hunkReader{source: iotest.HalfReader(bytes.NewReader(data)), multi: multi})
		if (err == nil) != (fragmentedErr == nil) || !bytes.Equal(got, fragmented) || len(got) > len(data) {
			t.Fatalf("invalid gRPC payload across reader boundaries: %v, %v", err, fragmentedErr)
		}
		if len(got) > 0 {
			var encoded bytes.Buffer
			if n, err := (hunkWriter{dest: &encoded, multi: multi}).Write(got); err != nil || n != len(got) {
				t.Fatalf("gRPC re-encode wrote %d bytes: %v", n, err)
			}
			decoded, err := io.ReadAll(&hunkReader{source: &encoded, multi: multi})
			if err != nil || !bytes.Equal(decoded, got) {
				t.Fatalf("gRPC round trip changed the payload: %v", err)
			}
		}
	})
}

type readOnlyCarrier struct {
	net.Conn
	reader io.Reader
}

func (c readOnlyCarrier) Read(p []byte) (int, error) { return c.reader.Read(p) }

func FuzzRawHTTPPreface(f *testing.F) {
	f.Add(true, "GET /relay?route=up HTTP/1.1\r\nHost: relay.test\r\nX-Test: one\r\n\r\npayload")
	f.Add(true, "GET /relay HTTP/1.1\r\nHost: relay.test\r\nHost: other.test\r\n\r\n")
	f.Add(false, "HTTP/1.1 200 OK\r\nX-Peer: relay\r\n\r\npayload")
	f.Add(false, "HTTP/1.1 403 Forbidden\r\n\r\n")
	f.Add(false, "HTTP/1.1 200 OK\r\n")
	f.Add(true, "")
	f.Add(true, strings.Repeat("x", rawHTTPHeaderLimit))
	f.Fuzz(func(t *testing.T, server bool, data string) {
		if len(data) > 2*rawHTTPHeaderLimit {
			return
		}
		p := Profile{Network: "raw", HeaderType: "http", Host: "relay.test", Path: "/relay?route=up",
			Method: "GET", Headers: "X-Test: one", RawHTTPResponseHeaders: "X-Peer: relay"}
		read := func(r io.Reader) ([]byte, error) {
			t.Helper()
			conn := readOnlyCarrier{reader: r}
			var framed net.Conn
			var err error
			if server {
				framed, err = p.RawHTTPServer(conn)
			} else {
				framed, err = p.RawHTTPClient(conn)
			}
			if err != nil {
				t.Fatal(err)
			}
			return io.ReadAll(framed)
		}
		got, err := read(strings.NewReader(data))
		fragmented, fragmentedErr := read(iotest.HalfReader(strings.NewReader(data)))
		if (err == nil) != (fragmentedErr == nil) || !bytes.Equal(got, fragmented) {
			t.Fatalf("fragmented HTTP preface changed result: %v, %v", err, fragmentedErr)
		}
		if err == nil && len(data) != 0 {
			_, payload, found := strings.Cut(data, "\r\n\r\n")
			if !found || string(got) != payload {
				t.Fatal("RAW HTTP reader lost or returned bytes outside the payload")
			}
		}
	})
}

func FuzzXHTTPPacketRequest(f *testing.F) {
	for i, headers := range []string{"Content-Length: 4\r\n\r\ndata", "X-Data-0: ZGF0YQ\r\n\r\n", "Cookie: data_0=ZGF0YQ\r\n\r\n"} {
		f.Add(uint8(i), "POST /relay/session/0?route=up HTTP/1.1\r\nHost: relay.test\r\n"+headers)
	}
	f.Add(uint8(1), "POST /relay/session/0?route=up HTTP/1.1\r\nHost: relay.test\r\nX-Data-1: ZGF0YQ\r\n\r\n")
	f.Add(uint8(0), "")
	f.Fuzz(func(t *testing.T, placement uint8, data string) {
		if len(data) > 4<<10 {
			return
		}
		p := Profile{Network: "xhttp", Mode: "packet-up", HTTP1: true, Host: "relay.test", Path: "/relay?route=up",
			MaxPostBytes: 256, XHTTP: XHTTPLayout{Data: [...]string{"body", "header", "cookie", "auto"}[placement%4], DataKey: "data"}}
		endpoint, err := p.endpoint()
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(data)))
		if err != nil {
			return
		}
		var id, seq string
		layout := p.XHTTP.defaults()
		if !layout.matchRequest(r, endpoint, &id, &seq) {
			return
		}
		payload, status := p.packetPayload(httptest.NewRecorder(), r)
		switch status {
		case http.StatusOK:
			if len(payload) > p.postSize() {
				t.Fatalf("accepted %d bytes over the POST limit %d", len(payload), p.postSize())
			}
			if id != "" && !validSessionID(id) {
				t.Fatalf("matched invalid session ID %q", id)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			if payload != nil {
				t.Fatal("invalid POST returned a payload")
			}
		default:
			t.Fatalf("unexpected packet status %d", status)
		}
	})
}

func FuzzXHTTPLimitRange(f *testing.F) {
	for _, seed := range []string{`12`, `"300-100"`, `"0-2147483647"`, `null`, `"2147483648"`, `"`, `"-1"`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		var r LimitRange
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return
		}
		if r.Min < 0 || r.Max < r.Min {
			t.Fatalf("invalid range %+v", r)
		}
		text, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var got LimitRange
		if err := json.Unmarshal(text, &got); err != nil || r != got {
			t.Fatalf("range round trip = %+v, %v, want %+v", got, err, r)
		}
		next, err := ParseRange(r.String())
		if err != nil || next != r {
			t.Fatalf("range text = %+v, %v, want %+v", next, err, r)
		}
	})
}

func FuzzMKCPSegments(f *testing.F) {
	c := mkcpConn{conv: 7, packetSize: mkcpMTU, incoming: map[uint32][]byte{1: {1}}, receiveNext: 0}
	data := c.dataSegment(1, 0, 3, []byte("packet"))
	ack := c.ackSegment()
	f.Add(data)
	f.Add(ack)
	f.Add(append(bytes.Clone(data), ack...))
	f.Add(c.controlSegment(mkcpPing, 1))
	f.Add(c.controlSegment(mkcpTerminate, 1))
	f.Add(data[:len(data)-1])
	f.Add([]byte{0, 7, mkcpData, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65535 {
			return
		}
		conv, segments := parseMKCP(data)
		if len(segments) == 0 {
			return
		}
		pos := 0
		for _, segment := range segments {
			if len(data)-pos < 4 || conv != binary.BigEndian.Uint16(data[pos:]) || data[pos+2] != segment.command {
				t.Fatalf("invalid segment at offset %d", pos)
			}
			switch segment.command {
			case mkcpData:
				pos += mkcpDataHeader + len(segment.data)
			case mkcpAck:
				pos += 17 + len(segment.acks)
			case mkcpPing, mkcpTerminate:
				pos += 16
			default:
				t.Fatalf("unexpected segment type %d", segment.command)
			}
		}
		if pos != len(data) {
			t.Fatalf("decoded %d of %d bytes", pos, len(data))
		}
		if _, truncated := parseMKCP(data[:len(data)-1]); len(truncated) != 0 {
			t.Fatal("accepted truncated final segment")
		}
	})
}

func FuzzMKCPXDNSResponse(f *testing.F) {
	f.Add([]byte{0xc0, 1, 'a'})
	f.Add([]byte{0x80, 1, 'a', 0xc0, 1, 'b'})
	f.Add([]byte{0xc0, 1, 'a', 'b'})
	f.Add([]byte{0x80, 1, 'a'})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		packets := xdnsResponsePackets(data)
		if len(packets) == 0 {
			return
		}
		consumed := 0
		for _, packet := range packets {
			if len(packet) == 0 || len(packet) > 0x3fff {
				t.Fatalf("invalid decoded packet size %d", len(packet))
			}
			consumed += 2 + len(packet)
		}
		if consumed != len(data) {
			t.Fatalf("decoded %d of %d bytes", consumed, len(data))
		}
		if got := xdnsResponsePackets(append(bytes.Clone(data), 0)); len(got) != 0 {
			t.Fatal("accepted trailing data after the final packet")
		}
	})
}

func FuzzMKCPMasks(f *testing.F) {
	f.Add(`[{"type":"mkcp-legacy","settings":{"value":"seed"}}]`, []byte("packet"))
	f.Add(`[{"type":"mkcp-legacy","settings":{"header":"dns","value":"mask.example"}},{"type":"salamander","settings":{"password":"secret"}}]`, []byte("packet"))
	f.Add(`[{"type":"xdns","settings":{"domains":[{"names":["mask.example"]}],"resolvers":[{"addrs":["udp://192.0.2.53"]}]}}]`, []byte("packet"))
	f.Add(`[{"type":"mkcp-legacy","settings":{"header":"dtls","extra":1}}]`, []byte{})
	f.Fuzz(func(t *testing.T, masks string, packet []byte) {
		if len(masks) > 8192 || len(packet) > mkcpMTU || len(packet) == 0 {
			return
		}
		p := Profile{MKCPMasks: masks, MKCPSeed: "seed"}
		stack, err := p.mkcpPacketMasks()
		if err != nil {
			return
		}
		p.MKCPMasks = p.activeMKCPMasks()
		normalized, err := p.mkcpPacketMasks()
		if err != nil || stack.overhead != normalized.overhead {
			t.Fatalf("normalized mKCP mask changed compatibility: %v", err)
		}
		// Untrusted datagrams and a packet produced by the matching send stack.
		_ = normalized.open(bytes.Clone(packet))
		wire := stack.seal(bytes.Clone(packet))
		if got := normalized.open(wire); !bytes.Equal(got, packet) {
			t.Fatal("matching mKCP masks changed the payload")
		}
	})
}

type singleDatagram struct {
	net.PacketConn
	wire []byte
}

func (c *singleDatagram) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.wire == nil {
		return 0, nil, io.EOF
	}
	n := copy(p, c.wire)
	c.wire = nil
	return n, nil, nil
}

func (c *singleDatagram) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.wire = bytes.Clone(p)
	return len(p), nil
}

func FuzzQUICPacketCodec(f *testing.F) {
	headers := [...]string{"srtp", "utp", "wechat-video", "dtls", "wireguard"}
	securities := [...]string{"none", "aes-128-gcm", "chacha20-poly1305"}
	newCodec := func(t testing.TB, h, s uint8) quicPacketCodec {
		t.Helper()
		p := QUICPacketProfile{HeaderType: headers[int(h)%len(headers)], Security: securities[int(s)%len(securities)]}
		if p.Security != "none" {
			p.Key = "test key"
		}
		codec, err := p.codec()
		if err != nil {
			t.Fatal(err)
		}
		return codec
	}
	for i := range headers {
		for j := range securities {
			socket := new(singleDatagram)
			if _, err := newCodec(f, uint8(i), uint8(j)).wrap(socket).WriteTo([]byte("hello"), nil); err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(i), uint8(j), socket.wire)
		}
	}
	f.Add(uint8(0), uint8(1), []byte{0xb5, 0xe8, 0, 1})
	f.Fuzz(func(t *testing.T, header, security uint8, data []byte) {
		if len(data) > 1500 {
			return
		}
		codec := newCodec(t, header, security)
		socket := &singleDatagram{wire: data}
		receiver := codec.wrap(socket)
		parsed := make([]byte, 1500)
		n, _, err := receiver.ReadFrom(parsed)
		if err != nil {
			if err != io.EOF {
				t.Fatalf("unexpected packet error: %v", err)
			}
			return
		}
		if n <= 0 || n > len(data)-codec.headerSize {
			t.Fatalf("invalid decoded QUIC datagram length %d", n)
		}
		if _, err := codec.wrap(socket).WriteTo(parsed[:n], nil); err != nil {
			t.Fatal(err)
		}
		roundTrip := make([]byte, len(parsed))
		got, _, err := receiver.ReadFrom(roundTrip)
		if err != nil || !bytes.Equal(roundTrip[:got], parsed[:n]) {
			t.Fatalf("QUIC packet round trip changed the datagram: %v", err)
		}
	})
}
