package streammux

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

type parserCarrier struct {
	net.Conn
	input io.Reader
}

func (c parserCarrier) Read(p []byte) (int, error)     { return c.input.Read(p) }
func (parserCarrier) SetReadDeadline(time.Time) error  { return nil }
func (parserCarrier) Write(p []byte) (int, error)      { return len(p), nil }
func (parserCarrier) SetWriteDeadline(time.Time) error { return nil }
func (parserCarrier) Close() error                     { return nil }

func FuzzXrayPacketAddress(f *testing.F) {
	for _, target := range []string{"192.0.2.1:53", "[2001:db8::1]:53", "backend.test:53"} {
		encoded, err := encodeXrayPacket(M.ParseSocksaddr(target), []byte("query"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
		f.Add(encoded[:3])
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		dst, payload, err := splitXrayPacket(data)
		if err != nil || !validXrayPacketAddress(dst) {
			return
		}
		if len(payload) >= len(data) || !bytes.HasSuffix(data, payload) {
			t.Fatal("address decoder lost the datagram boundary")
		}
		encoded, err := encodeXrayPacket(dst, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, body, err := splitXrayPacket(encoded)
		if err != nil || dst != got || !bytes.Equal(payload, body) {
			t.Fatalf("packet round trip changed address or payload: %v", err)
		}
	})
}

func FuzzReverseHeartbeat(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{8, 0})
	f.Add([]byte{8, 1})
	f.Add([]byte{8, 0x80})
	f.Add([]byte{0x12, 3, 'a', 'b', 'c', 8, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65535 {
			return
		}
		drain := make(chan struct{})
		s := &xraySession{
			conn: parserCarrier{}, drainStarted: drain,
			streams: map[uint16]*xrayStream{1: {}},
		}
		ok := s.reverseHeartbeat(data)
		select {
		case <-drain:
			if !s.draining {
				t.Fatal("drain notification without a draining session")
			}
		default:
			if s.draining {
				t.Fatal("missing drain notification")
			}
		}
		if !ok {
			return
		}
		heartbeat := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
		if !s.reverseHeartbeat(heartbeat) || !s.draining {
			t.Fatal("drain did not preserve the active stream")
		}
		if !s.reverseHeartbeat(heartbeat) {
			t.Fatal("repeated drain interrupted an active stream")
		}
	})
}

func FuzzSingMuxPreface(f *testing.F) {
	f.Add(false, []byte{0, 0})
	f.Add(false, []byte{0, 1})
	f.Add(false, []byte{0, 2})
	f.Add(true, []byte{1, 2, 1, 0, 2, 0, 0})
	f.Add(true, []byte{1, 2, 1, 0, 2, 0})
	f.Add(false, []byte{})
	f.Fuzz(func(t *testing.T, requirePadding bool, data []byte) {
		if len(data) > 65535 {
			return
		}
		cfg := Config{Protocol: SingAuto, Padding: requirePadding}
		raw := parserCarrier{input: iotest.OneByteReader(bytes.NewReader(data))}
		conn, protocol, err := cfg.singCarrier(raw, true)
		if err != nil {
			return
		}
		if protocol != Smux && protocol != Yamux && protocol != H2mux {
			t.Fatalf("unknown negotiated protocol %q", protocol)
		}
		if _, padded := conn.(*paddedConn); requirePadding && !padded {
			t.Fatal("accepted an unpadded carrier when padding was required")
		}
		_, _ = io.Copy(io.Discard, conn)
	})
}

func FuzzXrayMuxFrames(f *testing.F) {
	var wire bytes.Buffer
	open := func(network byte, address string) []byte {
		f.Helper()
		var destination bytes.Buffer
		if err := vmess.AddressSerializer.WriteAddrPort(&destination, M.ParseSocksaddr(address)); err != nil {
			f.Fatal(err)
		}
		wire.Reset()
		wire.Write([]byte{0, byte(5 + destination.Len()), 0, 1, vmess.StatusNew, vmess.OptionData, network})
		wire.Write(destination.Bytes())
		wire.Write([]byte{0, 1, 'x'})
		wire.Write([]byte{0, 4, 0, 1, vmess.StatusEnd, 0})
		return bytes.Clone(wire.Bytes())
	}
	f.Add(open(vmess.NetworkTCP, "backend.test:80"))
	f.Add(open(vmess.NetworkUDP, "[2001:db8::1]:53"))
	f.Add([]byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0})
	f.Add([]byte{0, 4, 0, 0, vmess.StatusKeep, vmess.OptionData, 0, 5, 'x'})
	f.Add([]byte{0, 3, 0, 0, vmess.StatusNew})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			carrier := parserCarrier{input: iotest.HalfReader(bytes.NewReader(data))}
			s := (&xraySession{server: true, udp: true}).start(carrier, 4)
			<-s.CloseChan()
			synctest.Wait()
			for len(s.incoming) != 0 {
				st := <-s.incoming
				if !st.dst.IsValid() || st.dst.Port == 0 || st.network != vmess.NetworkTCP && st.network != vmess.NetworkUDP {
					t.Fatalf("received stream with invalid destination %v or network %d", st.dst, st.network)
				}
			}
		})
	})
}

func FuzzSingMuxStreamRequest(f *testing.F) {
	dst := M.ParseSocksaddr("backend.test:53")
	for _, mode := range []byte{byte(streamTCP), byte(streamUDP), byte(streamUDPAddressed), 2} {
		wire := bytes.NewBuffer([]byte{0, mode})
		if err := M.SocksaddrSerializer.WriteAddrPort(wire, dst); err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(wire.Bytes()))
	}
	f.Add([]byte{0, 1})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		carrier := muxRequestCapture{parserCarrier: parserCarrier{input: iotest.OneByteReader(bytes.NewReader(data))}}
		c := Config{Protocol: Smux}
		dialed, relayed := false, false
		c.relay(t.Context(), &carrier, M.Socksaddr{}, func(_ context.Context, network, address string) (net.Conn, error) {
			dialed = true
			dst := M.ParseSocksaddr(address)
			if network != "tcp" || !dst.IsValid() || dst.Port == 0 || streamFlags(binary.BigEndian.Uint16(data)) != streamTCP {
				t.Fatalf("invalid TCP dispatch to %s %s", network, address)
			}
			return nil, net.ErrClosed
		}, func(_ context.Context, _ net.Conn, dst M.Socksaddr, addressed bool) {
			relayed = true
			mode := streamFlags(binary.BigEndian.Uint16(data))
			if !dst.IsValid() || addressed && mode != streamUDPAddressed || !addressed && (mode != streamUDP || dst.Port == 0) {
				t.Fatalf("invalid UDP dispatch to %v for mode %d", dst, mode)
			}
		}, nil)
		switch {
		case dialed && relayed:
			t.Fatal("one request was dispatched twice")
		case dialed:
			if !bytes.Equal(carrier.output.Bytes(), []byte{1, 0}) {
				t.Fatal("dial failure did not return a rejection status")
			}
		case relayed:
			if !bytes.Equal(carrier.output.Bytes(), []byte{0}) {
				t.Fatal("UDP dispatch did not return a success status")
			}
		default:
			if carrier.output.Len() != 0 {
				t.Fatal("undispatched request produced a status")
			}
		}
	})
}

type muxRequestCapture struct {
	parserCarrier
	output bytes.Buffer
}

func (c *muxRequestCapture) Write(p []byte) (int, error) { return c.output.Write(p) }
func (*muxRequestCapture) SetDeadline(time.Time) error   { return nil }

func FuzzSingMuxStreamStatus(f *testing.F) {
	f.Add([]byte{0, 'o', 'k'})
	f.Add([]byte{1, 0})
	f.Add([]byte{0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		raw := parserCarrier{input: iotest.OneByteReader(bytes.NewReader(data))}
		stream := &singStream{Conn: raw}
		got, err := io.ReadAll(stream)
		switch {
		case len(data) == 0:
			if err != nil || len(got) != 0 {
				t.Fatalf("empty stream read = %q, %v", got, err)
			}
		case data[0] == 0:
			if err != nil || !bytes.Equal(got, data[1:]) {
				t.Fatalf("accepted stream payload = %q, %v", got, err)
			}
		default:
			if err == nil || len(got) != 0 {
				t.Fatalf("rejected stream leaked bytes: %q, %v", got, err)
			}
			if _, again := stream.Read(make([]byte, 1)); again != err {
				t.Fatalf("rejected stream did not preserve its error: %v", again)
			}
		}
	})
}
