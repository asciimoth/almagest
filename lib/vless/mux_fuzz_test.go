package vless

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

type muxServeFuzzConn struct {
	input     *bytes.Reader
	output    bytes.Buffer
	closed    chan struct{}
	once      sync.Once
	drained   bool
	failFirst bool
	writes    int
}

func (c *muxServeFuzzConn) Read(p []byte) (int, error) {
	n, err := c.input.Read(p)
	if err == io.EOF && !c.drained {
		c.drained = true
		select {
		case <-time.After(2 * time.Millisecond):
		case <-c.closed:
		}
	}
	return n, err
}
func (c *muxServeFuzzConn) Write(p []byte) (int, error) {
	c.writes++
	if c.failFirst && c.writes == 1 {
		return 0, io.ErrClosedPipe
	}
	return c.output.Write(p)
}
func (c *muxServeFuzzConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (*muxServeFuzzConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*muxServeFuzzConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*muxServeFuzzConn) SetDeadline(time.Time) error      { return nil }
func (*muxServeFuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (*muxServeFuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzVLESSMuxServe(f *testing.F) {
	var frame bytes.Buffer
	if _, err := writeFrame(&frame, "xudp", packetFrame{
		status: vmess.StatusNew, destination: M.ParseSocksaddr("192.0.2.1:53"), payload: []byte("query"),
	}); err != nil {
		f.Fatal(err)
	}
	for mode := range uint8(8) {
		f.Add(mode, []byte{})
		f.Add(mode, []byte{0})
		f.Add(mode, bytes.Clone(frame.Bytes()))
	}
	f.Add(uint8(1), []byte{0, 4, 0, 0, vmess.StatusKeepAlive, 0})
	f.Fuzz(func(t *testing.T, mode uint8, data []byte) {
		if len(data) > 4096 {
			return
		}
		protocol := streammux.Xray
		switch mode % 8 {
		case 2, 3:
			protocol = streammux.Yamux
		case 4, 5:
			protocol = streammux.Smux
		case 6:
			protocol = streammux.SingAuto
		}
		conn := &muxServeFuzzConn{input: bytes.NewReader(data), closed: make(chan struct{})}
		slots := make(chan struct{}, 1)
		if mode%8 == 7 {
			slots <- struct{}{}
		}
		service := inbound{
			mux:      streammux.Config{Protocol: protocol, Streams: 2, Connections: 1},
			muxSlots: slots, proxy: &gonnect.RejectNetwork{}, udpEnabled: mode%2 != 0,
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		service.serveMux(ctx, conn, uuid.Nil, 0)
		if len(slots) != 0 && mode%8 != 7 {
			t.Fatal("mux carrier slot was not released")
		}
		if output := conn.output.Bytes(); len(output) > 0 && (len(output) < 2 || output[0] != wire.Version || output[1] != 0) {
			t.Fatalf("mux output omitted the VLESS response header: %x", output[:min(len(output), 8)])
		}
	})
}

func FuzzVLESSSingMuxPackets(f *testing.F) {
	destination := M.ParseSocksaddr("192.0.2.1:53")
	for _, addressed := range []bool{false, true} {
		encoding := "native"
		if addressed {
			encoding = singPacketEncoding
		}
		var frame bytes.Buffer
		if _, err := writeFrame(&frame, encoding, packetFrame{destination: destination, payload: []byte("query")}); err != nil {
			f.Fatal(err)
		}
		f.Add(addressed, bytes.Clone(frame.Bytes()))
		f.Add(addressed, frame.Bytes()[:len(frame.Bytes())-1])
		f.Add(addressed, []byte{})
	}
	f.Fuzz(func(t *testing.T, addressed bool, data []byte) {
		if len(data) > 4096 {
			return
		}
		conn := &muxServeFuzzConn{input: bytes.NewReader(data), closed: make(chan struct{})}
		service := inbound{proxy: &gonnect.RejectNetwork{}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		service.serveMuxPackets(ctx, conn, destination, addressed)
	})
}

func FuzzVLESSMuxResponse(f *testing.F) {
	f.Add(false, []byte("response"))
	f.Add(false, []byte{})
	f.Add(true, []byte("rejected"))
	f.Fuzz(func(t *testing.T, failHeader bool, payload []byte) {
		if len(payload) > 4096 {
			return
		}
		raw := &muxServeFuzzConn{
			input: bytes.NewReader(nil), closed: make(chan struct{}), failFirst: failHeader,
		}
		response := &muxResponse{Conn: raw}
		for range 2 {
			n, err := response.Write(payload)
			if failHeader {
				if n != 0 || !errors.Is(err, io.ErrClosedPipe) || raw.output.Len() != 0 {
					t.Fatalf("failed mux response wrote %d bytes: %v", n, err)
				}
			} else if n != len(payload) || err != nil {
				t.Fatalf("mux response wrote %d of %d bytes: %v", n, len(payload), err)
			}
		}
		if want := append([]byte{wire.Version, 0}, bytes.Repeat(payload, 2)...); !failHeader && !bytes.Equal(raw.output.Bytes(), want) {
			t.Fatalf("mux response emitted %x, want %x", raw.output.Bytes(), want)
		}
		wantWrites := 3
		if failHeader {
			wantWrites = 1
		}
		if raw.writes != wantWrites {
			t.Fatalf("mux response performed %d carrier writes", raw.writes)
		}
	})
}

type xrayMuxFuzzSocket struct {
	address net.Addr
	data    []byte
	err     error
	read    bool
}

func (s *xrayMuxFuzzSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.read {
		return 0, nil, s.err
	}
	s.read = true
	return copy(p, s.data), s.address, nil
}

func (*xrayMuxFuzzSocket) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (*xrayMuxFuzzSocket) Close() error                              { return nil }
func (*xrayMuxFuzzSocket) LocalAddr() net.Addr                       { return &net.UDPAddr{} }
func (*xrayMuxFuzzSocket) SetDeadline(time.Time) error               { return nil }
func (*xrayMuxFuzzSocket) SetReadDeadline(time.Time) error           { return nil }
func (*xrayMuxFuzzSocket) SetWriteDeadline(time.Time) error          { return nil }

func FuzzVLESSXrayMuxPacketSource(f *testing.F) {
	for _, seed := range []struct {
		mode    uint8
		address string
		data    []byte
	}{
		{0, "192.0.2.1:53", []byte("query")},
		{0, "[2001:db8::1]:53", []byte("query")},
		{0, "backend.test:53", []byte("query")},
		{1, "bad-address", []byte("query")},
		{1, "192.0.2.1:0", []byte("query")},
		{2, "192.0.2.1:53", nil},
		{3, "192.0.2.1:53", nil},
	} {
		f.Add(seed.mode, seed.address, seed.data)
	}
	f.Fuzz(func(t *testing.T, mode uint8, address string, data []byte) {
		if len(address) > 512 || len(data) > 2048 {
			return
		}
		socket := &xrayMuxFuzzSocket{
			address: &gonnect.NetAddr{Net: "udp", Addr: address}, data: data, err: io.EOF,
		}
		proxy := new(inboundFuzzProxy)
		service := inbound{proxy: proxy}
		opening := packetFrame{status: vmess.StatusNew, destination: M.ParseSocksaddr("192.0.2.1:53")}
		switch mode % 4 {
		case 2:
			socket.read, socket.err = true, streammux.ErrXrayPeerReset
		case 3:
			service.xudp = newXUDPAssociations(t.Context())
			service.xudp.close()
			opening.globalID[0] = 1
		}
		err := service.serveXrayMuxPackets(t.Context(), socket, opening, uuid.Nil, 0)
		if mode%4 == 3 {
			if !errors.Is(err, errPacketFrame) || len(proxy.calls) != 0 {
				t.Fatalf("canceled XUDP recovery accepted a new association: %v", err)
			}
			return
		}
		if mode%4 == 2 {
			if err != nil || len(proxy.calls) != 0 {
				t.Fatalf("peer reset forwarded a packet: %v", err)
			}
			return
		}
		dst, parseErr := packetDestination("udp", socket.address)
		if parseErr == nil && dst.IsIP() {
			if !errors.Is(err, gonnect.ErrUnsupported) || len(proxy.calls) != 1 {
				t.Fatalf("valid packet was not sent to the proxy: %v, %v", err, proxy.calls)
			}
		} else if err != nil || len(proxy.calls) != 0 {
			t.Fatalf("invalid or unresolved packet reached the proxy: %v, %v", err, proxy.calls)
		}
	})
}
