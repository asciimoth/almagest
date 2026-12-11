package vless

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func (n *clientNetwork) openMux(ctx context.Context) (net.Conn, error) {
	return n.open(ctx, func(_ net.Conn, response *responseConn) (net.Conn, error) {
		command := byte(vmess.CommandMux)
		var dst M.Socksaddr
		if n.mux.Sing() {
			command = vmess.CommandTCP
			dst = M.ParseSocksaddr(streammux.SingEndpoint)
		}
		c := wire.NewConn(response, n.credential, command, dst, "")
		_, err := c.Write(nil)
		return c, err
	})
}

type bufferedMuxConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedMuxConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Xray allocates Mux.Cool substream IDs starting at one. Its unpooled XUDP
// client uses ID zero. A keepalive can precede either first New frame.
func muxCarrier(conn net.Conn) (net.Conn, bool, error) {
	reader := packetReader(conn)
	for {
		prefix, err := peekFull(reader, 2)
		if err != nil {
			return nil, false, err
		}
		size := binary.BigEndian.Uint16(prefix)
		if size < 4 || size > streammux.XrayMaxMetadataSize {
			return nil, false, errPacketFrame
		}
		header, err := peekFull(reader, 6)
		if err != nil {
			return nil, false, err
		}
		switch header[4] {
		case vmess.StatusNew:
			if size < 5 {
				return nil, false, errPacketFrame
			}
			header, err = peekFull(reader, 7)
			if err != nil {
				return nil, false, err
			}
			switch header[6] {
			case vmess.NetworkTCP, vmess.NetworkUDP:
				pooled := header[6] == vmess.NetworkTCP || binary.BigEndian.Uint16(header[2:4]) != 0
				return &bufferedMuxConn{Conn: conn, reader: reader}, pooled, nil
			default:
				return nil, false, errPacketFrame
			}
		case vmess.StatusKeepAlive:
			if _, err := readFrame(reader, "xudp"); err != nil {
				return nil, false, err
			}
		default:
			return nil, false, errPacketFrame
		}
	}
}

// Send the VLESS response with the first outbound mux frame. A peer can
// combine its VLESS header and mux request in a single blocking write.
type muxResponse struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *muxResponse) Write(p []byte) (int, error) {
	c.once.Do(func() { _, c.err = c.Conn.Write([]byte{wire.Version, 0}) })
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Write(p)
}

func (s inbound) serveMux(ctx context.Context, conn net.Conn, user uuid.UUID, route uint16) {
	select {
	case s.muxSlots <- struct{}{}:
		defer func() { <-s.muxSlots }()
	default:
		return
	}
	response := &muxResponse{Conn: conn}
	if s.udpEnabled {
		if s.mux.Sing() {
			s.mux.ServePackets(ctx, response, s.proxy.Dial, s.serveMuxPackets)
			return
		}
		s.mux.ServeXrayPackets(ctx, response, s.proxy.Dial, func(ctx context.Context, stream net.PacketConn, dst M.Socksaddr, globalID [8]byte) error {
			return s.serveXrayMuxPackets(ctx, stream, packetFrame{destination: dst, globalID: globalID}, user, route)
		})
		return
	}
	s.mux.Serve(ctx, response, s.proxy.Dial)
}

func (s inbound) serveMuxPackets(ctx context.Context, stream net.Conn, dst M.Socksaddr, addressed bool) {
	encoding := "native"
	if addressed {
		encoding = singPacketEncoding
	}
	s.servePackets(ctx, nil, stream, encoding, dst, uuid.Nil, 0, nil)
}

func (s inbound) serveXrayMuxPackets(parent context.Context, stream net.PacketConn, opening packetFrame, user uuid.UUID, route uint16) error {
	ctx, fail := context.WithCancelCause(parent)
	defer fail(nil)
	r := packetRelay{proxy: s.proxy, encoding: "xudp", recovery: s.xudp, user: user, route: route}
	r.start(ctx)
	defer r.stop()
	stopRead := context.AfterFunc(r.ctx, func() { _ = stream.SetReadDeadline(time.Now()) })
	defer stopRead()
	r.writePacket = func(f packetFrame) error {
		if f.status == vmess.StatusEnd {
			fail(errPacketFrame)
			return nil
		}
		_, err := stream.WriteTo(f.payload, packetAddr(f.destination))
		return err
	}
	binding := r.bind(opening)
	if binding == nil {
		return errPacketFrame
	}
	keep := true
	defer func() {
		r.cancel()
		binding.release(keep)
	}()
	data := make([]byte, maxDatagram)
	for r.ctx.Err() == nil {
		n, addr, err := stream.ReadFrom(data)
		if err != nil {
			keep = !errors.Is(err, streammux.ErrXrayPeerReset)
			break
		}
		dst, err := packetDestination("udp", addr)
		if err != nil {
			continue
		}
		if err = r.forward(binding, packetFrame{destination: dst, payload: data[:n]}); err != nil && r.ctx.Err() == nil {
			keep = false
			return err
		}
	}
	if errors.Is(context.Cause(ctx), errPacketFrame) {
		return errPacketFrame
	}
	return nil
}
