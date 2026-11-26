package vless

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"sync"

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

// TCP mux and XUDP share the outer command. A keepalive can precede the
// first stream, so wait for its New frame before selecting the handler.
func muxCarrier(conn net.Conn) (net.Conn, bool, error) {
	reader := packetReader(conn)
	for {
		prefix, err := peekFull(reader, 2)
		if err != nil {
			return nil, false, err
		}
		size := binary.BigEndian.Uint16(prefix)
		if size < 4 {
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
				return &bufferedMuxConn{Conn: conn, reader: reader}, header[6] == vmess.NetworkTCP, nil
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

func (s inbound) serveMux(ctx context.Context, conn net.Conn) {
	select {
	case s.muxSlots <- struct{}{}:
		defer func() { <-s.muxSlots }()
	default:
		return
	}
	var packets streammux.PacketRelayFunc
	if s.udpEnabled && s.mux.Sing() {
		packets = s.serveMuxPackets
	}
	s.mux.ServePackets(ctx, &muxResponse{Conn: conn}, s.proxy.Dial, packets)
}

func (s inbound) serveMuxPackets(ctx context.Context, stream net.Conn, dst M.Socksaddr, addressed bool) {
	encoding := "native"
	if addressed {
		encoding = singPacketEncoding
	}
	s.servePackets(ctx, nil, stream, encoding, dst, uuid.Nil, 0, nil)
}
