package vless

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/packetaddr"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

var errVisionUDP443 = errors.New("blocked UDP destination port 443 for Vision")

func isUDP(network string) bool { return network == "udp" || network == "udp4" || network == "udp6" }

func anyLocal(address string) bool {
	return address == "" || address == ":0" || address == "0.0.0.0:0" || address == "[::]:0"
}

func (n *clientNetwork) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	if !n.udpEnabled || !isUDP(network) {
		return nil, gonnect.ErrUnsupported
	}
	dst, err := parseDestination(network, address)
	if err != nil {
		return nil, err
	}
	if n.packetEncoding == "packetaddr" && !dst.IsIP() {
		return nil, packetaddr.ErrFqdnUnsupported
	}
	if n.flow == visionFlow && dst.Port == 443 {
		return nil, errVisionUDP443
	}
	return n.openPacket(ctx, network, dst)
}

func (n *clientNetwork) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	if !n.udpEnabled || (n.packetEncoding != "xudp" && n.packetEncoding != "packetaddr") || !isUDP(network) || !anyLocal(address) {
		return nil, gonnect.ErrUnsupported
	}
	return n.openPacket(ctx, network, M.Socksaddr{})
}

func (n *clientNetwork) ListenPacketConfig(ctx context.Context, lc *gonnect.ListenConfig, network, address string) (gonnect.PacketConn, error) {
	if lc != nil && lc.Control != nil {
		return nil, gonnect.ErrUnsupported
	}
	return n.ListenPacket(ctx, network, address)
}

func (n *clientNetwork) ListenUDPConfig(ctx context.Context, lc *gonnect.ListenConfig, network, address string) (gonnect.UDPConn, error) {
	if lc != nil && lc.Control != nil {
		return nil, gonnect.ErrUnsupported
	}
	return n.ListenUDP(ctx, network, address)
}

func (n *clientNetwork) DialUDP(ctx context.Context, network, laddr, raddr string) (gonnect.UDPConn, error) {
	if !anyLocal(laddr) {
		return nil, gonnect.ErrUnsupported
	}
	c, err := n.PacketDial(ctx, network, raddr)
	if err != nil {
		return nil, err
	}
	return &links.PacketUDPConn{PacketConn: c}, nil
}

func (n *clientNetwork) ListenUDP(ctx context.Context, network, laddr string) (gonnect.UDPConn, error) {
	c, err := n.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, err
	}
	return &links.PacketUDPConn{PacketConn: c}, nil
}

func (n *clientNetwork) openPacket(ctx context.Context, network string, dst M.Socksaddr) (gonnect.PacketConn, error) {
	if n.packetCount.Add(1) > maxSessions {
		n.packetCount.Add(-1)
		return nil, errors.New("VLESS UDP session limit reached")
	}
	c, err := n.open(ctx, func(stream net.Conn, response *responseConn) (net.Conn, error) {
		endpoint := dst
		command := byte(vmess.CommandUDP)
		switch n.packetEncoding {
		case "packetaddr":
			endpoint = packetAddrEndpoint
		case "xudp":
			command = vmess.CommandMux
		}
		var carrier net.Conn
		if usesVision(n.flow) {
			v, err := n.openVision(stream, response, command, endpoint)
			if err != nil {
				return nil, err
			}
			carrier = withReadDeadline(v)
		} else {
			protocol := wire.NewConn(response, n.credential, command, endpoint, "")
			// Send only the request. The first datagram belongs to the caller.
			if _, err := protocol.Write(nil); err != nil {
				return nil, err
			}
			carrier = protocol
		}
		return &packetSocket{Conn: carrier, owner: n, bound: dst, network: network, reader: packetReader(carrier)}, nil
	})
	if err != nil {
		n.packetCount.Add(-1)
		return nil, err
	}
	p := c.(*packetSocket)
	p.stateMu.Lock()
	p.idle = time.AfterFunc(packetIdleTimeout, func() { _ = p.Close() })
	p.stateMu.Unlock()
	return p, nil
}

type packetSocket struct {
	net.Conn
	stateMu         sync.Mutex
	owner           *clientNetwork
	idle            *time.Timer
	bound           M.Socksaddr
	network         string
	reader          *bufio.Reader
	readErr         error
	readMu, writeMu sync.Mutex
	// Some peers omit the address when replying from the first destination.
	first atomic.Pointer[M.Socksaddr]
}

func (p *packetSocket) Close() error {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	if p.idle == nil {
		return nil
	}
	p.idle.Stop()
	p.idle = nil
	p.owner.packetCount.Add(-1)
	return p.Conn.Close()
}

func (p *packetSocket) active() {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	if p.idle != nil {
		p.idle.Reset(packetIdleTimeout)
	}
}

// The packet endpoint is virtual and has no bound local port.
func (p *packetSocket) LocalAddr() net.Addr {
	if p.network == "udp6" {
		return &net.UDPAddr{IP: net.IPv6unspecified}
	}
	return &net.UDPAddr{IP: net.IPv4zero}
}

func (p *packetSocket) RemoteAddr() net.Addr {
	if p.bound.IsValid() {
		return packetAddr(p.bound)
	}
	return nil
}

func packetAddr(dst M.Socksaddr) net.Addr {
	if dst.IsIP() {
		return dst.UDPAddr()
	}
	return dst
}

func (p *packetSocket) Write(data []byte) (int, error) {
	if !p.bound.IsValid() {
		return 0, gonnect.ErrUnsupported
	}
	return p.WriteTo(data, p.bound)
}

func (p *packetSocket) WriteTo(data []byte, addr net.Addr) (int, error) {
	if len(data) > maxDatagram {
		return 0, errPacketFrame
	}
	dst, err := packetDestination(p.network, addr)
	if err != nil {
		return 0, err
	}
	if p.owner.packetEncoding == "packetaddr" && !dst.IsIP() {
		return 0, packetaddr.ErrFqdnUnsupported
	}
	if p.owner.flow == visionFlow && dst.Port == 443 {
		return 0, errVisionUDP443
	}
	if p.bound.IsValid() && dst != p.bound {
		return 0, gonnect.ErrUnsupported
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	f := packetFrame{status: vmess.StatusKeep, destination: dst, payload: data}
	if p.owner.packetEncoding == "xudp" && p.first.Load() == nil {
		p.first.Store(&dst)
		f.status = vmess.StatusNew
	}
	n, err := writeFrame(p.Conn, p.owner.packetEncoding, f)
	if err != nil {
		if errors.Is(err, errPacketFrame) {
			return 0, err
		}
		// TLS records cannot be retried after a write timeout, even when
		// the encoder reports zero payload bytes.
		if n != 0 || !isTimeout(err) || p.owner.tls != nil || p.owner.reality != nil {
			_ = p.Close()
		} else if f.status == vmess.StatusNew {
			p.first.Store(nil)
		}
		return 0, err
	}
	p.active()
	return len(data), nil
}

func (p *packetSocket) Read(data []byte) (int, error) {
	if !p.bound.IsValid() {
		return 0, gonnect.ErrUnsupported
	}
	n, _, err := p.ReadFrom(data)
	return n, err
}

func (p *packetSocket) ReadFrom(data []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	if p.readErr != nil {
		return 0, nil, p.readErr
	}
	// The reader may already hold complete datagrams when Close or the idle
	// timer shuts down the carrier.
	p.stateMu.Lock()
	closed := p.idle == nil
	p.stateMu.Unlock()
	if closed {
		return 0, nil, net.ErrClosed
	}
	n, addr, err := p.readDatagram(data)
	if err != nil && !isTimeout(err) {
		p.readErr = err
		_ = p.Close()
	}
	return n, addr, err
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

func (p *packetSocket) readDatagram(data []byte) (int, net.Addr, error) {
	for {
		f, err := readFrame(p.reader, p.owner.packetEncoding)
		if err != nil {
			return 0, nil, err
		}
		dst := p.bound
		if p.owner.packetEncoding == "xudp" {
			if f.status == vmess.StatusEnd {
				if f.failed {
					return 0, nil, fmt.Errorf("VLESS peer ended the UDP association with an error: %w", net.ErrClosed)
				}
				return 0, nil, io.EOF
			}
			if f.status == vmess.StatusKeepAlive {
				continue
			}
			if f.status != vmess.StatusKeep || f.id != 0 {
				return 0, nil, errPacketFrame
			}
			if f.payload == nil {
				continue
			}
		}
		if p.owner.packetEncoding == "xudp" || p.owner.packetEncoding == "packetaddr" {
			dst = f.destination
			if !dst.IsValid() {
				if first := p.first.Load(); first != nil {
					dst = *first
				}
			}
			if !validDestination(dst) {
				return 0, nil, errPacketFrame
			}
			// A server can return a resolved IP for a connected domain.
			resolved := p.bound.IsFqdn() && dst.IsIP() && p.bound.Port == dst.Port
			if !matchesFamily(p.network, dst) || (p.bound.IsValid() && dst != p.bound && !resolved) {
				continue
			}
		}
		p.active()
		return copy(data, f.payload), packetAddr(dst), nil
	}
}
