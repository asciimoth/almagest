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
	"github.com/asciimoth/almagest/lib/streammux"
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
	if !n.mux.Sing() && n.packetEncoding == "packetaddr" && !dst.IsIP() {
		return nil, packetaddr.ErrFqdnUnsupported
	}
	if n.flow == visionFlow && dst.Port == 443 {
		return nil, errVisionUDP443
	}
	return n.openPacket(ctx, network, dst)
}

func (n *clientNetwork) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	if !n.udpEnabled || !isUDP(network) || !anyLocal(address) {
		return nil, gonnect.ErrUnsupported
	}
	if !n.mux.Sing() && n.packetEncoding != "xudp" && n.packetEncoding != "packetaddr" {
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
	encoding := n.packetEncoding
	var carrier net.Conn
	var carrierDone <-chan struct{}
	var err error
	if n.mux.Sing() {
		encoding = "native"
		if !dst.IsValid() {
			encoding = singPacketEncoding
		}
		carrier, carrierDone, err = n.pool.OpenPacket(ctx, dst)
	} else {
		carrier, err = n.openDirectPacket(ctx, dst)
	}
	if err != nil {
		n.packetCount.Add(-1)
		return nil, err
	}
	p := &packetSocket{
		Conn: carrier, owner: n, bound: dst, network: network, encoding: encoding, reader: packetReader(carrier),
	}
	if carrierDone != nil {
		p.done = make(chan struct{})
	}
	p.stateMu.Lock()
	p.idle = time.AfterFunc(packetIdleTimeout, func() { _ = p.Close() })
	p.stateMu.Unlock()
	if carrierDone != nil {
		go func() {
			select {
			case <-carrierDone:
				_ = p.Close()
			case <-p.done:
			}
		}()
	}
	return p, nil
}

func (n *clientNetwork) openDirectPacket(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	return n.open(ctx, func(stream net.Conn, response *responseConn) (net.Conn, error) {
		endpoint := dst
		command := byte(vmess.CommandUDP)
		switch n.packetEncoding {
		case "packetaddr":
			endpoint = packetAddrEndpoint
		case "xudp":
			command = vmess.CommandMux
		}
		if usesVision(n.flow) {
			v, err := n.openVision(stream, response, command, endpoint)
			if err != nil {
				return nil, err
			}
			return withReadDeadline(v), nil
		}
		protocol := wire.NewConn(response, n.credential, command, endpoint, "")
		// Send only the request. The first datagram belongs to the caller.
		_, err := protocol.Write(nil)
		return protocol, err
	})
}

type packetSocket struct {
	net.Conn
	stateMu           sync.Mutex
	owner             *clientNetwork
	idle              *time.Timer
	done              chan struct{}
	bound             M.Socksaddr
	network           string
	encoding          string
	reader            *bufio.Reader
	readErr, writeErr error
	readMu, writeMu   sync.Mutex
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
	err := p.Conn.Close()
	if p.done != nil {
		close(p.done)
	}
	return err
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
	if p.encoding == "packetaddr" && !dst.IsIP() {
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
	if p.writeErr != nil {
		return 0, p.writeErr
	}
	f := packetFrame{status: vmess.StatusKeep, destination: dst, payload: data}
	if p.encoding == "xudp" && p.first.Load() == nil {
		p.first.Store(&dst)
		f.status = vmess.StatusNew
	}
	n, err := writeFrame(p.Conn, p.encoding, f)
	if err != nil {
		if errors.Is(err, errPacketFrame) {
			return 0, err
		}
		// Smux can queue a partial datagram before reporting a timeout.
		// Stop further writes immediately. Sending FIN can block on the
		// same carrier, so release the stream in the background.
		if p.owner.mux.Protocol == streammux.Smux && isTimeout(err) {
			p.writeErr = net.ErrClosed
			go func() { _ = p.Close() }()
			return 0, err
		}
		// TLS and VLESS Encryption can advance their record state without
		// reporting any payload bytes. QUIC streams report bytes accepted.
		owner := p.owner
		recordCarrier := !owner.mux.Sing() && owner.quic == nil &&
			(owner.tls != nil || owner.reality != nil || owner.encryption != nil)
		if n != 0 || !isTimeout(err) || recordCarrier {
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
		f, err := readFrame(p.reader, p.encoding)
		if err != nil {
			return 0, nil, err
		}
		dst := p.bound
		if p.encoding == "xudp" {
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
		if p.encoding == "xudp" || p.encoding == "packetaddr" || p.encoding == singPacketEncoding {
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
