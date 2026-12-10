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
		carrier: newPacketCarrier(carrier), owner: n, bound: dst, network: network, encoding: encoding,
	}
	if encoding == "xudp" {
		p.recovery = newClientXUDPRecovery(ctx)
	}
	if carrierDone != nil {
		p.done = make(chan struct{})
	}
	p.stateMu.Lock()
	p.idleUntil = time.Now().Add(packetIdleTimeout)
	p.idle = time.AfterFunc(packetIdleTimeout, p.expire)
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

type packetCarrier struct {
	net.Conn
	reader *bufio.Reader
	// Some peers omit the address when replying from this carrier's first destination.
	first atomic.Pointer[M.Socksaddr]
}

func newPacketCarrier(conn net.Conn) *packetCarrier {
	return &packetCarrier{Conn: conn, reader: packetReader(conn)}
}

type packetSocket struct {
	stateMu           sync.Mutex
	owner             *clientNetwork
	idle              *time.Timer
	idleUntil         time.Time
	done              chan struct{}
	carrier           *packetCarrier
	recovery          *clientXUDPRecovery
	bound             M.Socksaddr
	network           string
	encoding          string
	readErr, writeErr error
	readMu, writeMu   sync.Mutex
}

func (p *packetSocket) Close() error {
	_, err := p.close(nil, false)
	return err
}

func (p *packetSocket) expire() {
	_, _ = p.close(nil, true)
}

func (p *packetSocket) close(expected *packetCarrier, onIdle bool) (bool, error) {
	p.stateMu.Lock()
	if p.idle == nil || (expected != nil && p.carrier != expected) {
		p.stateMu.Unlock()
		return false, nil
	}
	if onIdle {
		if remaining := time.Until(p.idleUntil); remaining > 0 {
			p.idle.Reset(remaining)
			p.stateMu.Unlock()
			return false, nil
		}
	}
	p.idle.Stop()
	p.idle = nil
	p.owner.packetCount.Add(-1)
	carrier := p.carrier
	p.carrier = nil
	if r := p.recovery; r != nil {
		r.cancel()
		r.readWait.Set(time.Time{})
		r.writeWait.Set(time.Time{})
	}
	p.stateMu.Unlock()
	if p.done != nil {
		defer close(p.done)
	}
	if carrier != nil {
		if expected == nil && p.recovery != nil {
			p.endCarrier(carrier)
		}
		return true, carrier.Close()
	}
	return true, nil
}

func (p *packetSocket) active() {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	if p.idle != nil {
		p.idleUntil = time.Now().Add(packetIdleTimeout)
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
	carrier, err := p.writeCarrier()
	if err != nil {
		return 0, err
	}
	f := packetFrame{status: vmess.StatusKeep, destination: dst, payload: data}
	if p.recovery != nil && carrier.first.Load() == nil {
		carrier.first.Store(&dst)
		f.status = vmess.StatusNew
		f.globalID = p.recovery.id
	}
	n, err := writeFrame(carrier, p.encoding, f)
	if err == nil {
		if p.recovery != nil {
			p.recovery.sent = true
		}
		p.active()
		return len(data), nil
	}
	if errors.Is(err, errPacketFrame) {
		return 0, err
	}
	// Smux can queue a partial datagram before reporting a timeout.
	// Stop further writes immediately. Sending FIN can block on the
	// same carrier, so release the stream in the background.
	timedOut := isTimeout(err)
	if p.owner.mux.Protocol == streammux.Smux && timedOut {
		p.writeErr = net.ErrClosed
		go func() { _ = p.Close() }()
		return 0, err
	}
	// TLS and VLESS Encryption can advance their record state without
	// reporting any payload bytes. QUIC streams report bytes accepted.
	owner := p.owner
	recordCarrier := !owner.mux.Sing() && owner.quic == nil &&
		(owner.tls != nil || owner.reality != nil || owner.encryption != nil)
	switch {
	case n == 0 && timedOut && !recordCarrier:
		if f.status == vmess.StatusNew {
			carrier.first.Store(nil)
		}
	case p.recovery != nil && (!timedOut || p.recovery.sent):
		// The peer may have received the datagram before the carrier reported
		// an error. Let the next application write attach the replacement.
		p.detachCarrier(carrier)
	default:
		_ = p.Close()
	}
	return 0, err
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
	for {
		carrier, err := p.readCarrier()
		if err != nil {
			return 0, nil, err
		}
		n, addr, err := p.readDatagram(carrier, data)
		switch {
		case err == nil || isTimeout(err):
			return n, addr, err
		case p.recovery != nil && !errors.Is(err, errPacketFrame) &&
			!errors.Is(err, errInvalidResponseVersion) && !errors.Is(err, errXUDPPeerEnd):
			p.detachCarrier(carrier)
		default:
			if closed, _ := p.close(carrier, false); closed {
				if err == errXUDPPeerEnd {
					err = io.EOF
				}
				p.readErr = err
				return n, addr, err
			}
		}
	}
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

var errXUDPPeerEnd = errors.New("VLESS peer ended the UDP association")

func (p *packetSocket) readDatagram(carrier *packetCarrier, data []byte) (int, net.Addr, error) {
	for {
		f, err := readFrame(carrier.reader, p.encoding)
		if err != nil {
			return 0, nil, err
		}
		dst := p.bound
		if p.encoding == "xudp" {
			if f.status == vmess.StatusEnd {
				if f.failed {
					return 0, nil, fmt.Errorf("%w with an error: %w", errXUDPPeerEnd, net.ErrClosed)
				}
				return 0, nil, errXUDPPeerEnd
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
				if first := carrier.first.Load(); first != nil {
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
