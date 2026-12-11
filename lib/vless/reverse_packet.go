package vless

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

func (n *reverseNetwork) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	return n.bindPacket(ctx, network, address, true)
}

func (n *reverseNetwork) ListenPacketConfig(ctx context.Context, lc *gonnect.ListenConfig, network, address string) (gonnect.PacketConn, error) {
	if lc != nil && lc.Control != nil {
		return nil, gonnect.ErrUnsupported
	}
	return n.ListenPacket(ctx, network, address)
}

func (n *reverseNetwork) ListenUDP(ctx context.Context, network, address string) (gonnect.UDPConn, error) {
	socket, err := n.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &links.PacketUDPConn{PacketConn: socket}, nil
}

func (n *reverseNetwork) ListenUDPConfig(ctx context.Context, lc *gonnect.ListenConfig, network, address string) (gonnect.UDPConn, error) {
	if lc != nil && lc.Control != nil {
		return nil, gonnect.ErrUnsupported
	}
	return n.ListenUDP(ctx, network, address)
}

func (n *reverseNetwork) bindPacket(ctx context.Context, network, address string, service bool) (*reversePacketSocket, error) {
	if !isUDP(network) {
		return nil, gonnect.ErrUnsupported
	}
	dst, dynamic, err := reverseBindAddress(network, address)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !service {
		dst.Port = n.nextPeerPort
	}
	start := dst.Port
	for n.packets[dst.String()] != nil {
		if !dynamic {
			return nil, syscall.EADDRINUSE
		}
		dst.Port = nextReversePort(dst.Port)
		if dst.Port == start {
			return nil, syscall.EADDRINUSE
		}
	}
	if !service {
		n.nextPeerPort = nextReversePort(dst.Port)
	}
	socket := &reversePacketSocket{
		owner: n, addr: dst, network: network, service: service,
		incoming: make(chan reverseDatagram, 32), done: make(chan struct{}),
		readDeadline: pipe.MakeDeadline(), writeDeadline: pipe.MakeDeadline(),
	}
	n.packets[dst.String()] = socket
	return socket, nil
}

func nextReversePort(port uint16) uint16 {
	if port == 65535 {
		return 49152
	}
	return port + 1
}

type reverseDatagram struct {
	source M.Socksaddr
	data   []byte
}

type reversePacketSocket struct {
	owner         *reverseNetwork
	addr          M.Socksaddr
	network       string
	service       bool
	incoming      chan reverseDatagram
	done          chan struct{}
	readDeadline  pipe.Deadline
	writeDeadline pipe.Deadline
}

func (s *reversePacketSocket) LocalAddr() net.Addr  { return packetAddr(s.addr) }
func (s *reversePacketSocket) RemoteAddr() net.Addr { return nil }
func (s *reversePacketSocket) Write([]byte) (int, error) {
	return 0, syscall.EDESTADDRREQ
}

func (s *reversePacketSocket) Read(p []byte) (int, error) {
	n, _, err := s.ReadFrom(p)
	return n, err
}

func (s *reversePacketSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-s.done:
		return 0, nil, net.ErrClosed
	case <-s.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-s.done:
		return 0, nil, net.ErrClosed
	case <-s.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case data := <-s.incoming:
		return copy(p, data.data), packetAddr(data.source), nil
	}
}

func (s *reversePacketSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > maxDatagram {
		return 0, syscall.EMSGSIZE
	}
	dst, err := packetDestination(s.network, addr)
	if err != nil {
		return 0, err
	}
	n := s.owner
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-s.done:
		return 0, net.ErrClosed
	case <-s.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	peer := n.packets[strings.ToLower(dst.String())]
	// A service can be rebound between the family lookup and this write.
	if peer != nil && s.service != peer.service && matchesFamily(peer.network, s.addr) && len(peer.incoming) < cap(peer.incoming) {
		peer.incoming <- reverseDatagram{source: s.addr, data: append([]byte(nil), p...)}
	}
	return len(p), nil
}

func (s *reversePacketSocket) SetDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	s.writeDeadline.Set(t)
	return nil
}

func (s *reversePacketSocket) SetReadDeadline(t time.Time) error  { s.readDeadline.Set(t); return nil }
func (s *reversePacketSocket) SetWriteDeadline(t time.Time) error { s.writeDeadline.Set(t); return nil }

func (s *reversePacketSocket) Close() error {
	n := s.owner
	n.mu.Lock()
	defer n.mu.Unlock()
	if key := s.addr.String(); n.packets[key] == s {
		delete(n.packets, key)
		close(s.done)
		s.readDeadline.Set(time.Time{})
		s.writeDeadline.Set(time.Time{})
	}
	return nil
}

func (n *reverseNetwork) packetUsesIPv6(dst M.Socksaddr) bool {
	if dst.IsFqdn() {
		n.mu.Lock()
		defer n.mu.Unlock()
		socket := n.packets[strings.ToLower(dst.String())]
		return socket != nil && socket.network == "udp6"
	}
	return dst.IsIPv6()
}

func (n *reverseNetwork) relayPackets(parent context.Context, stream net.PacketConn) {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	sockets := make(map[string]*reversePacketSocket)
	var idleMu sync.Mutex
	idleUntil := time.Now().Add(packetIdleTimeout)
	var idle *time.Timer
	idleMu.Lock()
	idle = time.AfterFunc(packetIdleTimeout, func() {
		idleMu.Lock()
		defer idleMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if remaining := time.Until(idleUntil); remaining > 0 {
			idle.Reset(remaining)
		} else {
			cancel()
		}
	})
	idleMu.Unlock()
	active := func() {
		idleMu.Lock()
		idleUntil = time.Now().Add(packetIdleTimeout)
		idleMu.Unlock()
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer func() {
		cancel()
		for _, socket := range sockets {
			_ = socket.Close()
		}
		workers.Wait()
		idleMu.Lock()
		idle.Stop()
		idleMu.Unlock()
		stop()
	}()
	data := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		count, addr, err := stream.ReadFrom(data)
		if err != nil {
			return
		}
		dst, err := packetDestination("udp", addr)
		if err != nil {
			continue
		}
		family, bind := "udp4", "127.0.0.1:0"
		if n.packetUsesIPv6(dst) {
			family, bind = "udp6", "[::1]:0"
		}
		socket := sockets[family]
		if socket == nil {
			socket, err = n.bindPacket(ctx, family, bind, false)
			if err != nil {
				return
			}
			sockets[family] = socket
			workers.Go(func() {
				reply := make([]byte, maxDatagram)
				for {
					size, from, err := socket.ReadFrom(reply)
					if err != nil {
						return
					}
					if _, err := stream.WriteTo(reply[:size], from); err != nil {
						cancel()
						return
					}
					active()
				}
			})
		}
		if _, err := socket.WriteTo(data[:count], addr); err != nil {
			return
		}
		active()
	}
}
