package networknodes

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
)

// closeOnCancel interrupts blocked I/O. The owner also calls the returned
// function on normal completion so the socket closes before the worker exits.
func closeOnCancel(ctx context.Context, socket io.Closer) func() {
	closeSocket := sync.OnceFunc(func() { _ = socket.Close() })
	stop := context.AfterFunc(ctx, closeSocket)
	return func() { stop(); closeSocket() }
}

func serveMappingTCP(ctx context.Context, network, local gonnect.Network, bind, target string, ready func(net.Addr)) error {
	ln, err := network.ListenTCP(ctx, "tcp", bind)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var sessions sync.WaitGroup
	defer sessions.Wait()
	defer cancel()
	defer closeOnCancel(ctx, ln)()
	ready(ln.Addr())
	for {
		client, err := ln.AcceptTCP()
		if err != nil {
			return err
		}
		sessions.Go(func() { forwardMappingTCP(ctx, local, target, client) })
	}
}

func forwardMappingTCP(ctx context.Context, local gonnect.Network, target string, client gonnect.TCPConn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer closeOnCancel(ctx, client)()
	dialCtx, stopDial := context.WithTimeout(ctx, 10*time.Second)
	server, err := local.DialTCP(dialCtx, "tcp", "", target)
	stopDial()
	if err != nil {
		return
	}
	defer closeOnCancel(ctx, server)()

	// EOF in one direction still permits a reply in the other direction.
	pump := func(dst, src gonnect.TCPConn) {
		if _, err := io.Copy(dst, src); err != nil {
			cancel()
			return
		}
		if err := dst.CloseWrite(); err != nil {
			cancel()
		}
	}
	var pumps sync.WaitGroup
	pumps.Go(func() { pump(server, client) })
	pump(client, server)
	pumps.Wait()
}

const (
	mappingUDPIdle     = time.Minute
	maxMappingUDPPeers = 256
	mappingPacketSize  = 65535
)

// Each graph peer gets its own connected local socket so replies return to
// the right client, including replies that arrive after another request.
type mappingUDPPeers struct {
	mu      sync.Mutex
	conns   map[string]*mappingUDPSession
	workers sync.WaitGroup
}

type mappingUDPSession struct {
	net.Conn
	idle *time.Timer
}

func serveMappingUDP(ctx context.Context, network, local gonnect.Network, bind, target string, ready func(net.Addr)) error {
	socket, err := network.ListenPacket(ctx, "udp", bind)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	peers := mappingUDPPeers{conns: make(map[string]*mappingUDPSession)}
	defer peers.workers.Wait()
	defer cancel()
	defer closeOnCancel(ctx, socket)()
	ready(socket.LocalAddr())
	buf := make([]byte, mappingPacketSize)
	for {
		n, peer, err := socket.ReadFrom(buf)
		if err != nil {
			return err
		}
		conn := peers.connection(ctx, local, target, socket, peer)
		if conn == nil {
			continue
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			_ = conn.Close()
		}
	}
}

// The listener loop is the only creator. Reply workers remove idle or failed
// sockets. Limit the number of open sockets while clients are inactive.
func (p *mappingUDPPeers) connection(ctx context.Context, local gonnect.Network, target string, socket net.PacketConn, peer net.Addr) net.Conn {
	key := peer.String()
	p.mu.Lock()
	session := p.conns[key]
	full := len(p.conns) >= maxMappingUDPPeers
	if session != nil {
		session.idle.Reset(mappingUDPIdle)
	}
	p.mu.Unlock()
	if session != nil {
		return session.Conn
	}
	if full {
		return nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := local.Dial(dialCtx, "udp", target)
	cancel()
	if err != nil {
		return nil
	}
	// Track inactivity here because some virtual networks take a snapshot of
	// the socket deadline when a read starts. Outbound traffic must keep an
	// association alive even when the target sends no replies.
	sessionCtx, stopSession := context.WithCancel(ctx)
	session = &mappingUDPSession{Conn: conn, idle: time.AfterFunc(mappingUDPIdle, stopSession)}
	p.mu.Lock()
	p.conns[key] = session
	p.mu.Unlock()
	p.workers.Go(func() {
		defer func() {
			p.mu.Lock()
			delete(p.conns, key)
			session.idle.Stop()
			p.mu.Unlock()
			stopSession()
		}()
		defer closeOnCancel(sessionCtx, conn)()
		buf := make([]byte, mappingPacketSize)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			session.idle.Reset(mappingUDPIdle)
			if _, err := socket.WriteTo(buf[:n], peer); err != nil {
				return
			}
		}
	})
	return conn
}
