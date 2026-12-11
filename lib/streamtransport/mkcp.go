package streamtransport

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/sagernet/sing/common/pipe"
)

const (
	mkcpWindow      = 64
	mkcpMaxDatagram = 4096
	mkcpTick        = 50 * time.Millisecond
	mkcpRetry       = 200 * time.Millisecond
	mkcpIdle        = 30 * time.Second
	mkcpDrain       = 8 * time.Second
	mkcpCloseLinger = time.Second
	mkcpWriteWait   = time.Second
)

// Keep conversation numbers distinct when a graph route reuses its UDP endpoint.
var mkcpConversation = rand.Uint32()

type mkcpPending struct {
	data []byte
	sent time.Time
}

type mkcpConn struct {
	local, remote net.Addr
	lifetime      context.Context
	conv          uint16
	send          func([]byte) error
	poll          func() error
	packetSize    int
	readDeadline  pipe.Deadline
	writeDeadline pipe.Deadline

	writeMu            sync.Mutex
	mu                 sync.Mutex
	change             chan struct{}
	incoming           map[uint32][]byte
	outgoing           map[uint32]mkcpPending
	receiveNext        uint32
	offset             int
	sendBase, sendNext uint32
	sendLimit          uint32
	lastAck            time.Time
	ackTimestamp       uint32
	ackPending         bool
	peerClosing        bool
	peerTerminatedAt   time.Time
	lastTerminate      time.Time
	initiatedClose     bool
	closedAt           time.Time
	finished           bool
	lastInput          time.Time
	started            time.Time
}

func newMKCPConn(lifetime context.Context, local, remote net.Addr, conv uint16, send func([]byte) error) *mkcpConn {
	now := time.Now()
	return &mkcpConn{
		local: local, remote: remote, lifetime: lifetime, conv: conv, send: send,
		packetSize: mkcpMTU,
		change:     make(chan struct{}), incoming: make(map[uint32][]byte),
		outgoing: make(map[uint32]mkcpPending), sendLimit: mkcpWindow,
		lastInput: now, started: now, readDeadline: pipe.MakeDeadline(), writeDeadline: pipe.MakeDeadline(),
	}
}

func (c *mkcpConn) signalLocked() {
	close(c.change)
	c.change = make(chan struct{})
}

func (c *mkcpConn) Read(b []byte) (int, error) {
	for len(b) > 0 {
		if deadlineExpired(&c.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		c.mu.Lock()
		change := c.change
		switch {
		case c.lifetime.Err() != nil || !c.closedAt.IsZero():
			c.mu.Unlock()
			return 0, net.ErrClosed
		case len(c.incoming[c.receiveNext]) > 0:
			chunk := c.incoming[c.receiveNext]
			n := copy(b, chunk[c.offset:])
			c.offset += n
			if c.offset == len(chunk) {
				delete(c.incoming, c.receiveNext)
				c.receiveNext++
				c.offset = 0
				c.ackPending = true
			}
			c.mu.Unlock()
			return n, nil
		case !c.peerTerminatedAt.IsZero():
			gap := len(c.incoming) != 0
			c.mu.Unlock()
			if gap {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, io.EOF
		case c.finished:
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		c.mu.Unlock()
		select {
		case <-change:
		case <-c.lifetime.Done():
			return 0, net.ErrClosed
		case <-c.readDeadline.Wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	return 0, nil
}

func (c *mkcpConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(b) > 0 {
		if deadlineExpired(&c.writeDeadline) {
			return written, os.ErrDeadlineExceeded
		}
		c.mu.Lock()
		if c.lifetime.Err() != nil || !c.closedAt.IsZero() || c.finished || c.peerClosing || !c.peerTerminatedAt.IsZero() {
			c.mu.Unlock()
			return written, net.ErrClosed
		}
		change := c.change
		if c.sendNext-c.sendBase < mkcpWindow && int32(c.sendLimit-c.sendNext) > 0 {
			n := min(len(b), c.packetSize-mkcpDataHeader)
			c.outgoing[c.sendNext] = mkcpPending{data: append([]byte(nil), b[:n]...)}
			c.sendNext++
			c.mu.Unlock()
			written += n
			b = b[n:]
			continue
		}
		c.mu.Unlock()
		select {
		case <-change:
		case <-c.lifetime.Done():
			return written, net.ErrClosed
		case <-c.writeDeadline.Wait():
			return written, os.ErrDeadlineExceeded
		}
	}
	return written, nil
}

func deadlineExpired(d *pipe.Deadline) bool {
	select {
	case <-d.Wait():
		return true
	default:
		return false
	}
}

func (c *mkcpConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closedAt.IsZero() {
		c.closedAt = time.Now()
		c.signalLocked()
	}
	return nil
}

func (c *mkcpConn) LocalAddr() net.Addr  { return c.local }
func (c *mkcpConn) RemoteAddr() net.Addr { return c.remote }

func (c *mkcpConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *mkcpConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return nil
}

func (c *mkcpConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	c.writeDeadline.Set(t)
	return nil
}

func (c *mkcpConn) run(ctx context.Context) {
	defer func() {
		c.mu.Lock()
		c.finished = true
		if ctx.Err() != nil {
			clear(c.incoming)
		}
		clear(c.outgoing)
		c.signalLocked()
		c.mu.Unlock()
	}()
	tick := time.NewTicker(mkcpTick)
	defer tick.Stop()
	lastPing := c.started
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			packets, done := c.flush(now, &lastPing)
			for _, packet := range packets {
				if ctx.Err() != nil || c.send(packet) != nil {
					return
				}
			}
			if done {
				return
			}
			if len(packets) == 0 && c.poll != nil && (ctx.Err() != nil || c.poll() != nil) {
				return
			}
		}
	}
}

func (c *mkcpConn) flush(now time.Time, lastPing *time.Time) ([][]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.peerTerminatedAt.IsZero() {
		if c.initiatedClose || now.Sub(c.peerTerminatedAt) >= mkcpCloseLinger {
			return nil, true
		}
		// The peer cannot confirm the last response. Repeat it briefly
		// so a dropped UDP packet cannot leave the peer waiting for close.
		if now.Sub(c.lastTerminate) >= mkcpRetry {
			c.lastTerminate = now
			return [][]byte{c.controlSegment(mkcpTerminate, c.sendBase)}, false
		}
		return nil, false
	}
	if now.Sub(c.lastInput) >= mkcpIdle || !c.closedAt.IsZero() && now.Sub(c.closedAt) >= mkcpDrain {
		return nil, true
	}
	var packets [][]byte
	// Refresh the receive window even if the last update was lost and
	// the peer has no unacknowledged packets left to trigger another ACK.
	if c.ackPending || !c.lastAck.IsZero() && now.Sub(c.lastAck) >= time.Second {
		packets = append(packets, c.ackSegment())
		c.ackPending = false
		c.lastAck = now
	}
	if !c.closedAt.IsZero() && len(c.outgoing) == 0 {
		if now.Sub(c.lastTerminate) >= mkcpRetry {
			packets = append(packets, c.controlSegment(mkcpTerminate, c.sendBase))
			c.lastTerminate = now
			c.initiatedClose = true
		}
		return packets, false
	}
	// Walk sequence order, including across wraparound.
	for number := c.sendBase; number != c.sendNext; number++ {
		pending, ok := c.outgoing[number]
		if !ok || now.Sub(pending.sent) < mkcpRetry {
			continue
		}
		ts := uint32(now.Sub(c.started).Milliseconds())
		packets = append(packets, c.dataSegment(number, c.sendBase, ts, pending.data))
		pending.sent = now
		c.outgoing[number] = pending
	}
	if now.Sub(*lastPing) >= 3*time.Second {
		first := c.sendBase
		if first == c.sendLimit {
			// Xray repeats window updates while it retains a selective ACK.
			// Keep the last ACK until the peer advertises more space.
			first--
		}
		packets = append(packets, c.controlSegment(mkcpPing, first))
		*lastPing = now
	}
	return packets, false
}

// DialMKCP opens a seeded mKCP stream over a connected graph UDP route.
func DialMKCP(ctx, lifetime context.Context, route gonnect.Network, address, seed string) (net.Conn, func(), error) {
	return (Profile{MKCPSeed: seed}).dialMKCP(ctx, lifetime, route, address, true)
}

// DialMKCP opens a graph UDP stream with the profile's packet masks.
// It returns the stream and an abort function for failed application setup.
// The dial context covers socket setup. The lifetime context owns the socket.
func (p Profile) DialMKCP(ctx, lifetime context.Context, route gonnect.Network, address string) (net.Conn, func(), error) {
	return p.dialMKCP(ctx, lifetime, route, address, false)
}

func (p Profile) dialMKCP(ctx, lifetime context.Context, route gonnect.Network, address string, requireSeed bool) (net.Conn, func(), error) {
	if lifetime.Err() != nil {
		return nil, nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if requireSeed && p.MKCPSeed == "" {
		return nil, nil, errMKCPSeed
	}
	masks, err := p.mkcpPacketMasks()
	if err != nil {
		return nil, nil, err
	}
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stopDial := context.AfterFunc(lifetime, cancel)
	defer stopDial()
	if masks.xdns != nil && masks.xdns.resolver != "" {
		address = masks.xdns.resolver
	}
	socket, err := route.PacketDial(dial, "udp", address)
	if err != nil {
		return nil, nil, err
	}
	if err := dial.Err(); err != nil || lifetime.Err() != nil {
		_ = socket.Close()
		return nil, nil, errors.Join(err, lifetime.Err())
	}
	worker, stop := context.WithCancel(lifetime)
	closeSocket := sync.OnceFunc(func() { _ = socket.Close() })
	stopClose := context.AfterFunc(worker, closeSocket)
	cleanup := func() {
		stop()
		closeSocket()
	}
	readPacket := socket.Read
	sendPacket := func(p []byte) error { return writeMKCPPacket(socket, nil, p) }
	var dnsClient *xdnsClient
	if masks.xdns != nil {
		dnsClient = newXDNSClient(socket, masks.xdns)
		readPacket, sendPacket = dnsClient.read, dnsClient.send
	}
	c := newMKCPConn(lifetime, socket.LocalAddr(), socket.RemoteAddr(), uint16(atomic.AddUint32(&mkcpConversation, 1)),
		func(p []byte) error { return sendPacket(masks.seal(p)) })
	if dnsClient != nil {
		c.packetSize = masks.xdns.clientMTU() - masks.overhead
		c.poll = func() error { return dnsClient.send(nil) }
	}
	go func() {
		defer stopClose()
		// Release the socket after termination. The reader can still drain
		// data that the peer sent before closing the stream.
		defer cleanup()
		c.run(worker)
	}()
	go func() {
		defer cleanup()
		packet := make([]byte, mkcpMaxDatagram)
		for {
			n, err := readPacket(packet)
			if err != nil {
				return
			}
			plain := masks.open(packet[:n])
			if plain == nil {
				continue
			}
			conv, segments := parseMKCP(plain)
			if conv == c.conv && len(segments) > 0 {
				c.receive(segments)
			}
		}
	}()
	return c, func() {
		_ = c.Close()
		cleanup()
	}, nil
}

func writeMKCPPacket(socket gonnect.PacketConn, peer net.Addr, packet []byte) error {
	if err := socket.SetWriteDeadline(time.Now().Add(mkcpWriteWait)); err != nil {
		return err
	}
	var n int
	var err error
	if peer == nil {
		n, err = socket.Write(packet)
	} else {
		n, err = socket.WriteTo(packet, peer)
	}
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

// ServeMKCP accepts seeded mKCP streams on one graph UDP listener.
func ServeMKCP(ctx context.Context, route gonnect.Network, address, seed string, limit int, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	if seed == "" {
		return errMKCPSeed
	}
	return (Profile{MKCPSeed: seed}).ServeMKCP(ctx, route, address, limit, ready, handle)
}

// ServeMKCP accepts graph UDP streams with the profile's packet masks.
func (p Profile) ServeMKCP(ctx context.Context, route gonnect.Network, address string, limit int, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	masks, err := p.mkcpPacketMasks()
	if err != nil {
		return err
	}
	socket, err := route.ListenPacket(ctx, "udp", address)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	closeSocket := sync.OnceFunc(func() { _ = socket.Close() })
	stop := context.AfterFunc(ctx, closeSocket)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		closeSocket()
		stop()
		workers.Wait()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	readPacket := socket.ReadFrom
	sendPacket := func(peer net.Addr, p []byte) error { return writeMKCPPacket(socket, peer, p) }
	if masks.xdns != nil {
		server := newXDNSServer(socket, masks.xdns, limit)
		readPacket, sendPacket = server.read, server.send
	}

	type sessionID struct {
		peer, network string
		conv          uint16
	}
	sessions := make(map[sessionID]*mkcpConn)
	var mu sync.Mutex
	// Each send owns the listener's write deadline until it finishes.
	var sendMu sync.Mutex
	packet := make([]byte, mkcpMaxDatagram)
	if ready != nil {
		ready(socket.LocalAddr())
	}
	for {
		n, peer, err := readPacket(packet)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		plain := masks.open(packet[:n])
		if plain == nil || peer == nil {
			continue
		}
		conv, segments := parseMKCP(plain)
		if len(segments) == 0 {
			continue
		}
		id := sessionID{peer.String(), peer.Network(), conv}
		mu.Lock()
		c := sessions[id]
		if c == nil && len(sessions) < limit && slices.ContainsFunc(segments, func(s mkcpSegment) bool {
			// The first datagram can arrive out of order within the initial window.
			return s.command == mkcpData && s.number < mkcpWindow
		}) {
			session, cancelSession := context.WithCancel(ctx)
			c = newMKCPConn(session, socket.LocalAddr(), peer, conv, func(p []byte) error {
				sendMu.Lock()
				defer sendMu.Unlock()
				if err := session.Err(); err != nil {
					return err
				}
				return sendPacket(peer, masks.seal(p))
			})
			if masks.xdns != nil {
				c.packetSize = xdnsServerMTU - masks.overhead
			}
			sessions[id] = c
			handled := make(chan struct{})
			workers.Go(func() {
				defer close(handled)
				handle(session, c)
				_ = c.Close()
			})
			workers.Go(func() {
				c.run(session)
				c.mu.Lock()
				peerTerminated := !c.peerTerminatedAt.IsZero()
				c.mu.Unlock()
				if peerTerminated {
					// The peer can close after we acknowledged data that the
					// handler still has to read. Let it drain through EOF.
					timer := time.NewTimer(mkcpDrain)
					select {
					case <-handled:
					case <-session.Done():
					case <-timer.C:
					}
					timer.Stop()
				}
				cancelSession()
				<-handled
				mu.Lock()
				delete(sessions, id)
				mu.Unlock()
			})
		}
		mu.Unlock()
		if c != nil {
			c.receive(segments)
		}
	}
}
