package vless

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

const packetIdleTimeout = time.Minute
const maxMuxAssociations = 16

type packetRelay struct {
	stream       net.Conn
	proxy        gonnect.Network
	portal       *streammux.ReversePortal
	encoding     string
	ctx          context.Context
	cancel       context.CancelFunc
	idleMu       sync.Mutex
	idle         *time.Timer
	idleUntil    time.Time
	writeMu      sync.Mutex
	headerWriter net.Conn
	writePacket  func(packetFrame) error
	sessions     map[uint16]*packetBinding
	recovery     *xudpAssociations
	user         uuid.UUID
	route        uint16
}

type packetAssociation struct {
	ctx      context.Context
	cancel   context.CancelFunc
	recovery *xudpAssociations
	encoding string
	sockets  map[string]gonnect.PacketConn // only the bound relay's reader accesses these
	workers  sync.WaitGroup

	mu      sync.Mutex
	binding *packetBinding
	changed chan struct{}
	expires time.Time
	idle    *time.Timer
}

type packetBinding struct {
	association *packetAssociation
	relay       *packetRelay
	id          uint16
	destination M.Socksaddr
}

func newPacketAssociation(ctx context.Context, r *packetRelay, f packetFrame, recovery *xudpAssociations) *packetBinding {
	ctx, cancel := context.WithCancel(ctx)
	a := &packetAssociation{
		ctx: ctx, cancel: cancel, recovery: recovery, encoding: r.encoding,
		sockets: make(map[string]gonnect.PacketConn), changed: make(chan struct{}),
	}
	b := a.attach(r, f)
	a.mu.Lock()
	a.idle = time.AfterFunc(packetIdleTimeout, a.expire)
	a.mu.Unlock()
	context.AfterFunc(ctx, func() {
		a.mu.Lock()
		a.idle.Stop()
		a.mu.Unlock()
	})
	return b
}

// attach requires the association lock once the association is shared.
func (a *packetAssociation) attach(r *packetRelay, f packetFrame) *packetBinding {
	b := &packetBinding{association: a, relay: r, id: f.id, destination: f.destination}
	a.binding = b
	close(a.changed)
	a.changed = make(chan struct{})
	a.expires = time.Now().Add(packetIdleTimeout)
	return b
}

func (a *packetAssociation) expire() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return
	}
	if remaining := time.Until(a.expires); remaining > 0 {
		a.idle.Reset(remaining)
	} else {
		a.cancel()
	}
}

func (b *packetBinding) release(keep bool) {
	a := b.association
	a.mu.Lock()
	a.binding = nil
	close(a.changed)
	a.changed = make(chan struct{})
	now := time.Now()
	if keep && a.recovery != nil && now.Before(a.expires) {
		a.expires = now.Add(packetIdleTimeout)
	} else {
		a.cancel()
	}
	a.mu.Unlock()
	if a.recovery == nil {
		a.workers.Wait()
	}
}

func (s inbound) servePackets(parent context.Context, headerWriter, stream net.Conn, encoding string, destination M.Socksaddr, user uuid.UUID, route uint16, portal *streammux.ReversePortal) {
	relay := packetRelay{
		headerWriter: headerWriter, stream: stream, proxy: s.proxy, encoding: encoding, portal: portal,
		sessions: make(map[uint16]*packetBinding), recovery: s.xudp, user: user, route: route,
	}
	relay.start(parent)
	stop := context.AfterFunc(relay.ctx, func() { _ = stream.Close() })
	if portal != nil {
		relay.recovery = nil
	}
	defer func() {
		// Publish retained associations before the peer sees the carrier close.
		for _, b := range relay.sessions {
			if b.association.recovery != nil {
				b.release(true)
			}
		}
		relay.stop()
		_ = stream.Close()
		for _, b := range relay.sessions {
			if b.association.recovery == nil {
				b.release(false)
			}
		}
		// A retained association may still be unwinding a write on this carrier.
		// Drain it before returning control to the transport.
		relay.writeMu.Lock()
		relay.headerWriter = nil
		relay.writeMu.Unlock()
		stop()
	}()
	reader := packetReader(stream)
	for {
		f, err := readFrame(reader, relay.encoding)
		if err != nil {
			return
		}
		if relay.encoding == "native" {
			f.destination = destination
		}
		if relay.handleFrame(f) != nil {
			return
		}
	}
}

func (r *packetRelay) start(parent context.Context) {
	r.ctx, r.cancel = context.WithCancel(parent)
	r.idleMu.Lock()
	r.idleUntil = time.Now().Add(packetIdleTimeout)
	r.idle = time.AfterFunc(packetIdleTimeout, r.expireIdle)
	r.idleMu.Unlock()
}

func (r *packetRelay) stop() {
	r.cancel()
	r.idleMu.Lock()
	r.idle.Stop()
	r.idleMu.Unlock()
}

func (r *packetRelay) expireIdle() {
	r.idleMu.Lock()
	defer r.idleMu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	if remaining := time.Until(r.idleUntil); remaining > 0 {
		r.idle.Reset(remaining)
		return
	}
	r.cancel()
}

func (r *packetRelay) handleFrame(f packetFrame) error {
	b := r.sessions[f.id]
	if r.encoding == "xudp" {
		switch f.status {
		case vmess.StatusNew:
			// Release expired IDs before admitting a new association.
			for id, old := range r.sessions {
				if old.association.ctx.Err() != nil {
					old.release(false)
					delete(r.sessions, id)
				}
			}
			b = r.sessions[f.id]
			if b != nil || !validDestination(f.destination) {
				return errPacketFrame
			}
			if len(r.sessions) >= maxMuxAssociations {
				return r.end(f.id, true)
			}
		case vmess.StatusKeep:
			if f.payload == nil {
				return nil
			}
			if b == nil || b.association.ctx.Err() != nil {
				return r.end(f.id, true)
			}
		case vmess.StatusKeepAlive:
			return nil
		case vmess.StatusEnd:
			if b == nil {
				return nil
			}
			b.release(!f.failed)
			delete(r.sessions, f.id)
			return r.end(f.id, false)
		default:
			return errPacketFrame
		}
	}
	if b == nil {
		b = r.bind(f)
		if b == nil {
			return r.end(f.id, true)
		}
		r.sessions[f.id] = b
	}
	if f.payload == nil {
		return nil
	}
	if err := r.forward(b, f); err != nil {
		switch r.encoding {
		case "packetaddr", singPacketEncoding:
			// A graph socket can fail to open or send for one destination.
			// Drop that datagram while the shared association is active.
			return b.association.ctx.Err()
		case "xudp":
			// A carrier that closes during forwarding can still be replaced.
			b.release(r.ctx.Err() != nil)
			delete(r.sessions, f.id)
			return r.end(f.id, true)
		default:
			return err
		}
	}
	return nil
}

func (r *packetRelay) bind(f packetFrame) *packetBinding {
	if r.recovery != nil && f.globalID != [8]byte{} {
		return r.recovery.bind(r, f)
	}
	return newPacketAssociation(r.ctx, r, f, nil)
}

// Native framing uses a connected graph socket. Addressed encodings share
// one source port per IP family across destinations.
func (r *packetRelay) forward(b *packetBinding, f packetFrame) error {
	a := b.association
	ctx, cancel := context.WithTimeout(r.ctx, handshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(a.ctx, cancel)
	defer stop()
	if a.ctx.Err() != nil {
		return a.ctx.Err()
	}
	dst := f.destination
	if !dst.IsValid() {
		dst = b.destination
	}
	family := "udp"
	if r.encoding != "native" && r.portal == nil {
		if dst.IsFqdn() {
			ips, err := r.proxy.LookupNetIP(ctx, "ip", dst.Fqdn)
			if err := ctx.Err(); err != nil {
				return err
			}
			if err != nil || len(ips) == 0 {
				return nil
			}
			dst = M.Socksaddr{Addr: ips[0].Unmap(), Port: dst.Port}
		}
		family = "udp6"
		if dst.IsIPv4() {
			family = "udp4"
		}
	}
	socket := a.sockets[family]
	open := socket == nil
	var err error
	if open {
		switch {
		case r.portal != nil:
			socket, err = r.portal.DialPacket(ctx, dst)
		case r.encoding != "native":
			bind := "[::]:0"
			if family == "udp4" {
				bind = "0.0.0.0:0"
			}
			socket, err = r.proxy.ListenPacket(ctx, family, bind)
		default:
			socket, err = r.proxy.PacketDial(ctx, family, dst.String())
		}
		if err != nil {
			return err
		}
	}
	// A Network can return a socket as the carrier or association expires.
	// Discard the late result before it can forward a datagram.
	err = a.ctx.Err()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		if open {
			_ = socket.Close()
		}
		return err
	}
	if open {
		receive := func() { a.readReplies(socket) }
		if a.recovery == nil {
			a.workers.Go(receive)
		} else if !a.recovery.startReplyWorker(receive) {
			_ = socket.Close()
			return context.Canceled
		}
		a.sockets[family] = socket
	}
	if a.recovery != nil {
		// The socket can outlive this carrier. Bound the write so forwarding
		// can return to the stream reader and detect that the carrier closed.
		deadline, _ := ctx.Deadline()
		if err := socket.SetWriteDeadline(deadline); err != nil {
			return err
		}
	}
	if r.encoding != "native" {
		_, err = socket.WriteTo(f.payload, packetAddr(dst))
	} else {
		_, err = socket.Write(f.payload)
	}
	if err == nil {
		b.active()
	} else if a.recovery != nil && gonnect.IsTimeout(err) {
		// A timed-out datagram can be dropped. The next write sets a new deadline.
		return nil
	}
	return err
}

func (b *packetBinding) active() {
	a := b.association
	a.mu.Lock()
	if a.binding == b {
		b.relay.idleMu.Lock()
		a.expires = time.Now().Add(packetIdleTimeout)
		b.relay.idleUntil = a.expires
		b.relay.idleMu.Unlock()
	}
	a.mu.Unlock()
}

func (a *packetAssociation) readReplies(socket gonnect.PacketConn) {
	closeSocket := context.AfterFunc(a.ctx, func() { _ = socket.Close() })
	defer closeSocket()
	defer socket.Close() //nolint:errcheck
	data := make([]byte, maxDatagram)
	for {
		var source M.Socksaddr
		var n int
		var err error
		if a.encoding != "native" {
			var addr net.Addr
			n, addr, err = socket.ReadFrom(data)
			if err == nil {
				source, err = packetDestination("udp", addr)
				if err != nil {
					continue
				}
			}
		} else {
			n, err = socket.Read(data)
		}
		if err != nil {
			a.fail()
			return
		}
		if !a.deliver(packetFrame{status: vmess.StatusKeep, destination: source, payload: data[:n]}) {
			return
		}
	}
}

func (a *packetAssociation) fail() {
	a.mu.Lock()
	b := a.binding
	active := a.ctx.Err() == nil
	a.cancel()
	a.mu.Unlock()
	if !active || b == nil {
		return
	}
	if a.encoding != "xudp" {
		b.relay.cancel()
		return
	}
	err := b.relay.reply(packetFrame{id: b.id, status: vmess.StatusEnd, failed: true}, b)
	if err != nil && !errors.Is(err, errPacketBindingClosed) {
		b.relay.cancel()
	}
}

var errPacketBindingClosed = errors.New("VLESS packet binding closed")

func (a *packetAssociation) deliver(f packetFrame) bool {
	for a.ctx.Err() == nil {
		a.mu.Lock()
		b, changed := a.binding, a.changed
		a.mu.Unlock()
		if b != nil {
			f.id = b.id
			err := b.relay.reply(f, b)
			switch {
			case err == nil:
				b.active()
				return true
			case errors.Is(err, errPacketFrame):
				// A packetaddr reply can exceed the frame limit after adding its address.
				return true
			case !errors.Is(err, errPacketBindingClosed):
				b.relay.cancel()
			}
			if a.recovery == nil {
				return false
			}
		}
		// Keep this datagram while detached. Further replies wait in the socket.
		select {
		case <-a.ctx.Done():
			return false
		case <-changed:
		}
	}
	return false
}

func (r *packetRelay) end(id uint16, failed bool) error {
	return r.reply(packetFrame{id: id, status: vmess.StatusEnd, failed: failed}, nil)
}

func (r *packetRelay) reply(f packetFrame, b *packetBinding) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	if r.ctx.Err() != nil {
		return errPacketBindingClosed
	}
	if b != nil {
		a := b.association
		a.mu.Lock()
		stale := a.binding != b || (a.ctx.Err() != nil && f.status != vmess.StatusEnd)
		a.mu.Unlock()
		if stale {
			return errPacketBindingClosed
		}
	}
	if r.writePacket != nil {
		return r.writePacket(f)
	}
	_, err := writeFrame(r, r.encoding, f)
	return err
}

// Write runs under writeMu. Send the VLESS header with the first encodable reply.
func (r *packetRelay) Write(frame []byte) (int, error) {
	// Limit a blocked reply even while other associations receive traffic.
	if err := r.stream.SetWriteDeadline(time.Now().Add(packetIdleTimeout)); err != nil {
		return 0, err
	}
	if r.headerWriter != nil {
		if _, err := r.headerWriter.Write([]byte{wire.Version, 0}); err != nil {
			return 0, err
		}
		r.headerWriter = nil
	}
	return r.stream.Write(frame)
}
