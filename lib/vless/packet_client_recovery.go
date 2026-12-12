package vless

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/pipe"
)

const xudpEndWriteTimeout = 50 * time.Millisecond

// The socket owns the ID and the recovery context. stateMu protects changes
// to the carrier, the pending dial, and the deadlines.
type clientXUDPRecovery struct {
	id      [8]byte
	ctx     context.Context
	cancel  context.CancelFunc
	ready   chan struct{}
	closing <-chan struct{}
	attempt *packetCarrierAttempt
	sent    bool // Protected by writeMu. A datagram was sent on this or an earlier carrier.

	writeDeadline       time.Time
	readWait, writeWait pipe.Deadline
}

type packetCarrierAttempt struct {
	done chan struct{}
	err  error
}

func newClientXUDPRecovery(ctx context.Context) *clientXUDPRecovery {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r := &clientXUDPRecovery{
		ctx: ctx, cancel: cancel, ready: make(chan struct{}),
		readWait: pipe.MakeDeadline(), writeWait: pipe.MakeDeadline(),
	}
	for r.id == [8]byte{} {
		_, _ = rand.Read(r.id[:])
	}
	return r
}

// Give the peer a chance to free the association without waiting for expiry.
// If a write is in progress, closing the carrier takes priority.
func (p *packetSocket) endCarrier(carrier *packetCarrier) {
	if !p.writeMu.TryLock() {
		return
	}
	defer p.writeMu.Unlock()
	if carrier.first.Load() != nil && carrier.SetWriteDeadline(time.Now().Add(xudpEndWriteTimeout)) == nil {
		_, _ = writeFrame(carrier, "xudp", packetFrame{status: vmess.StatusEnd, failed: true})
	}
}

func (p *packetSocket) detachCarrier(carrier *packetCarrier) {
	p.stateMu.Lock()
	if p.carrier != carrier {
		p.stateMu.Unlock()
		return
	}
	p.carrier = nil
	closing := make(chan struct{})
	p.recovery.closing = closing
	p.stateMu.Unlock()
	_ = carrier.Close()
	close(closing)
}

func (p *packetSocket) readCarrier() (*packetCarrier, error) {
	for {
		p.stateMu.Lock()
		if p.idle == nil {
			p.stateMu.Unlock()
			return nil, net.ErrClosed
		}
		// A complete datagram may already be buffered above the carrier.
		if !p.readDeadline.IsZero() && !time.Now().Before(p.readDeadline) {
			p.stateMu.Unlock()
			return nil, os.ErrDeadlineExceeded
		}
		if carrier := p.carrier; carrier != nil {
			p.stateMu.Unlock()
			return carrier, nil
		}
		r := p.recovery
		ready := r.ready
		p.stateMu.Unlock()
		select {
		case <-ready:
		case <-r.ctx.Done():
			return nil, net.ErrClosed
		case <-r.readWait.Wait():
			return nil, os.ErrDeadlineExceeded
		}
	}
}

// Xray requires a datagram in the New frame that carries the global ID.
// Wait for an application write before opening a replacement.
func (p *packetSocket) writeCarrier() (*packetCarrier, error) {
	p.stateMu.Lock()
	if p.idle == nil {
		p.stateMu.Unlock()
		return nil, net.ErrClosed
	}
	if carrier := p.carrier; carrier != nil {
		p.stateMu.Unlock()
		return carrier, nil
	}
	r := p.recovery
	if !r.writeDeadline.IsZero() && !time.Now().Before(r.writeDeadline) {
		p.stateMu.Unlock()
		return nil, os.ErrDeadlineExceeded
	}
	attempt := r.attempt
	if attempt == nil {
		attempt = &packetCarrierAttempt{done: make(chan struct{})}
		r.attempt = attempt
		go p.replaceCarrier(attempt, r.closing)
	}
	p.stateMu.Unlock()
	select {
	case <-attempt.done:
		p.stateMu.Lock()
		defer p.stateMu.Unlock()
		if p.idle == nil {
			return nil, net.ErrClosed
		}
		if !r.writeDeadline.IsZero() && !time.Now().Before(r.writeDeadline) {
			return nil, os.ErrDeadlineExceeded
		}
		if attempt.err != nil {
			return nil, attempt.err
		}
		if p.carrier == nil {
			// A concurrent reader already observed a failure on the replacement.
			return nil, net.ErrClosed
		}
		return p.carrier, nil
	case <-r.ctx.Done():
		return nil, net.ErrClosed
	case <-r.writeWait.Wait():
		return nil, os.ErrDeadlineExceeded
	}
}

func (p *packetSocket) replaceCarrier(attempt *packetCarrierAttempt, closing <-chan struct{}) {
	r := p.recovery
	var conn net.Conn
	var err error
	select {
	case <-closing:
		if err = r.ctx.Err(); err == nil {
			conn, err = p.owner.openDirectPacket(r.ctx, p.bound)
		}
	case <-r.ctx.Done():
		err = net.ErrClosed
	}
	p.stateMu.Lock()
	if err == nil {
		if p.idle == nil {
			err = net.ErrClosed
		} else if !p.readDeadline.IsZero() {
			err = conn.SetReadDeadline(p.readDeadline)
		}
		if err == nil && !r.writeDeadline.IsZero() {
			err = conn.SetWriteDeadline(r.writeDeadline)
		}
	}
	if err == nil {
		p.carrier = newPacketCarrier(conn)
		close(r.ready)
		r.ready = make(chan struct{})
	}
	attempt.err = err
	r.attempt = nil
	p.stateMu.Unlock()
	if err != nil && conn != nil {
		_ = conn.Close()
	}
	close(attempt.done)
}

func (p *packetSocket) SetDeadline(t time.Time) error      { return p.setDeadline(t, true, true) }
func (p *packetSocket) SetReadDeadline(t time.Time) error  { return p.setDeadline(t, true, false) }
func (p *packetSocket) SetWriteDeadline(t time.Time) error { return p.setDeadline(t, false, true) }

func (p *packetSocket) setDeadline(t time.Time, read, write bool) error {
	p.stateMu.Lock()
	defer p.stateMu.Unlock()
	if p.idle == nil {
		return net.ErrClosed
	}
	if read {
		p.readDeadline = t
	}
	if r := p.recovery; r != nil {
		if read {
			r.readWait.Set(t)
		}
		if write {
			r.writeDeadline = t
			r.writeWait.Set(t)
		}
	}
	if p.carrier == nil {
		return nil
	}
	switch {
	case read && write:
		return p.carrier.SetDeadline(t)
	case read:
		return p.carrier.SetReadDeadline(t)
	default:
		return p.carrier.SetWriteDeadline(t)
	}
}
