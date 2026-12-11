package streammux

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

var errLimit = errors.New("mux capacity reached")

type Pool struct {
	cfg     Config
	dial    func(context.Context) (net.Conn, error)
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	entries map[*carrier]struct{}
	opening chan struct{}
	idle    time.Duration
}
type carrier struct {
	session
	active int
	timer  *time.Timer
}

func NewPool(cfg Config, dial func(context.Context) (net.Conn, error)) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{cfg: cfg, dial: dial, ctx: ctx, cancel: cancel, entries: make(map[*carrier]struct{}), idle: idleTimeout}
}

func (p *Pool) Close() {
	p.cancel()
	p.mu.Lock()
	entries := p.entries
	p.entries = nil
	for c := range entries {
		if c.timer != nil {
			c.timer.Stop()
		}
	}
	p.mu.Unlock()
	for c := range entries {
		_ = c.Close()
	}
}

func (p *Pool) acquire(ctx context.Context) (*carrier, error) {
	for {
		p.mu.Lock()
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if p.ctx.Err() != nil {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		for c := range p.entries {
			if c.IsClosed() {
				_ = c.Close()
				delete(p.entries, c)
				continue
			}
			if c.active < p.cfg.Streams {
				c.active++
				if c.timer != nil {
					c.timer.Stop()
					c.timer = nil
				}
				p.mu.Unlock()
				return c, nil
			}
		}
		if done := p.opening; done != nil {
			p.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-p.ctx.Done():
				return nil, net.ErrClosed
			}
		}
		if len(p.entries) >= p.cfg.Connections {
			p.mu.Unlock()
			return nil, errLimit
		}
		p.opening = make(chan struct{})
		p.mu.Unlock()
		s, err := p.connect(ctx)
		p.mu.Lock()
		close(p.opening)
		p.opening = nil
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if p.ctx.Err() != nil {
			p.mu.Unlock()
			_ = s.Close()
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			_ = s.Close()
			return nil, err
		}
		c := &carrier{session: s, active: 1}
		p.entries[c] = struct{}{}
		p.mu.Unlock()
		return c, nil
	}
}

func (p *Pool) connect(ctx context.Context) (session, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	abort := context.AfterFunc(ctx, func() { _ = conn.Close() })
	s, err := p.cfg.start(conn, false)
	if !abort() || ctx.Err() != nil || err != nil {
		_ = conn.Close()
		if s != nil {
			_ = s.Close()
		}
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return s, nil
}

func (p *Pool) release(c *carrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.active--
	if _, ok := p.entries[c]; !ok || c.active != 0 {
		return
	}
	select {
	case <-c.CloseChan():
		delete(p.entries, c)
		return
	default:
	}
	var timer *time.Timer
	timer = time.AfterFunc(p.idle, func() {
		p.mu.Lock()
		if c.timer != timer || c.active != 0 {
			p.mu.Unlock()
			return
		}
		delete(p.entries, c)
		p.mu.Unlock()
		_ = c.Close()
	})
	c.timer = timer
}

func (p *Pool) Dial(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	stream, _, err := p.open(ctx, dst, streamTCP)
	return stream, err
}

// OpenPacket opens a fixed-destination stream or an addressed stream when dst is empty.
// The returned channel closes when the carrier closes.
func (p *Pool) OpenPacket(ctx context.Context, dst M.Socksaddr) (net.Conn, <-chan struct{}, error) {
	if !p.cfg.Sing() {
		return nil, nil, errors.ErrUnsupported
	}
	flags := streamUDP
	if !dst.IsValid() {
		flags = streamUDPAddressed
		// Sing-box uses this address to select the outbound socket. An
		// unspecified IP lets it open a dual-stack socket without a lookup.
		dst = M.Socksaddr{Addr: netip.IPv4Unspecified()}
	}
	return p.open(ctx, dst, flags)
}

func (p *Pool) open(ctx context.Context, dst M.Socksaddr, flags streamFlags) (net.Conn, <-chan struct{}, error) {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	stream, err := c.open(ctx, dst, flags)
	if err != nil {
		p.release(c)
		return nil, nil, err
	}
	return &leasedStream{Conn: stream, release: sync.OnceFunc(func() { p.release(c) })}, c.CloseChan(), nil
}

type leasedStream struct {
	net.Conn
	release func()
}

func (c *leasedStream) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *leasedStream) CloseRead() error {
	if r, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return r.CloseRead()
	}
	return errors.ErrUnsupported
}

func (c *leasedStream) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}
