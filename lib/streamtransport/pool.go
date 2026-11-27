package streamtransport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LimitRange accepts an integer or Xray's inclusive "min-max" notation.
type LimitRange struct{ Min, Max int }

func ParseRange(s string) (LimitRange, error) {
	if s == "" {
		return LimitRange{}, nil
	}
	left, right, found := strings.Cut(s, "-")
	if !found {
		right = left
	}
	a, err := strconv.ParseUint(left, 10, 31)
	if err != nil {
		return LimitRange{}, errors.New("invalid XHTTP range")
	}
	b, err := strconv.ParseUint(right, 10, 31)
	if err != nil {
		return LimitRange{}, errors.New("invalid XHTTP range")
	}
	return LimitRange{int(min(a, b)), int(max(a, b))}, nil
}

func (r LimitRange) String() string {
	if r.Min == r.Max {
		return strconv.Itoa(r.Min)
	}
	return strconv.Itoa(r.Min) + "-" + strconv.Itoa(r.Max)
}

func (r LimitRange) MarshalJSON() ([]byte, error) {
	if r.Min == r.Max {
		return json.Marshal(r.Min)
	}
	return json.Marshal(r.String())
}

func (r *LimitRange) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s == "null" {
		return nil
	}
	if strings.HasPrefix(s, "\"") {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	}
	v, err := ParseRange(s)
	if err == nil {
		*r = v
	}
	return err
}

func (r LimitRange) pick() int { return r.Min + int(rand.Int64N(int64(r.Max)-int64(r.Min)+1)) }

// Xmux controls reuse of XHTTP carriers on one graph route.
type Xmux struct {
	Concurrency LimitRange `json:"maxConcurrency,omitzero"`
	Connections LimitRange `json:"maxConnections,omitzero"`
	Reuse       LimitRange `json:"cMaxReuseTimes,omitzero"`
	Requests    LimitRange `json:"hMaxRequestTimes,omitzero"`
	Lifetime    LimitRange `json:"hMaxReusableSecs,omitzero"`
	KeepAlive   int        `json:"hKeepAlivePeriod,omitempty"`
}

func (x Xmux) Validate() error {
	for _, r := range []LimitRange{x.Concurrency, x.Connections, x.Requests, x.Reuse, x.Lifetime} {
		if r.Min < 0 || r.Min > r.Max || r.Max > 1<<31-1 {
			return errors.New("invalid XHTTP xmux range")
		}
	}
	if x.Concurrency.Max > 0 && x.Connections.Max > 0 || x.KeepAlive > 1<<31-1 {
		return errors.New("invalid XHTTP xmux limits")
	}
	return nil
}

type carrierClient interface {
	requestConn
	Available() int
	Err() error
}

type pooledConn struct {
	cc                                carrierClient
	carrier                           net.Conn
	uses, sessions, requests, pending int
	maxUses, maxRequests              int
	expires                           time.Time
	expiryTimer                       *time.Timer
	draining                          bool
}

func (e *pooledConn) acceptsRequest() bool {
	return !e.draining && (e.maxRequests == 0 || e.requests < e.maxRequests) && (e.expires.IsZero() || time.Now().Before(e.expires))
}

// Pool is owned by one client generation and uses one authenticated graph route.
type Pool struct {
	concurrency, connections int
	mu                       sync.Mutex
	dialing                  chan struct{}
	available                chan struct{}
	ctx                      context.Context
	cancel                   context.CancelFunc
	entries                  map[*pooledConn]bool
	profile                  Profile
	endpoint                 *url.URL
	dial                     func(context.Context) (carrierClient, net.Conn, error)
}

// NewPool creates a pool for one leg of an XHTTP client.
func NewPool(p Profile, download bool, dial func(context.Context) (net.Conn, error)) (*Pool, error) {
	if dial == nil {
		return nil, errors.New("XHTTP pool requires a graph dialer")
	}
	pool, err := newPool(p, download)
	if err != nil {
		return nil, err
	}
	if pool.profile.HTTP3 {
		pool.Close()
		return nil, errors.New("HTTP/3 requires a packet dialer")
	}
	pool.dial = func(ctx context.Context) (carrierClient, net.Conn, error) {
		carrier, err := dial(ctx)
		if err != nil {
			return nil, nil, err
		}
		cc, err := pool.profile.clientConn(ctx, pool.endpoint, carrier)
		if err != nil {
			_ = carrier.Close()
			return nil, nil, err
		}
		return cc, carrier, nil
	}
	return pool, nil
}

func newPool(p Profile, download bool) (*Pool, error) {
	if p.Network != "xhttp" || (download && !p.Split()) {
		return nil, errors.New("select an XHTTP profile for this pool")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}

	if download {
		p = p.downloadProfile()
	}
	endpoint, _ := p.endpoint()
	ctx, cancel := context.WithCancel(context.Background())
	concurrency := p.Xmux.Concurrency.pick()
	if p.Xmux == (Xmux{}) || p.HTTP1 {
		// An HTTP/1.1 download occupies its connection until the session ends.
		concurrency = 1
	}
	return &Pool{
		concurrency: concurrency, connections: p.Xmux.Connections.pick(),
		ctx: ctx, cancel: cancel, entries: make(map[*pooledConn]bool),
		profile: p, endpoint: endpoint,
	}, nil
}

func (p *Pool) Close() {
	p.cancel()
	p.mu.Lock()
	dialing := p.dialing
	for e := range p.entries {
		p.remove(e)
	}
	p.mu.Unlock()
	if dialing != nil {
		<-dialing
	}
}

func (p *Pool) remove(e *pooledConn) {
	delete(p.entries, e)
	if e.expiryTimer != nil {
		e.expiryTimer.Stop()
	}
	_ = e.cc.Close()
}

func (p *Pool) exhausted(e *pooledConn) bool {
	return e.cc.Err() != nil || e.maxUses > 0 && e.uses >= e.maxUses || !e.acceptsRequest()
}

func (p *Pool) collect(e *pooledConn) {
	if e.sessions == 0 && e.pending == 0 && p.entries[e] && (e.uses == 0 || p.exhausted(e)) {
		p.remove(e)
	}
}

// Release one session slot. A waiter may now reuse this connection even if
// another carrier is still completing its handshake.
func (p *Pool) release(e *pooledConn) {
	e.sessions--
	p.collect(e)
	if p.available != nil {
		close(p.available)
		p.available = nil
	}
}

// The caller holds mu. Only one dial can run at a time. Release the lock
// during the handshake so active requests and cancellations can proceed.
func (p *Pool) acquire(ctx context.Context) (*pooledConn, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		var best *pooledConn
		count := 0
		for e := range p.entries {
			if p.exhausted(e) {
				p.collect(e)
				continue
			}
			count++
			if p.profile.HTTP1 && e.pending != 0 {
				continue // A released session may still be canceling an HTTP/1.1 request.
			}
			if (p.concurrency == 0 || e.sessions < p.concurrency) && (best == nil || e.sessions < best.sessions) {
				best = e
			}
		}
		if best == nil || (count < p.connections && p.dialing == nil) {
			if dialing := p.dialing; dialing != nil {
				if p.available == nil {
					p.available = make(chan struct{})
				}
				available := p.available
				p.mu.Unlock()
				select {
				case <-dialing:
				case <-available:
				case <-ctx.Done():
				case <-p.ctx.Done():
				}
				p.mu.Lock()
				continue
			}
			p.dialing = make(chan struct{})
			p.mu.Unlock()
			entry, err := p.newConn(ctx)
			p.mu.Lock()
			defer close(p.dialing) // Signal Close after disposing of any canceled dial.
			p.dialing = nil
			if err != nil {
				return nil, err
			}
			if p.ctx.Err() != nil || ctx.Err() != nil {
				_ = entry.cc.Close()
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return nil, net.ErrClosed
			}
			p.entries[entry] = true
			if !entry.expires.IsZero() {
				entry.expiryTimer = time.AfterFunc(time.Until(entry.expires), func() {
					p.mu.Lock()
					defer p.mu.Unlock()
					p.collect(entry)
				})
			}
			best = entry
		}
		best.uses++
		best.sessions++
		return best, nil
	}
}

func (p *Pool) newConn(ctx context.Context) (*pooledConn, error) {
	x := p.profile.Xmux
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	defer cancel()
	cc, carrier, err := p.dial(dialCtx)
	if err != nil {
		return nil, err
	}
	entry := &pooledConn{cc: cc, carrier: carrier, maxUses: x.Reuse.pick(), maxRequests: x.Requests.pick()}
	life := x.Lifetime.pick()
	if x == (Xmux{}) {
		entry.maxRequests = 600 + rand.IntN(301)
		life = 1800 + rand.IntN(1201)
	}
	if life > 0 {
		entry.expires = time.Now().Add(time.Duration(life) * time.Second)
	}
	return entry, nil
}

type lease struct {
	pool  *Pool
	entry *pooledConn
}

func (p *Pool) lease(ctx context.Context) (*lease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	return &lease{p, e}, nil
}

func (l *lease) Close() error {
	p := l.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := l.entry; e != nil {
		l.entry = nil
		p.release(e)
	}
	return nil
}

type pooledBody struct {
	io.ReadCloser
	release func()
}

func (b pooledBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

func (l *lease) RoundTrip(r *http.Request) (*http.Response, error) {
	p := l.pool
	p.mu.Lock()
	var e *pooledConn
	for {
		e = l.entry
		if e == nil || p.ctx.Err() != nil {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		if e.acceptsRequest() && (!p.profile.HTTP1 || e.cc.Err() == nil) {
			break
		}
		// Retire a carrier between numbered POSTs without interrupting its open GET.
		next, err := p.acquire(r.Context())
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if l.entry != e {
			// Another request rotated this lease, or Close released it during the dial.
			next.uses--
			p.release(next)
			continue
		}
		p.release(e)
		l.entry = next
	}
	e.requests++
	e.pending++
	if p.profile.HTTP1 && r.Close {
		// Retire a streaming upload when its lease ends, even if net/http
		// reports the response EOF before it closes the carrier.
		e.draining = true
	}
	p.mu.Unlock()
	release := sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		e.pending--
		p.collect(e)
	})
	response, err := e.cc.RoundTrip(r)
	if err != nil {
		// GOAWAY can reject new requests while Err is still nil and a
		// previous response is draining. Leave that response intact.
		if r.Context().Err() == nil && e.cc.Available() == 0 {
			p.mu.Lock()
			e.draining = true
			p.mu.Unlock()
		}
		release()
		return nil, err
	}
	if p.profile.HTTP1 && response.Close {
		p.mu.Lock()
		e.draining = true
		p.mu.Unlock()
	}
	response.Body = pooledBody{response.Body, release}
	return response, nil
}

// Open verifies both routes before starting either HTTP request.
func (p *Pool) Open(ctx context.Context, download *Pool) (net.Conn, error) {
	if download != nil && !p.profile.Split() {
		return nil, errors.New("a separate download pool requires a split XHTTP mode")
	}
	if p.profile.Split() {
		downALPN := p.profile.ALPN()
		if download != nil {
			downALPN = download.profile.ALPN()
		}
		if downALPN != p.profile.downloadProfile().ALPN() {
			return nil, errors.New("download pool does not match the XHTTP download protocol")
		}
		if download == nil && p.profile.HTTP1 {
			download = p // Lease a second connection for the long-lived GET.
		}
	}
	up, err := p.lease(ctx)
	if err != nil {
		return nil, err
	}
	carrier := up.entry.carrier
	if download != nil {
		down, err := download.lease(ctx)
		if err != nil {
			p.mu.Lock()
			// No request was sent. Refund the reservation and close the
			// carrier if every session that reserved it failed setup.
			e := up.entry
			e.uses--
			p.release(e)
			p.mu.Unlock()
			return nil, err
		}
		return p.profile.splitClient(ctx, carrier, up, down)
	}
	endpoint := *p.endpoint
	return p.profile.openHTTP(ctx, &endpoint, carrier, up)
}
