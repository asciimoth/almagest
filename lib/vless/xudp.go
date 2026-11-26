package vless

import (
	"context"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
)

const maxRecoverableXUDPAssociations = 256

type xudpKey struct {
	user  uuid.UUID
	route uint16
	id    [8]byte
}

// Each listener run owns a registry for its authenticated users and proxy route.
// The limit includes associations that no longer have a carrier.
type xudpAssociations struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	sessions map[xudpKey]*packetAssociation
	workers  sync.WaitGroup
}

func newXUDPAssociations(parent context.Context) *xudpAssociations {
	ctx, cancel := context.WithCancel(parent)
	return &xudpAssociations{ctx: ctx, cancel: cancel, sessions: make(map[xudpKey]*packetAssociation)}
}

func (x *xudpAssociations) bind(r *packetRelay, f packetFrame) *packetBinding {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil {
		return nil
	}
	key := xudpKey{user: r.user, route: r.route, id: f.globalID}
	if a := x.sessions[key]; a != nil {
		a.mu.Lock()
		switch {
		case a.ctx.Err() != nil || !time.Now().Before(a.expires):
			a.cancel()
			delete(x.sessions, key)
		case a.binding == nil:
			b := a.attach(r, f)
			a.mu.Unlock()
			return b
		default:
			// A live carrier owns the ID until it detaches.
			a.mu.Unlock()
			return nil
		}
		a.mu.Unlock()
	}
	if len(x.sessions) >= maxRecoverableXUDPAssociations {
		// A canceled association's cleanup callback can still be waiting for
		// this lock. Reclaim its slot before rejecting a new ID.
		for id, session := range x.sessions {
			if session.ctx.Err() != nil {
				delete(x.sessions, id)
				break
			}
		}
		if len(x.sessions) >= maxRecoverableXUDPAssociations {
			return nil
		}
	}
	b := newPacketAssociation(x.ctx, r, f, x)
	a := b.association
	x.sessions[key] = a
	context.AfterFunc(a.ctx, func() {
		x.mu.Lock()
		if x.sessions[key] == a {
			delete(x.sessions, key)
		}
		x.mu.Unlock()
	})
	return b
}

func (x *xudpAssociations) startReplyWorker(receive func()) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.ctx.Err() != nil {
		return false
	}
	x.workers.Go(receive)
	return true
}

func (x *xudpAssociations) close() {
	// Synchronize with worker registration before waiting.
	x.mu.Lock()
	x.cancel()
	x.mu.Unlock()
	x.workers.Wait()
}
