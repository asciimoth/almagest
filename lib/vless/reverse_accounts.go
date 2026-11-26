package vless

import (
	"context"
	"sync"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/gofrs/uuid/v5"
)

type reverseAccount struct {
	account
	portal *streammux.ReversePortal
	ctx    context.Context
	cancel context.CancelFunc
}

type reverseAccounts struct {
	ctx   context.Context
	mu    sync.RWMutex
	users map[uuid.UUID]*reverseAccount
}

func (r *reverseAccounts) lookup(id uuid.UUID) *reverseAccount {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.users[id]
}

func (r *reverseAccounts) replace(users map[uuid.UUID]account) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[uuid.UUID]*reverseAccount)
	bridges := make(map[string]*streammux.ReversePortal)
	for id, user := range users {
		if user.Reverse != roleBridge {
			continue
		}
		entry := r.users[id]
		if entry == nil || entry.account != user {
			entry = r.newAccount(user, &streammux.ReversePortal{})
		}
		next[id] = entry
		bridges[user.ReverseTag] = entry.portal
	}
	for id, user := range users {
		if user.Reverse != roleAccess {
			continue
		}
		portal := bridges[user.ReverseTag]
		entry := r.users[id]
		if entry == nil || entry.account != user || entry.portal != portal {
			entry = r.newAccount(user, portal)
		}
		next[id] = entry
	}
	for id, old := range r.users {
		if next[id] != old {
			old.cancel()
		}
	}
	r.users = next
}

func (r *reverseAccounts) newAccount(user account, portal *streammux.ReversePortal) *reverseAccount {
	ctx, cancel := context.WithCancel(r.ctx)
	return &reverseAccount{account: user, portal: portal, ctx: ctx, cancel: cancel}
}
