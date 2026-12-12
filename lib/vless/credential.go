package vless

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/pasta/pasta"
	"github.com/gofrs/uuid/v5"
)

// Keep the live profile until the host acknowledges the saved selector.
type credentialSave struct {
	next                       config
	key                        string
	commit                     bool
	rollback                   func(key, node string) error
	renamed, saveLiveOnFailure bool
	done                       chan error
	stop                       chan struct{}
}

type credentialSaved struct {
	save *credentialSave
	err  error
}

// OnSave exposes the candidate during import. If it fails, save any rename
// made to the live config after the candidate has been withdrawn.
func (n *settings) saveLiveRename() {
	if n.pending != nil {
		n.pending.saveLiveOnFailure = true
	} else {
		n.NotifyConfigChanged()
	}
}

func (n *settings) secretStore() (storage.GeneratedSecretsStorage, string, error) {
	if n.pending != nil {
		return nil, "", errors.New("a credential save is in progress")
	}
	store, ok := n.SecretsStorage().(storage.GeneratedSecretsStorage)
	if !ok || !nodekit.CanPersistNodeConfig(n.Runtime) {
		return nil, "", errors.New("credential changes require durable secret and configuration storage")
	}
	snap, ok := n.W.NodeSnapshotLocked(n.ID)
	if !ok {
		return nil, "", errors.New("node is unavailable")
	}
	return store, snap.Name, nil
}

func (n *settings) generate(row string) error {
	store, name, err := n.secretStore()
	if err != nil {
		return err
	}
	next := n.config
	next.users = slices.Clone(next.users)
	for i, u := range next.users {
		if u.ID != row {
			continue
		}
		owner := fmt.Sprintf("vless.user.%x", sha256.Sum256([]byte(row)))
		key, _, err := store.RecoverGeneratedSecret(owner, name)
		if err != nil {
			return err
		}
		if u.Secret != "" && key != u.Secret {
			return errors.New("clear and apply the UUID selector before generating a replacement")
		}
		if key == "" {
			id, err := uuid.NewV4()
			if err != nil {
				return err
			}
			key, err = store.NewGeneratedSecret(storage.Secret{Value: id.String()}, name, owner)
			if err != nil {
				return err
			}
		}
		next.users[i].Secret = key
		// A recovered UUID can already belong to another row. Check the
		// same account keys the listener will use before saving the selector.
		_, issues := next.credentials(&n.Base)
		if reason := issues[row]; reason != "" {
			return errors.New(reason)
		}
		return n.saveCredential(&credentialSave{next: next, key: key, commit: true})
	}
	return errors.New("apply the new user row before generating its UUID")
}

func (n *settings) saveCredential(p *credentialSave) error {
	p.stop = make(chan struct{})
	// Start the observer before scheduling the save. A failed worker start
	// must never race with a durable write.
	ack := make(chan (<-chan error), 1)
	err := n.SpawnWorker("VLESS credential save", func() {
		result := <-ack
		var err error
		if result == nil {
			err = errors.New("configuration persistence unavailable")
		} else {
			select {
			case e, ok := <-result:
				err = e
				if !ok {
					err = errors.New("configuration save was interrupted")
				}
			case <-p.stop:
				return
			case <-n.Context().Done():
				return
			}
		}
		n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: credentialSaved{p, err}})
	})
	if err != nil {
		return err
	}
	n.pending = p
	ack <- n.NotifyConfigChanged()
	return nil
}

func (n *settings) finishSave(m credentialSaved, rebuild func()) {
	p := m.save
	if n.pending != p {
		return
	}
	n.pending = nil
	if m.err == nil && p.renamed {
		// The earlier save might contain the old selector. Wait for a save
		// that started after the rename before clearing recovery metadata.
		p.renamed = false
		p.saveLiveOnFailure = true
		p.rollback = nil // A durable snapshot can already reference the key.
		m.err = n.saveCredential(p)
		if m.err == nil {
			return
		}
	}
	store, name, storeErr := n.secretStore()
	applyErr := m.err
	var cleanupErr error
	if applyErr == nil {
		changed := !n.config.sameRuntime(p.next)
		n.config = p.next
		if p.commit && storeErr == nil {
			cleanupErr = store.CommitGeneratedSecret(p.key, name)
		}
		if changed || n.runtimeError != "" || len(n.issues) != 0 {
			rebuild()
		}
	} else {
		if p.saveLiveOnFailure {
			n.NotifyConfigChanged()
		}
		if p.rollback != nil && storeErr == nil {
			applyErr = errors.Join(applyErr, p.rollback(p.key, name))
		}
	}
	// Once the selector is durable, a metadata cleanup error is recoverable.
	// Report it on the node without telling the caller the import rolled back.
	n.formError = ""
	if err := errors.Join(applyErr, storeErr, cleanupErr); err != nil {
		n.formError = err.Error()
	}
	if applyErr == nil && p.done != nil {
		// Import replaces the entire profile, including any menu draft
		// built from the old transport and credential selector.
		nodekit.SendNodeMenuSnapshot(n.W, n.ID, true, n.block())
	} else {
		n.sendConfig()
	}
	if p.done != nil {
		p.done <- applyErr
	}
}

func (n *settings) stopSave() {
	if n.pending != nil {
		close(n.pending.stop)
		if n.pending.done != nil {
			n.pending.done <- errors.New("node stopped during save")
		}
		n.pending = nil
	}
}
