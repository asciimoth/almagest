package vless

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/pasta/pasta"
)

// ShareAction identifies the node, import URI, and peer settings for a share request.
type ShareAction struct {
	Node uint64 `json:"node"`
	URI  string `json:"uri,omitempty"`
	ShareOptions
}

type shareRequest struct {
	ShareAction
	method string
	result chan shareResult
}
type shareResult struct {
	text  string
	saved <-chan error
	err   error
}

type shareEngine interface {
	SendInboxesAndWait(string, []pasta.InboxMessage) bool
}

// RunShareAction returns the preview or URI only to the requesting caller.
func RunShareAction(engine shareEngine, method string, action ShareAction) (string, error) {
	r := &shareRequest{ShareAction: action, method: method, result: make(chan shareResult, 1)}
	if engine == nil || !engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: action.Node, Payload: r}}) {
		return "", errors.New("workspace unavailable")
	}
	select {
	case res := <-r.result:
		if res.saved != nil {
			return "", <-res.saved
		}
		return res.text, res.err
	default:
		return "", errors.New("select a VLESS node")
	}
}

func (r *shareRequest) run(n *settings) {
	var res shareResult
	switch r.method {
	case "vless_export":
		var p shareProfile
		p, res.err = n.exportProfile(r.ShareOptions)
		if res.err == nil {
			res.text, res.err = p.export(r.ShareOptions)
		}
	case "vless_preview", "vless_import":
		if n.config.server {
			res.err = errors.New("select a VLESS client for import")
			break
		}
		if r.Security != "" || r.SNI != "" || r.Endpoint != "" || r.ALPN != "" || r.Row != "" {
			res.err = errors.New("import: use the settings from the URI and an optional localEndpoint")
			break
		}
		p, err := parseShare(r.URI)
		if err != nil {
			res.err = err
			break
		}
		var next config
		next, res.text, res.err = p.preview(r.LocalEndpoint)
		if res.err == nil && r.method == "vless_import" {
			res.saved, res.err = n.importCredential(next, p)
		}
	default:
		res.err = errors.New("unknown VLESS action")
	}
	r.result <- res
}

func (n *settings) importCredential(next config, p shareProfile) (<-chan error, error) {
	store, name, err := n.secretStore()
	if err != nil {
		return nil, err
	}
	if _, _, err = next.tlsSettings(&n.Base); err != nil {
		return nil, err
	}
	if _, err = next.realitySettings(&n.Base); err != nil {
		return nil, err
	}
	owner := fmt.Sprintf("vless.import.%x", sha256.Sum256(p.id[:]))
	key, _, err := store.RecoverGeneratedSecret(owner, name)
	if err != nil {
		return nil, err
	}
	save := &credentialSave{commit: key != ""}
	if key == "" {
		if current, e := resolveUUID(&n.Base, n.config.uuidSecret); e == nil && current == p.id {
			key = n.config.uuidSecret
		} else {
			rollback, ok := store.(storage.GeneratedSecretRollback)
			if !ok {
				return nil, errors.New("import requires secret storage with rollback support")
			}
			secret := storage.Secret{Value: p.id.String()}
			key, err = store.NewGeneratedSecret(secret, name, owner)
			if err != nil {
				return nil, err
			}
			save.commit = true
			save.rollback = func(key, node string) error {
				return rollback.RollbackGeneratedSecret(key, node, owner, secret)
			}
		}
	}
	next.uuidSecret = key
	done := make(chan error, 1)
	// A recovered selector can already be durable. An existing live selector
	// can also refer to shared or read-only material.
	save.key, save.next, save.done = key, next, done
	if id, e := resolveUUID(&n.Base, key); e != nil || id != p.id {
		err = errors.New("UUID: recovered secret does not match the link")
	} else {
		err = n.saveCredential(save)
	}
	if err != nil {
		if save.rollback != nil {
			err = errors.Join(err, save.rollback(key, name))
		}
		return nil, err
	}
	return done, nil
}

func (n *settings) exportProfile(o ShareOptions) (shareProfile, error) {
	p := shareProfile{config: n.config}
	key := p.uuidSecret
	if p.server {
		if o.Endpoint == "" {
			return p, errors.New("endpoint: enter the public server address and port")
		}
		found := false
		for _, u := range p.users {
			if u.ID == o.Row {
				key, p.flow, p.shareLabel, found = u.Secret, u.Flow, u.Name, true
				break
			}
		}
		if !found {
			return p, errors.New("row: select a saved user")
		}
		if _, issues := p.credentials(&n.Base); issues[o.Row] != "" {
			return p, errors.New(issues[o.Row])
		}
		if p.security == "reality" || p.decryption != "none" {
			selector := p.privateKeySecret
			if p.decryption != "none" {
				selector = p.decryptionSecret
			}
			secret, ok := nodeSecret(&n.Base, selector)
			raw, err := decodeKey(secret)
			if err != nil || !ok {
				return p, errors.New("private key secret unavailable")
			}
			private, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return p, errors.New("invalid private key")
			}
			public := base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
			if p.security == "reality" {
				p.publicKey = public
			} else {
				p.encryption = encPrefix + public
			}
		}
		p.stream.MaxBufferedPosts = 0 // Server-only queue limit.
		p.server, p.users, p.decryption, p.decryptionSecret = false, nil, "none", ""
	}
	var err error
	p.id, err = resolveUUID(&n.Base, key)
	return p, err
}
