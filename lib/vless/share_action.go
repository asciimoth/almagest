package vless

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streammux"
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
	bind   bool
	owner  *settings
}
type shareResult struct {
	text   string
	saved  <-chan error
	err    error
	owner  *settings
	server bool
}

type shareEngine interface {
	SendInboxesAndWait(string, []pasta.InboxMessage) bool
}

// ShareTarget binds private dialog actions to one live node instance.
type ShareTarget struct {
	engine shareEngine
	node   uint64
	owner  *settings
	Server bool
}

// BindShareTarget resolves a dialog target in the workspace inbox.
func BindShareTarget(engine shareEngine, node uint64) (ShareTarget, error) {
	r := &shareRequest{ShareAction: ShareAction{Node: node}, bind: true}
	res, err := sendShareRequest(engine, r)
	if err != nil {
		return ShareTarget{}, err
	}
	return ShareTarget{engine: engine, node: node, owner: res.owner, Server: res.server}, nil
}

// Run rejects actions if the original node has been replaced.
func (t ShareTarget) Run(method string, action ShareAction) (string, error) {
	action.Node = t.node
	r := &shareRequest{ShareAction: action, method: method, owner: t.owner}
	return runShareRequest(t.engine, r)
}

// RunShareAction returns the preview or URI only to the requesting caller.
func RunShareAction(engine shareEngine, method string, action ShareAction) (string, error) {
	r := &shareRequest{ShareAction: action, method: method}
	return runShareRequest(engine, r)
}

func runShareRequest(engine shareEngine, r *shareRequest) (string, error) {
	res, err := sendShareRequest(engine, r)
	if err != nil {
		return res.text, err
	}
	if res.saved != nil {
		return "", <-res.saved
	}
	return res.text, nil
}

func sendShareRequest(engine shareEngine, r *shareRequest) (shareResult, error) {
	r.result = make(chan shareResult, 1)
	if engine == nil || !engine.SendInboxesAndWait("main", []pasta.InboxMessage{{ReceiverNode: r.Node, Payload: r}}) {
		return shareResult{}, errors.New("workspace unavailable")
	}
	select {
	case res := <-r.result:
		return res, res.err
	default:
		return shareResult{}, errors.New("select a VLESS node")
	}
}

func (r *shareRequest) run(n *settings) {
	if r.bind {
		r.result <- shareResult{owner: n, server: n.config.server}
		return
	}
	if r.owner != nil && r.owner != n {
		r.result <- shareResult{err: errors.New("this dialog is no longer active")}
		return
	}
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
		if r.Security != "" || r.SNI != "" || r.Endpoint != "" || r.ALPN != "" || r.Row != "" || r.ServerName != "" || r.ShortID != nil {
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
	if next.hasSeparateDownloadSecurity() {
		if _, _, err := next.downloadTLSSettings(&n.Base); err != nil {
			return nil, err
		}
	}
	if _, err = next.realitySettings(&n.Base); err != nil {
		return nil, err
	}
	owner := fmt.Sprintf("vless.import.%x", sha256.Sum256(p.id[:]))
	key, _, err := store.RecoverGeneratedSecret(owner, name)
	if err != nil {
		return nil, err
	}
	save := &configSave{commit: key != ""}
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
	next.hwid = n.config.hwid
	done := make(chan error, 1)
	// A recovered selector can already be durable. An existing live selector
	// can also refer to shared or read-only material.
	save.key, save.next, save.done = key, next, done
	if id, e := resolveUUID(&n.Base, key); e != nil || id != p.id {
		err = errors.New("UUID: recovered secret does not match the link")
	} else {
		err = n.saveConfig(save)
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
	if (o.ServerName != "" || o.ShortID != nil) && (!p.server || p.security != "reality") {
		return p, errors.New("REALITY name and short ID require a REALITY server")
	}
	key := p.uuidSecret
	if p.server {
		if o.Endpoint == "" {
			return p, errors.New("endpoint: enter the public server address and port")
		}
		found := false
		for _, u := range p.users {
			if u.ID == o.Row {
				switch u.Reverse {
				case roleBridge, roleAccess:
					// Forward mux and UDP apply only to ordinary users.
					p.mux.Protocol = "none"
					p.udpEnabled = false
					p.reverseEnabled = u.Reverse == roleBridge
				}
				key, p.flow, p.shareLabel, found = u.Secret, u.Flow, u.Name, true
				break
			}
		}
		if !found {
			return p, errors.New("row: select a saved user")
		}
		if p.mux.Protocol == streammux.SingAuto {
			// This listener accepts multiple mux protocols and plain VLESS.
			p.mux.Protocol = "none"
		}
		p.packetEncoding = "native"
		if p.udpEnabled && (usesVision(p.flow) || p.security == "reality" && (!p.stream.Raw() || p.stream.RawHTTP())) {
			p.packetEncoding = "xudp"
		}
		if _, issues := p.credentials(&n.Base); issues[o.Row] != "" {
			return p, errors.New(issues[o.Row])
		}
		if p.security == "reality" {
			settings, err := n.config.realitySettings(&n.Base)
			if err != nil {
				return p, err
			}
			if err := p.selectRealityPeer(settings.realityPolicy, o); err != nil {
				return p, err
			}
			if settings.verifyKey != nil {
				p.verifyKey = base64.RawURLEncoding.EncodeToString(settings.verifyKey.Bytes())
			}
			private, err := ecdh.X25519().NewPrivateKey(settings.privateKey)
			if err != nil {
				return p, errors.New("invalid private key")
			}
			p.publicKey = base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
		}
		if p.decryption != "none" {
			keys, err := p.decryptionKeySequence(&n.Base)
			if err != nil {
				return p, err
			}
			p.encryption, err = peerEncryption(p.decryption, keys)
			if err != nil {
				return p, err
			}
		}
		if p.echKeySecret != "" {
			keys, err := p.echServerKeys(&n.Base)
			if err != nil {
				return p, err
			}
			p.echConfigList, err = echShareList(keys)
			if err != nil {
				return p, err
			}
			p.echKeySecret = ""
			if !validECHInnerName(p.serverName) {
				p.serverName, _, _ = net.SplitHostPort(o.Endpoint)
			}
		}
		p.stream.Headers = ""         // Request headers apply only to clients.
		p.stream.MaxBufferedPosts = 0 // Server-only queue limit.
		p.fallbacks = nil             // Fallback services are local to the server.
		p.server, p.users, p.decryption, p.decryptionSecret = false, nil, "none", ""
	}
	var err error
	p.id, err = resolveUUID(&n.Base, key)
	return p, err
}

func (p *shareProfile) selectRealityPeer(policy realityPolicy, o ShareOptions) error {
	names, ids := p.listenerNames(), p.listenerIDs()
	name := o.ServerName
	if name == "" && len(policy.names) == 1 {
		name = names[0]
	}
	if !policy.names[name] {
		return errors.New("serverName: select a configured REALITY server name")
	}
	id := ids[0]
	if o.ShortID != nil {
		id = *o.ShortID
	} else if len(policy.ids) != 1 {
		return errors.New("shortId: select a configured REALITY short ID")
	}
	wireID, err := decodeShortID(id)
	if err != nil || !policy.ids[wireID] {
		return errors.New("shortId: select a configured REALITY short ID")
	}
	p.serverName, p.shortID = name, id
	p.serverNames, p.shortIDs, p.seedSecret = nil, nil, ""
	p.minClientVer, p.maxClientVer, p.maxTimeDiff = "", "", 0
	return nil
}

func peerEncryption(profile, privateKeys string) (string, error) {
	fields := strings.Split(profile, ".")
	if err := validateEncryptionProfile(fields, true); err != nil {
		return "", err
	}
	rtt := "1rtt"
	if seconds, _ := ticketLifetime(fields[2]); seconds > 0 {
		rtt = "0rtt"
	}
	// Each sender chooses its own padding. Export the default client padding.
	peer := []string{encMethod, fields[1], rtt}
	for key := range strings.SplitSeq(privateKeys, ".") {
		public, err := encryptionPublicKey(key)
		if err != nil {
			return "", err
		}
		peer = append(peer, base64.RawURLEncoding.EncodeToString(public))
	}
	return strings.Join(peer, "."), nil
}

func encryptionPublicKey(key string) ([]byte, error) {
	raw, err := encryptionKey(key, mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	if len(raw) == mlkem.SeedSize {
		private, err := mlkem.NewDecapsulationKey768(raw)
		if err != nil {
			return nil, errors.New("invalid ML-KEM seed")
		}
		return private.EncapsulationKey().Bytes(), nil
	}
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("invalid X25519 key")
	}
	return private.PublicKey().Bytes(), nil
}
