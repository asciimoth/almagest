package obfs4

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/obfs4/internal/drbg"
	"github.com/asciimoth/almagest/lib/obfs4/internal/ntor"
	"github.com/asciimoth/pasta/pasta"
)

// These fields use the names in an obfs4proxy state file. The transport
// derives the public key itself. IAT mode remains a per-node option.
type identity struct {
	NodeID     string `json:"node-id"`
	PrivateKey string `json:"private-key"`
	Seed       string `json:"drbg-seed"`
}

func (n *node) secretAccess() (nodekit.SecretsStorage, string, error) {
	name := nodekit.InitialNodeName(n.W, n.ID, nil)
	var store nodekit.SecretsStorage
	if n.Runtime != nil {
		store = n.Runtime.SecretsStorage()
	}
	if store == nil {
		return nil, name, errors.New("obfs4 secrets storage is unavailable")
	}
	if name == "" {
		return nil, name, nodekit.ErrSecretInvalidName
	}
	return store, name, nil
}

// Each selector names one hex value in SecretsStorage.
type secretPart struct {
	field, label string
	size         int
	key, value   *string
}

func (c *config) parts() [3]secretPart {
	return [3]secretPart{
		{"nodeIDSecret", "Node ID secret", ntor.NodeIDLength, &c.selectors.NodeID, &c.material.NodeID},
		{"privateKeySecret", "Private key secret", ntor.PrivateKeyLength, &c.selectors.PrivateKey, &c.material.PrivateKey},
		{"drbgSeedSecret", "DRBG seed secret", drbg.SeedLength, &c.selectors.Seed, &c.material.Seed},
	}
}

func (p secretPart) validate(value string) error {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != p.size {
		return fmt.Errorf("%s must contain %d hexadecimal characters", p.label, 2*p.size)
	}
	return nil
}

func (p secretPart) read(store nodekit.SecretsStorage, owner, key string) (string, error) {
	sec, err := store.GetSecret(key, owner)
	if err != nil {
		return "", fmt.Errorf("%s %q: %w", p.label, key, err)
	}
	value := strings.TrimSpace(sec.Value)
	return value, p.validate(value)
}

func (n *node) configure(c config) (config, transport, error) {
	if !n.server {
		t, err := c.buildClient()
		return c, t, err
	}
	store, owner, err := n.secretAccess()
	if err != nil {
		return c, transport{}, err
	}
	next := c
	if c.legacySecret != "" && (c.selectors.NodeID == "" || c.selectors.PrivateKey == "" || c.selectors.Seed == "") {
		old, err := store.GetSecret(c.legacySecret, owner)
		if err != nil {
			return c, transport{}, fmt.Errorf("legacy identity secret %q: %w", c.legacySecret, err)
		}
		var legacy identity
		if err = json.Unmarshal([]byte(old.Value), &legacy); err != nil {
			return c, transport{}, errors.New("invalid legacy obfs4 identity JSON")
		}
		next.material = legacy
		for _, part := range next.parts() {
			if *part.key == "" {
				if err := part.validate(*part.value); err != nil {
					return c, transport{}, err
				}
			}
		}
	}
	for _, part := range next.parts() {
		if *part.key != "" {
			value, err := part.read(store, owner, *part.key)
			if err != nil {
				return c, transport{}, err
			}
			*part.value = value
		} else if *part.value == "" {
			*part.value = randomHex(part.size)
		}
	}
	// Validate all supplied material before creating any secrets.
	t := n.transport
	if t.server == nil || n.configErr != nil || next.material != n.config.material || next.iat != n.config.iat {
		t, err = next.buildServer(n.replayFilter)
		if err != nil {
			return c, transport{}, err
		}
	}
	for _, part := range next.parts() {
		if *part.key != "" {
			continue
		}
		key, err := store.NewSecret(nodekit.Secret{Value: *part.value}, owner)
		if err == nil && key == "" {
			err = nodekit.ErrSecretInvalidName
		}
		if err != nil {
			// Keep successful allocations on a partial failure. Preserve any
			// inline inputs for the remaining fields until migration succeeds.
			c.selectors = next.selectors
			return c, transport{}, fmt.Errorf("create %s: %w", part.label, err)
		}
		*part.key = key
	}
	n.replayFilter = t.server.replayFilter
	next.legacySecret = ""
	return next, t, nil
}

func (n *node) OnInbox(message pasta.InboxMessage) error {
	msg, ok := message.Payload.(nodekit.SecretValueChanged)
	if !ok || !n.server {
		return nil
	}
	old := n.config
	relevant := false
	update := func(key *string) {
		if *key != "" && (*key == msg.SecretNamePrev || *key == msg.SecretNameNew) {
			relevant = true
			if *key == msg.SecretNamePrev && msg.SecretNameNew != "" {
				*key = msg.SecretNameNew
			}
		}
	}
	for _, p := range n.config.parts() {
		update(p.key)
	}
	update(&n.config.legacySecret)
	if !relevant {
		return nil
	}
	next, t, err := n.configure(n.config)
	unchanged := n.transport.server != nil && t.server == n.transport.server && err == nil
	n.config, n.transport, n.configErr = next, t, err
	if next.selectors != old.selectors || next.legacySecret != old.legacySecret {
		_ = n.NotifyConfigChanged()
	}
	nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.block(err))
	if unchanged {
		return nil
	}
	return n.rebuild()
}

func errorText(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
