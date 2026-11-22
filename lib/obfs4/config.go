package obfs4

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/asciimoth/almagest/lib/obfs4/internal/ntor"
	"github.com/asciimoth/almagest/lib/obfs4/internal/replayfilter"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
)

type config struct {
	cert, legacySecret string
	selectors          identity
	material           identity
	iat                int
}

func readConfig(cfg configer.Config) config {
	field := func(key string) string { return strings.TrimSpace(configer.String(cfg, configer.Path{key}, "")) }
	return config{
		cert:         field("cert"),
		legacySecret: field("identitySecret"),
		selectors:    identity{NodeID: field("nodeIDSecret"), PrivateKey: field("privateKeySecret"), Seed: field("drbgSeedSecret")},
		material:     identity{NodeID: field("nodeID"), PrivateKey: field("privateKey"), Seed: field("drbgSeed")},
		iat:          configer.Int(cfg, configer.Path{"iatMode"}, 0),
	}
}

func randomHex(size int) string {
	b := make([]byte, size)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var errIATMode = errors.New("IAT mode must be 0, 1, or 2")

func (c config) validateIAT() error {
	if c.iat < 0 || c.iat > 2 {
		return errIATMode
	}
	return nil
}

func (c config) buildServer(filter *replayfilter.ReplayFilter) (transport, error) {
	if err := c.validateIAT(); err != nil {
		return transport{}, err
	}
	for _, part := range c.parts() {
		if err := part.validate(*part.value); err != nil {
			return transport{}, err
		}
	}
	server, err := newBridgeServer(c.material, c.iat, filter)
	return transport{server: server}, err
}

func (c config) buildClient() (transport, error) {
	var t transport
	if err := c.validateIAT(); err != nil {
		return t, err
	}
	cert := strings.TrimSuffix(c.cert, "==")
	b, err := base64.RawStdEncoding.Strict().DecodeString(cert)
	if err != nil || len(b) != ntor.NodeIDLength+ntor.PublicKeyLength {
		return t, errors.New("certificate must contain a 52-byte base64 obfs4 certificate")
	}
	nodeID, err := ntor.NewNodeID(b[:ntor.NodeIDLength])
	if err != nil {
		return t, err
	}
	publicKey, err := ntor.NewPublicKey(b[ntor.NodeIDLength:])
	if err != nil {
		return t, err
	}
	t.client = &bridgeClient{nodeID: nodeID, publicKey: publicKey, iatMode: c.iat}
	return t, nil
}

func (c config) values(server bool) map[string]any {
	vals := map[string]any{"iatMode": c.iat}
	if server {
		for _, part := range c.parts() {
			vals[part.field] = *part.key
		}
		if c.legacySecret != "" {
			vals["identitySecret"] = c.legacySecret
		}
	} else {
		vals["cert"] = c.cert
	}
	return vals
}

func (c config) withValues(values map[string]any, server bool) (config, error) {
	if raw, ok := values["iatMode"]; ok {
		mode, valid := formular.IntValue(raw)
		if !valid {
			return c, errIATMode
		}
		c.iat = mode
	}
	text := func(key, current string) string {
		if value, ok := formular.StringValue(values[key]); ok {
			return strings.TrimSpace(value)
		}
		return current
	}
	if server {
		for _, part := range c.parts() {
			key := text(part.field, *part.key)
			if key != *part.key {
				*part.key = key
				*part.value = ""
			}
		}
	} else {
		c.cert = text("cert", c.cert)
	}
	return c, nil
}
