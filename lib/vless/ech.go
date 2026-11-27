package vless

import (
	"bytes"
	"crypto/hpke"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/asciimoth/almagest/lib/nodekit"
	"golang.org/x/crypto/cryptobyte"
)

const echVersion = 0xfe0d

var errECHConfig = errors.New("ech: enter a base64 ECHConfigList with a supported configuration")
var errECHKey = errors.New("invalid ECH server keys: use the base64 ECH Server Keys from xray tls ech")

func sameECHName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func validECHInnerName(name string) bool {
	return validRealityName(strings.TrimSuffix(name, "."))
}

func (c config) validateECH() error {
	if c.echConfigList == "" && c.echKeySecret == "" {
		return nil
	}
	if !c.tlsEnabled || c.security != "" {
		return errors.New("ECH requires built-in TLS")
	}
	if c.server && c.echConfigList != "" || !c.server && c.echKeySecret != "" {
		return errors.New("ECH config lists are for clients and ECH key secrets are for listeners")
	}
	if c.server {
		return nil
	}
	inner := c.tlsServerName()
	if !validECHInnerName(inner) {
		return errors.New("ech: enter an inner DNS server name")
	}
	if c.verifyNames != "" && !sameECHName(strings.TrimSpace(c.verifyNames), inner) {
		return errors.New("ech: the certificate verification name must match the inner server name")
	}
	if c.stream.Split() && c.downloadSecurity != "" && c.downloadSecurity != "tls" {
		return errors.New("ech: the XHTTP download requires built-in TLS")
	}
	return validateECHSetting(c.echConfigList, inner)
}

func decodeECHConfigList(value string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, errECHConfig
	}
	if err := validateECHConfigList(data); err != nil {
		return nil, err
	}
	return data, nil
}

func validateECHConfigList(data []byte) error {
	wire := cryptobyte.String(data)
	var list cryptobyte.String
	if !wire.ReadUint16LengthPrefixed(&list) || !wire.Empty() {
		return errECHConfig
	}
	supported := false
	for !list.Empty() {
		var version uint16
		var body cryptobyte.String
		if !list.ReadUint16(&version) || !list.ReadUint16LengthPrefixed(&body) {
			return errECHConfig
		}
		if version != echVersion {
			continue
		}
		public, err := echPublicKey(body)
		if err != nil {
			return errECHConfig
		}
		supported = supported || public != nil
	}
	if !supported {
		return errECHConfig
	}
	return nil
}

// A structurally valid config can use an unsupported KEM, cipher suite or extension.
func echPublicKey(body cryptobyte.String) (hpke.PublicKey, error) {
	var kemID uint16
	var key, suites, name, extensions cryptobyte.String
	if !body.Skip(1) || !body.ReadUint16(&kemID) || !body.ReadUint16LengthPrefixed(&key) || key.Empty() ||
		!body.ReadUint16LengthPrefixed(&suites) || suites.Empty() || len(suites)%4 != 0 ||
		!body.Skip(1) || !body.ReadUint8LengthPrefixed(&name) ||
		!body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
		return nil, errECHConfig
	}
	mandatory := false
	for !extensions.Empty() {
		var kind uint16
		var value cryptobyte.String
		if !extensions.ReadUint16(&kind) || !extensions.ReadUint16LengthPrefixed(&value) {
			return nil, errECHConfig
		}
		mandatory = mandatory || kind&0x8000 != 0
	}
	kem, err := hpke.NewKEM(kemID)
	if err != nil || mandatory || !bytes.ContainsRune(name, '.') || !validRealityName(string(name)) {
		return nil, nil
	}
	for !suites.Empty() {
		var kdf, aead uint16
		suites.ReadUint16(&kdf)
		suites.ReadUint16(&aead)
		_, kdfErr := hpke.NewKDF(kdf)
		if _, aeadErr := hpke.NewAEAD(aead); kdfErr == nil && aeadErr == nil && aead != hpke.ExportOnly().ID() {
			return kem.NewPublicKey(key)
		}
	}
	return nil, nil
}

func (c config) echServerKeys(base *nodekit.Base) ([]tls.EncryptedClientHelloKey, error) {
	value, ok := nodeSecret(base, c.echKeySecret)
	if !ok {
		return nil, errors.New("ECH key secret unavailable")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(raw) == 0 {
		return nil, errECHKey
	}
	// Xray stores a series of length-prefixed private key and ECHConfig pairs.
	wire := cryptobyte.String(raw)
	var keys []tls.EncryptedClientHelloKey
	for !wire.Empty() {
		var key, config, body cryptobyte.String
		var version uint16
		if !wire.ReadUint16LengthPrefixed(&key) || !wire.ReadUint16LengthPrefixed(&config) {
			return nil, errECHKey
		}
		entry := config
		if !entry.ReadUint16(&version) || version != echVersion || !entry.ReadUint16LengthPrefixed(&body) || !entry.Empty() {
			return nil, errECHKey
		}
		public, err := echPublicKey(body)
		if err != nil || public == nil {
			return nil, errECHKey
		}
		private, err := public.KEM().NewPrivateKey(key)
		if err != nil || !bytes.Equal(private.PublicKey().Bytes(), public.Bytes()) {
			return nil, errECHKey
		}
		keys = append(keys, tls.EncryptedClientHelloKey{Config: config, PrivateKey: key})
	}
	return keys, nil
}

func echShareList(keys []tls.EncryptedClientHelloKey) (string, error) {
	var list cryptobyte.Builder
	list.AddUint16LengthPrefixed(func(entries *cryptobyte.Builder) {
		for _, key := range keys {
			entries.AddBytes(key.Config)
		}
	})
	data, err := list.Bytes()
	if err != nil {
		return "", errors.New("ECH config list is too large to export")
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

func requireECH(state tls.ConnectionState) error {
	if !state.ECHAccepted || state.ServerName == "" {
		return errors.New("TLS requires ECH with an inner server name")
	}
	return nil
}

func requireClientECH(cfg *tls.Config) {
	verify, inner := cfg.VerifyConnection, cfg.ServerName
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if err := requireECH(state); err != nil {
			return err
		}
		if !sameECHName(state.ServerName, inner) {
			return errors.New("TLS did not negotiate the configured inner server name")
		}
		// Pin-based policies can authorize a leaf without checking its DNS name.
		if len(state.PeerCertificates) == 0 {
			return errors.New("ECH peer sent no certificate")
		}
		if err := state.PeerCertificates[0].VerifyHostname(inner); err != nil {
			return err
		}
		if verify != nil {
			return verify(state)
		}
		return nil
	}
}
