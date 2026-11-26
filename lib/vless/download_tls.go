package vless

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/asciimoth/almagest/lib/nodekit"
)

func (c config) downloadPins() (map[[sha256.Size]byte]bool, error) {
	pins, err := decodeCertPins(c.downloadCertPins)
	if err != nil {
		return nil, errors.New("invalid download certificate SHA-256 fingerprint")
	}
	return pins, nil
}

func decodeCertPins(text string) (map[[sha256.Size]byte]bool, error) {
	pins := map[[sha256.Size]byte]bool{}
	if text == "" {
		return pins, nil
	}
	for pin := range strings.SplitSeq(text, ",") {
		raw, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
		if err != nil || len(raw) != sha256.Size {
			return nil, errors.New("invalid certificate SHA-256 fingerprint")
		}
		pins[[sha256.Size]byte(raw)] = true
	}
	return pins, nil
}

func (c config) downloadTLSSettings(base *nodekit.Base) (*tls.Config, string, error) {
	leg := c.downloadProfile()
	if c.downloadSecurity != "tls" || c.downloadCertPins == "" && c.downloadVerifyNames == "" {
		return leg.tlsSettings(base)
	}
	cfg, effective, err := leg.resolveTLSSettings(base)
	if err != nil {
		return cfg, effective, err
	}
	pins, err := c.downloadPins()
	if err != nil {
		return nil, effective, err
	}
	// Resolve each verification name against its own workspace trust policy.
	// The TLS ClientHello still carries the download SNI.
	policies := []*tls.Config{cfg.Clone()}
	if c.downloadVerifyNames != "" && leg.echConfigList == "" {
		policies = nil
		for name := range strings.SplitSeq(c.downloadVerifyNames, ",") {
			leg.serverName = strings.TrimSpace(name)
			policy, _, err := leg.resolveTLSSettings(base)
			if err != nil {
				return nil, effective, err
			}
			policies = append(policies, policy)
		}
	}
	peerCertificateVerification{policies: policies, pins: pins}.apply(cfg)
	if leg.echConfigList != "" {
		requireClientECH(cfg)
	}
	return cfg, effective, nil
}

type peerCertificateVerification struct {
	policies                   []*tls.Config
	pins                       map[[sha256.Size]byte]bool
	trustPins, leafPinIdentity bool
}

func (v peerCertificateVerification) apply(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true // VerifyConnection builds and authorizes each candidate chain.
	cfg.VerifyPeerCertificate = nil
	cfg.VerifyConnection = v.verify
}

func (v peerCertificateVerification) pinned(cert *x509.Certificate) bool {
	return v.pins[sha256.Sum256(cert.Raw)]
}

func (v peerCertificateVerification) verify(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("TLS peer sent no certificate")
	}
	leaf := state.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	var pinnedRoots *x509.CertPool
	if v.trustPins {
		pinnedRoots = x509.NewCertPool()
	}
	raw := make([][]byte, len(state.PeerCertificates))
	for i, cert := range state.PeerCertificates {
		raw[i] = cert.Raw
		if i != 0 {
			intermediates.AddCert(cert)
		}
		if pinnedRoots != nil && (i == 0 || cert.IsCA) && v.pinned(cert) {
			pinnedRoots.AddCert(cert)
		}
	}
	for _, policy := range v.policies {
		opts := x509.VerifyOptions{DNSName: policy.ServerName, Roots: policy.RootCAs, Intermediates: intermediates}
		if pinnedRoots != nil {
			opts.Roots = pinnedRoots
			if v.leafPinIdentity && v.pinned(leaf) {
				opts.DNSName = ""
			}
		}
		if policy.Time != nil {
			opts.CurrentTime = policy.Time()
		}
		chains, err := leaf.Verify(opts)
		if err != nil {
			continue
		}
		if len(v.pins) != 0 && pinnedRoots == nil {
			chains = slices.DeleteFunc(chains, func(chain []*x509.Certificate) bool { return !slices.ContainsFunc(chain, v.pinned) })
			if len(chains) == 0 {
				continue
			}
		}
		state.ServerName, state.VerifiedChains = policy.ServerName, chains
		if policy.VerifyPeerCertificate != nil && policy.VerifyPeerCertificate(raw, chains) != nil {
			continue
		}
		if policy.VerifyConnection == nil || policy.VerifyConnection(state) == nil {
			return nil
		}
	}
	return errors.New("TLS peer certificate does not match the configured pin or verification name")
}
