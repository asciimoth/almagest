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
	pins := map[[sha256.Size]byte]bool{}
	if c.downloadCertPins == "" {
		return pins, nil
	}
	for pin := range strings.SplitSeq(c.downloadCertPins, ",") {
		raw, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
		if err != nil || len(raw) != sha256.Size {
			return nil, errors.New("invalid download certificate SHA-256 fingerprint")
		}
		pins[[sha256.Size]byte(raw)] = true
	}
	return pins, nil
}

func (c config) downloadTLSSettings(base *nodekit.Base) (*tls.Config, string, error) {
	leg := c.downloadProfile()
	cfg, effective, err := leg.tlsSettings(base)
	if err != nil || cfg == nil || c.downloadSecurity != "tls" || c.downloadCertPins == "" && c.downloadVerifyNames == "" {
		return cfg, effective, err
	}
	pins, err := c.downloadPins()
	if err != nil {
		return nil, effective, err
	}
	// Resolve each verification name against its own workspace trust policy.
	// The TLS ClientHello still carries the download SNI.
	policies := []*tls.Config{cfg.Clone()}
	if c.downloadVerifyNames != "" {
		policies = nil
		for name := range strings.SplitSeq(c.downloadVerifyNames, ",") {
			leg.serverName = strings.TrimSpace(name)
			policy, _, err := leg.tlsSettings(base)
			if err != nil {
				return nil, effective, err
			}
			policies = append(policies, policy)
		}
	}
	cfg.InsecureSkipVerify = true   // VerifyConnection builds and authorizes each candidate chain.
	cfg.VerifyPeerCertificate = nil // Run the selected identity's callback with its verified chains.
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("download peer sent no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		raw := make([][]byte, len(state.PeerCertificates))
		for i, cert := range state.PeerCertificates {
			raw[i] = cert.Raw
		}
		for _, policy := range policies {
			opts := x509.VerifyOptions{DNSName: policy.ServerName, Roots: policy.RootCAs, Intermediates: intermediates}
			if policy.Time != nil {
				opts.CurrentTime = policy.Time()
			}
			chains, err := state.PeerCertificates[0].Verify(opts)
			if err != nil {
				continue
			}
			state.ServerName = policy.ServerName
			state.VerifiedChains = nil
			for _, chain := range chains {
				if len(pins) == 0 || slices.ContainsFunc(chain, func(cert *x509.Certificate) bool { return pins[sha256.Sum256(cert.Raw)] }) {
					state.VerifiedChains = append(state.VerifiedChains, chain)
				}
			}
			if len(state.VerifiedChains) == 0 {
				continue
			}
			if policy.VerifyPeerCertificate != nil && policy.VerifyPeerCertificate(raw, state.VerifiedChains) != nil {
				continue
			}
			if policy.VerifyConnection == nil || policy.VerifyConnection(state) == nil {
				return nil
			}
		}
		return errors.New("download certificate verification failed")
	}
	return cfg, effective, nil
}
