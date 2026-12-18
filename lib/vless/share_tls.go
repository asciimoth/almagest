package vless

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	utls "github.com/metacubex/utls"
)

var tlsFingerprints = map[string]utls.ClientHelloID{
	"chrome": utls.HelloChrome_Auto, "firefox": utls.HelloFirefox_Auto,
	"edge": utls.HelloEdge_Auto, "ios": utls.HelloIOS_Auto, "safari": utls.HelloSafari_Auto,
	"android": utls.HelloAndroid_11_OkHttp, "360": utls.Hello360_Auto, "qq": utls.HelloQQ_Auto,
}

func parseTLSFingerprint(value string) (string, error) {
	value = strings.ToLower(value)
	if value == "unsafe" || value == "hellogolang" {
		return "unsafe", nil
	}
	if _, ok := tlsFingerprints[value]; ok {
		return value, nil
	}
	for _, preset := range realityFingerprints {
		if value == preset.shareName {
			return value, nil
		}
	}
	return "", errors.New("fp: unsupported TLS fingerprint")
}

func (c config) clientHello() utls.ClientHelloID {
	if c.server || !c.tlsEnabled || c.security != "" || c.echConfigList != "" || c.stream.Network == "quic" || c.configuredStream().HTTP3 {
		return utls.ClientHelloID{}
	}
	name := strings.ToLower(c.tlsFingerprint)
	if hello, ok := tlsFingerprints[name]; ok {
		return hello
	}
	for _, preset := range realityFingerprints {
		if name == preset.shareName {
			return preset.hello
		}
	}
	return utls.ClientHelloID{}
}

func (c config) shareTLSFingerprint() string {
	if c.clientHello().Client == "" {
		return "unsafe"
	}
	return c.tlsFingerprint
}

func (c config) applyShareTLSIdentity(base *nodekit.Base, cfg *tls.Config) error {
	if c.certPins == "" && c.verifyNames == "" {
		return nil
	}
	pins, err := decodeCertPins(c.certPins)
	if err != nil {
		return err
	}
	verifyNames := []string{cfg.ServerName}
	if c.verifyNames != "" && c.echConfigList == "" {
		verifyNames = strings.Split(c.verifyNames, ",")
	}
	verification := peerCertificateVerification{pins: pins, trustPins: len(pins) != 0 && c.tlsConfig == "", leafPinIdentity: c.verifyNames == ""}
	pinnedStore, hasPinnedVerifier := base.TlsConfigStorage().(storage.TLSPinnedPeerVerifierStorage)
	for _, name := range verifyNames {
		name = strings.TrimSpace(name)
		if verification.trustPins && hasPinnedVerifier {
			verification.policies = append(verification.policies, &tls.Config{ServerName: name, Time: cfg.Time, VerifyConnection: pinnedStore.VerifyPinnedPeer})
			continue
		}
		if c.verifyNames == "" || c.echConfigList != "" {
			verification.policies = append(verification.policies, cfg.Clone())
			continue
		}
		policy, err := c.resolveClientTLSPolicy(base, name)
		if err != nil {
			return err
		}
		policy.Config.ServerName = name
		verification.policies = append(verification.policies, policy.Config)
	}
	verification.apply(cfg)
	return nil
}

func fingerprintHandshake(ctx context.Context, raw net.Conn, cfg *tls.Config, hello utls.ClientHelloID) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(hello)
	if err != nil {
		return nil, err
	}
	minVersion := cfg.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	maxVersion := cfg.MaxVersion
	if maxVersion == 0 {
		maxVersion = tls.VersionTLS13
	}
	var alpn *utls.ALPNExtension
	var versions *utls.SupportedVersionsExtension
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			alpn = e
		case *utls.SupportedVersionsExtension:
			versions = e
		}
	}
	if versions != nil {
		versions.Versions = slices.DeleteFunc(versions.Versions, func(v uint16) bool {
			return v != utls.GREASE_PLACEHOLDER && (v < minVersion || v > maxVersion)
		})
		// Let uTLS derive the version range from the filtered extension.
		if !slices.ContainsFunc(versions.Versions, func(v uint16) bool { return v != utls.GREASE_PLACEHOLDER }) {
			return nil, errors.New("the TLS fingerprint and policy have no common TLS version")
		}
		spec.TLSVersMin, spec.TLSVersMax = 0, 0
	} else {
		maxVersion = min(maxVersion, tls.VersionTLS12) // A TLS 1.3 ClientHello requires supported_versions.
		if minVersion > maxVersion {
			return nil, errors.New("the TLS fingerprint and policy have no common TLS version")
		}
		spec.TLSVersMin, spec.TLSVersMax = minVersion, maxVersion
	}
	if len(cfg.NextProtos) != 0 {
		if alpn == nil {
			alpn = &utls.ALPNExtension{}
			spec.Extensions = append(spec.Extensions, alpn)
		}
		alpn.AlpnProtocols = slices.Clone(cfg.NextProtos)
	}
	uConfig := &utls.Config{
		ServerName: cfg.ServerName, RootCAs: cfg.RootCAs, Time: cfg.Time,
		Rand:               cfg.Rand, //nolint:staticcheck // Preserve explicit randomness from caller-supplied TLS policies.
		InsecureSkipVerify: cfg.InsecureSkipVerify, VerifyPeerCertificate: cfg.VerifyPeerCertificate,
		SessionTicketsDisabled: cfg.SessionTicketsDisabled, KeyLogWriter: cfg.KeyLogWriter,
	}
	if cfg.VerifyConnection != nil {
		uConfig.VerifyConnection = func(state utls.ConnectionState) error {
			return cfg.VerifyConnection(tls.ConnectionState{
				Version: state.Version, HandshakeComplete: state.HandshakeComplete, DidResume: state.DidResume,
				CipherSuite: state.CipherSuite, CurveID: tls.CurveID(state.CurveID), ServerName: state.ServerName,
				NegotiatedProtocol: state.NegotiatedProtocol,
				PeerCertificates:   state.PeerCertificates, VerifiedChains: state.VerifiedChains, OCSPResponse: state.OCSPResponse,
				SignedCertificateTimestamps: state.SignedCertificateTimestamps, TLSUnique: state.TLSUnique,
				ECHAccepted: state.ECHAccepted, HelloRetryRequest: state.HelloRetryRequest,
			})
		}
	}
	conn := utls.UClient(raw, uConfig, utls.HelloCustom)
	if err := conn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return conn, conn.HandshakeContext(ctx)
}
