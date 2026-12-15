package vless

import (
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
)

// RawClientOptions describes a VLESS outbound on a TCP stream. Address
// includes the port. Security can be "none", "tls" or "reality".
type RawClientOptions struct {
	Address, Flow, Encryption         string
	Security, ServerName, Fingerprint string
	ALPN                              []string
	PinnedPeerCertSHA256              string
	PublicKey, ShortID                string
}

// RawClientFactory binds a validated profile to a carrier. Close the
// returned network to release its connections. The carrier stays open.
type RawClientFactory func(links.NetworkCloser) (links.NetworkCloser, error)

// PrepareRawClient validates the negotiated UUID and stream settings before
// the caller configures its TUN. A carrier replacement can reuse the factory.
// TLS uses system trust or the supplied certificate pins, independently of
// the policy used to contact the service that issued the profile.
func PrepareRawClient(credential string, options RawClientOptions) (RawClientFactory, error) {
	id, err := uuid.FromString(credential)
	if err != nil || id == uuid.Nil || !strings.EqualFold(credential, id.String()) {
		return nil, errors.New("invalid VLESS UUID")
	}
	c := defaults(false)
	c.address, c.flow = options.Address, options.Flow
	c.udpEnabled, c.packetEncoding = true, "xudp"
	if options.Encryption != "" {
		c.encryption = options.Encryption
	}
	c.serverName = options.ServerName
	switch strings.ToLower(options.Security) {
	case "", "none":
		c.tlsEnabled = false
	case "tls":
		if c.serverName != "" && !validShareServerName(c.serverName) {
			return nil, errors.New("invalid VLESS TLS server name")
		}
		c.tlsFingerprint, c.certPins = options.Fingerprint, options.PinnedPeerCertSHA256
		c.alpn = strings.Join(options.ALPN, ",")
		// The node stores a text list. Reject entries that would be silently
		// dropped or split into different protocols by the menu parser.
		if !slices.Equal(nodekit.SplitListText(c.alpn), options.ALPN) {
			return nil, errors.New("invalid VLESS TLS ALPN list")
		}
	case "reality":
		c.security, c.publicKey, c.shortID = "reality", options.PublicKey, options.ShortID
		if c.serverName == "" {
			// Xray falls back to the endpoint. For an IP endpoint uTLS omits
			// SNI, while REALITY still authenticates the peer using its key.
			c.serverName, _, err = net.SplitHostPort(c.address)
			if err != nil {
				return nil, errors.New("invalid REALITY endpoint")
			}
			c.realityIPFallback = net.ParseIP(c.serverName) != nil
		}
		if options.Fingerprint != "" {
			c.fingerprint, err = parseRealityFingerprint(strings.ToLower(options.Fingerprint))
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("unsupported VLESS security")
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if err := c.validateProfile(); err != nil {
		return nil, err
	}
	base := &nodekit.Base{}
	reality, err := c.realitySettings(base)
	if err != nil {
		return nil, err
	}
	cfg, _, err := c.tlsSettings(base)
	if err != nil {
		return nil, err
	}
	return func(upstream links.NetworkCloser) (links.NetworkCloser, error) {
		if !links.NetworkIsReady(upstream) {
			return nil, errors.New("VLESS carrier network is unavailable")
		}
		network, err := c.newClientNetwork(upstream, id, cfg, reality)
		if err != nil {
			return nil, err
		}
		return gonnect.DetachNetwork(network, nil, nil), nil
	}, nil
}

func (c config) newClientNetwork(upstream gonnect.Network, id uuid.UUID, cfg *tls.Config, reality *realityProfile) (*clientNetwork, error) {
	client, err := wire.NewClient(id.String(), "", nil)
	if err != nil {
		return nil, errors.New("cannot initialize VLESS client")
	}
	enc, err := c.encryptionClient()
	if err != nil {
		return nil, err
	}
	return &clientNetwork{
		stream: c.runtimeStream(), downloadAddress: c.effectiveDownloadAddress(),
		encryption: enc, reality: reality, flow: c.flow, upstream: upstream,
		address: c.address, tls: cfg, credential: id, client: client,
		udpEnabled: c.udpEnabled, packetEncoding: c.packetEncoding,
		hello: c.clientHello(), downloadHello: c.downloadProfile().clientHello(),
	}, nil
}
