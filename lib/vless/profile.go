package vless

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	utls "github.com/metacubex/utls"
	wire "github.com/sagernet/sing-vmess/vless"
	"golang.org/x/net/idna"
)

const visionFlow = wire.FlowVision
const visionUDP443 = visionFlow + "-udp443"

func usesVision(flow string) bool {
	return flow == visionFlow || flow == visionUDP443
}

var realityServerName = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))

type profile struct {
	flow, security, shortID, target, privateKeySecret, publicKey, fingerprint string
}

func (c config) validateProfile() error {
	if err := c.validateReverse(); err != nil {
		return err
	}
	if err := c.validateFallbacks(); err != nil {
		return err
	}
	if err := c.mux.Validate(); err != nil {
		return err
	}
	if c.mux.Enabled() && (c.stream.HTTP() || c.security != "" || c.encryption != "none" || c.decryption != "none") {
		return errors.New("TCP mux requires raw transport with ordinary TLS or external TLS")
	}
	if err := c.stream.Validate(); err != nil {
		return err
	}
	if (c.stream.Mode == "packet-up" || c.stream.Mode == "auto") && c.stream.Split() && (c.server && c.stream.MinPostIntervalMS != 0 || !c.server && c.stream.MaxBufferedPosts != 0) {
		return errors.New("XHTTP POST control belongs to the other endpoint")
	}
	if c.stream.Split() && c.downloadSecurity != "" {
		if c.server || (c.downloadSecurity != "tls" && c.downloadSecurity != "reality" && c.downloadSecurity != "none") {
			return errors.New("invalid download security")
		}
		if c.downloadSecurity == "tls" {
			if c.downloadServerName != "" && !validShareServerName(c.downloadServerName) {
				return errors.New("invalid download TLS server name")
			}
			if _, err := c.downloadPins(); err != nil {
				return err
			}
			if c.downloadVerifyNames != "" {
				for name := range strings.SplitSeq(c.downloadVerifyNames, ",") {
					if !validShareServerName(strings.TrimSpace(name)) {
						return errors.New("invalid download certificate verification name")
					}
				}
			}
		}
		if err := c.downloadProfile().validateProfile(); err != nil {
			return err
		}
	}
	if c.stream.Split() && c.downloadAddress != "" {
		if c.server {
			return errors.New("downloadAddress is a client setting")
		}
		if err := validateShareEndpoint(c.downloadAddress); err != nil {
			return errors.New("invalid XHTTP download address")
		}
	}
	if c.server && c.encryption != "none" || !c.server && (c.decryption != "none" || c.decryptionSecret != "") {
		return errors.New("VLESS encryption setting belongs to the other endpoint")
	}
	if _, err := c.encryptionClient(); err != nil {
		return err
	}
	if c.decryption != "none" {
		if err := validateEncryptionProfile(strings.Split(c.decryption, "."), true); err != nil {
			return err
		}
	}
	encrypted := c.encryption != "none" || c.decryption != "none"
	if encrypted && c.stream.HTTP() {
		return errors.New("VLESS Encryption requires raw transport")
	}
	if encrypted && c.udpEnabled {
		return errors.New("VLESS Encryption requires TCP destinations")
	}
	if c.stream.HTTP() || encrypted {
		if c.security != "" && c.stream.Network != "xhttp" || c.flow != "" {
			return errors.New("this profile requires ordinary TLS or external TLS, and empty flow")
		}
		for _, u := range c.users {
			if u.Flow != "" {
				return errors.New("this profile requires empty flow for each user")
			}
		}
		if c.stream.Network == "xhttp" && c.alpn == "h3" && (!c.tlsEnabled || c.security != "") {
			return errors.New("HTTP/3 requires built-in TLS")
		}
		if c.stream.Split() && c.stream.DownloadALPN == "h3" {
			download := c.downloadProfile()
			if !download.tlsEnabled || download.security != "" {
				return errors.New("HTTP/3 download requires built-in TLS")
			}
		}
		if alpn := c.runtimeStream().ALPN(); c.tlsEnabled && alpn != "" && c.alpn != "" && c.alpn != alpn {
			return errors.New("incompatible ALPN for this HTTP transport")
		}
	}
	if c.security != "" && (c.security != "reality" || !c.tlsEnabled) {
		return errors.New("unsupported VLESS security for the selected TLS mode")
	}
	if c.server && c.flow != "" {
		return errors.New("unsupported VLESS flow: select flow on each server user")
	}
	checkFlow := func(flow string) error {
		if c.mux.Enabled() && flow != "" {
			return errors.New("TCP mux requires empty flow")
		}
		if flow != "" && (!usesVision(flow) || !c.tlsEnabled || c.server && flow == visionUDP443) {
			return errors.New("unsupported VLESS flow for this endpoint or TLS mode")
		}
		if flow != "" && c.udpEnabled && c.packetEncoding != "xudp" {
			return errors.New("select XUDP for UDP destinations with Vision")
		}
		return nil
	}
	if err := checkFlow(c.flow); err != nil {
		return err
	}
	for _, u := range c.users {
		if err := checkFlow(u.Flow); err != nil {
			return err
		}
	}
	if c.security == "reality" {
		if c.udpEnabled && c.packetEncoding != "xudp" {
			return errors.New("REALITY requires XUDP for UDP destinations")
		}
		ascii, err := realityServerName.ToASCII(c.serverName)
		if err != nil || len(ascii) != len(c.serverName) || !strings.EqualFold(ascii, c.serverName) || strings.HasSuffix(ascii, ".") || net.ParseIP(ascii) != nil {
			return errors.New("enter a REALITY DNS server name")
		}
		if _, err := decodeShortID(c.shortID); err != nil {
			return err
		}
		if c.server {
			if err := validateAddress(c.target, false); err != nil {
				return errors.New("enter a REALITY handshake target with a port")
			}
		} else {
			if _, err := decodeKey(c.publicKey); err != nil {
				return errors.New("invalid REALITY public key")
			}
			if _, ok := realityFingerprints[c.fingerprint]; !ok {
				return errors.New("unsupported REALITY client fingerprint")
			}
		}
	}
	return nil
}

func decodeKey(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("invalid REALITY key")
	}
	return b, nil
}

func decodeShortID(s string) (id [8]byte, err error) {
	if len(s) > 16 {
		return id, errors.New("invalid REALITY short ID")
	}
	if _, err = hex.Decode(id[:], []byte(s)); err != nil {
		return id, errors.New("invalid REALITY short ID")
	}
	return id, nil
}

// Pin the ClientHello and the corresponding Xray share-link name together.
var realityFingerprints = map[string]struct {
	hello            utls.ClientHelloID
	shareName, alias string
}{
	"chrome120":  {utls.HelloChrome_120, "hellochrome_120", "chrome"},
	"edge85":     {utls.HelloEdge_85, "helloedge_85", "edge"},
	"firefox120": {utls.HelloFirefox_120, "hellofirefox_120", "firefox"},
	"ios14":      {utls.HelloIOS_14, "helloios_14", "ios"},
	"safari16":   {utls.HelloSafari_16_0, "hellosafari_16_0", "safari"},
}

func parseRealityFingerprint(value string) (string, error) {
	for name, preset := range realityFingerprints {
		if value == preset.shareName || value == preset.alias {
			return name, nil
		}
	}
	return "", errors.New("fp: unsupported REALITY fingerprint")
}

type realityProfile struct {
	serverName, target string
	shortID            [8]byte
	privateKey         []byte
	publicKey          *ecdh.PublicKey
	fingerprint        utls.ClientHelloID
}

func (c config) realitySettings(base *nodekit.Base) (*realityProfile, error) {
	if c.security != "reality" {
		return nil, nil
	}
	if err := c.validateProfile(); err != nil {
		return nil, err
	}
	id, err := decodeShortID(c.shortID)
	if err != nil {
		return nil, err
	}
	p := &realityProfile{serverName: c.serverName, target: c.target, shortID: id, fingerprint: realityFingerprints[c.fingerprint].hello}
	if c.server {
		value, ok := nodeSecret(base, c.privateKeySecret)
		if !ok {
			return nil, errors.New("REALITY private key unavailable")
		}
		p.privateKey, err = decodeKey(value)
		if err != nil {
			return nil, errors.New("invalid REALITY private key secret")
		}
	} else {
		key, err := decodeKey(c.publicKey)
		if err != nil {
			return nil, err
		}
		p.publicKey, err = ecdh.X25519().NewPublicKey(key)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Authenticate the REALITY certificate with the key derived from the actual
// ClientHello key share. An ordinary certificate cannot authorize a UUID write.
func (p *realityProfile) client(ctx context.Context, raw net.Conn) (net.Conn, error) {
	var authKey []byte
	cfg := &utls.Config{
		ServerName:             p.serverName,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // REALITY verifies the server with the X25519 key.
		VerifyConnection: func(state utls.ConnectionState) error {
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
					mac := hmac.New(sha512.New, authKey)
					mac.Write(pub)
					if hmac.Equal(mac.Sum(nil), cert.Signature) {
						return nil
					}
				}
			}
			return errors.New("REALITY peer verification failed")
		},
	}
	conn := utls.UClient(raw, cfg, p.fingerprint)
	if err := conn.BuildHandshakeState(); err != nil {
		return nil, err
	}
	hello := conn.HandshakeState.Hello
	keys := conn.HandshakeState.State13.KeyShareKeys
	if keys == nil || keys.Ecdhe == nil || len(hello.Random) != 32 || len(hello.Raw) < 71 || len(hello.SessionId) != 32 {
		return nil, errors.New("unsupported REALITY ClientHello")
	}
	shared, err := keys.Ecdhe.ECDH(p.publicKey)
	if err != nil {
		return nil, errors.New("invalid REALITY public key")
	}
	authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The AEAD associated data is the ClientHello with its session ID zeroed.
	clear(hello.Raw[39:71])
	var plaintext [16]byte
	copy(plaintext[:], []byte{1, 8, 2})
	binary.BigEndian.PutUint32(plaintext[4:], uint32(time.Now().Unix()))
	copy(plaintext[8:], p.shortID[:])
	copy(hello.SessionId, aead.Seal(nil, hello.Random[20:], plaintext[:], hello.Raw))
	copy(hello.Raw[39:71], hello.SessionId)
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return conn, nil
}

func (p *realityProfile) server(ctx context.Context, raw net.Conn, proxy gonnect.Network) (net.Conn, error) {
	var stop func() bool
	cfg := &utls.RealityConfig{
		Type: "tcp", Dest: p.target,
		ServerNames: map[string]bool{p.serverName: true},
		PrivateKey:  p.privateKey,
		ShortIds:    map[[8]byte]bool{p.shortID: true},
		Config:      utls.Config{SessionTicketsDisabled: true},
	}
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := proxy.Dial(ctx, network, address)
		if err == nil {
			stop = context.AfterFunc(ctx, func() { _ = c.Close() })
		}
		return c, err
	}
	conn, err := utls.RealityServer(ctx, raw, cfg)
	if stop != nil {
		stop()
	}
	return conn, err
}
