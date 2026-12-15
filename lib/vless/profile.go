package vless

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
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

var errXDriveUnsupported = errors.New("VLESS transport XDRIVE is unsupported")

type profile struct {
	realityIPFallback                                                         bool // Only a negotiated outbound with no explicit SNI can use the endpoint IP.
	serverNames, shortIDs                                                     []string
	minClientVer, maxClientVer, seedSecret, verifyKey                         string
	maxTimeDiff                                                               int
	flow, security, shortID, target, privateKeySecret, publicKey, fingerprint string
}

func (c config) validateProfile() error {
	if strings.EqualFold(c.stream.Network, "xdrive") {
		return errXDriveUnsupported
	}
	if err := c.validateECH(); err != nil {
		return err
	}
	if c.tlsEnabled && !c.server && c.security == "" {
		if c.tlsFingerprint != "" {
			fp, err := parseTLSFingerprint(c.tlsFingerprint)
			if err != nil {
				return err
			}
			if c.echConfigList == "" && (c.stream.Network == "quic" || c.configuredStream().HTTP3) && fp != "chrome" && fp != "unsafe" {
				return errors.New("fp: custom TLS fingerprints require a TCP carrier")
			}
		}
		if _, err := decodeCertPins(c.certPins); err != nil {
			return fmt.Errorf("pcs: %w", err)
		}
		if c.verifyNames != "" {
			for name := range strings.SplitSeq(c.verifyNames, ",") {
				if !validShareServerName(strings.TrimSpace(name)) {
					return errors.New("vcn: invalid certificate verification name")
				}
			}
		}
	}
	if err := c.validateReverse(); err != nil {
		return err
	}
	if err := c.validateFallbacks(); err != nil {
		return err
	}
	if err := c.mux.Validate(); err != nil {
		return err
	}
	encrypted := c.encryption != "none" || c.decryption != "none"
	raw := c.stream.Raw()
	rawWithoutHeader := raw && !c.stream.RawHTTP()
	ws := c.stream.Network == "ws"
	grpc := c.stream.Network == "grpc"
	if c.stream.Network == "quic" && (!c.tlsEnabled || c.security != "" || encrypted) {
		return errors.New("V2Ray QUIC requires built-in TLS and encryption none")
	}
	if c.stream.Network == "kcp" && (c.tlsEnabled || c.security != "" || encrypted) {
		return errors.New("mKCP requires TLS disabled and encryption none")
	}
	if c.mux.Protocol == streammux.SingAuto && !c.server {
		return errors.New("sing-auto mux requires a VLESS server")
	}
	if c.mux.Enabled() && encrypted && (c.mux.Protocol != streammux.Xray || !rawWithoutHeader) {
		return errors.New("mux with VLESS Encryption requires Xray mux over raw TCP without an HTTP header")
	}
	if c.mux.Sing() && (!raw && !ws && !grpc || c.security != "") {
		return errors.New("sing-box mux requires raw, WebSocket, or gRPC transport without REALITY")
	}
	if c.mux.Protocol == streammux.Xray {
		ordinary := c.security == ""
		rawMux := raw && (ordinary || c.security == "reality" && rawWithoutHeader)
		http := ordinary && (ws || grpc ||
			c.stream.Network == "xhttp" && c.stream.Mode == "stream-one" && (c.alpn == "" || c.alpn == "h2"))
		if !rawMux && !http {
			return errors.New("muxProtocol xray requires raw, WebSocket, gRPC, or HTTP/2 XHTTP stream-one transport")
		}
	}
	if err := c.configuredStream().Validate(); err != nil {
		return err
	}
	if (c.stream.Mode == "packet-up" || c.stream.Mode == "auto") && c.stream.Split() &&
		(c.server && postLimit(c.stream.MinPostIntervalMS, c.stream.PostIntervalMSRange).Max != 0 || !c.server && c.stream.MaxBufferedPosts != 0) {
		return errors.New("XHTTP POST control belongs to the other endpoint")
	}
	if c.stream.Split() && c.downloadECHConfigList != "" && c.downloadSecurity != "tls" {
		return errors.New("ech: an independent download ECH config list requires download TLS")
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
				leg := c.downloadProfile()
				if leg.echConfigList != "" && !sameECHName(strings.TrimSpace(c.downloadVerifyNames), leg.tlsServerName()) {
					return errors.New("ech: the download certificate verification name must match the download inner server name")
				}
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
	if encrypted && c.udpEnabled && !rawWithoutHeader && !ws {
		return errors.New("UDP with VLESS Encryption requires WebSocket or raw TCP without an HTTP header")
	}
	if c.stream.HTTP() || encrypted {
		realityHTTP := c.stream.Network == "xhttp" || c.stream.Network == "grpc" && !encrypted
		if c.security != "" && !realityHTTP {
			return errors.New("this profile requires ordinary TLS or external TLS")
		}
		if c.stream.Network == "xhttp" && c.alpn == "h3" && (!c.tlsEnabled || c.security != "") {
			return errors.New("HTTP/3 requires built-in TLS")
		}
		if c.stream.Network == "xhttp" && c.security == "reality" &&
			(c.alpn == "http/1.1" || c.stream.Split() && c.stream.DownloadALPN == "http/1.1" && c.downloadSecurity == "") {
			return errors.New("XHTTP over REALITY requires HTTP/2")
		}
		if c.stream.Split() && c.stream.DownloadALPN == "h3" {
			download := c.downloadProfile()
			if !download.tlsEnabled || download.security != "" {
				return errors.New("HTTP/3 download requires built-in TLS")
			}
		}
		if alpn := c.runtimeStream().ALPN(); (c.tlsEnabled || c.stream.Network == "http" || c.stream.Network == "xhttp") && alpn != "" && c.alpn != "" && c.alpn != alpn {
			return errors.New("incompatible ALPN for this HTTP transport")
		}
	}
	if c.security != "" && (c.security != "reality" || !c.tlsEnabled) {
		return errors.New("unsupported VLESS security for the selected TLS mode")
	}
	if c.server && c.flow != "" {
		return errors.New("unsupported VLESS flow: select flow on each server user")
	}
	visionCarrier := !c.stream.RawHTTP() && (encrypted || c.tlsEnabled && c.stream.Raw())
	checkFlow := func(flow string) error {
		if flow == "" {
			return nil
		}
		if c.mux.Enabled() {
			return errors.New("mux requires empty flow")
		}
		if !usesVision(flow) || !visionCarrier || c.server && flow == visionUDP443 {
			return errors.New("unsupported VLESS flow for this endpoint or TLS mode")
		}
		if !c.server && c.udpEnabled && c.packetEncoding != "xudp" {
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
		nativeUDP := c.packetEncoding == "native" && c.stream.Raw() && !c.stream.RawHTTP() && c.flow == ""
		if !c.server && c.udpEnabled && c.packetEncoding != "xudp" && !nativeUDP {
			return errors.New("select XUDP for this REALITY profile")
		}
		if c.server {
			if c.verifyKey != "" {
				return errors.New("ML-DSA-65 verification key is a client setting")
			}
			if _, err := c.listenerPolicy(); err != nil {
				return err
			}
			if err := validateAddress(c.target, false); err != nil {
				return errors.New("enter a REALITY handshake target with a port")
			}
		} else {
			if c.serverNames != nil || c.shortIDs != nil || c.minClientVer != "" || c.maxClientVer != "" || c.maxTimeDiff != 0 || c.seedSecret != "" {
				return errors.New("REALITY listener settings require a server")
			}
			if !c.realityIPFallback && !validRealityName(c.serverName) {
				return errors.New("enter a REALITY DNS server name")
			}
			if _, err := decodeShortID(c.shortID); err != nil {
				return err
			}
			if _, err := verificationKey(c.verifyKey); err != nil {
				return err
			}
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
	return decodeRealityKey(s, 32)
}

func decodeRealityKey(s string, size int) ([]byte, error) {
	// The base64 decoder ignores CR and LF even in strict mode.
	if len(s) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, errors.New("invalid REALITY key")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != size {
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
	"chrome133":  {utls.HelloChrome_133, "hellochrome_133", ""},
	"edge85":     {utls.HelloEdge_85, "helloedge_85", "edge"},
	"firefox120": {utls.HelloFirefox_120, "hellofirefox_120", "firefox"},
	"ios14":      {utls.HelloIOS_14, "helloios_14", "ios"},
	"safari16":   {utls.HelloSafari_16_0, "hellosafari_16_0", "safari"},
}

func parseRealityFingerprint(value string) (string, error) {
	for name, preset := range realityFingerprints {
		if value == preset.shareName || preset.alias != "" && value == preset.alias {
			return name, nil
		}
	}
	return "", errors.New("fp: unsupported REALITY fingerprint")
}

type realityProfile struct {
	realityPolicy
	signingKey         []byte
	verifyKey          *mldsa65.PublicKey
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
	p := &realityProfile{serverName: c.serverName, target: c.target, fingerprint: realityFingerprints[c.fingerprint].hello}
	var err error
	if c.server {
		p.realityPolicy, err = c.listenerPolicy()
		if err != nil {
			return nil, err
		}
		value, ok := nodeSecret(base, c.privateKeySecret)
		if !ok {
			return nil, errors.New("REALITY private key unavailable")
		}
		p.privateKey, err = decodeKey(value)
		if err != nil {
			return nil, errors.New("invalid REALITY private key secret")
		}
		if c.seedSecret != "" {
			value, ok := nodeSecret(base, c.seedSecret)
			if !ok {
				return nil, errors.New("ML-DSA-65 seed unavailable")
			}
			seed, err := decodeKey(value)
			if err != nil || bytes.Equal(seed, p.privateKey) {
				return nil, errors.New("select an independent 32-byte ML-DSA-65 seed")
			}
			public, private := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
			p.signingKey, p.verifyKey = private.Bytes(), public
		}
	} else {
		p.shortID, err = decodeShortID(c.shortID)
		if err != nil {
			return nil, err
		}
		p.verifyKey, err = verificationKey(c.verifyKey)
		if err != nil {
			return nil, err
		}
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

// The ML-DSA signature covers the HMAC transcript continued from the
// Ed25519 public key through both wire-format hello messages.
func (p *realityProfile) verifyCertificate(cert *x509.Certificate, authKey, clientHello, serverHello []byte) bool {
	public, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return false
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(public)
	if !hmac.Equal(mac.Sum(nil), cert.Signature) {
		return false
	}
	if p.verifyKey == nil {
		return true
	}
	if len(cert.Extensions) == 0 || len(clientHello) == 0 || len(serverHello) == 0 {
		return false
	}
	mac.Write(clientHello)
	mac.Write(serverHello)
	return mldsa65.Verify(p.verifyKey, mac.Sum(nil), nil, cert.Extensions[0].Value)
}

// Authenticate the REALITY certificate with the key derived from the actual
// ClientHello key share. An ordinary certificate cannot authorize a UUID write.
func (p *realityProfile) client(ctx context.Context, raw net.Conn) (net.Conn, error) {
	// Xray 1.8.4 uses X25519 and a context-bound TLS handshake.
	// Each supported ClientHello selects AES-GCM with its cipher suite order.
	version := [3]byte{1, 8, 4}
	return p.clientHello(ctx, raw, version, time.Now())
}

func (p *realityProfile) clientHello(ctx context.Context, raw net.Conn, version [3]byte, now time.Time) (net.Conn, error) {
	var conn *utls.UConn
	var authKey []byte
	cfg := &utls.Config{
		ServerName:             p.serverName,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true, // REALITY verifies the server with the X25519 key.
		VerifyConnection: func(state utls.ConnectionState) error {
			hello := conn.HandshakeState
			if state.Version == utls.VersionTLS13 && len(state.PeerCertificates) != 0 && hello.ServerHello != nil &&
				p.verifyCertificate(state.PeerCertificates[0], authKey, hello.Hello.Raw, hello.ServerHello.Raw) {
				return nil
			}
			return errors.New("REALITY peer verification failed")
		},
	}
	conn = utls.UClient(raw, cfg, p.fingerprint)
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
	copy(plaintext[:], version[:])
	binary.BigEndian.PutUint32(plaintext[4:], uint32(now.Unix()))
	copy(plaintext[8:], p.shortID[:])
	copy(hello.SessionId, aead.Seal(nil, hello.Random[20:], plaintext[:], hello.Raw))
	copy(hello.Raw[39:71], hello.SessionId)
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return conn, nil
}

func (p *realityProfile) serverConfig() *utls.RealityConfig {
	return &utls.RealityConfig{
		Type: "tcp", Dest: p.target,
		ServerNames: p.names, MinClientVer: p.minVersion, MaxClientVer: p.maxVersion, MaxTimeDiff: p.maxTimeDiff,
		PrivateKey: p.privateKey,
		ShortIds:   p.ids,
		Config:     utls.Config{SessionTicketsDisabled: true},
	}
}

func (p *realityProfile) server(ctx context.Context, raw net.Conn, proxy gonnect.Network) (net.Conn, error) {
	var stop func() bool
	cfg := p.serverConfig()
	cfg.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := proxy.Dial(ctx, network, address)
		if err == nil {
			stop = context.AfterFunc(ctx, func() { _ = c.Close() })
		}
		return c, err
	}
	var conn net.Conn
	var err error
	if p.signingKey != nil {
		conn, err = p.signedServer(ctx, raw, cfg.DialContext)
	} else {
		conn, err = utls.RealityServer(ctx, raw, cfg)
	}
	if stop != nil {
		stop()
	}
	return conn, err
}
