package vless

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/asciimoth/almagest/lib/streamtransport"
)

// Xray's extra query parameter contains a JSON XHTTP settings object.
type xhttpExtra struct {
	Xmux      *streamtransport.Xmux `json:"xmux,omitempty"`
	PostBytes int                   `json:"scMaxEachPostBytes,omitempty"`
	Interval  int                   `json:"scMinPostsIntervalMs,omitempty"`
	Download  *downloadSettings     `json:"downloadSettings,omitempty"`
}
type downloadSettings struct {
	Address  string                   `json:"address"`
	Port     int                      `json:"port"`
	Network  string                   `json:"network"`
	Security string                   `json:"security"`
	Reality  *downloadRealitySettings `json:"realitySettings,omitempty"`
	TLS      *downloadTLS             `json:"tlsSettings,omitempty"`
	HTTP     struct {
		Host string `json:"host"`
		Path string `json:"path"`
	} `json:"xhttpSettings"`
}
type downloadRealitySettings struct {
	VerifyKey   string `json:"mldsa65Verify,omitempty"`
	ServerName  string `json:"serverName"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	Fingerprint string `json:"fingerprint"`
}
type downloadTLS struct {
	Fingerprint string   `json:"fingerprint,omitempty"`
	Pins        string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyNames string   `json:"verifyPeerCertByName,omitempty"`
	ServerName  string   `json:"serverName"`
	ALPN        []string `json:"alpn"`
}

func (c config) downloadSNI() string {
	if c.serverName != "" {
		return c.serverName
	}
	host, _, _ := net.SplitHostPort(c.address)
	return unscopedHost(host)
}

func (c *config) parseXHTTPExtra(value string) error {
	dec := json.NewDecoder(strings.NewReader(value))
	dec.DisallowUnknownFields()
	var x *xhttpExtra
	if err := dec.Decode(&x); err != nil || x == nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("extra: unsupported XHTTP settings")
	}
	if x.Xmux != nil {
		c.stream.Xmux = *x.Xmux
	}
	if !c.stream.Split() && (x.Xmux == nil || x.Download != nil) {
		return errors.New("extra: download requires split mode")
	}
	if c.stream.Mode != "auto" && c.stream.Mode != "packet-up" && (x.PostBytes != 0 || x.Interval != 0) {
		return errors.New("extra: POST limits require packet-up mode")
	}
	c.stream.MaxPostBytes, c.stream.MinPostIntervalMS = x.PostBytes, x.Interval
	d := x.Download
	if d == nil {
		return nil
	}
	if d.Network != "xhttp" || d.Port < 1 || d.Port > 65535 || d.Address == "" {
		return errors.New("extra: specify an XHTTP download endpoint")
	}
	// Xray uses the download address as the TLS identity when SNI is absent.
	// The HTTP authority defaults to this identity, or to the address on plain streams.
	host := unscopedHost(d.Address)
	inheritsIdentity := false
	if d.Security == "tls" {
		if d.TLS != nil {
			c.downloadCertPins, c.downloadVerifyNames = d.TLS.Pins, d.TLS.VerifyNames
			if d.TLS.Fingerprint != "" {
				var err error
				c.downloadTLSFingerprint, err = parseTLSFingerprint(d.TLS.Fingerprint)
				if err != nil {
					return err
				}
			}
			if alpn := d.TLS.ALPN; len(alpn) > 0 {
				if len(alpn) != 1 || (alpn[0] != "http/1.1" && alpn[0] != "h2" && alpn[0] != "h3") {
					return errors.New("extra: select http/1.1, h2 or h3 for the download ALPN")
				}
				c.stream.DownloadALPN = alpn[0]
			}
			if d.TLS.ServerName != "" {
				host = d.TLS.ServerName
			}
			// An inherited upload policy is written explicitly for Xray.
			// Restore it when both routes specify the same link identities.
			inheritsIdentity = c.tlsEnabled && c.security == "" && (c.certPins != "" || c.verifyNames != "") &&
				host == c.downloadSNI() && d.TLS.Pins == c.certPins && d.TLS.VerifyNames == c.verifyNames &&
				c.downloadTLSFingerprint == c.downloadProfile().shareTLSFingerprint()
		}
		c.downloadServerName = host
	} else if d.Security == "reality" {
		r := d.Reality
		if r == nil {
			return errors.New("missing download REALITY settings")
		}
		c.downloadServerName, c.downloadPublicKey, c.downloadShortID = r.ServerName, r.PublicKey, r.ShortID
		fp, err := parseRealityFingerprint(r.Fingerprint)
		if err != nil {
			return err
		}
		c.downloadFingerprint, c.downloadVerifyKey = fp, r.VerifyKey
		host = r.ServerName
	} else if d.Security != "" && d.Security != "none" {
		return errors.New("unsupported download security")
	}
	if d.Security != "tls" && d.TLS != nil || d.Security != "reality" && d.Reality != nil {
		return errors.New("incompatible download settings")
	}
	c.downloadSecurity = d.Security
	if c.downloadSecurity == "" {
		c.downloadSecurity = "none"
	}
	if c.downloadSecurity == "none" {
		c.stream.DownloadALPN = "http/1.1"
	}
	if inheritsIdentity {
		c.downloadSecurity, c.downloadServerName, c.downloadTLSFingerprint, c.downloadCertPins, c.downloadVerifyNames = "", "", "", "", ""
		// The nested TLS settings select HTTP/2 when they omit ALPN.
		if c.stream.DownloadALPN == "" {
			c.stream.DownloadALPN = "h2"
		}
	}
	if strings.TrimSpace(d.HTTP.Path) != d.HTTP.Path {
		return errors.New("extra: download path has leading or trailing whitespace")
	}
	c.downloadAddress = net.JoinHostPort(d.Address, strconv.Itoa(d.Port))
	c.stream.DownloadHost = d.HTTP.Host
	if c.stream.DownloadHost == "" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		c.stream.DownloadHost = host
	}
	c.stream.DownloadPath = d.HTTP.Path
	if c.stream.DownloadPath == "" {
		c.stream.DownloadPath = "/"
	}
	return nil
}

func (c config) hasShareDownload() bool {
	return c.effectiveDownloadAddress() != "" || c.stream.Split() && c.server &&
		(c.stream.DownloadALPN != "" || c.stream.DownloadHost != "" || c.stream.DownloadPath != "")
}

func (c config) shareXHTTPExtra() string {
	var x xhttpExtra
	if c.stream.Xmux != (streamtransport.Xmux{}) {
		x.Xmux = &c.stream.Xmux
	}
	if c.stream.Mode == "packet-up" || c.stream.Mode == "auto" {
		x.PostBytes, x.Interval = c.stream.MaxPostBytes, c.stream.MinPostIntervalMS
	}
	if c.hasShareDownload() {
		address := c.downloadAddress
		if address == "" {
			address = c.address
		}
		host, port, _ := net.SplitHostPort(address)
		n, _ := strconv.Atoi(port)
		d := &downloadSettings{Address: host, Port: n, Network: "xhttp", Security: "none"}
		leg := c.downloadProfile()
		if leg.security == "reality" {
			d.Security = "reality"
			d.Reality = &downloadRealitySettings{ServerName: leg.serverName, PublicKey: leg.publicKey, ShortID: leg.shortID, Fingerprint: realityFingerprints[leg.fingerprint].shareName, VerifyKey: leg.verifyKey}
		} else if leg.tlsEnabled {
			d.Security = "tls"
			d.TLS = &downloadTLS{ServerName: leg.downloadSNI(), ALPN: []string{leg.effectiveALPN()}, Fingerprint: leg.shareTLSFingerprint()}
			if c.downloadSecurity == "tls" {
				d.TLS.Pins, d.TLS.VerifyNames = c.downloadCertPins, c.downloadVerifyNames
			} else {
				d.TLS.Pins, d.TLS.VerifyNames = c.certPins, c.verifyNames
			}
		}
		d.HTTP.Host, d.HTTP.Path = c.stream.DownloadHost, c.stream.DownloadPath
		if d.HTTP.Host == "" {
			d.HTTP.Host = c.stream.Host
		}
		if d.HTTP.Path == "" {
			d.HTTP.Path = c.stream.Path
		}
		x.Download = d
	}
	if x == (xhttpExtra{}) {
		return ""
	}
	encoded, _ := json.Marshal(x)
	return string(encoded)
}
