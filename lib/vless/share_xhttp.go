package vless

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"golang.org/x/net/http/httpguts"
)

// Xray's extra query parameter contains a JSON XHTTP settings object.
type xhttpExtra struct {
	xhttpLayoutJSON
	Mode      string                     `json:"mode,omitempty"`
	Xmux      *streamtransport.Xmux      `json:"xmux,omitempty"`
	PostBytes streamtransport.LimitRange `json:"scMaxEachPostBytes,omitzero"`
	Interval  streamtransport.LimitRange `json:"scMinPostsIntervalMs,omitzero"`
	Download  *downloadSettings          `json:"downloadSettings,omitempty"`
}
type downloadSettings struct {
	Address   string                   `json:"address"`
	Port      int                      `json:"port"`
	Network   string                   `json:"network"`
	Security  string                   `json:"security"`
	ALPN      string                   `json:"alpn,omitempty"`
	Reality   *downloadRealitySettings `json:"realitySettings,omitempty"`
	TLS       *downloadTLS             `json:"tlsSettings,omitempty"`
	HTTP      *downloadHTTPSettings    `json:"xhttpSettings,omitempty"`
	SplitHTTP *downloadHTTPSettings    `json:"splithttpSettings,omitempty"`
}
type downloadHTTPSettings struct {
	xhttpLayoutJSON
	Host  string           `json:"host"`
	Path  string           `json:"path"`
	Mode  string           `json:"mode,omitempty"`
	Extra *xhttpLayoutJSON `json:"extra,omitempty"`
}

type xhttpLayoutJSON struct {
	streamtransport.XHTTPLayout
	Headers          map[string]string `json:"headers,omitempty"`
	SessionPlacement string            `json:"sessionPlacement,omitempty"`
	SessionKey       string            `json:"sessionKey,omitempty"`
}

func (x xhttpLayoutJSON) layout() (streamtransport.XHTTPLayout, error) {
	layout := x.XHTTPLayout
	for _, field := range []struct {
		name, alias string
		value       *string
	}{
		{"sessionIDPlacement", x.SessionPlacement, &layout.Session},
		{"sessionIDKey", x.SessionKey, &layout.SessionKey},
	} {
		if field.alias == "" {
			continue
		}
		if *field.value != "" && *field.value != field.alias {
			return layout, errors.New("extra: conflicting " + field.name)
		}
		*field.value = field.alias
	}
	var lines []string
	for name, value := range x.Headers {
		if !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			return layout, errors.New("invalid XHTTP header")
		}
		lines = append(lines, http.CanonicalHeaderKey(name)+": "+strings.Trim(value, " \t"))
	}
	slices.Sort(lines)
	layout.Headers = strings.Join(lines, "\n")
	_, err := streamtransport.XHTTPHeaders(layout.Headers)
	return layout, err
}

func exportXHTTPLayout(layout streamtransport.XHTTPLayout) xhttpLayoutJSON {
	x := xhttpLayoutJSON{XHTTPLayout: layout}
	h, _ := streamtransport.XHTTPHeaders(layout.Headers)
	if len(h) > 0 {
		x.Headers = make(map[string]string, len(h))
		for name, values := range h {
			x.Headers[name] = values[0]
		}
	}
	return x
}

func decodeXHTTPJSON(value string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(value))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("unsupported XHTTP settings")
	}
	return checkXHTTPJSONFields(json.NewDecoder(strings.NewReader(value)))
}

// encoding/json accepts case-insensitive field names and silently replaces
// earlier values. Reject ambiguous objects before applying any route settings.
func checkXHTTPJSONFields(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			field := key.(string)
			name := strings.ToLower(field)
			if seen[name] || strings.ContainsFunc(field, func(r rune) bool { return r > unicode.MaxASCII }) {
				return errors.New("invalid or repeated XHTTP field")
			}
			seen[name] = true
			if err := checkXHTTPJSONFields(dec); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := checkXHTTPJSONFields(dec); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token()
	return err
}

func parseXHTTPLayout(value string) (streamtransport.XHTTPLayout, error) {
	if strings.TrimSpace(value) == "" {
		return streamtransport.XHTTPLayout{}, nil
	}
	var x *xhttpLayoutJSON
	if err := decodeXHTTPJSON(value, &x); err != nil || x == nil {
		return streamtransport.XHTTPLayout{}, errors.New("enter an XHTTP layout as a JSON object")
	}
	return x.layout()
}

func xhttpLayoutText(layout streamtransport.XHTTPLayout, explicit bool) string {
	if layout == (streamtransport.XHTTPLayout{}) && !explicit {
		return ""
	}
	encoded, _ := json.Marshal(exportXHTTPLayout(layout))
	return string(encoded)
}

type downloadRealitySettings struct {
	VerifyKey   string `json:"mldsa65Verify,omitempty"`
	ServerName  string `json:"serverName"`
	PublicKey   string `json:"publicKey"`
	Password    string `json:"password,omitempty"`
	ShortID     string `json:"shortId"`
	Fingerprint string `json:"fingerprint"`
}
type downloadTLS struct {
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ECHConfigList string   `json:"echConfigList,omitempty"`
	Pins          string   `json:"pinnedPeerCertSha256,omitempty"`
	VerifyNames   string   `json:"verifyPeerCertByName,omitempty"`
	ServerName    string   `json:"serverName"`
	ALPN          []string `json:"alpn"`
}

func (c *config) parseXHTTPQuery(q url.Values) error {
	x := &xhttpExtra{}
	if q.Has("extra") {
		if err := decodeXHTTPJSON(q.Get("extra"), &x); err != nil || x == nil {
			return errors.New("extra: unsupported XHTTP settings")
		}
	}
	if x.Mode != "" {
		if q.Has("mode") && x.Mode != c.stream.Mode {
			return errors.New("extra: conflicting XHTTP mode")
		}
		c.stream.Mode = x.Mode
	}
	layout, err := x.layout()
	if err != nil {
		return err
	}
	paddingSet := layout.Padding != (streamtransport.LimitRange{})
	for _, key := range []string{"xPaddingBytes", "x_padding_bytes"} {
		if !q.Has(key) {
			continue
		}
		padding, err := streamtransport.ParseRange(q.Get(key))
		if err != nil || q.Get(key) == "" {
			return errors.New("xPaddingBytes: invalid XHTTP padding range")
		}
		if paddingSet && layout.Padding != padding {
			return errors.New("xPaddingBytes: conflicting XHTTP padding ranges")
		}
		layout.Padding, paddingSet = padding, true
	}
	c.stream.XHTTP = layout
	if x.Xmux != nil {
		c.stream.Xmux = *x.Xmux
	}
	if !c.stream.Split() && x.Download != nil {
		return errors.New("extra: download requires split mode")
	}
	if c.stream.Mode != "auto" && c.stream.Mode != "packet-up" && (x.PostBytes.Max != 0 || x.Interval.Max != 0) {
		return errors.New("extra: POST limits require packet-up mode")
	}
	c.stream.PostBytesRange, c.stream.PostIntervalMSRange = x.PostBytes, x.Interval
	d := x.Download
	if d == nil {
		return nil
	}
	if (d.Network != "xhttp" && d.Network != "splithttp") || d.Port < 1 || d.Port > 65535 || d.Address == "" {
		return errors.New("extra: specify an XHTTP download endpoint")
	}
	if d.Security == "" && c.tlsEnabled {
		return errors.New("extra: specify download security for a protected XHTTP link")
	}
	httpSettings := d.HTTP
	if d.SplitHTTP != nil {
		if httpSettings != nil {
			return errors.New("extra: specify either xhttpSettings or splithttpSettings for the download")
		}
		httpSettings = d.SplitHTTP
	}
	if httpSettings == nil {
		httpSettings = &downloadHTTPSettings{}
	}
	switch httpSettings.Mode {
	case "", "auto", "stream-one", "stream-up", "packet-up":
	default:
		return errors.New("extra: invalid XHTTP download mode")
	}
	downloadLayout := httpSettings.xhttpLayoutJSON
	if httpSettings.Extra != nil {
		downloadLayout = *httpSettings.Extra
	}
	c.stream.DownloadXHTTP, err = downloadLayout.layout()
	if err != nil {
		return err
	}
	c.stream.IndependentDownloadLayout = true
	// Xray uses the download address as the TLS identity when SNI is absent.
	// The HTTP authority defaults to this identity, or to the address on plain streams.
	host := unscopedHost(d.Address)
	inheritsIdentity := false
	if d.Security == "tls" {
		if d.TLS != nil {
			c.downloadECHConfigList = d.TLS.ECHConfigList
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
				host == c.tlsServerName() && d.TLS.Pins == c.certPins && d.TLS.VerifyNames == c.verifyNames &&
				(c.downloadECHConfigList == "" || c.downloadECHConfigList == c.echConfigList) &&
				c.downloadTLSFingerprint == c.downloadProfile().shareTLSFingerprint()
		}
		c.downloadServerName = host
	} else if d.Security == "reality" {
		r := d.Reality
		if r == nil {
			return errors.New("missing download REALITY settings")
		}
		c.downloadServerName, c.downloadPublicKey, c.downloadShortID = r.ServerName, r.PublicKey, r.ShortID
		if r.Password != "" {
			if r.PublicKey != "" && r.PublicKey != r.Password {
				return errors.New("extra: conflicting download REALITY public keys")
			}
			c.downloadPublicKey = r.Password
		}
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
		if d.ALPN != "" && d.ALPN != "h2" && d.ALPN != "http/1.1" {
			return errors.New("extra: select http/1.1 or h2 for cleartext download ALPN")
		}
		c.stream.DownloadALPN = d.ALPN
		if c.stream.DownloadALPN == "" {
			c.stream.DownloadALPN = "http/1.1"
		}
	} else if d.ALPN != "" {
		return errors.New("extra: direct download ALPN requires a cleartext download")
	}
	if inheritsIdentity {
		c.downloadSecurity, c.downloadServerName, c.downloadTLSFingerprint, c.downloadCertPins, c.downloadVerifyNames = "", "", "", "", ""
		c.downloadECHConfigList = ""
		// The nested TLS settings select HTTP/2 when they omit ALPN.
		if c.stream.DownloadALPN == "" {
			c.stream.DownloadALPN = "h2"
		}
	}
	if strings.TrimSpace(httpSettings.Path) != httpSettings.Path {
		return errors.New("extra: download path has leading or trailing whitespace")
	}
	c.downloadAddress = net.JoinHostPort(d.Address, strconv.Itoa(d.Port))
	c.stream.DownloadHost = httpSettings.Host
	if c.stream.DownloadHost == "" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		c.stream.DownloadHost = host
	}
	c.stream.DownloadPath = httpSettings.Path
	if c.stream.DownloadPath == "" {
		c.stream.DownloadPath = "/"
	}
	return nil
}

func (c config) hasShareDownload() bool {
	return c.effectiveDownloadAddress() != "" || c.stream.Split() && c.server &&
		(c.stream.DownloadALPN != "" || c.stream.DownloadHost != "" || c.stream.DownloadPath != "" || c.stream.IndependentDownloadLayout)
}

func (c config) shareXHTTPExtra() string {
	x := xhttpExtra{xhttpLayoutJSON: exportXHTTPLayout(c.stream.XHTTP)}
	if c.stream.Xmux != (streamtransport.Xmux{}) {
		x.Xmux = &c.stream.Xmux
	}
	if c.stream.Mode == "packet-up" || c.stream.Mode == "auto" {
		x.PostBytes = postLimit(c.stream.MaxPostBytes, c.stream.PostBytesRange)
		x.Interval = postLimit(c.stream.MinPostIntervalMS, c.stream.PostIntervalMSRange)
	}
	if c.hasShareDownload() {
		address := c.downloadAddress
		if address == "" {
			address = c.address
		}
		host, port, _ := net.SplitHostPort(address)
		n, _ := strconv.Atoi(port)
		d := &downloadSettings{Address: host, Port: n, Network: "xhttp", Security: "none", HTTP: &downloadHTTPSettings{}}
		leg := c.downloadProfile()
		if leg.security == "reality" {
			d.Security = "reality"
			d.Reality = &downloadRealitySettings{ServerName: leg.serverName, PublicKey: leg.publicKey, ShortID: leg.shortID, Fingerprint: realityFingerprints[leg.fingerprint].shareName, VerifyKey: leg.verifyKey}
		} else if leg.tlsEnabled {
			d.Security = "tls"
			d.TLS = &downloadTLS{
				ServerName: leg.tlsServerName(), ALPN: []string{leg.effectiveALPN()},
				Fingerprint: leg.shareTLSFingerprint(), ECHConfigList: leg.echConfigList,
			}
			if c.downloadSecurity == "tls" {
				d.TLS.Pins, d.TLS.VerifyNames = c.downloadCertPins, c.downloadVerifyNames
			} else {
				d.TLS.Pins, d.TLS.VerifyNames = c.certPins, c.verifyNames
			}
		} else if leg.effectiveALPN() == "h2" {
			d.ALPN = "h2"
		}
		downLayout := c.stream.XHTTP
		if c.stream.IndependentDownloadLayout {
			downLayout = c.stream.DownloadXHTTP
		}
		d.HTTP.xhttpLayoutJSON = exportXHTTPLayout(downLayout)
		if downLayout.RequiresPacketUp() {
			// Xray validates the mode even for settings used only by the GET leg.
			d.HTTP.Mode = "packet-up"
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
	if c.stream.XHTTP == (streamtransport.XHTTPLayout{}) && x.Xmux == nil && x.PostBytes.Max == 0 && x.Interval.Max == 0 && x.Download == nil {
		return ""
	}
	encoded, _ := json.Marshal(x)
	return string(encoded)
}
