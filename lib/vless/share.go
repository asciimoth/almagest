package vless

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/gofrs/uuid/v5"
)

// ShareOptions describes the peer-facing endpoint when TLS runs outside the node.
// On import LocalEndpoint is the already configured forwarder or wrapper address.
type ShareOptions struct {
	LocalEndpoint string  `json:"localEndpoint,omitempty"`
	Endpoint      string  `json:"endpoint,omitempty"`
	Security      string  `json:"security,omitempty"`
	SNI           string  `json:"sni,omitempty"`
	ALPN          string  `json:"alpn,omitempty"`
	ServerName    string  `json:"serverName,omitempty"`
	ShortID       *string `json:"shortId,omitempty"`
	Row           string  `json:"row,omitempty"`
}

type shareProfile struct {
	config
	id uuid.UUID
}

func parseShare(raw string) (shareProfile, error) {
	p := shareProfile{config: defaults(false)}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "vless" || u.Path != "" && u.EscapedPath() != "/" {
		return p, errors.New("link: enter a vless:// URI")
	}
	if !utf8.ValidString(u.Fragment) {
		return p, errors.New("label: invalid text")
	}
	id := u.User.Username()
	p.id, err = normalizeUserID(id)
	if _, password := u.User.Password(); password {
		return p, errors.New("UUID: user information must contain only an ID")
	}
	if err != nil {
		return p, fmt.Errorf("UUID: %w", err)
	}
	p.address, p.shareLabel = u.Host, u.Fragment
	if err := validateShareEndpoint(p.address); err != nil {
		return p, fmt.Errorf("endpoint: %w", err)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return p, errors.New("query: invalid URL encoding")
	}
	security := q.Get("security")
	p.tlsEnabled = security == "tls" || security == "reality"
	if security == "tls" {
		p.tlsFingerprint = "chrome"
	}
	if security == "reality" {
		p.security = security
		if !q.Has("fp") {
			return p, errors.New("fp: specify the REALITY client fingerprint")
		}
		p.serverName = u.Hostname()
	}
	if !p.tlsEnabled && security != "none" && (security != "" || q.Has("security")) {
		return p, errors.New("security: unsupported mode")
	}
	if q.Has("type") {
		p.stream.Network = q.Get("type")
		if strings.EqualFold(p.stream.Network, "xdrive") {
			return p, errXDriveUnsupported
		}
		switch p.stream.Network {
		case "tcp":
			p.stream.Network = "raw"
		case "mkcp":
			p.stream.Network = "kcp"
		case "websocket":
			p.stream.Network = "ws"
		case "splithttp":
			p.stream.Network = "xhttp"
		case "h2":
			p.stream.Network, p.alpn = "http", "h2"
		case "raw", "grpc", "ws", "xhttp", "quic", "http", "httpupgrade", "kcp":
		default:
			return p, errors.New("type: unsupported stream network")
		}
	}
	if p.stream.Raw() && q.Has("headerType") {
		p.stream.HeaderType = q.Get("headerType")
	}
	p.flow = q.Get("flow")
	if q.Has("encryption") {
		p.encryption = q.Get("encryption")
	}
	fields := make(map[string]any)
	for key, vals := range q {
		if len(vals) != 1 {
			return p, fmt.Errorf("%s: repeated field", key)
		}
		v := vals[0]
		keepWhitespace := key == "serviceName" || key == "seed" || key == "key" && p.stream.Network == "quic" ||
			key == "requestHeaders" || key == "rawHttpRequestHeaders" || key == "rawHttpResponseHeaders"
		if !utf8.ValidString(v) || !keepWhitespace && strings.TrimSpace(v) != v {
			return p, fmt.Errorf("%s: invalid text", key)
		}
		switch {
		case key == "type" || key == "security" || key == "flow" || key == "encryption":
		case key == "udpEnabled" || key == "muxPadding" || key == "reverseEnabled":
			switch v {
			case "true", "1":
				fields[key] = true
			case "false", "0":
				fields[key] = false
			default:
				return p, fmt.Errorf("%s: enter true or false", key)
			}
		case key == "muxMaxConnections" || key == "muxMaxStreams" || key == "rawHttpStatus" && p.stream.RawHTTP():
			n, err := strconv.Atoi(v)
			if err != nil {
				return p, fmt.Errorf("%s: enter an integer", key)
			}
			fields[key] = n
		case key == "packetEncoding" || key == "muxProtocol":
			fields[key] = v
		case key == "headerType" && p.stream.Raw() && (v == "none" || v == "http"):
		case p.stream.Network == "kcp" && (key == "seed" || key == "fm" || key == "headerType" && v != ""):
			// Parse the mKCP fields together below.
		case p.stream.Network == "kcp" && (key == "mtu" && v == "1350" || key == "tti" && v == "50"):
			// The mKCP runtime uses the default packet size and tick interval.
		case p.stream.Network == "quic" && key == "quicSecurity":
			p.stream.QUICPacket.Security = v
		case p.stream.Network == "quic" && key == "key":
			p.stream.QUICPacket.Key = v
		case p.stream.Network == "quic" && key == "headerType":
			p.stream.QUICPacket.HeaderType = v
		case key == "sni" && p.tlsEnabled:
			if !validShareServerName(v) {
				return p, errors.New("sni: enter a server name")
			}
			p.serverName = v
		case key == "alpn" && security == "tls":
			p.alpn = nodekit.NormalizeListText(v)
			if strings.ReplaceAll(p.alpn, "\n", ",") != v {
				return p, errors.New("alpn: enter comma-separated protocols")
			}
		case key == "alpn" && !p.tlsEnabled && (p.stream.Network == "xhttp" || p.stream.Network == "http") && (v == "http/1.1" || v == "h2"):
			p.alpn = v
		case key == "allowInsecure" && security == "tls" && (v == "0" || v == "false"):
		case key == "ech" && security == "tls":
			p.echConfigList = v
		case key == "fp" && security == "tls":
			p.tlsFingerprint, err = parseTLSFingerprint(v)
			if err != nil {
				return p, err
			}
		case key == "pcs" && security == "tls":
			p.certPins = v
		case key == "vcn" && security == "tls":
			p.verifyNames = v
		case key == "pbk" && security == "reality":
			p.publicKey = v
		case key == "pqv" && security == "reality":
			p.verifyKey = v
		case key == "sid" && security == "reality":
			p.shortID = v
		case key == "support-x25519mlkem768" && security == "reality":
			// Interpreted with the fingerprint below.
		case key == "spx" && security == "reality":
			if v != "/" {
				if v != "" {
					if _, err := url.ParseRequestURI(v); err != nil || !strings.HasPrefix(v, "/") {
						return p, errors.New("spx: enter a REALITY fallback path")
					}
				}
				p.realitySpiderX = v
			}
		case key == "fp" && security == "reality":
			// gRPC already defaults to the hybrid Chrome preset. A link can
			// also select it for generic Chrome on other REALITY transports.
			hybridChrome := p.stream.Network == "grpc"
			if q.Has("support-x25519mlkem768") {
				hybridChrome, err = strconv.ParseBool(q.Get("support-x25519mlkem768"))
				if err != nil {
					return p, errors.New("support-x25519mlkem768: enter true or false")
				}
			}
			if hybridChrome && v == "chrome" {
				v = realityFingerprints["chrome133"].shareName
			}
			p.fingerprint, err = parseRealityFingerprint(v)
			if err != nil {
				return p, err
			}
		case key == "host" && (p.stream.RawHTTP() || p.stream.HTTP() && p.stream.Network != "grpc"):
			p.stream.Host = v
		case key == "path" && (p.stream.RawHTTP() || p.stream.HTTP() && p.stream.Network != "grpc"):
			p.stream.Path = v
		case key == "authority" && p.stream.Network == "grpc":
			p.stream.Host = v
		case key == "serviceName" && p.stream.Network == "grpc":
			p.stream.ServiceName = v
		case key == "method" && p.stream.Network == "http":
			p.stream.Method = v
		case key == "requestHeaders" && (p.stream.Network == "ws" || p.stream.Network == "http" || p.stream.Network == "httpupgrade"):
			fields[key] = v
		case p.stream.RawHTTP() && (key == "rawHttpMethod" || key == "rawHttpPaths" || key == "rawHttpRequestHeaders" || key == "rawHttpResponseHeaders"):
			fields[key] = v
		case (key == "ed" || key == "eh") && p.stream.Network == "ws": // Parsed together below.
		case key == "mode" && p.stream.Network == "grpc" && (v == "gun" || v == "multi"):
			p.stream.GRPCMode = v
		case p.stream.Network == "xhttp" && (key == "extra" || key == "x_padding_bytes" || key == "xPaddingBytes"):
			// Parse after the outer TLS identity and mode.
		case key == "mode" && p.stream.Network == "xhttp":
			p.stream.Mode = v
		default:
			return p, fmt.Errorf("%s: unsupported for this profile", key)
		}
	}
	if p.echConfigList != "" {
		p.tlsFingerprint = "unsafe"
	}
	if q.Get("type") == "h2" && p.alpn != "h2" {
		return p, errors.New("alpn: type h2 requires HTTP/2")
	}
	if q.Has("packetEncoding") && !q.Has("udpEnabled") {
		fields["udpEnabled"] = true
	}
	if p.stream.Network == "ws" {
		size := q.Get("ed")
		if path, query, ok := strings.Cut(p.stream.Path, "?"); ok {
			var remaining []string
			found := false
			for field := range strings.SplitSeq(query, "&") {
				key, value, _ := strings.Cut(field, "=")
				if !isWSEarlyDataParam(key) {
					remaining = append(remaining, field)
					continue
				}
				if found || q.Has("ed") || q.Has("eh") {
					return p, errors.New("ed: repeated early data setting")
				}
				found = true
				size, err = url.QueryUnescape(value)
				if err != nil || size == "" {
					return p, errors.New("ed: invalid early data size")
				}
			}
			if found {
				p.stream.Path = path
				if len(remaining) != 0 {
					p.stream.Path += "?" + strings.Join(remaining, "&")
				}
			}
		}
		if size != "" || q.Has("ed") || q.Has("eh") {
			n, err := strconv.Atoi(size)
			if err != nil || n < 0 {
				return p, errors.New("ed: invalid early data size")
			}
			p.stream.MaxEarlyData = n
			p.stream.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			if q.Has("eh") {
				p.stream.EarlyDataHeaderName = q.Get("eh")
			}
		}
	}
	if p.stream.Network == "xhttp" {
		if !q.Has("mode") {
			p.stream.Mode = "auto"
		}
		if !p.tlsEnabled && p.alpn == "" {
			p.alpn = "http/1.1"
		}
		if err := p.parseXHTTPQuery(q); err != nil {
			return p, err
		}
	}
	if (p.stream.HTTP() || p.stream.RawHTTP()) && p.stream.Host == "" {
		p.stream.Host = p.defaultHTTPHost(u)
	}
	if p.stream.Network == "kcp" {
		err = parseMKCPShareMasks(&p.stream, q)
		if err != nil {
			return p, err
		}
	}
	p.config, err = p.withValues(fields, false)
	if err != nil {
		return p, err
	}
	return p, p.validate()
}

type mkcpShareFinalMask struct {
	UDP []streamtransport.MKCPMask `json:"udp"`
}

func parseMKCPShareMasks(p *streamtransport.Profile, q url.Values) error {
	header, seed := q.Get("headerType"), q.Get("seed")
	if header == "wechat-video" {
		header = "wechat"
	}
	if q.Has("fm") && (q.Has("seed") || header != "" && header != "none") {
		return errors.New("fm: specify either FinalMask or legacy mKCP fields")
	}
	var masks []streamtransport.MKCPMask
	switch {
	case q.Has("fm"):
		var fm mkcpShareFinalMask
		value := q.Get("fm")
		dec := json.NewDecoder(strings.NewReader(value))
		dec.DisallowUnknownFields()
		if !utf8.ValidString(value) || dec.Decode(&fm) != nil || dec.Decode(new(any)) != io.EOF || len(fm.UDP) == 0 {
			return errors.New("fm: enter an object with a non-empty UDP mask array")
		}
		masks = fm.UDP
	case header != "" && header != "none":
		if q.Has("seed") {
			if seed == "" {
				return errors.New("seed: omit the seed for unseeded legacy mKCP")
			}
			// The legacy packet header wraps the seeded packet.
			inner := streamtransport.MKCPMask{Type: "mkcp-legacy"}
			inner.Settings.Value = seed
			masks = append(masks, inner)
		}
		mask := streamtransport.MKCPMask{Type: "mkcp-legacy"}
		mask.Settings.Header = header
		masks = append(masks, mask)
	default:
		if !q.Has("seed") && header != "none" {
			return errors.New("fm: specify a legacy UDP mask or use headerType or seed")
		}
		if q.Has("seed") && seed == "" {
			return errors.New("seed: omit the seed for unseeded legacy mKCP")
		}
		p.MKCPSeed = seed
		return nil
	}
	if len(masks) == 1 && masks[0].Type == "mkcp-legacy" && masks[0].Settings.Header == "" &&
		masks[0].Settings.Password == "" && masks[0].Settings.Domains == nil && masks[0].Settings.Resolvers == nil {
		p.MKCPSeed = masks[0].Settings.Value
	} else {
		encoded, _ := json.Marshal(masks)
		p.MKCPMasks = string(encoded)
	}
	return nil
}

func isWSEarlyDataParam(key string) bool {
	name, err := url.QueryUnescape(key)
	return err == nil && name == "ed"
}

func (p shareProfile) defaultHTTPHost(u *url.URL) string {
	if p.stream.Network == "grpc" && p.security == "reality" {
		// Xray uses the dial address as authority for gRPC over REALITY.
		return net.JoinHostPort(unscopedHost(u.Hostname()), u.Port())
	}
	// Xray prefers the TLS server name. Without one, gRPC uses the
	// full dial address for an IP target and only the host for a DNS target.
	host := p.serverName
	if host == "" {
		host = unscopedHost(u.Hostname())
		if p.stream.Network == "grpc" && net.ParseIP(host) != nil {
			return net.JoinHostPort(host, u.Port())
		}
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func validShareServerName(name string) bool {
	if strings.Contains(name, ":") {
		return net.ParseIP(name) != nil
	}
	return name != "" && !strings.ContainsAny(name, "/\\@?#[]") && validHostText(name)
}

func validHostText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	})
}

func validateShareEndpoint(address string) error {
	if err := validateAddress(address, false); err != nil {
		return err
	}
	// The dial address must fit entirely in the URI authority. Escape a
	// literal percent sign here because a scoped IPv6 dial address uses %zone.
	u, err := url.Parse("//" + strings.ReplaceAll(address, "%", "%25"))
	if err != nil || u.User != nil || u.Host != address || !validHostText(address) {
		return errors.New("enter a host and port without user information or a path")
	}
	return nil
}

func (p shareProfile) preview(local string) (config, string, error) {
	c := p.config
	preview := c
	preview.stream.XHTTP.Headers, preview.stream.DownloadXHTTP.Headers = "", ""
	q := preview.shareQuery()
	for _, field := range []string{"requestHeaders", "rawHttpRequestHeaders", "rawHttpResponseHeaders", "key"} {
		if q.Has(field) {
			q.Set(field, "configured")
		}
	}
	if c.stream.XHTTP.Headers != "" && c.stream.Network == "xhttp" {
		q.Set("XHTTP upload headers", "configured")
	}
	if c.stream.DownloadXHTTP.Headers != "" && c.hasShareDownload() {
		q.Set("XHTTP download headers", "configured")
	}
	flow := c.flow
	if flow == "" {
		flow = "none"
	}
	summary := fmt.Sprintf("Endpoint: %s\nLabel: %s\nTransport: %s\nFlow: %s", c.address, c.shareLabel, c.stream.Network, flow)
	q.Del("type")
	q.Del("flow")
	if c.stream.Network == "kcp" {
		masks, _ := c.stream.MKCPMaskList()
		var formats []string
		prefix := "mkcp-legacy UDP mask "
		for _, mask := range masks {
			if mask.Type != "mkcp-legacy" {
				prefix = "UDP masks "
				formats = append(formats, mask.Type)
				continue
			}
			format := mask.Settings.Header
			if format == "" {
				format = "unseeded"
				if mask.Settings.Value != "" {
					format = "with seed"
				}
			}
			formats = append(formats, format)
		}
		q.Set("fm", prefix+strings.Join(formats, ", "))
	}
	for _, field := range slices.Sorted(maps.Keys(q)) {
		summary += fmt.Sprintf("\n%s: %s", field, q.Get(field))
	}
	if local == "" && c.tlsEnabled {
		summary += "\nTLS is handled by this node."
	}
	if c.usesBootstrapDNS() {
		summary += "\nECH uses the Bootstrap DNS port."
	}
	if local != "" {
		if c.echConfigList != "" || c.effectiveDownloadAddress() != "" && c.downloadECHConfigList != "" {
			return c, "", errors.New("localEndpoint: ECH requires built-in TLS")
		}
		if c.downloadAddress != "" && c.downloadAddress != c.address {
			return c, "", errors.New("localEndpoint: separate download address requires its own TLS forwarder")
		}
		if c.stream.Network == "quic" {
			return c, "", errors.New("V2Ray QUIC requires built-in TLS")
		}
		if c.runtimeStream().UsesHTTP3() {
			return c, "", errors.New("HTTP/3 requires built-in TLS")
		}
		if !c.tlsEnabled || c.security == "reality" || c.flow != "" && c.encryption == "none" {
			return c, "", errors.New("localEndpoint: external TLS requires ordinary TLS and either empty flow or VLESS Encryption")
		}
		if c.certPins != "" || c.verifyNames != "" || c.tlsFingerprint != "chrome" && c.tlsFingerprint != "" {
			return c, "", errors.New("localEndpoint: the node must apply the link's TLS fingerprint or certificate identity checks")
		}
		if err := validateShareEndpoint(local); err != nil {
			return c, "", fmt.Errorf("localEndpoint: %w", err)
		}
		summary += "\nExternal TLS: the configured wrapper or forwarder at " + local + " must provide the TLS settings above."
		if c.effectiveDownloadAddress() != "" && c.downloadSecurity != "" {
			download := c.downloadProfile()
			if c.downloadSecurity != "tls" || download.tlsServerName() != c.tlsServerName() || c.downloadCertPins != "" || c.downloadVerifyNames != "" ||
				c.downloadTLSFingerprint != "" && c.downloadTLSFingerprint != "chrome" {
				return c, "", errors.New("localEndpoint: independent download security requires a separate forwarder")
			}
			if alpn := download.effectiveALPN(); alpn != c.effectiveALPN() {
				c.stream.DownloadALPN = alpn
			}
			c.downloadSecurity, c.downloadServerName = "", ""
		}
		c.replaceShareEndpoint(local)
		alpn := c.effectiveALPN()
		c.tlsEnabled, c.serverName, c.alpn, c.tlsFingerprint = false, "", "", ""
		if c.stream.Network == "http" || c.stream.Network == "xhttp" {
			c.alpn = alpn
		}
		if err := c.validateProfile(); err != nil {
			return c, "", fmt.Errorf("localEndpoint: %w", err)
		}
	}
	return c, summary, nil
}

func (c config) shareQuery() url.Values {
	network := c.stream.Network
	if network == "raw" {
		network = "tcp"
	}
	q := url.Values{"type": {network}, "encryption": {c.encryption}, "security": {"none"}}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	set("flow", c.flow)
	if c.reverseEnabled {
		q.Set("reverseEnabled", "true")
	}
	if c.udpEnabled || c.packetEncoding != "" && c.packetEncoding != "native" {
		q.Set("udpEnabled", strconv.FormatBool(c.udpEnabled))
	}
	if c.packetEncoding != "native" {
		set("packetEncoding", c.packetEncoding)
	}
	if c.mux.Enabled() {
		q.Set("muxProtocol", c.mux.Protocol)
		q.Set("muxMaxConnections", strconv.Itoa(c.mux.Connections))
		q.Set("muxMaxStreams", strconv.Itoa(c.mux.Streams))
		if c.mux.Sing() && c.mux.Padding {
			q.Set("muxPadding", "true")
		}
	}
	if c.tlsEnabled {
		q.Set("security", "tls")
		set("sni", c.serverName)
		if c.security == "reality" {
			q.Set("security", "reality")
			set("pbk", c.publicKey)
			q.Set("sid", c.shortID)
			set("pqv", c.verifyKey)
			set("fp", realityFingerprints[c.fingerprint].shareName)
			set("spx", c.realitySpiderX)
		} else {
			set("alpn", strings.Join(nodekit.SplitListText(c.effectiveALPN()), ","))
			if c.echConfigList != "" || c.tlsFingerprint == "" && !c.server {
				q.Set("fp", "unsafe") // Explicit Go TLS preserves saved client profiles.
			} else {
				set("fp", c.tlsFingerprint)
			}
			set("pcs", c.certPins)
			set("vcn", c.verifyNames)
			set("ech", c.echConfigList)
		}
	}
	switch network {
	case "tcp":
		if c.stream.RawHTTP() {
			q.Set("headerType", "http")
			set("host", c.stream.Host)
			set("path", c.stream.Path)
			set("rawHttpMethod", c.rawHTTPMethod)
			set("rawHttpPaths", c.stream.RawHTTPPaths)
			set("rawHttpRequestHeaders", c.rawHTTPRequestHeaders)
			set("rawHttpResponseHeaders", c.stream.RawHTTPResponseHeaders)
			if c.stream.RawHTTPStatus != 0 && c.stream.RawHTTPStatus != http.StatusOK {
				q.Set("rawHttpStatus", strconv.Itoa(c.stream.RawHTTPStatus))
			}
		}
	case "quic":
		packet := c.stream.QUICPacket
		set("quicSecurity", packet.Security)
		set("key", packet.Key)
		set("headerType", packet.HeaderType)
	case "kcp":
		masks, _ := c.stream.MKCPMaskList()
		fm, _ := json.Marshal(mkcpShareFinalMask{UDP: masks})
		q.Set("fm", string(fm))
	case "grpc":
		set("authority", c.stream.Host)
		set("serviceName", c.stream.ServiceName)
		if c.stream.GRPCMode == "multi" {
			set("mode", "multi")
		}
	case "ws", "xhttp", "http", "httpupgrade":
		set("host", c.stream.Host)
		set("path", c.stream.Path)
		if network != "xhttp" {
			set("requestHeaders", c.stream.Headers)
		}
		if network == "http" {
			set("method", c.stream.Method)
			if !c.tlsEnabled && c.configuredStream().HTTP2 {
				q.Set("alpn", "h2")
			}
		}
		if network == "ws" && c.stream.MaxEarlyData > 0 {
			if strings.EqualFold(c.stream.EarlyDataHeaderName, "Sec-WebSocket-Protocol") {
				path, query, _ := strings.Cut(c.stream.Path, "?")
				path += "?ed=" + strconv.Itoa(c.stream.MaxEarlyData)
				if strings.Contains(c.stream.Path, "?") {
					path += "&" + query
				}
				set("path", path)
			} else {
				set("ed", strconv.Itoa(c.stream.MaxEarlyData))
				q.Set("eh", c.stream.EarlyDataHeaderName)
			}
		}
		if network == "xhttp" {
			if !c.tlsEnabled {
				set("alpn", c.effectiveALPN())
			}
			set("mode", c.stream.Mode)
			set("extra", c.shareXHTTPExtra())
		}
	}
	return q
}

// Move both carriers when the download uses the upload endpoint.
func (c *config) replaceShareEndpoint(address string) {
	if c.stream.Split() && c.downloadAddress == c.address {
		c.downloadAddress = address
	}
	c.address = address
}

func (p shareProfile) export(o ShareOptions) (string, error) {
	stream := p.configuredStream().Active()
	if stream.RawHTTP() {
		p.stream.Path, p.stream.RawHTTPPaths = stream.Path, stream.RawHTTPPaths
	}
	if p.stream.Network == "ws" {
		if _, query, ok := strings.Cut(p.stream.Path, "?"); ok {
			for field := range strings.SplitSeq(query, "&") {
				key, _, _ := strings.Cut(field, "=")
				if isWSEarlyDataParam(key) {
					return "", errors.New("path: the WebSocket share link reserves the ed query parameter for early data")
				}
			}
		}
	}
	if !p.tlsEnabled && p.downloadSecurity == "" && p.stream.Split() && p.downloadAddress != "" && p.downloadAddress != p.address && o.Security == "tls" {
		return "", errors.New("downloadAddress: external TLS requires a public download endpoint")
	}
	if p.tlsEnabled && p.security != "reality" && p.tlsConfig != "" {
		return "", errors.New("tlsConfig: a named TLS policy cannot be represented")
	}
	if p.effectiveDownloadAddress() != "" && p.downloadSecurity == "tls" && p.downloadTLSConfig != "" {
		return "", errors.New("downloadTLSConfig: a named TLS policy cannot be represented")
	}
	if o.Endpoint != "" {
		if p.downloadSecurity == "tls" && p.downloadServerName == "" && p.effectiveDownloadAddress() == p.address {
			p.downloadServerName = p.downloadProfile().tlsServerName()
		}
		if p.tlsEnabled && p.serverName == "" {
			// Moving the dial endpoint must preserve the certificate identity.
			original, _, err := net.SplitHostPort(p.address)
			if err != nil {
				return "", errors.New("endpoint: invalid configured address")
			}
			replacement, _, _ := net.SplitHostPort(o.Endpoint)
			original = unscopedHost(original)
			if unscopedHost(replacement) != original {
				p.serverName = original
			}
		}
		p.replaceShareEndpoint(o.Endpoint)
	}
	if !p.tlsEnabled {
		httpALPN := p.runtimeStream().ALPN()
		p.serverName, p.alpn = "", ""
		switch o.Security {
		case "none":
			if o.SNI != "" || o.ALPN != "" {
				return "", errors.New("security: TLS settings require TLS")
			}
			if p.stream.Network == "xhttp" || p.stream.Network == "http" && httpALPN == "h2" {
				p.alpn = httpALPN
			}
		case "tls":
			if o.Endpoint == "" || o.SNI == "" {
				return "", errors.New("external TLS: enter the public endpoint and SNI")
			}
			if !utf8.ValidString(o.ALPN) {
				return "", errors.New("alpn: invalid text")
			}
			p.tlsEnabled, p.serverName, p.alpn = true, o.SNI, nodekit.NormalizeListText(o.ALPN)
			p.tlsFingerprint, p.certPins, p.verifyNames = "chrome", "", ""
			if p.stream.Network == "http" {
				if p.alpn != "" && p.alpn != httpALPN {
					return "", errors.New("alpn: external HTTP carrier version differs")
				}
				p.alpn = httpALPN
			}
			if p.stream.Network == "xhttp" && p.alpn == "" {
				p.alpn = httpALPN
			}
		default:
			return "", errors.New("security: specify tls or none for the external endpoint")
		}
	} else if (o.Security != "" && o.Security != p.security) || o.SNI != "" || o.ALPN != "" {
		return "", errors.New("security: this profile uses built-in TLS")
	}
	if p.serverName != "" && !validShareServerName(p.serverName) {
		return "", errors.New("sni: enter a server name")
	}
	if err := p.validateProfile(); err != nil {
		return "", err
	}
	if err := validateShareEndpoint(p.address); err != nil {
		return "", fmt.Errorf("endpoint: %w", err)
	}
	if err := p.validate(); err != nil {
		return "", err
	}
	u := url.URL{Scheme: "vless", User: url.User(p.id.String()), Host: p.address, RawQuery: strings.ReplaceAll(p.shareQuery().Encode(), "+", "%20"), Fragment: p.shareLabel, RawFragment: strings.ReplaceAll(url.QueryEscape(p.shareLabel), "+", "%20")}
	return u.String(), nil
}
