// Package streamtransport carries byte streams over graph-owned connections.
package streamtransport

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

type Profile struct {
	QUICPacket                                        QUICPacketProfile
	HTTP1, HTTP2, HTTP3                               bool
	Headers, Method, EarlyDataHeaderName, GRPCMode    string
	MaxEarlyData                                      int
	HeaderType, MKCPSeed, MKCPMasks                   string
	DownloadALPN                                      string
	Xmux                                              Xmux
	XHTTP, DownloadXHTTP                              XHTTPLayout
	IndependentDownloadLayout                         bool
	Network, Host, Path, ServiceName, Mode            string
	DownloadHost, DownloadPath                        string
	MaxPostBytes, MinPostIntervalMS, MaxBufferedPosts int
	PostBytesRange, PostIntervalMSRange               LimitRange
	RawHTTPPaths, RawHTTPResponseHeaders              string
	RawHTTPStatus                                     int
	xhttpHTTPS, downloadHTTPS                         bool
}

// WithXHTTPSecurity sets the request schemes for the already configured
// carriers. Either TLS or REALITY selects HTTPS for that leg.
func (p Profile) WithXHTTPSecurity(upload, download bool) Profile {
	p.xhttpHTTPS, p.downloadHTTPS = upload, download
	return p
}

func (p Profile) Raw() bool     { return p.Network == "" || p.Network == "raw" || p.Network == "tcp" }
func (p Profile) RawHTTP() bool { return p.Raw() && p.HeaderType == "http" }
func (p Profile) HTTP() bool {
	return p.Network == "ws" || p.Network == "grpc" || p.Network == "xhttp" || p.Network == "httpupgrade" || p.Network == "http"
}

// UsesHTTP3 reports whether either active XHTTP leg requires a packet route.
func (p Profile) UsesHTTP3() bool {
	return p.Network == "xhttp" && (p.HTTP3 || p.Split() && p.DownloadALPN == "h3")
}

func (p Profile) httpMajor() int {
	if p.HTTP1 {
		return 1
	}
	if p.HTTP3 {
		return 3
	}
	return 2
}

func (p Profile) acceptsHTTPVersion(r *http.Request) bool {
	return r.ProtoMajor == p.httpMajor() && (!p.HTTP1 || r.ProtoMinor == 1)
}

func (p Profile) ALPN() string {
	if p.Network == "ws" || p.Network == "httpupgrade" || p.Network == "http" && !p.HTTP2 || p.HTTP1 {
		return "http/1.1"
	}
	if p.Network == "xhttp" && p.HTTP3 {
		return "h3"
	}
	if p.HTTP() {
		return "h2"
	}
	return ""
}

func (p Profile) Validate() error {
	if p.HTTP1 && (p.Network != "xhttp" || p.HTTP3) {
		return errors.New("HTTP/1.1 selection requires XHTTP without HTTP/3 on the same route")
	}
	if p.HTTP3 && p.Network != "xhttp" {
		return errors.New("HTTP/3 requires XHTTP")
	}
	switch p.Network {
	case "raw", "tcp":
		switch p.HeaderType {
		case "", "none":
			return nil
		case "http":
			_, err := p.rawHTTPSettings()
			return err
		default:
			return errors.New("select RAW header type none or http")
		}
	case "quic":
		return p.QUICPacket.validate()
	case "kcp":
		_, err := p.mkcpPacketMasks()
		return err
	case "ws", "xhttp", "grpc", "httpupgrade", "http":
	default:
		return errors.New("unsupported stream network")
	}
	endpoint, err := p.endpoint()
	if err != nil {
		return err
	}
	if p.Network == "grpc" {
		if p.GRPCMode != "" && p.GRPCMode != "gun" && p.GRPCMode != "multi" {
			return errors.New("select gRPC mode gun or multi")
		}
		return nil
	}
	if p.Network != "xhttp" {
		if _, err := p.requestHeaders(); err != nil {
			return err
		}
	}
	if p.Network == "ws" {
		if p.MaxEarlyData < 0 || p.MaxEarlyData > 16384 {
			return errors.New("WebSocket early data must be between 0 and 16384 bytes")
		}
		if p.EarlyDataHeaderName != "" && (!httpguts.ValidHeaderFieldName(p.EarlyDataHeaderName) || reservedHeader(p.EarlyDataHeaderName) && !strings.EqualFold(p.EarlyDataHeaderName, "Sec-WebSocket-Protocol")) {
			return errors.New("invalid early data header name")
		}
	}
	if p.Network == "http" {
		method := p.httpMethod()
		if !httpguts.ValidHeaderFieldName(method) {
			return errors.New("invalid HTTP method")
		}
		// HEAD has no response body. Ordinary HTTP/2 CONNECT has no path.
		if p.HTTP2 && (method == http.MethodHead || method == http.MethodConnect) {
			return errors.New("select an HTTP/2 method other than HEAD or CONNECT")
		}
	}
	if p.Network == "xhttp" {
		if err := p.XHTTP.validate(endpoint, p.Mode, p.HTTP1); err != nil {
			return err
		}
		if p.DownloadALPN != "" && p.DownloadALPN != "http/1.1" && p.DownloadALPN != "h2" && p.DownloadALPN != "h3" {
			return errors.New("select http/1.1, h2 or h3 for the download ALPN")
		}
		if err := p.Xmux.Validate(); err != nil {
			return err
		}
	}
	if p.Network == "xhttp" && p.Mode != "stream-one" && !p.Split() {
		return errors.New("select XHTTP mode auto, stream-one, stream-up or packet-up")
	}
	if p.Split() {
		down := p.downloadProfile()
		endpoint, err := down.endpoint()
		if err != nil {
			return err
		}
		if err := down.XHTTP.validate(endpoint, "", down.HTTP1); err != nil {
			return fmt.Errorf("XHTTP download layout: %w", err)
		}
	}
	if p.Network == "xhttp" && (p.Mode == "packet-up" || p.Mode == "auto") {
		if p.MaxBufferedPosts < 0 || p.MaxBufferedPosts > 256 {
			return errors.New("maximum buffered POST count must be between 1 and 256, or zero for the default")
		}
		interval := p.postIntervals()
		if interval.Min < 0 || interval.Min > interval.Max || interval.Max > 60000 {
			return errors.New("POST interval must be between 0 and 60000 milliseconds")
		}
		size := p.postSizes()
		if size.Min < 1 || size.Min > size.Max || size.Max > 1000000 {
			return errors.New("maximum POST size must be between 1 and 1000000 bytes, or zero for the default")
		}
	}
	return nil
}

func (p Profile) endpoint() (*url.URL, error) {
	// Use the HTTP wire representation for both the request and its route.
	host, err := httpguts.PunycodeHostPort(p.Host)
	if err != nil {
		return nil, errors.New("enter an HTTP host")
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.User != nil || strings.ContainsAny(host, "/?#@") {
		return nil, errors.New("enter an HTTP host")
	}
	// net/http removes an empty port when it creates the client request.
	u.Host = strings.TrimSuffix(host, ":")
	// The graph carrier already owns TLS. Keep the scheme in the HTTP/2
	// request consistent with the sing-box TLS transport.
	if p.HTTP3 || p.Network == "xhttp" && p.xhttpHTTPS || p.Network == "http" && p.HTTP2 {
		u.Scheme = "https"
	}
	target := p.Path
	if p.Network == "grpc" {
		target, err = p.grpcPath()
		if err != nil {
			return nil, err
		}
	}
	if !strings.HasPrefix(target, "/") || strings.ContainsRune(target, '#') || strings.ContainsFunc(target, unicode.IsControl) {
		return nil, errors.New("enter an absolute HTTP path with an optional query and no fragment")
	}
	route, err := url.ParseRequestURI(target)
	if err != nil || strings.ContainsRune(route.RawQuery, ' ') {
		return nil, errors.New("invalid HTTP request target")
	}
	if _, err := url.QueryUnescape(route.RawQuery); err != nil {
		return nil, errors.New("invalid HTTP query escape")
	}
	if p.Network == "xhttp" {
		x := p.XHTTP.defaults()
		if (x.Session == "path" || x.Sequence == "path") && !strings.HasSuffix(route.EscapedPath(), "/") {
			appendPath(route, "/")
		}
	}
	u.Path, u.RawPath, u.RawQuery, u.ForceQuery = route.Path, route.RawPath, route.RawQuery, route.ForceQuery
	return u, nil
}

func (p Profile) grpcPath() (string, error) {
	gun, multi, err := p.grpcPaths()
	if p.GRPCMode == "multi" {
		return multi, err
	}
	return gun, err
}

func (p Profile) grpcPaths() (gunPath, multiPath string, err error) {
	if !utf8.ValidString(p.ServiceName) || strings.ContainsFunc(p.ServiceName, unicode.IsControl) {
		return "", "", errors.New("invalid gRPC service name or method")
	}
	if !strings.HasPrefix(p.ServiceName, "/") {
		prefix := "/" + url.PathEscape(p.ServiceName) + "/"
		return prefix + "Tun", prefix + "TunMulti", nil
	}
	// Xray also accepts a custom method with an empty service name.
	service, methods := "", p.ServiceName[1:]
	if cut := strings.LastIndex(methods, "/"); cut >= 0 {
		service, methods = methods[:cut], methods[cut+1:]
	}
	gunMethod, multiMethod, paired := strings.Cut(methods, "|")
	if gunMethod == "" || paired && (multiMethod == "" || strings.Contains(multiMethod, "|")) {
		return "", "", errors.New("invalid gRPC method")
	}
	if !paired {
		multiMethod = gunMethod
	}
	parts := strings.Split(service, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	prefix := "/" + strings.Join(parts, "/") + "/"
	return prefix + url.PathEscape(gunMethod), prefix + url.PathEscape(multiMethod), nil
}

func appendPath(u *url.URL, suffix string) {
	if u.RawPath != "" {
		u.RawPath = u.EscapedPath() + suffix
	}
	u.Path += suffix
}

func matchesQuery(route, request *url.URL) bool {
	if route.RawQuery == "" && !route.ForceQuery {
		return true
	}
	return route.RawQuery == request.RawQuery && route.ForceQuery == request.ForceQuery
}

// ActiveListener returns the effective settings for comparing listeners.
// A gRPC listener with distinct methods uses both routes regardless of GRPCMode.
func (p Profile) ActiveListener() Profile {
	active := p.Active()
	if p.Network == "grpc" {
		if gun, multi, err := p.grpcPaths(); err == nil && gun != multi {
			active.ServiceName = gun + "|" + multi
			active.GRPCMode = ""
		}
	}
	return active
}

// Active omits settings that have no effect on the current stream.
func (p Profile) Active() Profile {
	if p.Network == "kcp" {
		return Profile{Network: "kcp", MKCPMasks: p.activeMKCPMasks()}
	}
	if p.Network == "quic" {
		return Profile{Network: "quic", QUICPacket: p.QUICPacket.active()}
	}
	if p.RawHTTP() {
		return p.activeRawHTTP()
	}
	if !p.HTTP() {
		return Profile{}
	}
	down := p.downloadProfile()
	p.HeaderType = ""
	p.RawHTTPPaths, p.RawHTTPResponseHeaders, p.RawHTTPStatus = "", "", 0
	p.MKCPSeed, p.MKCPMasks = "", ""
	p.QUICPacket = QUICPacketProfile{}
	if u, err := p.endpoint(); err == nil {
		p.Host = strings.ToLower(u.Host)
		p.Path = u.RequestURI()
	}
	if p.Network != "ws" {
		p.MaxEarlyData = 0
	}
	if p.MaxEarlyData == 0 {
		p.EarlyDataHeaderName = ""
	} else {
		p.EarlyDataHeaderName = http.CanonicalHeaderKey(p.EarlyDataHeaderName)
	}
	if p.Network != "http" {
		p.Method = ""
		p.HTTP2 = false
	} else {
		p.Method = p.httpMethod()
	}
	if p.Network != "grpc" || p.GRPCMode == "gun" {
		p.GRPCMode = ""
	}
	if p.Network != "ws" && p.Network != "http" && p.Network != "httpupgrade" {
		p.Headers = ""
	} else if p.Headers != "" {
		if h, err := p.requestHeaders(); err == nil {
			var normalized strings.Builder
			_ = h.Write(&normalized)
			p.Headers = normalized.String()
		}
	}
	if p.Network != "xhttp" {
		p.Xmux = Xmux{}
		p.XHTTP = XHTTPLayout{}
	} else {
		p.XHTTP = p.XHTTP.defaults()
	}
	if !p.Split() {
		p.DownloadHost, p.DownloadPath, p.DownloadALPN = "", "", ""
		p.DownloadXHTTP = XHTTPLayout{}
		p.IndependentDownloadLayout = false
	} else {
		p.DownloadXHTTP = down.XHTTP.defaults()
		p.IndependentDownloadLayout = p.DownloadXHTTP != p.XHTTP
		p.DownloadALPN = down.ALPN()
		if u, err := down.endpoint(); err == nil {
			p.DownloadHost, p.DownloadPath = strings.ToLower(u.Host), u.RequestURI()
		}
	}
	if p.Network == "xhttp" && (p.Mode == "packet-up" || p.Mode == "auto") {
		p.MaxPostBytes, p.PostBytesRange = activePostLimit(p.postSizes())
		p.MinPostIntervalMS, p.PostIntervalMSRange = activePostLimit(p.postIntervals())
		p.MaxBufferedPosts = p.bufferedPosts()
	} else {
		p.MaxPostBytes, p.MinPostIntervalMS = 0, 0
		p.PostBytesRange, p.PostIntervalMSRange, p.MaxBufferedPosts = LimitRange{}, LimitRange{}, 0
	}
	if p.Network == "grpc" {
		p.ServiceName = p.Path
		p.Mode = ""
		p.Path = ""
	} else {
		p.ServiceName = ""
		if p.Network != "xhttp" {
			p.Mode = ""
		}
	}
	return p
}

func (p Profile) Split() bool {
	return p.Network == "xhttp" && (p.Mode == "auto" || p.Mode == "stream-up" || p.Mode == "packet-up")
}

func (p Profile) downloadProfile() Profile {
	// A separate Xray route reads xmux from its own xhttpSettings. A
	// download route without nested xmux settings uses the defaults.
	p.Xmux = Xmux{}
	p.xhttpHTTPS = p.downloadHTTPS
	if p.IndependentDownloadLayout {
		p.XHTTP = p.DownloadXHTTP
	}
	if p.DownloadALPN != "" {
		p.HTTP1 = p.DownloadALPN == "http/1.1"
		p.HTTP3 = p.DownloadALPN == "h3"
	}
	if p.DownloadHost != "" {
		p.Host = p.DownloadHost
	}
	if p.DownloadPath != "" {
		p.Path = p.DownloadPath
	}
	return p
}

func (p Profile) postSize() int {
	return p.postSizes().Max
}

func activePostLimit(r LimitRange) (int, LimitRange) {
	if r.Min == r.Max {
		return r.Min, LimitRange{}
	}
	return 0, r
}

func (p Profile) postSizes() LimitRange {
	if p.PostBytesRange != (LimitRange{}) {
		return p.PostBytesRange
	}
	size := p.MaxPostBytes
	if size == 0 {
		size = 1000000
	}
	return LimitRange{Min: size, Max: size}
}

func (p Profile) postIntervals() LimitRange {
	if p.PostIntervalMSRange != (LimitRange{}) {
		return p.PostIntervalMSRange
	}
	interval := p.MinPostIntervalMS
	if interval == 0 {
		interval = 30
	}
	return LimitRange{Min: interval, Max: interval}
}

func (p Profile) bufferedPosts() int {
	if p.MaxBufferedPosts == 0 {
		return 30
	}
	return p.MaxBufferedPosts
}
