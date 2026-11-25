// Package streamtransport carries byte streams over graph-owned connections.
package streamtransport

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type Profile struct {
	HTTP2, HTTP3                                      bool
	Headers, Method, EarlyDataHeaderName, GRPCMode    string
	MaxEarlyData                                      int
	DownloadALPN                                      string
	Xmux                                              Xmux
	Network, Host, Path, ServiceName, Mode            string
	DownloadHost, DownloadPath                        string
	MaxPostBytes, MinPostIntervalMS, MaxBufferedPosts int
}

func (p Profile) Raw() bool { return p.Network == "" || p.Network == "raw" || p.Network == "tcp" }
func (p Profile) HTTP() bool {
	return p.Network == "ws" || p.Network == "grpc" || p.Network == "xhttp" || p.Network == "httpupgrade" || p.Network == "http"
}

// UsesHTTP3 reports whether either active XHTTP leg requires a packet route.
func (p Profile) UsesHTTP3() bool {
	return p.Network == "xhttp" && (p.HTTP3 || p.Split() && p.DownloadALPN == "h3")
}

func (p Profile) httpMajor() int {
	if p.HTTP3 {
		return 3
	}
	return 2
}
func (p Profile) ALPN() string {
	if p.Network == "ws" || p.Network == "httpupgrade" || p.Network == "http" && !p.HTTP2 {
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
	if p.HTTP3 && p.Network != "xhttp" {
		return errors.New("HTTP/3 requires XHTTP")
	}
	switch p.Network {
	case "raw", "tcp", "quic":
		return nil
	case "ws", "xhttp", "grpc", "httpupgrade", "http":
	default:
		return errors.New("unsupported stream network")
	}
	if _, err := p.endpoint(); err != nil {
		return err
	}
	if p.Network == "grpc" {
		if p.GRPCMode != "" && p.GRPCMode != "gun" && p.GRPCMode != "multi" {
			return errors.New("select gRPC mode gun or multi")
		}
		parts := strings.Split(strings.TrimPrefix(p.ServiceName, "/"), "/")
		if strings.HasPrefix(p.ServiceName, "/") != (len(parts) > 1) {
			return errors.New("enter a service name or an absolute RPC path")
		}
		if len(parts) > 1 {
			method, multi, ok := strings.Cut(parts[len(parts)-1], "|")
			if ok {
				parts[len(parts)-1] = method
				parts = append(parts, multi)
			}
		}
		for _, part := range parts {
			if part == "" || url.PathEscape(part) != part {
				return errors.New("invalid gRPC service name or method")
			}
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
	if !strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#%\r\n") {
		return errors.New("enter an absolute HTTP path without a query or fragment")
	}
	if p.Network == "xhttp" {
		if p.DownloadALPN != "" && p.DownloadALPN != "h2" && p.DownloadALPN != "h3" {
			return errors.New("select h2 or h3 for the download ALPN")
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
		if _, err := down.endpoint(); err != nil {
			return err
		}
		if !strings.HasPrefix(down.Path, "/") || strings.ContainsAny(down.Path, "?#%\r\n") {
			return errors.New("enter an absolute download path without a query or fragment")
		}
	}
	if p.Network == "xhttp" && (p.Mode == "packet-up" || p.Mode == "auto") {
		if p.MaxBufferedPosts < 0 || p.MaxBufferedPosts > 256 {
			return errors.New("maximum buffered POST count must be between 1 and 256, or zero for the default")
		}
		if p.MinPostIntervalMS < 0 || p.MinPostIntervalMS > 60000 {
			return errors.New("POST interval must be between 0 and 60000 milliseconds")
		}
		if p.MaxPostBytes < 0 || p.MaxPostBytes > 1000000 {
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
	if p.HTTP3 || p.Network == "http" && p.HTTP2 {
		u.Scheme = "https"
	}
	u.Path = p.path()
	return u, nil
}

func (p Profile) path() string {
	switch p.Network {
	case "grpc":
		if strings.HasPrefix(p.ServiceName, "/") {
			single, multi, paired := strings.Cut(p.ServiceName, "|")
			if paired && p.GRPCMode == "multi" {
				return single[:strings.LastIndex(single, "/")+1] + multi
			}
			return single
		}
		if p.GRPCMode == "multi" {
			return "/" + p.ServiceName + "/TunMulti"
		}
		return "/" + p.ServiceName + "/Tun"
	case "xhttp":
		return strings.TrimSuffix(p.Path, "/") + "/"
	default:
		return p.Path
	}
}

// Active omits settings that have no effect on the current stream.
func (p Profile) Active() Profile {
	if p.Network == "quic" {
		return Profile{Network: "quic"}
	}
	if !p.HTTP() {
		return Profile{}
	}
	if u, err := p.endpoint(); err == nil {
		p.Host = strings.ToLower(u.Host)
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
	}
	if !p.Split() {
		p.DownloadHost, p.DownloadPath, p.DownloadALPN = "", "", ""
	} else {
		down := p.downloadProfile()
		p.DownloadALPN = down.ALPN()
		if u, err := down.endpoint(); err == nil {
			p.DownloadHost, p.DownloadPath = strings.ToLower(u.Host), u.Path
		}
	}
	if p.Network == "xhttp" && (p.Mode == "packet-up" || p.Mode == "auto") {
		p.MaxPostBytes = p.postSize()
		p.MaxBufferedPosts = p.bufferedPosts()
		p.MinPostIntervalMS = p.postIntervalMS()
	} else {
		p.MaxPostBytes, p.MinPostIntervalMS, p.MaxBufferedPosts = 0, 0, 0
	}
	if p.Network == "grpc" {
		p.ServiceName = p.path()
		p.Mode = ""
		p.Path = ""
	} else {
		p.ServiceName = ""
		p.Path = p.path()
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
	if p.DownloadALPN != "" {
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
	if p.MaxPostBytes > 0 {
		return p.MaxPostBytes
	}
	return 1000000
}

func (p Profile) postIntervalMS() int {
	if p.MinPostIntervalMS == 0 {
		return 30
	}
	return p.MinPostIntervalMS
}

func (p Profile) bufferedPosts() int {
	if p.MaxBufferedPosts == 0 {
		return 30
	}
	return p.MaxBufferedPosts
}
