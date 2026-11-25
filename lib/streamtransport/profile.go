// Package streamtransport carries byte streams over graph-owned connections.
package streamtransport

import (
	"errors"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type Profile struct {
	HTTP3                                             bool
	DownloadALPN                                      string
	Xmux                                              Xmux
	Network, Host, Path, ServiceName, Mode            string
	DownloadHost, DownloadPath                        string
	MaxPostBytes, MinPostIntervalMS, MaxBufferedPosts int
}

func (p Profile) Raw() bool  { return p.Network == "" || p.Network == "raw" || p.Network == "tcp" }
func (p Profile) HTTP() bool { return p.Network == "ws" || p.Network == "grpc" || p.Network == "xhttp" }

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
	if p.Network == "ws" {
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
	case "ws", "xhttp", "grpc":
	default:
		return errors.New("unsupported stream network")
	}
	if _, err := p.endpoint(); err != nil {
		return err
	}
	if p.Network == "grpc" {
		if p.ServiceName == "" || url.PathEscape(p.ServiceName) != p.ServiceName || strings.Contains(p.ServiceName, "/") {
			return errors.New("enter a gRPC service name")
		}
		return nil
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
	if p.HTTP3 {
		u.Scheme = "https"
	}
	u.Path = p.path()
	return u, nil
}

func (p Profile) path() string {
	switch p.Network {
	case "grpc":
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
		p.Mode = ""
		p.Path = ""
	} else {
		p.ServiceName = ""
		p.Path = p.path()
		if p.Network == "ws" {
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
