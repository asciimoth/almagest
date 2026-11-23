// Package streamtransport carries byte streams over graph-owned HTTP connections.
package streamtransport

import (
	"errors"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type Profile struct {
	Network, Host, Path, ServiceName, Mode string
}

func (p Profile) HTTP() bool { return p.Network == "ws" || p.Network == "grpc" || p.Network == "xhttp" }

func (p Profile) ALPN() string {
	if p.Network == "ws" {
		return "http/1.1"
	}
	if p.HTTP() {
		return "h2"
	}
	return ""
}

func (p Profile) Validate() error {
	switch p.Network {
	case "raw", "tcp":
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
	if p.Network == "xhttp" && p.Mode != "stream-one" {
		return errors.New("select XHTTP mode stream-one")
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
	if !p.HTTP() {
		return Profile{}
	}
	if u, err := p.endpoint(); err == nil {
		p.Host = strings.ToLower(u.Host)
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
