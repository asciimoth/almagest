package vless

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Xray's extra query parameter contains a JSON XHTTP settings object.
type xhttpExtra struct {
	PostBytes int               `json:"scMaxEachPostBytes,omitempty"`
	Interval  int               `json:"scMinPostsIntervalMs,omitempty"`
	Download  *downloadSettings `json:"downloadSettings,omitempty"`
}
type downloadSettings struct {
	Address  string       `json:"address"`
	Port     int          `json:"port"`
	Network  string       `json:"network"`
	Security string       `json:"security"`
	TLS      *downloadTLS `json:"tlsSettings,omitempty"`
	HTTP     struct {
		Host string `json:"host"`
		Path string `json:"path"`
	} `json:"xhttpSettings"`
}
type downloadTLS struct {
	ServerName string   `json:"serverName"`
	ALPN       []string `json:"alpn"`
}

func (c config) downloadSNI() string {
	if c.serverName != "" {
		return c.serverName
	}
	host, _, _ := net.SplitHostPort(c.address)
	return unscopedHost(host)
}

func (c *config) parseXHTTPExtra(value string) error {
	if !c.stream.Split() {
		return errors.New("extra: select a split XHTTP mode")
	}
	dec := json.NewDecoder(strings.NewReader(value))
	dec.DisallowUnknownFields()
	var x *xhttpExtra
	if err := dec.Decode(&x); err != nil || x == nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("extra: unsupported XHTTP settings")
	}
	if c.stream.Mode != "packet-up" && (x.PostBytes != 0 || x.Interval != 0) {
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
	if c.tlsEnabled {
		if d.TLS != nil {
			if len(d.TLS.ALPN) != 0 && !slices.Equal(d.TLS.ALPN, []string{"h2"}) {
				return errors.New("extra: download requires h2")
			}
			if d.TLS.ServerName != "" {
				host = d.TLS.ServerName
			}
		}
		if d.Security != "tls" || host != c.downloadSNI() {
			return errors.New("extra: download requires the same TLS identity")
		}
	} else if (d.Security != "" && d.Security != "none") || d.TLS != nil {
		return errors.New("extra: download security must match the upload")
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

func (c config) shareXHTTPExtra() string {
	var x xhttpExtra
	if c.stream.Mode == "packet-up" {
		x.PostBytes, x.Interval = c.stream.MaxPostBytes, c.stream.MinPostIntervalMS
	}
	if c.downloadAddress != "" || c.stream.DownloadHost != "" || c.stream.DownloadPath != "" {
		address := c.downloadAddress
		if address == "" {
			address = c.address
		}
		host, port, _ := net.SplitHostPort(address)
		n, _ := strconv.Atoi(port)
		d := &downloadSettings{Address: host, Port: n, Network: "xhttp", Security: "none"}
		if c.tlsEnabled {
			d.Security = "tls"
			d.TLS = &downloadTLS{c.downloadSNI(), []string{"h2"}}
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
