package tornodes

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Lyrebird needs an explicit addr for IPv6 URL hosts and for domain names.
// tor-driver's authenticated outbound proxy accepts numeric destinations only.
func (b TorDriverBridge) webTunnelArgs() map[string]string {
	args := map[string]string{"url": b.WebTunnelURL}
	if b.WebTunnelAddr != "" {
		args["addr"] = b.WebTunnelAddr
	} else if u, err := url.Parse(b.WebTunnelURL); err == nil && strings.Contains(u.Hostname(), ":") {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		args["addr"] = net.JoinHostPort(u.Hostname(), port)
	}
	if b.WebTunnelVersion != "" {
		args["ver"] = b.WebTunnelVersion
	}
	return args
}

func (b TorDriverBridge) validateWebTunnel() error {
	u, err := url.Parse(b.WebTunnelURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(b.WebTunnelURL, "#") {
		return errors.New("WebTunnel requires an HTTPS URL without credentials, query, or fragment")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("invalid WebTunnel URL port")
	}
	ip, ipErr := netip.ParseAddr(u.Hostname())
	if ip.Zone() != "" {
		return errors.New("WebTunnel URL must not contain an IPv6 zone")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return errors.New("invalid WebTunnel URL port")
		}
	}
	if b.WebTunnelAddr != "" {
		ap, err := netip.ParseAddrPort(b.WebTunnelAddr)
		if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().IsUnspecified() {
			return errors.New("WebTunnel server address must be a numeric IP and nonzero port")
		}
	} else if ipErr != nil || ip.IsUnspecified() {
		return errors.New("set the WebTunnel server IP and port for this URL")
	}
	// Managed transport arguments must fit Tor's SOCKS5 username/password pair.
	size := -1
	for key, value := range b.webTunnelArgs() {
		if strings.ContainsAny(value, "\"#\\") || strings.IndexFunc(value, func(r rune) bool { return r <= 32 || r > 126 }) >= 0 {
			return errors.New("invalid character in WebTunnel bridge arguments")
		}
		size += len(key) + len(value) + strings.Count(value, ";") + 2
	}
	if size > 510 {
		return errors.New("WebTunnel bridge arguments exceed the SOCKS5 limit")
	}
	return nil
}
