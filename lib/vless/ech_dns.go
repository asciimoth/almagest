package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	gonnectdns "github.com/asciimoth/gonnect/dns"
	"github.com/miekg/dns"
)

const (
	echBootstrapDNS = "bootstrap-dns"
	dohMediaType    = "application/dns-message"
)

var errECHBootstrapUnavailable = errors.New("ech: Bootstrap DNS is unavailable")

type echResolver struct {
	name, scheme, address, endpoint string
	tlsName                         string
}

func isECHBootstrap(value string) bool {
	_, source, prefixed := strings.Cut(value, "+")
	return value == echBootstrapDNS || prefixed && source == echBootstrapDNS && !strings.Contains(value, "://")
}

func isECHDiscovery(value string) bool {
	return isECHBootstrap(value) || strings.Contains(value, "://")
}

func validateECHSetting(value, inner string) error {
	if isECHDiscovery(value) {
		_, err := parseECHResolver(value, inner)
		return err
	}
	_, err := decodeECHConfigList(value)
	return err
}

func parseECHResolver(value, inner string) (echResolver, error) {
	name, endpoint := inner, value
	if first, rest, ok := strings.Cut(value, "+"); ok && !strings.Contains(first, "://") {
		name, endpoint = first, rest
	}
	if !validECHInnerName(name) {
		return echResolver{}, errors.New("ech: enter a DNS name for the HTTPS record lookup")
	}
	if endpoint == echBootstrapDNS {
		return echResolver{name: dns.Fqdn(strings.ToLower(name)), scheme: echBootstrapDNS}, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
		return echResolver{}, errors.New("ech: invalid resolver URL")
	}
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return echResolver{}, errors.New("ech: invalid bracketed resolver address")
		}
	} else if !validShareServerName(host) || strings.Contains(host, ":") {
		return echResolver{}, errors.New("ech: invalid resolver host")
	}
	port := u.Port()
	if port == "" && strings.HasSuffix(u.Host, ":") {
		return echResolver{}, errors.New("ech: invalid resolver port")
	}
	if port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return echResolver{}, errors.New("ech: invalid resolver port")
		}
	}
	r := echResolver{name: dns.Fqdn(strings.ToLower(name)), scheme: u.Scheme}
	switch u.Scheme {
	case "udp":
		if u.Path != "" || u.ForceQuery || u.RawQuery != "" {
			return echResolver{}, errors.New("ech: a UDP resolver URL only accepts a host and port")
		}
		if port == "" {
			port = "53"
		}
		r.address = net.JoinHostPort(host, port)
	case "https", "h2c":
		if u.Scheme == "https" {
			r.tlsName = unscopedHost(host)
		} else {
			u.Scheme = "http"
			if port == "" {
				// Xray's h2c form still uses the DoH default port.
				u.Host = net.JoinHostPort(host, "443")
			}
		}
		r.endpoint = u.String()
	default:
		return echResolver{}, errors.New("ech: use a udp://, https:// or h2c:// resolver URL")
	}
	return r, nil
}

// Discovery belongs to one client runtime and graph route. A lookup runs only
// when a carrier needs TLS, and an expired list cannot leave the cache.
type echDiscovery struct {
	resolver    echResolver
	resolverTLS *tls.Config
	bootstrap   gonnectdns.Interface
	gate        chan struct{}
	list        []byte
	expires     time.Time
}

func newECHDiscovery(base nodekit.NodeContext, value, inner string, bootstrap gonnectdns.Interface) (*echDiscovery, error) {
	if !isECHDiscovery(value) {
		return nil, nil
	}
	r, err := parseECHResolver(value, inner)
	if err != nil {
		return nil, err
	}
	d := &echDiscovery{resolver: r, gate: make(chan struct{}, 1)}
	if r.scheme == echBootstrapDNS {
		d.bootstrap = bootstrap
	}
	if r.tlsName != "" {
		policy, err := nodekit.ResolveTLSClientConfigForServer(base, "", r.tlsName)
		if err != nil {
			return nil, fmt.Errorf("ech: resolve the DoH TLS policy: %w", err)
		}
		if policy.Config.InsecureSkipVerify {
			return nil, errors.New("ech: the DoH TLS policy must verify the resolver certificate")
		}
		d.resolverTLS = policy.Config
		d.resolverTLS.ServerName = r.tlsName
	}
	return d, nil
}

func (c config) usesHTTPSResolver() bool {
	resolver, _ := parseECHResolver(c.echConfigList, c.tlsServerName())
	return resolver.tlsName != ""
}

func (c config) usesBootstrapDNS() bool {
	return isECHBootstrap(c.echConfigList) || c.effectiveDownloadAddress() != "" && isECHBootstrap(c.downloadECHConfigList)
}

func (d *echDiscovery) tlsConfig(ctx context.Context, upstream gonnect.Network, cfg *tls.Config) (*tls.Config, error) {
	if d == nil {
		return cfg, nil
	}
	select {
	case d.gate <- struct{}{}:
		defer func() { <-d.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A closed link invalidates even an unexpired result from that resolver.
	if d.resolver.scheme == echBootstrapDNS && !dnsnodes.DNSIsReady(d.bootstrap) {
		return nil, errECHBootstrapUnavailable
	}
	if !time.Now().Before(d.expires) {
		lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		list, ttl, err := d.lookup(lookup, upstream)
		if err := lookup.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("ech: HTTPS record lookup for %s: %w", d.resolver.name, err)
		}
		if d.resolver.scheme == echBootstrapDNS && !dnsnodes.DNSIsReady(d.bootstrap) {
			return nil, errECHBootstrapUnavailable
		}
		d.list, d.expires = list, time.Now().Add(time.Duration(ttl)*time.Second)
	}
	cfg = cfg.Clone()
	cfg.EncryptedClientHelloConfigList = d.list
	return cfg, nil
}

func (d *echDiscovery) lookup(ctx context.Context, upstream gonnect.Network) ([]byte, uint32, error) {
	r := d.resolver
	query := new(dns.Msg).SetQuestion(r.name, dns.TypeHTTPS)
	query.SetEdns0(dns.DefaultMsgSize, false)
	var reply []byte
	var age uint32
	var err error
	switch r.scheme {
	case echBootstrapDNS:
		reply, err = exchangeECHBootstrap(ctx, d.bootstrap, query)
	case "udp":
		reply, err = r.exchangeUDP(ctx, upstream, query)
	default:
		query.Id = 0
		reply, age, err = r.exchangeDoH(ctx, upstream, query, d.resolverTLS)
	}
	if err != nil {
		return nil, 0, err
	}
	return r.parseResponse(query, reply, age)
}

func (r echResolver) parseResponse(query *dns.Msg, reply []byte, age uint32) ([]byte, uint32, error) {
	var response dns.Msg
	if err := response.Unpack(reply); err != nil {
		return nil, 0, err
	}
	if !response.Response || response.Id != query.Id || response.Opcode != query.Opcode ||
		response.Truncated || len(response.Question) != 1 {
		return nil, 0, errors.New("invalid DNS response")
	}
	question := response.Question[0]
	if !strings.EqualFold(question.Name, r.name) || question.Qtype != dns.TypeHTTPS || question.Qclass != dns.ClassINET {
		return nil, 0, errors.New("DNS response does not match the HTTPS query")
	}
	if response.Rcode != dns.RcodeSuccess {
		return nil, 0, fmt.Errorf("DNS response code %d", response.Rcode)
	}
	var list []byte
	var ttl uint32
	var priority uint16
	for _, record := range response.Answer {
		https, ok := record.(*dns.HTTPS)
		if !ok || https.Hdr.Class != dns.ClassINET || !strings.EqualFold(https.Hdr.Name, r.name) ||
			https.Priority == 0 || (list != nil && https.Priority >= priority) {
			continue
		}
		for _, param := range https.Value {
			if ech, ok := param.(*dns.SVCBECHConfig); ok && validateECHConfigList(ech.ECH) == nil {
				list, ttl, priority = ech.ECH, https.Hdr.Ttl, https.Priority
				break
			}
		}
	}
	if list == nil {
		return nil, 0, errors.New("no usable ECH config list in the HTTPS answer")
	}
	if age != 0 && age >= ttl {
		return nil, 0, errors.New("expired HTTPS answer from the DoH resolver")
	}
	return list, ttl - age, nil
}

func exchangeECHBootstrap(ctx context.Context, upstream gonnectdns.Interface, query *dns.Msg) ([]byte, error) {
	// The DNS link uses Gonnect messages. Converting at the boundary keeps
	// EDNS and lets every transport share the HTTPS and ECH record parser.
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	request, err := gonnectdns.Unpack(wire)
	if err != nil {
		return nil, err
	}
	response, err := gonnectdns.Query(ctx, upstream, request)
	if err != nil {
		return nil, err
	}
	if response == nil {
		return nil, errors.New("empty DNS response")
	}
	return gonnectdns.Pack(response)
}

func (r echResolver) exchangeUDP(ctx context.Context, upstream gonnect.Network, query *dns.Msg) ([]byte, error) {
	wire, err := query.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := upstream.PacketDial(ctx, "udp", r.address)
	if err != nil {
		return nil, err
	}
	defer conn.Close() //nolint:errcheck
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if n, err := conn.Write(wire); err != nil {
		return nil, err
	} else if n != len(wire) {
		return nil, io.ErrShortWrite
	}
	buf := make([]byte, dns.MaxMsgSize)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func (r echResolver) exchangeDoH(ctx context.Context, upstream gonnect.Network, query *dns.Msg, resolverTLS *tls.Config) ([]byte, uint32, error) {
	wire, err := query.Pack()
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", dohMediaType)
	req.Header.Set("Content-Type", dohMediaType)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(r.scheme == "https")
	protocols.SetHTTP2(r.scheme == "https")
	protocols.SetUnencryptedHTTP2(r.scheme == "h2c")
	transport := &http.Transport{DialContext: upstream.Dial, Protocols: protocols, TLSClientConfig: resolverTLS.Clone()}
	defer transport.CloseIdleConnections()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close() //nolint:errcheck
	return readDoHResponse(resp)
}

func readDoHResponse(resp *http.Response) ([]byte, uint32, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("DoH server returned HTTP %d", resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != dohMediaType {
		return nil, 0, errors.New("invalid DoH response content type")
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, 0, err
	}
	if len(reply) > dns.MaxMsgSize {
		return nil, 0, errors.New("oversized DoH response")
	}
	age, _ := strconv.ParseUint(resp.Header.Get("Age"), 10, 32)
	return reply, uint32(age), nil
}
