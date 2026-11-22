package dnsnodes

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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect/dns"

	"github.com/asciimoth/almagest/lib/nodekit"
)

const (
	maxDoHMessageSize = 65535
	dnsMediaType      = "application/dns-message"
	dnsTypeOPT        = 41
)

func isDoHServer(server string) bool {
	scheme, _, _ := strings.Cut(server, "://")
	return strings.EqualFold(scheme, "https")
}

func validateDoHAddress(u *url.URL) error {
	host := u.Hostname()
	if host == "" {
		return errors.New("empty DoH server hostname")
	}
	if strings.HasPrefix(u.Host, "[") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return errors.New("invalid bracketed DoH server IPv6 address")
		}
	} else if strings.Count(u.Host, ":") > 1 {
		return errors.New("DoH server IPv6 address must use brackets")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return errors.New("invalid DoH server port")
		}
	}
	return nil
}

type dohTransportClient struct {
	*dnsProvider
	transport *http.Transport
	legacy    []*dns.Client
}

func (c *dohTransportClient) Close() error {
	err := c.dnsProvider.Close()
	c.transport.CloseIdleConnections()
	for _, client := range c.legacy {
		_ = client.Close()
	}
	return err
}

func newDoHTransportClient(
	dial gonnect.Dial,
	bootstrap dns.Interface,
	spawner gonnect.Spawner,
	options dns.ClientOptions,
	config *tls.Config,
	servers []string,
) dns.Interface {
	timeout := options.RequestTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	c := &dohTransportClient{transport: &http.Transport{
		TLSClientConfig:     nodekit.CloneTLSClientConfig(config),
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: timeout,
		IdleConnTimeout:     30 * time.Second,
		DialContext:         dohDialer(dial, bootstrap, timeout),
	}}
	type exchange func(context.Context, *dns.Message) (*dns.Message, error)
	var exchanges []exchange
	for _, server := range servers {
		if isDoHServer(server) {
			exchanges = append(exchanges, func(ctx context.Context, msg *dns.Message) (*dns.Message, error) {
				return exchangeDoH(ctx, c.transport, server, msg)
			})
		} else {
			client := dns.NewClientWithOptions(dial, bootstrap, spawner, options, server)
			client.TLSConfig = nodekit.CloneTLSClientConfig(config)
			c.legacy = append(c.legacy, client)
			exchanges = append(exchanges, func(ctx context.Context, msg *dns.Message) (*dns.Message, error) {
				return dns.Query(ctx, client, msg)
			})
		}
	}
	c.dnsProvider = newDNSProviderWithSpawner(spawner, func(root context.Context, req dns.Request) {
		if req.Message == nil {
			sendDNSResponse(req, nil, errors.New("empty DNS request"))
			return
		}
		ctx, cancel := dnsRequestContext(root, req)
		defer cancel()
		ctx, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		var msg *dns.Message
		var err error
		for _, exchange := range exchanges {
			msg, err = exchange(ctx, req.Message)
			if err == nil || ctx.Err() != nil {
				break
			}
		}
		sendDNSResponse(req, msg, err)
	})
	return c
}

// Resolve only through the bootstrap link. The HTTP transport retains the URL
// hostname for TLS verification and the Host header.
func dohDialer(dial gonnect.Dial, bootstrap dns.Interface, timeout time.Duration) gonnect.Dial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if dial == nil {
			return nil, dns.ErrNoDialer
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return dial(ctx, network, address)
		}
		if bootstrap == nil {
			return nil, gonnect.NoSuchHost(host, "dns bootstrap")
		}
		ips, err := dns.NewResolver(bootstrap).LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		err = gonnect.NoSuchHost(host, "dns bootstrap")
		for _, ip := range ips {
			var conn net.Conn
			conn, err = dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
}

func exchangeDoH(ctx context.Context, transport http.RoundTripper, endpoint string, msg *dns.Message) (*dns.Message, error) {
	query := *msg
	query.ID = 0
	wire, err := dns.Pack(&query)
	if err != nil {
		return nil, err
	}
	if len(wire) > maxDoHMessageSize {
		return nil, errors.New("oversized DoH request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dnsMediaType)
	req.Header.Set("Accept", dnsMediaType)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("DoH server returned HTTP %d", resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != dnsMediaType {
		return nil, errors.New("invalid DoH response content type")
	}
	wire, err = io.ReadAll(io.LimitReader(resp.Body, maxDoHMessageSize+1))
	if err != nil {
		return nil, err
	}
	if len(wire) > maxDoHMessageSize {
		return nil, errors.New("oversized DoH response")
	}
	answer, err := dns.Unpack(wire)
	if err != nil {
		return nil, err
	}
	if !answer.Response || answer.ID != query.ID {
		return nil, errors.New("invalid DoH response header")
	}
	if answer.Opcode != query.Opcode || !slices.EqualFunc(answer.Questions, query.Questions, sameDoHQuestion) {
		return nil, errors.New("DoH response does not match DNS query")
	}
	answer.ID = msg.ID
	applyDoHResponseAge(answer, resp.Header.Get("Age"))
	return answer, nil
}

func sameDoHQuestion(a, b dns.Question) bool {
	left, right := strings.TrimSuffix(a.Name, "."), strings.TrimSuffix(b.Name, ".")
	if a.Type != b.Type || a.Class != b.Class || len(left) != len(right) {
		return false
	}
	// DNS folds ASCII letters only. All other wire octets must match exactly.
	for i := 0; i < len(left); i++ {
		if lowerASCII(left[i]) != lowerASCII(right[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// RFC 8484 section 5.1 requires clients to remove time spent in HTTP caches
// from DNS record lifetimes. The OPT pseudo-record uses its TTL field for flags.
func applyDoHResponseAge(answer *dns.Message, header string) {
	// ParseUint returns the maximum 32-bit value on overflow. Such a response
	// has outlived every DNS record it can contain.
	age, _ := strconv.ParseUint(header, 10, 32)
	if age == 0 {
		return
	}
	for _, section := range [][]dns.Resource{answer.Answers, answer.Authorities, answer.Additionals} {
		for i := range section {
			if section[i].Type != dnsTypeOPT {
				section[i].TTL -= min(section[i].TTL, uint32(age))
			}
		}
	}
}
