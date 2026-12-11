package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	gonnectdns "github.com/asciimoth/gonnect/dns"
	"github.com/miekg/dns"
)

func TestECHResolverShare(t *testing.T) {
	for _, value := range []string{
		"udp://127.0.0.1",
		"udp://[2001:db8::1]:5353",
		"https://resolver.test/dns-query",
		"https://resolver.test/path+bootstrap-dns",
		"config.test.+h2c://resolver.test:8080/dns-query",
	} {
		t.Run(value, func(t *testing.T) {
			p, err := parseShare(shareBase + "security=tls&sni=inner.test&ech=" + url.QueryEscape(value))
			if err != nil {
				t.Fatal(err)
			}
			export, err := p.export(ShareOptions{})
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(export)
			if err != nil || next.echConfigList != value || !next.sameRuntime(p.config) {
				t.Fatalf("resolver changed on share round trip: %q, %v", next.echConfigList, err)
			}
		})
	}
	for _, value := range []string{
		"tcp://127.0.0.1",
		"udp://127.0.0.1:0",
		"udp://127.0.0.1:99999",
		"udp://127.0.0.1/dns-query",
		"udp://2001:db8::1",
		"https://user@resolver.test/",
		"192.0.2.1+udp://resolver.test",
	} {
		if _, err := parseShare(shareBase + "security=tls&sni=inner.test&ech=" + url.QueryEscape(value)); err == nil {
			t.Errorf("accepted invalid resolver %q", value)
		}
	}
	domainLink := strings.Replace(shareBase, "[2001:db8::1]", "peer.test", 1)
	p, err := parseShare(domainLink + "security=tls&ech=" + url.QueryEscape("udp://127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := newECHDiscovery(nil, p.echConfigList, p.tlsServerName(), nil)
	if err != nil || d.resolver.name != "peer.test." {
		t.Fatalf("resolver did not use the peer hostname without SNI: %v", err)
	}
}

func TestECHBootstrapSetting(t *testing.T) {
	for _, tc := range []struct{ setting, inner, want string }{
		{"bootstrap-dns", "Inner.Test", "inner.test."},
		{"Config.Test.+bootstrap-dns", "inner.test", "config.test."},
		{"bootstrap-dns", "192.0.2.1", ""},
		{"+bootstrap-dns", "inner.test", ""},
	} {
		t.Run(tc.setting+"/"+tc.inner, func(t *testing.T) {
			resolver, err := parseECHResolver(tc.setting, tc.inner)
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted an invalid lookup name")
				}
				return
			}
			if err != nil || resolver.name != tc.want || resolver.scheme != echBootstrapDNS {
				t.Fatalf("resolver = %+v, %v", resolver, err)
			}
		})
	}

	for _, leg := range []string{"upload", "download"} {
		t.Run(leg+" share", func(t *testing.T) {
			const setting = "lookup.test+bootstrap-dns"
			raw := shareBase + "security=tls&sni=inner.test&ech=" + url.QueryEscape(setting)
			if leg == "download" {
				raw = shareBase + "type=xhttp&security=tls&sni=inner.test&mode=stream-up&extra=" + url.QueryEscape(
					`{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"tls","tlsSettings":{"echConfigList":"`+setting+`"}}}`)
			}
			p, err := parseShare(raw)
			if err != nil || !p.usesBootstrapDNS() {
				t.Fatalf("import did not select Bootstrap DNS: %v", err)
			}
			_, preview, err := p.preview("")
			if err != nil || !strings.Contains(preview, "ECH uses the Bootstrap DNS port") {
				t.Fatalf("preview omitted Bootstrap DNS: %v", err)
			}
			if _, _, err := p.preview("127.0.0.1:8443"); err == nil {
				t.Fatal("accepted external TLS for Bootstrap DNS ECH")
			}
			link, err := p.export(ShareOptions{})
			if err != nil {
				t.Fatal(err)
			}
			next, err := parseShare(link)
			if err != nil || next.echConfigList != p.echConfigList || next.downloadECHConfigList != p.downloadECHConfigList || !next.sameRuntime(p.config) {
				t.Fatalf("Bootstrap DNS changed on reimport: %v", err)
			}
		})
	}
}

func TestECHResolverSplitDownloadShare(t *testing.T) {
	const upload = "udp://resolver.test"
	const download = "lookup.test+https://resolver.test/dns-query"
	extra := `{"downloadSettings":{"network":"xhttp","address":"down.test","port":443,"security":"tls","tlsSettings":{"echConfigList":"` + download + `"}}}`
	link := shareBase + "security=tls&sni=inner.test&type=xhttp&mode=stream-up&ech=" + url.QueryEscape(upload) + "&extra=" + url.QueryEscape(extra)
	p, err := parseShare(link)
	if err != nil {
		t.Fatal(err)
	}
	export, err := p.export(ShareOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next, err := parseShare(export)
	if err != nil || next.echConfigList != upload || next.downloadECHConfigList != download || !next.sameRuntime(p.config) {
		t.Fatalf("split resolver settings changed on share round trip: %v", err)
	}
}

func TestECHResolverUsesDefaultTLSPolicy(t *testing.T) {
	for _, download := range []bool{false, true} {
		c := defaults(false)
		c.address, c.serverName = "127.0.0.1:443", "inner.test"
		c.tlsConfig, c.downloadTLSConfig = "upload", "download"
		if download {
			c.stream.Network, c.stream.Mode = "xhttp", "stream-up"
			c.downloadSecurity, c.downloadServerName = "tls", "download.test"
			c.downloadECHConfigList = "https://resolver.test/dns-query"
		} else {
			c.echConfigList = "https://resolver.test/dns-query"
		}
		s := settings{config: c, effectiveTLS: c.tlsConfig, effectiveDownloadTLS: c.downloadTLSConfig}
		if s.changed(storage.TlsConfigChanged{NameNew: "unrelated"}) {
			t.Fatalf("unrelated policy change restarted the resolver, download=%t", download)
		}
		if !s.changed(storage.TlsConfigChanged{NameNew: "default"}) {
			t.Fatalf("default TLS policy change did not refresh the resolver, download=%t", download)
		}
	}
}

func echTestRecord(t *testing.T) []byte {
	t.Helper()
	encoded, err := echShareList([]tls.EncryptedClientHelloKey{newECHTestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func echTestAnswer(query *dns.Msg, record []byte, ttl uint32) *dns.Msg {
	answer := new(dns.Msg).SetReply(query)
	if record != nil {
		answer.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: ttl},
			Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: record}},
		}}}
	}
	return answer
}

type echTestDNS struct{ requests chan gonnectdns.Request }

func (d echTestDNS) Requests() chan<- gonnectdns.Request { return d.requests }
func (echTestDNS) Close() error                          { return nil }

func newECHTestDNS(t *testing.T, handler func(*gonnectdns.Message) (*gonnectdns.Message, error)) gonnectdns.Interface {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	provider := echTestDNS{requests: make(chan gonnectdns.Request)}
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-provider.requests:
				msg, err := handler(req.Message)
				req.Reply <- gonnectdns.Response{Message: msg, Err: err}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return provider
}

func echBootstrapTestAnswer(t *testing.T, req *gonnectdns.Message, name string, record []byte, ttl uint32) *gonnectdns.Message {
	t.Helper()
	if !req.RecursionDesired || len(req.Questions) != 1 || req.Questions[0] != (gonnectdns.Question{
		Name: name, Type: dns.TypeHTTPS, Class: dns.ClassINET,
	}) {
		t.Errorf("unexpected ECH question: %+v", req)
	}
	query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
	query.Id = req.ID
	wire, err := echTestAnswer(query, record, ttl).Pack()
	if err != nil {
		t.Error(err)
		return nil
	}
	answer, err := gonnectdns.Unpack(wire)
	if err != nil {
		t.Error(err)
	}
	return answer
}

func TestECHBootstrapCache(t *testing.T) {
	record := echTestRecord(t)
	var queries atomic.Int32
	provider := newECHTestDNS(t, func(req *gonnectdns.Message) (*gonnectdns.Message, error) {
		queries.Add(1)
		return echBootstrapTestAnswer(t, req, "inner.test.", record, 60), nil
	})
	attachment := dnsnodes.NewDetachedDNS(provider)
	t.Cleanup(func() { dnsnodes.CloseDNS(attachment) })
	discovery, err := newECHDiscovery(nil, echBootstrapDNS, "inner.test", attachment)
	if err != nil {
		t.Fatal(err)
	}
	base := &tls.Config{}
	for range 2 {
		cfg, err := discovery.tlsConfig(t.Context(), &gonnect.RejectNetwork{}, base)
		if err != nil || !bytes.Equal(cfg.EncryptedClientHelloConfigList, record) {
			t.Fatalf("ECH config = %v, %v", cfg, err)
		}
	}
	if queries.Load() != 1 || len(base.EncryptedClientHelloConfigList) != 0 {
		t.Fatalf("queries = %d, base TLS config has %d ECH bytes", queries.Load(), len(base.EncryptedClientHelloConfigList))
	}
	dnsnodes.CloseDNS(attachment)
	if _, err := discovery.tlsConfig(t.Context(), &gonnect.RejectNetwork{}, base); !errors.Is(err, errECHBootstrapUnavailable) {
		t.Fatalf("discovery after detaching a cached resolver = %v", err)
	}
}

func TestECHBootstrapFailures(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"unavailable", "Bootstrap DNS is unavailable"},
		{"upstream error", "resolver offline"},
		{"empty response", "empty DNS response"},
		{"no ECH record", "no usable ECH config list"},
		{"wrong question", "DNS response does not match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var upstream gonnectdns.Interface
			if tc.name != "unavailable" {
				upstream = newECHTestDNS(t, func(req *gonnectdns.Message) (*gonnectdns.Message, error) {
					switch tc.name {
					case "upstream error":
						return nil, errors.New("resolver offline")
					case "empty response":
						return nil, nil
					case "no ECH record":
						return echBootstrapTestAnswer(t, req, "inner.test.", nil, 60), nil
					default:
						response := echBootstrapTestAnswer(t, req, "inner.test.", nil, 60)
						response.Questions[0].Name = "other.test."
						return response, nil
					}
				})
			}
			discovery, err := newECHDiscovery(nil, echBootstrapDNS, "inner.test", upstream)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := discovery.tlsConfig(t.Context(), &gonnect.RejectNetwork{}, &tls.Config{})
			if cfg != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("discovery = %v, %v, want %q", cfg, err, tc.want)
			}
		})
	}
}

type echPacketRoute struct {
	gonnect.RejectNetwork
	packetDial func(context.Context, string, string) (gonnect.PacketConn, error)
}

func (r echPacketRoute) PacketDial(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	return r.packetDial(ctx, network, address)
}

type echTestPacket struct {
	gonnect.PacketConn
	conn net.Conn
}

func (p echTestPacket) Read(b []byte) (int, error)  { return p.conn.Read(b) }
func (p echTestPacket) Write(b []byte) (int, error) { return p.conn.Write(b) }
func (p echTestPacket) Close() error                { return p.conn.Close() }

func echTestUDP(t *testing.T, name string, record []byte, ttl uint32) gonnect.PacketConn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close() //nolint:errcheck
		buf := make([]byte, 512)
		n, err := server.Read(buf)
		if err != nil {
			t.Error(err)
			return
		}
		var query dns.Msg
		if err := query.Unpack(buf[:n]); err != nil {
			t.Error(err)
			return
		}
		if len(query.Question) != 1 || query.Question[0] != (dns.Question{
			Name: name, Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET,
		}) {
			t.Errorf("unexpected question %v", query.Question)
			return
		}
		reply, err := echTestAnswer(&query, record, ttl).Pack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = server.Write(reply)
	}()
	return echTestPacket{conn: client}
}

func TestECHResolverExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, rotated := echTestRecord(t), echTestRecord(t)
		record, queries := first, 0
		upstream := &echPacketRoute{packetDial: func(_ context.Context, network, address string) (gonnect.PacketConn, error) {
			if network != "udp" || address != "resolver.test:53" {
				t.Fatalf("unexpected graph dial %s %s", network, address)
			}
			queries++
			return echTestUDP(t, "config.test.", record, 1), nil
		}}
		discovery, err := newECHDiscovery(nil, "config.test+udp://resolver.test", "inner.test", nil)
		if err != nil {
			t.Fatal(err)
		}
		base := &tls.Config{ServerName: "inner.test"}
		check := func(want []byte, count int) {
			t.Helper()
			cfg, err := discovery.tlsConfig(t.Context(), upstream, base)
			if err != nil || cfg == base || cfg.ServerName != "inner.test" ||
				!bytes.Equal(cfg.EncryptedClientHelloConfigList, want) || queries != count {
				t.Fatalf("unexpected TLS config or query count %d: %v", queries, err)
			}
		}
		check(first, 1)
		record = rotated
		check(first, 1)
		time.Sleep(time.Second)
		check(rotated, 2)
		time.Sleep(time.Second)
		n := clientNetwork{address: "carrier.test:443", upstream: upstream, tls: base, ech: discovery}
		for _, bad := range [][]byte{nil, {0, 0}} {
			record = bad
			_, err := n.Dial(t.Context(), "tcp", "target.test:443")
			if err == nil || !strings.Contains(err.Error(), "no usable ECH config list") {
				t.Fatalf("invalid HTTPS answer did not stop the carrier dial: %v", err)
			}
		}
		if queries != 4 || base.EncryptedClientHelloConfigList != nil {
			t.Fatalf("lookups = %d, base ECH list = %x", queries, base.EncryptedClientHelloConfigList)
		}
	})
}

func TestECHResolverCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, err := newECHDiscovery(nil, "udp://resolver.test", "inner.test", nil)
		if err != nil {
			t.Fatal(err)
		}
		firstClient, firstServer := net.Pipe()
		defer firstServer.Close() //nolint:errcheck
		queries := 0
		unavailable := errors.New("resolver unavailable")
		route := &echPacketRoute{packetDial: func(context.Context, string, string) (gonnect.PacketConn, error) {
			queries++
			if queries == 1 {
				return echTestPacket{conn: firstClient}, nil
			}
			return nil, unavailable
		}}
		first, cancelFirst := context.WithCancel(t.Context())
		defer cancelFirst()
		waiter, cancelWaiter := context.WithCancel(t.Context())
		defer cancelWaiter()
		cfg := &tls.Config{ServerName: "inner.test"}
		startLookup := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := d.tlsConfig(ctx, route, cfg)
				done <- err
			}()
			return done
		}
		firstDone := startLookup(first)
		synctest.Wait() // The first query is blocked on the resolver connection.
		waiterDone := startLookup(waiter)
		synctest.Wait()
		cancelWaiter()
		if err := <-waiterDone; !errors.Is(err, context.Canceled) || queries != 1 {
			t.Fatalf("canceling a waiting dial returned %v after %d queries", err, queries)
		}
		nextDone := startLookup(t.Context())
		synctest.Wait()
		cancelFirst()
		if err := <-firstDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceling the active DNS query returned %v", err)
		}
		if err := <-nextDone; !errors.Is(err, unavailable) || queries != 2 {
			t.Fatalf("next dial returned %v after %d queries", err, queries)
		}
		if _, err := firstServer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("canceled DNS connection stayed open: %v", err)
		}
	})
}

type lateECHPacket struct {
	gonnect.PacketConn
	wrote, closed atomic.Bool
}

func (p *lateECHPacket) Write(b []byte) (int, error) {
	p.wrote.Store(true)
	return len(b), nil
}

func (p *lateECHPacket) Read([]byte) (int, error) { return 0, io.EOF }
func (p *lateECHPacket) Close() error {
	p.closed.Store(true)
	return nil
}

func TestECHResolverClosesSocketReturnedAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := new(lateECHPacket)
	route := &echPacketRoute{packetDial: func(context.Context, string, string) (gonnect.PacketConn, error) {
		cancel()
		return socket, nil
	}}
	resolver := echResolver{address: "resolver.test:53"}
	query := new(dns.Msg).SetQuestion("inner.test.", dns.TypeHTTPS)
	_, err := resolver.exchangeUDP(ctx, route, query)
	if !errors.Is(err, context.Canceled) || socket.wrote.Load() || !socket.closed.Load() {
		t.Fatalf("late resolver socket returned %v, wrote = %t, closed = %t", err, socket.wrote.Load(), socket.closed.Load())
	}
}

func TestECHResolverStopsPacketCarriers(t *testing.T) {
	for _, p := range []streamtransport.Profile{
		{Network: "quic"},
		{Network: "xhttp", Mode: "stream-one", HTTP3: true, Host: "inner.test", Path: "/tunnel"},
	} {
		t.Run(p.Network, func(t *testing.T) {
			route := &echPacketRoute{packetDial: func(_ context.Context, network, addr string) (gonnect.PacketConn, error) {
				if network != "udp" || addr != "resolver.test:53" {
					t.Errorf("opened the carrier before ECH discovery: %s %s", network, addr)
					return nil, gonnect.ErrUnsupported
				}
				return echTestUDP(t, "inner.test.", nil, 0), nil
			}}
			d, err := newECHDiscovery(nil, "udp://resolver.test", "inner.test", nil)
			if err != nil {
				t.Fatal(err)
			}
			n := clientNetwork{stream: p, upstream: route, address: "carrier.test:443", tls: &tls.Config{ServerName: "inner.test"}, ech: d}
			if err := n.initTransportPools(nil, nil); err != nil {
				t.Fatal(err)
			}
			if n.quic != nil {
				t.Cleanup(n.quic.Close)
			}
			if n.httpPool != nil {
				t.Cleanup(n.httpPool.Close)
			}
			_, _, err = n.openTransport(t.Context())
			if err == nil || !strings.Contains(err.Error(), "no usable ECH config list") {
				t.Fatalf("expected the missing record to stop the carrier dial, got %v", err)
			}
		})
	}
}

func TestECHResolverPacketCarriers(t *testing.T) {
	for _, p := range []streamtransport.Profile{
		{Network: "quic"},
		{Network: "xhttp", Mode: "stream-one", HTTP3: true, Host: "example.com", Path: "/tunnel"},
	} {
		t.Run(p.Network, func(t *testing.T) {
			site := httptest.NewTLSServer(nil)
			defer site.Close()
			key := newECHTestKey(t)
			list, err := echShareList([]tls.EncryptedClientHelloKey{key})
			if err != nil {
				t.Fatal(err)
			}
			record, err := decodeECHConfigList(list)
			if err != nil {
				t.Fatal(err)
			}
			const inner = "example.com"
			roots := x509.NewCertPool()
			roots.AddCert(site.Certificate())
			base := &nodekit.Base{Runtime: downloadTLSRuntime{store: downloadTestPolicy{
				configFor: func(name string) tls.Config { return tls.Config{RootCAs: roots, ServerName: name} },
			}}}
			c := defaults(false)
			c.stream, c.serverName, c.echConfigList = p, inner, "config.test+udp://resolver.test"
			clientTLS, _, err := c.tlsSettings(base)
			if err != nil {
				t.Fatal(err)
			}
			d, err := newECHDiscovery(base, c.echConfigList, c.tlsServerName(), nil)
			if err != nil {
				t.Fatal(err)
			}
			netw := gonnect.NewLoopbackNetwork()
			defer netw.Close() //nolint:errcheck
			route := &echPacketRoute{packetDial: func(ctx context.Context, network, addr string) (gonnect.PacketConn, error) {
				if network == "udp" && addr == "resolver.test:53" {
					return echTestUDP(t, "config.test.", record, 10), nil
				}
				return netw.PacketDial(ctx, network, addr)
			}}
			serverTLS := &tls.Config{
				Certificates: site.TLS.Certificates, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key},
				VerifyConnection: func(state tls.ConnectionState) error {
					if state.ServerName != inner {
						return errors.New("unexpected server name " + state.ServerName)
					}
					return requireECH(state)
				},
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			serve := p.ServeHTTP3
			if p.Network == "quic" {
				serve = p.ServeV2RayQUIC
			}
			ready, done := make(chan net.Addr, 1), make(chan error, 1)
			go func() {
				done <- serve(ctx, netw, "127.0.0.1:0", serverTLS, 2, time.Second,
					func(addr net.Addr) { ready <- addr }, func(_ context.Context, conn net.Conn) { _, _ = io.Copy(conn, conn) })
			}()
			var address string
			select {
			case addr := <-ready:
				address = addr.String()
			case err := <-done:
				t.Fatalf("packet listener stopped before readiness: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			defer func() {
				cancel()
				if err := <-done; !errors.Is(err, ctx.Err()) {
					t.Errorf("stop packet listener: %v", err)
				}
			}()
			n := clientNetwork{stream: p, upstream: route, address: address, tls: clientTLS, ech: d}
			if err := n.initTransportPools(nil, nil); err != nil {
				t.Fatal(err)
			}
			if n.quic != nil {
				defer n.quic.Close()
			}
			if n.httpPool != nil {
				defer n.httpPool.Close()
			}
			conn, closeConn, err := n.openTransport(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer closeConn()
			deadline, _ := ctx.Deadline()
			if err := conn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			const payload = "first payload"
			if _, err := io.WriteString(conn, payload); err != nil {
				t.Fatal(err)
			}
			var reply [len(payload)]byte
			if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != payload {
				t.Fatalf("echo = %q, %v", reply, err)
			}
		})
	}
}

func TestECHResolverDoH(t *testing.T) {
	for _, scheme := range []string{"h2c", "https"} {
		t.Run(scheme, func(t *testing.T) { testECHResolverDoH(t, scheme) })
	}
}

func testECHResolverDoH(t *testing.T, scheme string) {
	t.Helper()
	record := echTestRecord(t)
	host := "resolver.test"
	if scheme == "https" {
		host = "example.com" // The certificate installed by httptest.StartTLS.
	}
	address := net.JoinHostPort(host, "443")
	authority := address
	if scheme == "https" {
		authority = host
	}
	service := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.Host != authority ||
			r.URL.Path != "/dns+query" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Errorf("unexpected DoH request %s %s %s%s", r.Proto, r.Method, r.Host, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(r.Body)
		var query dns.Msg
		if err != nil || query.Unpack(data) != nil || query.Id != 0 || len(query.Question) != 1 ||
			query.Question[0] != (dns.Question{Name: "inner.test.", Qtype: dns.TypeHTTPS, Qclass: dns.ClassINET}) {
			t.Errorf("unexpected DoH query %v", query.Question)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, err := echTestAnswer(&query, record, 20).Pack()
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Age", r.URL.Query().Get("age"))
		_, _ = w.Write(wire)
	}))
	defer service.Close()
	var base nodekit.NodeContext
	if scheme == "https" {
		service.EnableHTTP2 = true
		service.StartTLS()
		roots := x509.NewCertPool()
		roots.AddCert(service.Certificate())
		base = &nodekit.Base{Runtime: downloadTLSRuntime{store: downloadTestPolicy{
			configFor: func(name string) tls.Config {
				if name != host {
					t.Errorf("resolved the DoH policy for %q, want %q", name, host)
				}
				return tls.Config{RootCAs: roots, ServerName: name}
			},
		}}}
	} else {
		service.Config.Protocols = new(http.Protocols)
		service.Config.Protocols.SetUnencryptedHTTP2(true)
		service.Start()
	}
	route := &dialNetwork{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != address {
			return nil, errors.New("unexpected DoH dial: " + network + " " + addr)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", service.Listener.Addr().String())
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	endpoint := scheme + "://" + host + "/dns+query?age="
	d, err := newECHDiscovery(base, endpoint+"8", "inner.test.", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ttl, err := d.lookup(ctx, route)
	if err != nil || !bytes.Equal(got, record) || ttl != 12 {
		t.Fatalf("DoH list %x, TTL %d: %v", got, ttl, err)
	}
	expired, err := newECHDiscovery(base, endpoint+"20", "inner.test.", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := expired.lookup(ctx, route); err == nil || !strings.Contains(err.Error(), "expired HTTPS answer") {
		t.Fatalf("accepted an expired DoH answer: %v", err)
	}
}

func TestECHResolverRejectsUntrustedDoH(t *testing.T) {
	resolver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("sent a DNS query before authenticating the DoH peer")
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer resolver.Close()
	address := resolver.Listener.Addr().String()
	route := &dialNetwork{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "untrusted-resolver.test:443" {
			return nil, errors.New("unexpected DoH route: " + network + " " + addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	d, err := newECHDiscovery(nil, "https://untrusted-resolver.test/dns-query", "inner.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var certErr *tls.CertificateVerificationError
	if _, err := d.tlsConfig(t.Context(), route, &tls.Config{ServerName: "inner.test"}); !errors.As(err, &certErr) {
		t.Fatalf("expected DoH certificate verification to fail, got %v", err)
	}
}
