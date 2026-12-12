package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/gonnect"
	gonnectdns "github.com/asciimoth/gonnect/dns"
	"github.com/miekg/dns"
)

type echFuzzPacket struct {
	gonnect.PacketConn
	request, reply, record []byte
	mode                   uint8
	closed                 bool
	cancel                 context.CancelFunc
	closeCh                chan struct{}
	once                   sync.Once
}

type echFuzzReadyDNS struct {
	gonnectdns.Interface
	ready atomic.Bool
}

func (d *echFuzzReadyDNS) IsUp() (bool, error) { return d.ready.Load(), nil }

func (p *echFuzzPacket) Write(data []byte) (int, error) {
	p.request = bytes.Clone(data)
	if p.mode == 2 {
		return len(data) - 1, nil
	}
	if p.mode == 4 {
		return 0, io.ErrClosedPipe
	}
	return len(data), nil
}

func (p *echFuzzPacket) Read(dst []byte) (int, error) {
	if p.mode == 3 {
		return 0, io.ErrUnexpectedEOF
	}
	if p.mode == 8 {
		p.cancel()
		<-p.closeCh
		return 0, context.Canceled
	}
	reply := p.reply
	if p.mode == 1 {
		var query dns.Msg
		if err := query.Unpack(p.request); err != nil {
			return 0, err
		}
		var err error
		reply, err = echTestAnswer(&query, p.record, 60).Pack()
		if err != nil {
			return 0, err
		}
	}
	return copy(dst, reply), nil
}

func (p *echFuzzPacket) Close() error {
	p.once.Do(func() {
		p.closed = true
		if p.closeCh != nil {
			close(p.closeCh)
		}
	})
	return nil
}

func FuzzVLESSECHUDPExchange(f *testing.F) {
	encoded, err := echShareList([]tls.EncryptedClientHelloKey{newECHTestKey(f)})
	if err != nil {
		f.Fatal(err)
	}
	record, err := decodeECHConfigList(encoded)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		data []byte
		mode uint8
	}{{nil, 0}, {[]byte("bad DNS"), 0}, {nil, 1}, {nil, 2}, {nil, 3}, {nil, 4}, {nil, 5}, {nil, 6}, {nil, 8}} {
		f.Add(seed.data, seed.mode)
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > dns.MaxMsgSize+1 {
			return
		}
		packet := &echFuzzPacket{reply: data, record: record, mode: mode % 9, closeCh: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		packet.cancel = cancel
		dials := 0
		upstream := &echPacketRoute{packetDial: func(_ context.Context, network, address string) (gonnect.PacketConn, error) {
			if network != "udp" || address != "resolver.test:53" {
				t.Fatalf("unexpected DNS dial %q %q", network, address)
			}
			dials++
			if packet.mode == 5 {
				cancel()
			} else if packet.mode == 6 {
				return nil, gonnect.ErrUnsupported
			}
			return packet, nil
		}}
		resolver := echResolver{name: "inner.test.", scheme: "udp", address: "resolver.test:53"}
		discovery := &echDiscovery{resolver: resolver, gate: make(chan struct{}, 1)}
		base := &tls.Config{ServerName: "inner.test"}
		cfg, err := discovery.tlsConfig(ctx, upstream, base)
		if dials != 1 || packet.closed != (packet.mode != 6) ||
			(len(packet.request) == 0) != (packet.mode == 5 || packet.mode == 6) {
			t.Fatal("DNS lookup did not send a query and close its socket")
		}
		if packet.mode == 1 {
			if err != nil || cfg == base || !bytes.Equal(cfg.EncryptedClientHelloConfigList, record) ||
				len(base.EncryptedClientHelloConfigList) != 0 {
				t.Fatalf("valid DNS reply did not apply ECH: %v", err)
			}
			cached, err := discovery.tlsConfig(t.Context(), upstream, base)
			if err != nil || !bytes.Equal(cached.EncryptedClientHelloConfigList, record) || dials != 1 {
				t.Fatalf("cached ECH reply caused %d DNS dials: %v", dials, err)
			}
		} else if packet.mode != 0 && packet.mode != 7 && err == nil {
			t.Fatal("accepted a short write or failed read")
		} else if err == nil && validateECHConfigList(cfg.EncryptedClientHelloConfigList) != nil {
			t.Fatal("accepted an invalid ECH config list")
		}
	})
}

func FuzzVLESSECHUDPQueryPack(f *testing.F) {
	for _, name := range []string{"inner.test.", "bad..name", "a..", "\x00", "", "a."} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if len(name) > 4096 {
			return
		}
		query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
		_, packErr := query.Pack()
		packet := &echFuzzPacket{}
		dials := 0
		upstream := &echPacketRoute{packetDial: func(_ context.Context, network, address string) (gonnect.PacketConn, error) {
			if network != "udp" || address != "resolver.test:53" {
				t.Fatalf("unexpected DNS dial %q %q", network, address)
			}
			dials++
			return packet, nil
		}}
		resolver := echResolver{address: "resolver.test:53"}
		_, err := resolver.exchangeUDP(t.Context(), upstream, query)
		if packErr != nil {
			if err == nil || dials != 0 || packet.closed {
				t.Fatalf("invalid DNS query reached the resolver: %v", err)
			}
		} else if err != nil || dials != 1 || !packet.closed {
			t.Fatalf("packed DNS query was not sent and closed: %v", err)
		}
	})
}

func FuzzVLESSECHDoHExchange(f *testing.F) {
	encoded, err := echShareList([]tls.EncryptedClientHelloKey{newECHTestKey(f)})
	if err != nil {
		f.Fatal(err)
	}
	record, err := decodeECHConfigList(encoded)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		data []byte
		mode uint8
	}{{nil, 0}, {[]byte("bad DNS"), 0}, {nil, 1}, {nil, 2}, {nil, 3}, {nil, 4}} {
		f.Add(seed.data, seed.mode)
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > dns.MaxMsgSize+1 {
			return
		}
		mode %= 5
		service := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dohMediaType {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var query dns.Msg
			if query.Unpack(body) != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			response := data
			if mode != 0 {
				response, err = echTestAnswer(&query, record, 60).Pack()
				if err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
			}
			if mode == 2 {
				w.Header().Set("Content-Type", "text/plain")
			} else {
				w.Header().Set("Content-Type", dohMediaType)
			}
			if mode == 3 {
				w.Header().Set("Age", "60")
			}
			if mode == 4 {
				w.WriteHeader(http.StatusBadGateway)
			}
			_, _ = w.Write(response)
		}))
		service.Config.Protocols = new(http.Protocols)
		service.Config.Protocols.SetUnencryptedHTTP2(true)
		service.Start()
		defer service.Close()
		upstream := &dialNetwork{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "resolver.test:443" {
				return nil, errors.New("unexpected DoH dial")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", service.Listener.Addr().String())
		}}
		resolver := echResolver{name: "inner.test.", scheme: "h2c", endpoint: "http://resolver.test:443/dns-query"}
		list, ttl, err := (&echDiscovery{resolver: resolver, resolverTLS: &tls.Config{}}).lookup(t.Context(), upstream)
		if mode == 1 {
			if err != nil || !bytes.Equal(list, record) || ttl != 60 {
				t.Fatalf("valid DoH reply: ttl %d, error %v", ttl, err)
			}
		} else if mode >= 2 && err == nil {
			t.Fatal("accepted an invalid DoH response")
		} else if err == nil && (ttl == 0 || validateECHConfigList(list) != nil) {
			t.Fatal("accepted an invalid ECH config list")
		}
	})
}

func FuzzVLESSECHDoHTransport(f *testing.F) {
	for _, seed := range []struct{ name, endpoint string }{
		{"inner.test.", "http://resolver.test:443/dns-query"},
		{"bad..name", "http://resolver.test:443/dns-query"},
		{"inner.test.", ":"},
		{"inner.test.", "https://resolver.test/dns-query"},
	} {
		f.Add(seed.name, seed.endpoint)
	}
	f.Fuzz(func(t *testing.T, name, endpoint string) {
		if len(name)+len(endpoint) > 4096 {
			return
		}
		query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
		resolver := echResolver{scheme: "h2c", endpoint: endpoint}
		_, _, err := resolver.exchangeDoH(t.Context(), &gonnect.RejectNetwork{}, query, &tls.Config{})
		if err == nil {
			t.Fatal("DoH transport accepted an unreachable resolver")
		}
	})
}

func FuzzVLESSECHBootstrapExchange(f *testing.F) {
	encoded, err := echShareList([]tls.EncryptedClientHelloKey{newECHTestKey(f)})
	if err != nil {
		f.Fatal(err)
	}
	record, err := decodeECHConfigList(encoded)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		data []byte
		mode uint8
	}{{nil, 0}, {[]byte("bad DNS"), 0}, {nil, 1}, {nil, 2}, {nil, 3}} {
		f.Add(seed.data, seed.mode)
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > dns.MaxMsgSize+1 {
			return
		}
		mode %= 4
		provider := newECHTestDNS(t, func(request *gonnectdns.Message) (*gonnectdns.Message, error) {
			switch mode {
			case 1:
				return echBootstrapTestAnswer(t, request, "inner.test.", record, 60), nil
			case 2:
				return nil, nil
			case 3:
				return nil, io.ErrUnexpectedEOF
			default:
				return gonnectdns.Unpack(data)
			}
		})
		query := new(dns.Msg).SetQuestion("inner.test.", dns.TypeHTTPS)
		query.Id = 7
		wire, err := exchangeECHBootstrap(t.Context(), provider, query)
		if mode == 1 {
			if err != nil {
				t.Fatal(err)
			}
			list, ttl, err := (echResolver{name: "inner.test."}).parseResponse(query, wire, 0)
			if err != nil || !bytes.Equal(list, record) || ttl != 60 {
				t.Fatalf("valid bootstrap reply: ttl %d, error %v", ttl, err)
			}
		} else if mode >= 2 && err == nil {
			t.Fatal("accepted an empty or failed bootstrap response")
		} else if err == nil {
			var reply dns.Msg
			if reply.Unpack(wire) != nil {
				t.Fatal("accepted an invalid DNS response")
			}
		}
	})
}

func FuzzVLESSECHBootstrapQueryPack(f *testing.F) {
	for _, name := range []string{"inner.test.", "bad..name", "\x00", "", "a."} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if len(name) > 4096 {
			return
		}
		query := new(dns.Msg).SetQuestion(name, dns.TypeHTTPS)
		_, packErr := query.Pack()
		calls := 0
		provider := newECHTestDNS(t, func(*gonnectdns.Message) (*gonnectdns.Message, error) {
			calls++
			return nil, nil
		})
		_, err := exchangeECHBootstrap(t.Context(), provider, query)
		if err == nil {
			t.Fatal("bootstrap DNS accepted an empty response")
		}
		if packErr != nil && calls != 0 {
			t.Fatal("invalid query reached the bootstrap DNS provider")
		}
	})
}

func FuzzVLESSECHTLSBootstrapState(f *testing.F) {
	encoded, err := echShareList([]tls.EncryptedClientHelloKey{newECHTestKey(f)})
	if err != nil {
		f.Fatal(err)
	}
	record, err := decodeECHConfigList(encoded)
	if err != nil {
		f.Fatal(err)
	}
	for mode := range uint8(4) {
		f.Add(mode)
	}
	f.Fuzz(func(t *testing.T, mode uint8) {
		mode %= 4
		resolver := echResolver{name: "inner.test.", scheme: echBootstrapDNS}
		discovery := &echDiscovery{resolver: resolver, gate: make(chan struct{}, 1)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		base := &tls.Config{ServerName: "inner.test"}
		if mode == 0 {
			discovery.gate <- struct{}{}
			cancel()
			if _, err := discovery.tlsConfig(ctx, nil, base); !errors.Is(err, context.Canceled) {
				t.Fatalf("blocked lookup ignored cancellation: %v", err)
			}
			return
		}
		if mode == 1 {
			if _, err := discovery.tlsConfig(ctx, nil, base); !errors.Is(err, errECHBootstrapUnavailable) {
				t.Fatalf("detached bootstrap DNS was accepted: %v", err)
			}
			return
		}
		provider := &echFuzzReadyDNS{}
		provider.ready.Store(true)
		calls := 0
		provider.Interface = newECHTestDNS(t, func(request *gonnectdns.Message) (*gonnectdns.Message, error) {
			calls++
			answer := echBootstrapTestAnswer(t, request, resolver.name, record, 60)
			if mode == 2 {
				provider.ready.Store(false)
			}
			return answer, nil
		})
		discovery.bootstrap = provider
		cfg, err := discovery.tlsConfig(ctx, nil, base)
		if calls != 1 {
			t.Fatalf("bootstrap lookup sent %d queries", calls)
		}
		if mode == 2 {
			if !errors.Is(err, errECHBootstrapUnavailable) || cfg != nil || len(discovery.list) != 0 {
				t.Fatalf("detached bootstrap result was retained: %v", err)
			}
		} else if err != nil || cfg == base || !bytes.Equal(cfg.EncryptedClientHelloConfigList, record) {
			t.Fatalf("ready bootstrap DNS did not apply ECH: %v", err)
		}
	})
}

func FuzzVLESSECHDiscoverySetup(f *testing.F) {
	for _, seed := range []struct {
		value, inner string
		policy       uint8
	}{
		{"", "relay.test", 0},
		{"bootstrap-dns", "relay.test", 0},
		{"udp://resolver.test", "relay.test", 0},
		{"https://resolver.test/dns-query", "relay.test", 0},
		{"https://[example.com]/dns-query", "relay.test", 0},
		{"https://resolver.test/dns-query", "relay.test", 1},
		{"https://reject.test/dns-query", "relay.test", 0},
		{"https://resolver.test/dns-query", "bad/name", 0},
	} {
		f.Add(seed.value, seed.inner, seed.policy)
	}
	f.Fuzz(func(t *testing.T, value, inner string, policy uint8) {
		if len(value)+len(inner) > 4096 {
			return
		}
		base := &nodekit.Base{Runtime: downloadTLSRuntime{store: rejectingTLSFuzzPolicy{
			tlsSettingsFuzzPolicy{downloadTestPolicy{configFor: func(name string) tls.Config {
				return tls.Config{ServerName: name, InsecureSkipVerify: policy&1 != 0} //nolint:gosec
			}}},
		}}}
		usesHTTPS := (config{serverName: inner, echConfigList: value}).usesHTTPSResolver()
		d, err := newECHDiscovery(base, value, inner, nil)
		if err != nil {
			return
		}
		if usesHTTPS != (d != nil && d.resolver.tlsName != "") {
			t.Fatal("ECH resolver TLS classification differs from discovery setup")
		}
		if d == nil {
			if isECHDiscovery(value) {
				t.Fatal("ECH discovery setting did not create a resolver")
			}
			return
		}
		if !isECHDiscovery(value) || d.resolver.name == "" || d.gate == nil {
			t.Fatal("ECH discovery has an incomplete resolver")
		}
		if d.resolver.tlsName != "" && (d.resolverTLS == nil || d.resolverTLS.InsecureSkipVerify ||
			d.resolverTLS.ServerName != d.resolver.tlsName) {
			t.Fatal("DoH resolver did not retain a verifying TLS policy")
		}
	})
}

func FuzzVLESSDoHResponse(f *testing.F) {
	const dnsMessage = "application/dns-message"
	f.Add(uint16(200), dnsMessage, uint32(15), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), "Application/DNS-Message; charset=binary", ^uint32(0), uint8(1), []byte("dns"), uint32(dns.MaxMsgSize), false)
	f.Add(uint16(200), dnsMessage, uint32(0), uint8(2), []byte("dns"), uint32(dns.MaxMsgSize+2), false)
	f.Add(uint16(200), dnsMessage, uint32(42), uint8(3), []byte("dns"), uint32(0), true)
	f.Add(uint16(200), dnsMessage, uint32(42), uint8(3), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), dnsMessage+"; broken", uint32(0), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), "text/html", uint32(0), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(302), dnsMessage, uint32(0), uint8(0), []byte("dns"), uint32(0), false)

	f.Fuzz(func(t *testing.T, status uint16, contentType string, age uint32, ageForm uint8, data []byte, minSize uint32, failRead bool) {
		if len(contentType) > 512 || len(data) > 4096 {
			return
		}
		data = repeatFuzzPayload(data, int(minSize%(dns.MaxMsgSize+3)))
		source := bytes.NewReader(data)
		var body io.Reader = source
		if failRead {
			body = io.MultiReader(source, iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		resp := &http.Response{
			StatusCode: int(status),
			Header:     http.Header{"Content-Type": {contentType}},
			Body:       io.NopCloser(body),
		}
		wantAge := age
		switch ageForm % 4 {
		case 0:
			resp.Header.Set("Age", strconv.FormatUint(uint64(age), 10))
		case 1:
			resp.Header.Set("Age", "00"+strconv.FormatUint(uint64(age), 10))
		case 2:
			wantAge = 0
		case 3:
			resp.Header.Set("Age", "invalid")
			wantAge = 0
		}

		reply, gotAge, err := readDoHResponse(resp)
		media, _, mediaErr := mime.ParseMediaType(contentType)
		validHeader := status == http.StatusOK && mediaErr == nil && media == dnsMessage
		if validHeader && len(data) <= dns.MaxMsgSize && !failRead {
			if err != nil || !bytes.Equal(reply, data) || gotAge != wantAge || source.Len() != 0 {
				t.Fatalf("DoH reply = %d bytes, age %d, %v; want %d bytes and age %d", len(reply), gotAge, err, len(data), wantAge)
			}
			return
		}
		if err == nil || reply != nil || gotAge != 0 {
			t.Fatalf("rejected DoH response returned %d bytes, age %d, %v", len(reply), gotAge, err)
		}
		if !validHeader && source.Len() != len(data) {
			t.Fatal("read the body before validating the DoH response headers")
		}
		if validHeader && len(data) > dns.MaxMsgSize && len(data)-source.Len() != dns.MaxMsgSize+1 {
			t.Fatal("read beyond the DoH body size check")
		}
		if validHeader && len(data) <= dns.MaxMsgSize && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("body read failure returned %v", err)
		}
	})
}
