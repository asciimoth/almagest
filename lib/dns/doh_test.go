package dnsnodes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/gonnect/dns"
)

func TestDoHExchange(t *testing.T) {
	const callerID = 1234
	query := &dns.Message{ID: callerID, CheckingDisabled: true, Questions: []dns.Question{{Name: "host.test.", Class: 1, Type: dns.TypeA}}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != "POST" || r.Header.Get("Content-Type") != dnsMediaType || r.Header.Get("Accept") != dnsMediaType {
			t.Errorf("unexpected request: %s %s %v", r.Proto, r.Method, r.Header)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		msg, err := dns.Unpack(body)
		if err != nil || msg.ID != 0 || !msg.CheckingDisabled || len(msg.Questions) != 1 || msg.Questions[0] != query.Questions[0] {
			t.Errorf("invalid DNS request %v: %v", msg, err)
			return
		}
		w.Header().Set("Content-Type", dnsMediaType)
		msg.Response = true
		switch r.URL.Path {
		case "/status":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
			return
		case "/type":
			w.Header().Set("Content-Type", "text/plain")
		case "/malformed":
			_, _ = w.Write([]byte{0})
			return
		case "/large":
			_, _ = io.WriteString(w, strings.Repeat("x", 65536))
			return
		case "/question":
			msg.Questions[0].Name = "other.test."
		case "/unicode":
			msg.Questions[0].Name = "ho\u017ft.test."
		case "/case":
			msg.Questions[0].Name = "HOST.TEST."
			msg.RCode = dns.RCodeNameError
		case "/opcode":
			msg.Opcode++
		case "/id":
			msg.ID++
		case "/query":
			msg.Response = false
		case "/timeout":
			<-r.Context().Done()
			return
		case "/valid":
			msg.RCode = dns.RCodeNameError
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		wire, err := dns.Pack(msg)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(wire)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	for _, path := range []string{
		"status", "redirect", "type", "malformed", "large", "question", "unicode", "case",
		"opcode", "id", "query", "timeout", "valid", "fallback", "untrusted",
	} {
		t.Run(path, func(t *testing.T) {
			config := &tls.Config{RootCAs: pool}
			urls := []string{server.URL + "/" + path}
			timeout := 2 * time.Second
			switch path {
			case "valid":
				urls = append(urls, server.URL+"/unexpected")
			case "fallback":
				urls = []string{"udp://no-bootstrap.invalid", server.URL + "/status", server.URL + "/valid"}
			case "timeout":
				timeout = 100 * time.Millisecond
			case "untrusted":
				config.RootCAs = x509.NewCertPool()
			}
			client := defaultDNSClientFactory((&net.Dialer{}).DialContext, nil, nil, dns.ClientOptions{RequestTimeout: timeout}, config, urls...)
			defer CloseDNS(client)
			msg, err := dns.Query(t.Context(), client, query)
			if query.ID != callerID {
				t.Fatalf("client changed the request ID to %d", query.ID)
			}
			if path == "valid" || path == "fallback" || path == "case" {
				if err != nil || msg == nil || msg.ID != callerID || msg.RCode != dns.RCodeNameError {
					t.Fatalf("answer %v, error %v", msg, err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid response")
			} else if path == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		})
	}
}

// Closing the node-owned provider must cancel the HTTP stream even when the
// request context is still live and the server has sent no response headers.
func TestDoHCloseCancelsRequest(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	client := defaultDNSClientFactory((&net.Dialer{}).DialContext, nil, nil, dns.ClientOptions{}, &tls.Config{RootCAs: pool}, server.URL+"/dns-query")
	defer CloseDNS(client)
	done := make(chan error, 1)
	go func() {
		_, err := dns.Query(t.Context(), client, &dns.Message{Questions: []dns.Question{{Name: "host.test.", Class: 1, Type: dns.TypeA}}})
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("request failed before reaching server: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("request did not reach server")
	}
	CloseDNS(client)
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("query after close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("query still active")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("server stream still active")
	}
}

func TestDoHDialsOnlyBootstrapAddresses(t *testing.T) {
	const hostname = "resolver.invalid"
	bootstrap, err := NewStaticProvider(hostname+" A 192.0.2.8", 60)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseDNS(bootstrap)
	var addresses []string
	dialErr := errors.New("network unavailable")
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" {
			t.Fatalf("unexpected dial network %s", network)
		}
		addresses = append(addresses, address)
		return nil, dialErr
	}
	if _, err := dohDialer(dial, nil, time.Second)(t.Context(), "tcp", hostname+":443"); err == nil || len(addresses) != 0 {
		t.Fatalf("without bootstrap: dialed %v, error %v", addresses, err)
	}
	if _, err := dohDialer(dial, bootstrap, time.Second)(t.Context(), "tcp", hostname+":8443"); !errors.Is(err, dialErr) || len(addresses) != 1 || addresses[0] != "192.0.2.8:8443" {
		t.Fatalf("with bootstrap: dialed %v, error %v", addresses, err)
	}
}

// Count accepted host sockets, including connections that fail TLS before
// reaching an HTTP handler.
func TestDoHNeverFallsBackToHostDial(t *testing.T) {
	var accepted atomic.Int32
	host := httptest.NewUnstartedServer(http.NotFoundHandler())
	host.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	host.StartTLS()
	defer host.Close()
	hostAddr := host.Listener.Addr().String()
	_, port, err := net.SplitHostPort(hostAddr)
	if err != nil {
		t.Fatal(err)
	}
	blocked := errors.New("linked network rejected dial")
	var attempts atomic.Int32
	reject := func(_ context.Context, network, address string) (net.Conn, error) {
		attempts.Add(1)
		if network != "tcp" || address != hostAddr {
			t.Errorf("unexpected linked dial %s %s", network, address)
		}
		return nil, blocked
	}
	bootstrap, err := NewStaticProvider("localhost A 127.0.0.1", 60)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseDNS(bootstrap)
	for _, tc := range []struct {
		name      string
		dial      gonnect.Dial
		bootstrap dns.Interface
		endpoint  string
		want      error
		dials     int32
	}{
		{"no links", nil, nil, host.URL, dns.ErrNoDialer, 0},
		{"only bootstrap", nil, bootstrap, "https://localhost:" + port, dns.ErrNoDialer, 0},
		{"hostname without bootstrap", reject, nil, "https://localhost:" + port, nil, 0},
		{"IP on blocked network", reject, nil, host.URL, blocked, 1},
		{"both links on blocked network", reject, bootstrap, "https://localhost:" + port, blocked, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts.Store(0)
			client := defaultDNSClientFactory(tc.dial, tc.bootstrap, nil, dns.ClientOptions{}, nil, tc.endpoint+"/dns-query")
			defer CloseDNS(client)
			_, err := dns.Query(t.Context(), client, &dns.Message{Questions: []dns.Question{{Name: "test.", Type: dns.TypeA, Class: dns.ClassIN}}})
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("unexpected query result: %v", err)
			}
			if got := attempts.Load(); got != tc.dials {
				t.Errorf("linked dial attempts = %d, want %d", got, tc.dials)
			}
			if got := accepted.Load(); got != 0 {
				t.Errorf("host listener accepted %d connections", got)
			}
		})
	}
}

type dohTestSpawner struct {
	loopErr    error
	requestErr error
}

func (s dohTestSpawner) Spawn(work func(), _ string) (uint64, error) {
	if s.loopErr == nil {
		go work()
	}
	return 0, s.loopErr
}

func (s dohTestSpawner) SpawnWg(_ func(), _ *sync.WaitGroup, _ string) (uint64, error) {
	return 0, s.requestErr
}

func TestDoHWorkerAdmission(t *testing.T) {
	rejected := errors.New("worker rejected")
	client := defaultDNSClientFactory(nil, nil, dohTestSpawner{loopErr: rejected}, dns.ClientOptions{}, nil, "https://resolver.invalid/")
	defer CloseDNS(client)
	if DNSIsReady(client) {
		t.Fatal("client with no provider worker reported ready")
	}

	client = defaultDNSClientFactory(nil, nil, dohTestSpawner{requestErr: rejected}, dns.ClientOptions{}, nil, "https://resolver.invalid/")
	defer CloseDNS(client)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := dns.Query(ctx, client, &dns.Message{}); !errors.Is(err, rejected) {
		t.Fatalf("request error = %v, want worker rejection", err)
	}
}

func TestDoHMixedServersRejectNilRequest(t *testing.T) {
	client := defaultDNSClientFactory((&net.Dialer{}).DialContext, nil, nil, dns.ClientOptions{}, nil, "udp://127.0.0.1:53", "https://resolver.invalid/")
	defer CloseDNS(client)
	if _, err := dns.Query(t.Context(), client, nil); err == nil {
		t.Fatal("nil request accepted")
	}
}

func TestDoHRequestSizeLimit(t *testing.T) {
	// A message with a root-name private-use record has 23 bytes of wire overhead.
	query := &dns.Message{Additionals: []dns.Resource{{Name: ".", Type: 65280, Data: make([]byte, 65535-23)}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 65535 {
			t.Errorf("unexpected request size %d", r.ContentLength)
		}
		w.Header().Set("Content-Type", dnsMediaType)
		wire, err := dns.Pack(&dns.Message{Response: true})
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	if _, err := exchangeDoH(t.Context(), server.Client().Transport, server.URL, query); err != nil {
		t.Fatal(err)
	}
	query.Additionals[0].Data = append(query.Additionals[0].Data, 0)
	if _, err := exchangeDoH(t.Context(), server.Client().Transport, server.URL, query); err == nil {
		t.Fatal("oversized request accepted")
	}
}

func TestDoHResponseAge(t *testing.T) {
	const dnssecOK = 1 << 15
	record := dns.Resource{Name: "host.test.", Class: dns.ClassIN, Type: dns.TypeA, TTL: 60, Data: []byte{192, 0, 2, 1}}
	answer := dns.Message{
		Response:    true,
		Answers:     []dns.Resource{record},
		Authorities: []dns.Resource{record},
		Additionals: []dns.Resource{record, {Name: ".", Type: dnsTypeOPT, Class: 1232, TTL: dnssecOK}},
	}
	answer.Authorities[0].TTL = 5
	wire, err := dns.Pack(&answer)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Age", strings.TrimPrefix(r.URL.Path, "/"))
		w.Header().Set("Content-Type", dnsMediaType)
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	for _, tc := range []struct {
		age       string
		remaining uint32
	}{
		{"10", 50},
		{"5000000000", 0},
	} {
		msg, err := exchangeDoH(t.Context(), server.Client().Transport, server.URL+"/"+tc.age, &dns.Message{})
		if err != nil {
			t.Fatal(err)
		}
		if msg.Answers[0].TTL != tc.remaining || msg.Authorities[0].TTL != 0 ||
			msg.Additionals[0].TTL != tc.remaining || msg.Additionals[1].TTL != dnssecOK {
			t.Errorf("Age %s: incorrect record lifetimes or EDNS flags in %+v", tc.age, msg)
		}
	}
}
