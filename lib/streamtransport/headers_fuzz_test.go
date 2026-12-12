package streamtransport

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func FuzzHTTPRequestHeaders(f *testing.F) {
	for _, seed := range []struct{ network, lines string }{
		{"xhttp", "X-Relay: first\r\nX-Other: second"},
		{"xhttp", "X-Relay: first\nx-relay: second"},
		{"ws", "Sec-WebSocket-Protocol: early"},
		{"http", "Connection: upgrade"},
		{"http", "TE: trailers"},
		{"raw", "Host: relay.test"},
		{"raw", "Content-Length: 0"},
		{"grpc", "User-Agent: one\nUser-Agent: two"},
		{"grpc", "malformed"},
	} {
		f.Add(seed.network, seed.lines)
	}
	f.Fuzz(func(t *testing.T, network, lines string) {
		if len(lines) > 8192 {
			return
		}
		p := Profile{
			Network: network, Headers: lines, HTTP2: true,
			MaxEarlyData: 16, EarlyDataHeaderName: "Sec-WebSocket-Protocol",
		}
		head, err := p.requestHeaders()
		if err != nil {
			return
		}
		var canonical strings.Builder
		unique := true
		for name, values := range head {
			unique = unique && len(values) == 1
			if name != http.CanonicalHeaderKey(name) {
				t.Fatalf("noncanonical header name %q", name)
			}
			for _, value := range values {
				canonical.WriteString(name + ": " + value + "\n")
			}
		}
		p.Headers = canonical.String()
		got, err := p.requestHeaders()
		if err != nil || !maps.EqualFunc(got, head, slices.Equal) {
			t.Fatalf("canonical headers changed on reparse: %v", err)
		}
		if network == "xhttp" {
			strict, err := XHTTPHeaders(lines)
			if unique != (err == nil) || unique && !maps.EqualFunc(strict, head, slices.Equal) {
				t.Fatalf("XHTTP header parsing disagreed with canonical field counts: %v", err)
			}
		}
	})
}
