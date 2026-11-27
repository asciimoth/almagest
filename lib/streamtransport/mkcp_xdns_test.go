package streamtransport

import (
	"testing"
	"time"
)

func TestMKCPXDNSResolverAddress(t *testing.T) {
	for input, want := range map[string]string{
		"Resolver.test":                    "resolver.test:53",
		"127.0.0.1:5353":                   "127.0.0.1:5353",
		"2001:db8::1":                      "[2001:db8::1]:53",
		"udp://[fe80::1%25example]:005353": "[fe80::1%example]:5353",
	} {
		got, err := xdnsResolverAddress(input)
		if err != nil || got != want {
			t.Errorf("resolver %q = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"udp://2001:db8::1", "udp://invalid host", "udp://.", "udp://host:0", "udp://host/path"} {
		if got, err := xdnsResolverAddress(input); err == nil {
			t.Errorf("invalid resolver %q accepted as %q", input, got)
		}
	}
}

func TestMKCPXDNSFragmentOrder(t *testing.T) {
	server := xdnsServer{fragments: make(map[xdnsFragmentKey]*xdnsFragments)}
	now := time.Now()
	id := xdnsClientID{4, 8}
	fragment := func(nonce, index byte, body string) []byte {
		packet := make([]byte, xdnsFragmentHead)
		packet[xdnsClientIDSize] = xdnsFragmentFlag | xdnsDataNonce
		packet[xdnsClientIDSize+1] = nonce
		packet[xdnsDataHeader] = 1
		packet[xdnsDataHeader+1] = index
		packet[xdnsDataHeader+2] = 2
		return append(packet, body...)
	}
	for _, tc := range []struct {
		nonce, index byte
		body, want   string
	}{
		{1, 1, "world", ""},
		{1, 1, "duplicate", ""},
		{2, 0, "other", ""},
		{1, 0, "hello ", "hello world"},
		{2, 1, " packet", "other packet"},
	} {
		got := server.reassemble(now, id, fragment(tc.nonce, tc.index, tc.body))
		if string(got) != tc.want {
			t.Fatalf("fragment %d/%d returned %q, want %q", tc.nonce, tc.index, got, tc.want)
		}
	}
}
