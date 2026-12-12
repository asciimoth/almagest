package vless

import (
	"bytes"
	"context"
	"io"
	"net"
	"slices"
	"testing"
	"testing/iotest"

	"github.com/gofrs/uuid/v5"
	wire "github.com/sagernet/sing-vmess/vless"
)

func FuzzVLESSClientDialResponse(f *testing.F) {
	for _, seed := range []struct {
		network, destination string
		response             []byte
	}{
		{"tcp", "backend.test:443", []byte{wire.Version, 0, 'r', 'e', 'p', 'l', 'y'}},
		{"tcp4", "192.0.2.1:53", []byte{wire.Version, 0}},
		{"tcp6", "[2001:db8::1]:443", []byte{wire.Version, 0, 'v', '6'}},
		{"tcp", "backend.test:443", []byte{wire.Version + 1, 0}},
		{"tcp", "backend.test:443", []byte{wire.Version, 2, 0x0a}},
		{"tcp", "invalid destination", nil},
		{"udp", "backend.test:53", nil},
		{"bad-network", "backend.test:443", nil},
	} {
		f.Add(seed.network, seed.destination, seed.response)
	}
	id := uuid.UUID{1, 2, 3}
	client, err := wire.NewClient(id.String(), "", nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, network, destination string, response []byte) {
		if len(network)+len(destination) > 1024 || len(response) > 16<<10 {
			return
		}
		run := func(input io.Reader) ([]byte, []byte, error) {
			raw := &inboundFuzzConn{input: input}
			n := clientNetwork{
				client: client, address: "proxy.test:443",
				upstream: &dialNetwork{dial: func(_ context.Context, gotNetwork, gotAddress string) (net.Conn, error) {
					if gotNetwork != "tcp" || gotAddress != "proxy.test:443" {
						t.Fatalf("unexpected carrier dial %q %q", gotNetwork, gotAddress)
					}
					return raw, nil
				}},
			}
			conn, err := n.Dial(t.Context(), network, destination)
			if err != nil {
				return bytes.Clone(raw.output.Bytes()), nil, err
			}
			defer conn.Close() //nolint:errcheck
			request := bytes.Clone(raw.output.Bytes())
			parsed, err := readRequest(bytes.NewReader(request))
			if err != nil || parsed.UUID != id {
				t.Fatalf("client emitted an invalid VLESS request: %v", err)
			}
			body, err := io.ReadAll(conn)
			return request, body, err
		}
		request, body, err := run(bytes.NewReader(response))
		fragmentedRequest, fragmentedBody, fragmentedErr := run(iotest.OneByteReader(bytes.NewReader(response)))
		if !slices.Equal(request, fragmentedRequest) || !bytes.Equal(body, fragmentedBody) ||
			(err == nil) != (fragmentedErr == nil) {
			t.Fatal("fragmentation changed client request or response acceptance")
		}
		if network == "tcp" && destination == "backend.test:443" && bytes.Equal(response, []byte{wire.Version, 0, 'r', 'e', 'p', 'l', 'y'}) &&
			(err != nil || string(body) != "reply") {
			t.Fatalf("valid response returned %q, %v", body, err)
		}
	})
}
