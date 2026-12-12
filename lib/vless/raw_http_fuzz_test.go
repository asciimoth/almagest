package vless

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/asciimoth/almagest/lib/streamtransport"
)

func FuzzVLESSRawHTTPResponse(f *testing.F) {
	const response = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Expected: yes\r\n\r\nresponse payload"
	for _, seed := range [][]byte{
		[]byte(response),
		[]byte("HTTP/1.1 404 Not Found\r\n\r\n"),
		[]byte("HTTP/1.0 200 OK\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Expected: no\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"),
		[]byte("bad response"),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		profile := streamtransport.Profile{Network: "raw", HeaderType: "http", Host: "relay.test", Path: "/probe", RawHTTPResponseHeaders: "X-Expected: yes"}
		run := func(input io.Reader) ([]byte, []byte, error) {
			raw := &inboundFuzzConn{input: input}
			client, err := profile.RawHTTPClient(raw)
			if err != nil {
				t.Fatal(err)
			}
			const request = "outbound payload"
			if n, err := client.Write([]byte(request)); err != nil || n != len(request) {
				t.Fatalf("RAW HTTP request write = %d, %v", n, err)
			}
			body, readErr := io.ReadAll(client)
			return bytes.Clone(raw.output.Bytes()), body, readErr
		}
		wire, body, err := run(bytes.NewReader(data))
		fragmentedWire, fragmentedBody, fragmentedErr := run(iotest.OneByteReader(bytes.NewReader(data)))
		if !bytes.Equal(wire, fragmentedWire) || !bytes.Equal(body, fragmentedBody) || (err == nil) != (fragmentedErr == nil) {
			t.Fatal("fragmentation changed RAW HTTP response acceptance or payload")
		}
		if !bytes.HasPrefix(wire, []byte("GET /probe HTTP/1.1\r\nHost: relay.test\r\n")) ||
			!bytes.HasSuffix(wire, []byte("outbound payload")) {
			t.Fatal("RAW HTTP client did not write its request preface")
		}
		if bytes.Equal(data, []byte(response)) && (err != nil || string(body) != "response payload") {
			t.Fatalf("valid RAW HTTP response = %q, %v", body, err)
		}
	})
}
