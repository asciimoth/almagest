package streamtransport

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRawHTTPClientAndServer(t *testing.T) {
	profile := Profile{Network: "raw", HeaderType: "http", Host: "route.test:8080", Path: "/graph%2Fv1?q=%2f"}
	for _, tc := range []struct {
		name, outgoing, incoming string
		wrap                     func(net.Conn) (net.Conn, error)
	}{
		{"client", "GET /graph%2Fv1?q=%2f HTTP/1.1\r\nHost: route.test:8080\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", profile.RawHTTPClient},
		{"client with configured response framing header",
			"GET / HTTP/1.1\r\nHost: route.test\r\n",
			"HTTP/1.1 202 Accepted\r\nTransfer-Encoding: chunked\r\n\r\n",
			Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: "/", RawHTTPStatus: 202,
				RawHTTPResponseHeaders: "Transfer-Encoding: chunked"}.RawHTTPClient},
		{"server", "HTTP/1.1 200 OK\r\n", "POST /graph%2Fv1?q=%2f HTTP/1.1\r\nHost: ROUTE.TEST:8080\r\n\r\n", profile.RawHTTPServer},
		{"server with empty Host port", "HTTP/1.1 200 OK\r\n", "GET /graph/v1?q=%2f HTTP/1.1\r\nHost: ROUTE.TEST:\r\n\r\n",
			Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: profile.Path}.RawHTTPServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer local.Close() //nolint:errcheck
			defer peer.Close()  //nolint:errcheck
			_ = local.SetDeadline(time.Now().Add(3 * time.Second))
			_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
			conn, err := tc.wrap(local)
			if err != nil {
				t.Fatal(err)
			}
			wrote := make(chan error, 1)
			go func() {
				_, err := io.WriteString(conn, "\x00\r\n\r\nfirst")
				if err == nil {
					_, err = io.WriteString(conn, "second")
				}
				wrote <- err
			}()
			reader := bufio.NewReader(peer)
			var header strings.Builder
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				header.WriteString(line)
				if line == "\r\n" {
					break
				}
			}
			payload := make([]byte, len("\x00\r\n\r\nfirstsecond"))
			if _, err := io.ReadFull(reader, payload); err != nil || string(payload) != "\x00\r\n\r\nfirstsecond" || !strings.HasPrefix(header.String(), tc.outgoing) {
				t.Fatalf("sent header %q and payload %q, err %v", header.String(), payload, err)
			}
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}

			// Interrupt the read with the terminator still split across writes.
			read := make(chan error, 1)
			go func() { _, err := conn.Read(make([]byte, 1)); read <- err }()
			if _, err := io.WriteString(peer, tc.incoming[:len(tc.incoming)-1]); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now())
			if err := <-read; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("partial header read returned %v", err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			go func() { _, _ = io.WriteString(peer, "\n"+string(payload)) }()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(payload) {
				t.Fatalf("received %q, err %v", got, err)
			}
		})
	}
}

func TestRawHTTPRejectsInvalidHeaders(t *testing.T) {
	profile := Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: "/graph?key=1"}
	custom := Profile{Network: "raw", HeaderType: "http", Host: "route.test",
		RawHTTPPaths: "/one\n/two", Method: "PUT", Headers: "X-Route: graph",
		RawHTTPStatus: 202, RawHTTPResponseHeaders: "X-Reply: graph"}
	for _, tc := range []struct {
		name, header string
		wrap         func(net.Conn) (net.Conn, error)
	}{
		{"path", "GET /other?key=1 HTTP/1.1\r\nHost: route.test\r\n\r\n", profile.RawHTTPServer},
		{"query", "GET /graph?key=2 HTTP/1.1\r\nHost: route.test\r\n\r\n", profile.RawHTTPServer},
		{"host", "GET /graph?key=1 HTTP/1.1\r\nHost: other.test\r\n\r\n", profile.RawHTTPServer},
		{"port", "GET /graph?key=1 HTTP/1.1\r\nHost: route.test:8080\r\n\r\n", profile.RawHTTPServer},
		{"limit", "GET /graph?key=1 HTTP/1.1\r\nHost: route.test\r\nX-Long: " + strings.Repeat("x", rawHTTPHeaderLimit) + "\r\n\r\n", profile.RawHTTPServer},
		{"status", "HTTP/1.1 404 Not Found\r\n\r\n", profile.RawHTTPClient},
		{"configured method", "GET /one HTTP/1.1\r\nHost: route.test\r\nX-Route: graph\r\n\r\n", custom.RawHTTPServer},
		{"configured request header", "PUT /two HTTP/1.1\r\nHost: route.test\r\n\r\n", custom.RawHTTPServer},
		{"configured response header", "HTTP/1.1 202 Accepted\r\nX-Reply: other\r\n\r\n", custom.RawHTTPClient},
		{"configured status", "HTTP/1.1 200 OK\r\nX-Reply: graph\r\n\r\n", custom.RawHTTPClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer local.Close() //nolint:errcheck
			defer peer.Close()  //nolint:errcheck
			_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
			conn, err := tc.wrap(local)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.WriteString(peer, tc.header+"\x00payload") }()
			if n, err := conn.Read(make([]byte, 1)); err == nil || n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("invalid header read returned %d bytes, err %v", n, err)
			}
		})
	}
}

func TestRawHTTPHeaderSizeAndEOF(t *testing.T) {
	const prefix = "HTTP/1.1 200 OK\r\nX-Test: "
	const suffix = "\r\n\r\n"
	full := prefix + strings.Repeat("a", rawHTTPHeaderLimit-len(prefix)-len(suffix)) + suffix
	for _, tc := range []struct {
		name, wire string
		want       error
	}{
		{"empty", "", io.EOF},
		{"truncated", full[:len(full)-1], io.ErrUnexpectedEOF},
		{"at-limit", full + "p", nil},
		{"over-limit", full[:len(full)-len(suffix)] + "a" + suffix + "p", errRawHTTPHeaderTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer local.Close() //nolint:errcheck
			defer peer.Close()  //nolint:errcheck
			_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
			p := Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: "/"}
			conn, err := p.RawHTTPClient(local)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				defer peer.Close() //nolint:errcheck
				if tc.wire != "" {
					_, _ = io.WriteString(peer, tc.wire)
				}
			}()
			var payload [1]byte
			n, err := conn.Read(payload[:])
			if !errors.Is(err, tc.want) || (tc.want == nil && (n != 1 || payload[0] != 'p')) || (tc.want != nil && n != 0) {
				t.Fatalf("read %d bytes (%q), err %v, want %v", n, payload[:n], err, tc.want)
			}
		})
	}
}

func TestRawHTTPResumesHeaderAfterWriteDeadline(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close() //nolint:errcheck
	defer peer.Close()  //nolint:errcheck
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	profile := Profile{Network: "raw", HeaderType: "http", Host: "route.test", Path: "/relay"}
	conn, err := profile.RawHTTPClient(local)
	if err != nil {
		t.Fatal(err)
	}
	const wire = "GET /relay HTTP/1.1\r\nHost: route.test\r\nConnection: keep-alive\r\n\r\npayload"
	type writeResult struct {
		n   int
		err error
	}
	wrote := make(chan writeResult, 1)
	write := func() {
		n, err := io.WriteString(conn, "payload")
		wrote <- writeResult{n, err}
	}
	go write()
	var received [len(wire)]byte
	const split = 8
	if _, err := io.ReadFull(peer, received[:split]); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetWriteDeadline(time.Now())
	if result := <-wrote; result.n != 0 || !errors.Is(result.err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial header write returned %d payload bytes, %v", result.n, result.err)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	go write()
	if _, err := io.ReadFull(peer, received[split:]); err != nil || string(received[:]) != wire {
		t.Fatalf("resumed write produced %q, err %v", received, err)
	}
	if result := <-wrote; result.n != len("payload") || result.err != nil {
		t.Fatalf("resumed write returned %d payload bytes, %v", result.n, result.err)
	}
}
