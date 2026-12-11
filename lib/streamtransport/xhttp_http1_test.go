package streamtransport

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestXHTTP1StreamingPeer(t *testing.T) {
	for _, mode := range []string{"stream-one", "stream-up"} {
		t.Run(mode, func(t *testing.T) {
			parts := []string{"first tunnel payload", "second tunnel payload"}
			input, upload := io.Pipe()
			var pool *Pool
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					if !r.Close {
						t.Error("streaming POST did not request connection close")
					}
					// The pool must retire this carrier even before the peer
					// sends a Connection header or closes its side.
					pool.mu.Lock()
					retiring := 0
					for entry := range pool.entries {
						if entry.draining {
							retiring++
						}
					}
					pool.mu.Unlock()
					if retiring != 1 {
						t.Errorf("pool is retiring %d carriers during the streaming POST, want 1", retiring)
					}
				}
				// Model an Xray listener using net/http's default body handling.
				// In stream-up the first POST response bytes are keepalive padding.
				ctrl := http.NewResponseController(w)
				if mode == "stream-up" && r.Method == http.MethodPost {
					defer upload.Close() //nolint:errcheck
					if _, err := io.WriteString(w, "XXXXX"); err == nil && ctrl.Flush() == nil {
						_, _ = io.Copy(upload, r.Body)
					}
					return
				}
				var source io.Reader = r.Body
				if mode == "stream-up" {
					defer input.Close() //nolint:errcheck
					source = input
				}
				if ctrl.Flush() != nil {
					return
				}
				for _, part := range parts {
					if _, err := io.CopyN(w, source, int64(len(part))); err != nil || ctrl.Flush() != nil {
						return
					}
				}
				_, _ = io.Copy(io.Discard, source)
			}))
			defer peer.Close()
			defer input.Close()  //nolint:errcheck
			defer upload.Close() //nolint:errcheck
			p := Profile{Network: "xhttp", Mode: mode, HTTP1: true, Host: "relay.test", Path: "/relay"}
			pool = newTestPool(t, p, false, func(ctx context.Context) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", peer.Listener.Addr().String())
			})
			defer pool.Close()
			peer.Start()
			stream, err := pool.Open(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close() //nolint:errcheck
			if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			for _, part := range parts {
				if _, err := io.WriteString(stream, part); err != nil {
					t.Fatal(err)
				}
				response := make([]byte, len(part))
				if _, err := io.ReadFull(stream, response); err != nil || string(response) != part {
					t.Fatalf("reply to %q = %q, %v", part, response, err)
				}
			}
			if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if extra, err := io.ReadAll(stream); err != nil || len(extra) != 0 {
				t.Fatalf("end of stream = %q, %v", extra, err)
			}
		})
	}
}

func TestXHTTP1StreamOneServerClosesOpenUpload(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "stream-one", HTTP1: true, Host: "relay.test", Path: "/relay"}
	peer := httptest.NewServer(p.splitHandler(t.Context(), 16, time.Second, func(_ context.Context, stream net.Conn) {
		_, _ = io.CopyN(stream, stream, 1)
	}))
	defer peer.Close()
	carrier, err := net.DialTimeout("tcp", peer.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := p.Client(t.Context(), carrier)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close() //nolint:errcheck
	if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stream, "a"); err != nil {
		t.Fatal(err)
	}
	// The server must finish its response while the client's upload is open.
	if reply, err := io.ReadAll(stream); err != nil || string(reply) != "a" {
		t.Fatalf("reply = %q, %v", reply, err)
	}
}
