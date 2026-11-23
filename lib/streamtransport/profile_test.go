package streamtransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentStreamsAndShutdown(t *testing.T) {
	for _, network := range []string{"ws", "grpc", "xhttp"} {
		t.Run(network, func(t *testing.T) {
			profile := Profile{Network: network, Host: "bücher.test:443", ServiceName: "Tunnel", Path: "/relay", Mode: "stream-one"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lis, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var accepted atomic.Int64
			done := make(chan error, 1)
			go func() {
				done <- profile.Serve(ctx, lis, nil, 8, time.Second, func(ctx context.Context, c net.Conn) {
					accepted.Add(1)
					stop := context.AfterFunc(ctx, func() { _ = c.Close() })
					defer stop()
					defer c.Close() //nolint:errcheck
					_, _ = io.Copy(c, c)
				})
			}()
			dial := func(p Profile) (net.Conn, error) {
				raw, err := new(net.Dialer).DialContext(ctx, "tcp", lis.Addr().String())
				if err != nil {
					return nil, err
				}
				req, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				c, err := p.Client(req, raw)
				if err != nil {
					_ = raw.Close()
				}
				return c, err
			}
			for _, change := range []string{"host", "path"} {
				mismatch := profile
				if change == "host" {
					mismatch.Host = "other.test"
				} else {
					mismatch.ServiceName = "Different"
					mismatch.Path = "/other"
				}
				c, err := dial(mismatch)
				if err == nil {
					_ = c.SetDeadline(time.Now().Add(time.Second))
					_, err = c.Read(make([]byte, 1))
					_ = c.Close()
				}
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("timed out waiting for %s rejection: %v", change, err)
				}
				if err == nil || accepted.Load() != 0 {
					t.Fatal("accepted mismatched", change)
				}
			}
			if network != "ws" {
				t.Run("write deadline and half-close", func(t *testing.T) {
					c, err := dial(profile)
					if err != nil {
						t.Fatal(err)
					}
					checkHTTP2Upload(t, c)
				})
			}
			var active []net.Conn
			for range 3 {
				c, err := dial(profile)
				if err != nil {
					t.Fatal(err)
				}
				active = append(active, c)
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				payload := bytes.Repeat([]byte("hello"), 2000)
				if _, err = c.Write(payload); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(payload))
				if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("echo: %v", err)
				}
			}
			cancel()
			for _, c := range active {
				_, err := c.Read(make([]byte, 1))
				if err == nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("expected stream to close on shutdown, got %v", err)
				}
				_ = c.Close()
			}
			select {
			case err := <-done:
				if !errors.Is(err, http.ErrServerClosed) {
					t.Fatal(err)
				}
			case <-time.After(7 * time.Second):
				t.Fatal("server did not stop")
			}
		})
	}
}

func checkHTTP2Upload(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close() //nolint:errcheck
	_ = c.SetWriteDeadline(time.Now())
	if n, err := c.Write([]byte("expired")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired write = %d, %v", n, err)
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("reply")); err != nil {
		t.Fatal("write after reset", err)
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("closed")); err == nil {
		t.Fatal("write after CloseWrite succeeded")
	}
	reply, err := io.ReadAll(c)
	if string(reply) != "reply" || err != nil {
		t.Fatalf("reply after CloseWrite = %q, %v", reply, err)
	}
}

func TestHTTP2StreamLimit(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test:", Path: "/relay", Mode: "stream-one"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	lis, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- p.Serve(ctx, lis, nil, 1, time.Second, func(ctx context.Context, _ net.Conn) {
			select {
			case <-release:
			case <-ctx.Done():
			}
		})
	}()
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := http.Transport{Protocols: protocols}
	cc, err := transport.NewClientConn(ctx, "http", lis.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close() //nolint:errcheck
	request := func(host string, want int) io.ReadCloser {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://relay.test/relay/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != want {
			t.Fatalf("response status = %d, want %d", resp.StatusCode, want)
		}
		return resp.Body
	}
	// Keep the first response open while issuing a second request on the
	// same carrier. Reading EOF confirms the first handler released its slot.
	first := request("relay.test", http.StatusOK)
	request("relay.test", http.StatusServiceUnavailable)
	close(release)
	if _, err := io.Copy(io.Discard, first); err != nil {
		t.Fatal(err)
	}
	request("relay.test:", http.StatusOK)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not stop with its carrier limit reached")
	}
}

func TestProfileValidation(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test", Path: "/relay", Mode: "stream-one"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Profile){func(p *Profile) { p.Mode = "auto" }, func(p *Profile) { p.Host = "a/b" }, func(p *Profile) { p.Path = "relative" }, func(p *Profile) { p.Network = "grpc" }} {
		other := p
		edit(&other)
		if other.Validate() == nil {
			t.Fatalf("accepted invalid %+v", other)
		}
	}
	p.Host = "bücher.test:443"
	peer := p
	peer.Host = "XN--BCHER-KVA.test:443"
	if p.Active() != peer.Active() {
		t.Fatal("equivalent HTTP authorities would replace active streams")
	}
	for _, host := range []string{"relay.test", "[2001:db8::1]"} {
		p.Host, peer.Host = host, host+":"
		if err := peer.Validate(); err != nil || p.Active() != peer.Active() {
			t.Errorf("empty port changed HTTP authority %q: %v", host, err)
		}
	}
	p.Host = "2001:db8::1"
	if p.Validate() == nil {
		t.Error("accepted an unbracketed IPv6 HTTP authority")
	}
}

func TestGRPCRecordEOF(t *testing.T) {
	for _, tc := range []struct {
		input []byte
		want  error
	}{
		{nil, io.EOF},
		{[]byte{0}, io.ErrUnexpectedEOF},
		{[]byte{0, 0, 0, 0, 2}, io.ErrUnexpectedEOF},
		{[]byte{0, 0, 0, 0, 2, 10}, io.ErrUnexpectedEOF},
	} {
		r := hunkReader{source: bytes.NewReader(tc.input)}
		if _, err := r.Read(make([]byte, 1)); err != tc.want {
			t.Errorf("read %x: got %v, want %v", tc.input, err, tc.want)
		}
	}
}

func TestGRPCPartialWrite(t *testing.T) {
	// Consume one complete message and the start of the next header.
	data := bytes.Repeat([]byte("x"), 64<<10+1)
	r, w := io.Pipe()
	defer r.Close() //nolint:errcheck
	defer w.Close() //nolint:errcheck
	go func() {
		hunks := hunkReader{source: r}
		_, err := io.CopyN(io.Discard, &hunks, 64<<10)
		if err == nil {
			_, err = io.CopyN(io.Discard, r, 2)
		}
		_ = r.CloseWithError(err)
	}()
	n, err := (hunkWriter{w}).Write(data)
	if n != 64<<10 || !errors.Is(err, errPartialHunk) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("interrupted write = %d, %v", n, err)
	}
}

func TestGRPCResponseStatus(t *testing.T) {
	for _, tc := range []struct {
		name, status, body, want string
		trailer, wantError       bool
	}{
		{"empty success", "0", "", "", false, false},
		{"empty failure", "13", "", "", false, true},
		{"missing status", "", "", "", false, true},
		{"payload after final status", "0", "reply", "", false, true},
		{"payload and success", "0", "reply", "reply", true, false},
		{"payload and failure", "13", "reply", "reply", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				if tc.trailer {
					w.Header().Set("Trailer", "Grpc-Status")
				} else if tc.status != "" {
					w.Header().Set("Grpc-Status", tc.status)
				}
				if tc.body != "" {
					if _, err := (hunkWriter{w}).Write([]byte(tc.body)); err != nil {
						t.Error(err)
					}
				}
				if tc.trailer {
					w.Header().Set("Grpc-Status", tc.status)
				}
			}))
			peer.Config.Protocols = new(http.Protocols)
			peer.Config.Protocols.SetUnencryptedHTTP2(true)
			peer.Start()
			defer peer.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			raw, err := new(net.Dialer).DialContext(ctx, "tcp", peer.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			p := Profile{Network: "grpc", Host: "relay.test", ServiceName: "Graph"}
			conn, err := p.Client(ctx, raw)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close() //nolint:errcheck
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := conn.(*clientStream).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(conn)
			if string(data) != tc.want || (err != nil) != tc.wantError || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("response = %q, %v", data, err)
			}
		})
	}
}
