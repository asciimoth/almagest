package streamtransport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestServerStreamRejectsIOAfterHandlerReturns(t *testing.T) {
	body := io.NopCloser(strings.NewReader("request"))
	writer := httptest.NewRecorder()
	stream := &serverStream{body: body, reader: body, writer: writer, ctrl: http.NewResponseController(writer)}
	stream.serve(t.Context(), func(_ context.Context, conn net.Conn) {
		if _, err := conn.Write([]byte("response")); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("late read returned %v", err)
	}
	if _, err := stream.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("late write returned %v", err)
	}
	if err := stream.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("late read deadline returned %v", err)
	}
	if err := stream.SetWriteDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Errorf("late write deadline returned %v", err)
	}
	if got := writer.Body.String(); got != "response" {
		t.Errorf("response body = %q", got)
	}
}

type blockedResponseWriter struct {
	*httptest.ResponseRecorder
	started, deadline chan struct{}
	release           <-chan struct{}
}

func (w *blockedResponseWriter) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return w.ResponseRecorder.Write(p)
}

func (w *blockedResponseWriter) SetWriteDeadline(time.Time) error {
	close(w.deadline)
	return nil
}

func TestServerStreamWaitsForWriteBeforeReturning(t *testing.T) {
	ctx, release := context.WithCancel(t.Context())
	defer release()
	writer := &blockedResponseWriter{
		ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}),
		deadline: make(chan struct{}), release: ctx.Done(),
	}
	body := io.NopCloser(strings.NewReader(""))
	stream := &serverStream{body: body, reader: body, writer: writer, ctrl: http.NewResponseController(writer)}
	streamDone := make(chan struct{})
	writeDone := make(chan error, 1)
	go func() {
		defer close(streamDone)
		stream.serve(t.Context(), func(_ context.Context, conn net.Conn) {
			go func() {
				_, err := conn.Write([]byte("response"))
				writeDone <- err
			}()
			<-writer.started
		})
	}()
	select {
	case <-writer.deadline:
	case <-time.After(time.Second):
		t.Fatal("stream close did not interrupt the pending write")
	}
	// A real HTTP writer takes time to act on its deadline. Keep this
	// write blocked after Close sets the deadline.
	select {
	case <-streamDone:
		t.Fatal("HTTP handler returned during a write")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	select {
	case <-streamDone:
	case <-time.After(time.Second):
		t.Fatal("HTTP handler did not finish after the write returned")
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentStreamsAndShutdown(t *testing.T) {
	for _, name := range []string{"ws", "grpc", "httpupgrade", "http", "http2", "xhttp", "stream-up", "packet-up", "auto/xhttp", "auto/stream-up", "auto/packet-up"} {
		t.Run(name, func(t *testing.T) {
			network := strings.TrimPrefix(name, "auto/")
			profile := Profile{Network: network, Host: "bücher.test:443", ServiceName: "Tunnel", Path: "/relay", Mode: "stream-one"}
			if network == "http2" {
				profile.Network, profile.HTTP2 = "http", true
			}
			if network == "stream-up" || network == "packet-up" {
				profile.Network = "xhttp"
				profile.Mode = network
				profile.MaxPostBytes = 768
				profile.MinPostIntervalMS = 1
			}
			if profile.Network == "xhttp" {
				profile.Path = "/relay%2Fupload?route=up%2F1"
				profile.DownloadPath = "/relay%2Fdownload?route=down%2F1"
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lis, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			serverProfile := profile
			if strings.HasPrefix(name, "auto/") {
				serverProfile.Mode = "auto"
			}
			var accepted atomic.Int64
			done := make(chan error, 1)
			go func() {
				done <- serverProfile.Serve(ctx, lis, nil, 8, time.Second, func(ctx context.Context, c net.Conn) {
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
					mismatch.DownloadPath = "/other-download"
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
					checkStreamUpload(t, c, network == "packet-up")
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

func checkStreamUpload(t *testing.T, c net.Conn, packetUp bool) {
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
	err := c.(interface{ CloseWrite() error }).CloseWrite()
	if packetUp {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("packet-up CloseWrite = %v", err)
		}
		if _, err := c.Write([]byte("!")); err != nil {
			t.Fatal("write after unsupported CloseWrite", err)
		}
		var reply [6]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "reply!" {
			t.Fatalf("packet-up reply = %q, %v", reply, err)
		}
		return
	}
	if err != nil {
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
		setDefaultXHTTPTestPadding(req)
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
	for _, edit := range []func(*Profile){func(p *Profile) { p.Mode = "invalid" }, func(p *Profile) { p.Host = "a/b" }, func(p *Profile) { p.Path = "relative" }, func(p *Profile) { p.Network, p.ServiceName = "grpc", "/service/" }} {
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

func TestPacketUploadLimits(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/"}
	for _, limits := range []struct {
		bytes, interval, buffered int
		valid                     bool
	}{
		{0, 0, 0, true}, {1, 1, 1, true}, {1000000, 60000, 256, true},
		{-1, 0, 0, false}, {1000001, 0, 0, false},
		{0, -1, 0, false}, {0, 60001, 0, false},
		{0, 0, -1, false}, {0, 0, 257, false},
	} {
		p.MaxPostBytes, p.MinPostIntervalMS, p.MaxBufferedPosts = limits.bytes, limits.interval, limits.buffered
		if err := p.Validate(); (err == nil) != limits.valid {
			t.Errorf("packet-up limits %+v: %v", limits, err)
		}
	}
	p.Mode = "stream-up"
	if err := p.Validate(); err != nil {
		t.Fatalf("inactive packet-up limit rejected stream-up: %v", err)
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

func TestGRPCReadResumesPartialRecordAfterDeadline(t *testing.T) {
	for _, mode := range []string{"gun", "multi"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var encoded bytes.Buffer
				writer := hunkWriter{dest: &encoded, multi: mode == "multi"}
				for _, message := range []string{"first message", "second message"} {
					if _, err := writer.Write([]byte(message)); err != nil {
						t.Fatal(err)
					}
				}
				data := encoded.Bytes()
				input, peer := net.Pipe()
				defer input.Close() //nolint:errcheck
				defer peer.Close()  //nolint:errcheck
				advance := make(chan struct{})
				go func() {
					defer peer.Close() //nolint:errcheck
					previous := 0
					for _, split := range []int{2, 8} {
						if _, err := peer.Write(data[previous:split]); err != nil {
							return
						}
						select {
						case <-advance:
						case <-t.Context().Done():
							return
						}
						previous = split
					}
					_, _ = peer.Write(data[previous:])
				}()
				reader := hunkReader{source: input, multi: mode == "multi"}
				for _, part := range []string{"header", "body"} {
					_ = input.SetReadDeadline(time.Now().Add(time.Second))
					if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("partial %s read returned %d, %v", part, n, err)
					}
					advance <- struct{}{}
				}
				_ = input.SetReadDeadline(time.Time{})
				got, err := io.ReadAll(&reader)
				if err != nil || string(got) != "first messagesecond message" {
					t.Fatalf("resumed read returned %q, %v", got, err)
				}
			})
		})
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
	n, err := (hunkWriter{dest: w}).Write(data)
	if n != 64<<10 || !errors.Is(err, errPartialHunk) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("interrupted write = %d, %v", n, err)
	}
}

func TestGRPCResponseStatus(t *testing.T) {
	for _, tc := range []struct {
		name, status, body, want, contentType string
		trailer, wantError                    bool
	}{
		{"empty success", "0", "", "", "application/grpc", false, false},
		{"empty failure", "13", "", "", "application/grpc", false, true},
		{"missing status", "", "", "", "application/grpc", false, true},
		{"payload after final status", "0", "reply", "", "application/grpc", false, true},
		{"payload and success", "0", "reply", "reply", "application/grpc", true, false},
		{"payload and failure", "13", "reply", "reply", "application/grpc", true, true},
		{"explicit protobuf content type", "0", "reply", "reply", "application/grpc+proto", true, false},
		{"unsupported gRPC encoding", "0", "reply", "", "application/grpc+json", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if tc.trailer {
					w.Header().Set("Trailer", "Grpc-Status")
				} else if tc.status != "" {
					w.Header().Set("Grpc-Status", tc.status)
				}
				if tc.body != "" {
					if _, err := (hunkWriter{dest: w}).Write([]byte(tc.body)); err != nil {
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

func TestSplitClientCancelDuringDownloadPreface(t *testing.T) {
	up, upPeer := net.Pipe()
	defer upPeer.Close() //nolint:errcheck
	down, downPeer := net.Pipe()
	defer downPeer.Close() //nolint:errcheck
	upClosed := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, upPeer)
		upClosed <- err
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		p := Profile{Network: "xhttp", Mode: "stream-up", Host: "relay.test", Path: "/"}
		c, err := p.SplitClient(ctx, up, down)
		if err == nil {
			_ = c.Close()
		}
		result <- err
	}()
	// Reading one byte leaves the preface write blocked on the download carrier.
	_ = downPeer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := io.ReadFull(downPeer, b[:]); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("canceled setup returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("download setup remained blocked")
	}
	if _, err := downPeer.Read(b[:]); err != io.EOF {
		t.Errorf("download carrier after cancellation: %v", err)
	}
	select {
	case err := <-upClosed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("upload carrier stayed open")
	}
}

func TestSplitUploadRejectionClosesDownload(t *testing.T) {
	for _, mode := range []string{"packet-up", "stream-up"} {
		t.Run(mode, func(t *testing.T) {
			p := Profile{Network: "xhttp", Mode: mode, Host: "up.test", Path: "/write", DownloadHost: "down.test", DownloadPath: "/read"}
			downReady, downClosed := make(chan struct{}), make(chan struct{})
			protocols := new(http.Protocols)
			protocols.SetUnencryptedHTTP2(true)
			start := func(h http.HandlerFunc) *httptest.Server {
				s := httptest.NewUnstartedServer(h)
				s.Config.Protocols = protocols
				s.Start()
				t.Cleanup(s.Close)
				return s
			}
			down := start(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "down.test" || !strings.HasPrefix(r.URL.Path, "/read/") {
					t.Error("wrong download route")
				}
				close(downReady)
				w.WriteHeader(http.StatusOK)
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
				close(downClosed)
			})
			up := start(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "up.test" || !strings.HasPrefix(r.URL.Path, "/write/") {
					t.Error("wrong upload route")
				}
				select {
				case <-downReady:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusForbidden)
			})
			dial := func(s *httptest.Server) net.Conn {
				c, err := new(net.Dialer).DialContext(t.Context(), "tcp", s.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			c, err := p.SplitClient(t.Context(), dial(up), dial(down))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Write([]byte("upload"))
			if _, err = c.Read(make([]byte, 1)); err == nil || err.Error() != "HTTP POST rejected with status 403" {
				t.Fatalf("download after upload failure: %v", err)
			}
			select {
			case <-downClosed:
			case <-time.After(time.Second):
				t.Fatal("download request still active")
			}
		})
	}
}

func TestPacketUploadQueueCapacity(t *testing.T) {
	for _, order := range [][]uint64{{0, 2}, {2, 0}} {
		ss := splitSessions{sessions: make(map[string]*splitSession), limit: 2}
		post := func(seq uint64) int { return ss.enqueue(t.Context(), t.Context(), "session", seq, nil, 1) }
		for _, seq := range order {
			if got := post(seq); got != http.StatusOK {
				t.Fatalf("POST %d with arrival order %v returned %d", seq, order, got)
			}
		}
		for seq, want := range map[uint64]int{0: http.StatusConflict, 1: http.StatusServiceUnavailable, 2: http.StatusConflict} {
			if got := post(seq); got != want {
				t.Fatalf("duplicate or excess POST %d returned %d, want %d", seq, got, want)
			}
		}
		ss.finish("session", ss.sessions["session"])
	}
}

func TestPacketUploadQueueBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ss := splitSessions{sessions: make(map[string]*splitSession), limit: 2}
		s := ss.attach(t.Context(), "session", true)
		defer ss.finish("session", s)
		post := func(seq uint64) int {
			return ss.enqueue(t.Context(), t.Context(), "session", seq, []byte{byte(seq)}, 1)
		}
		for _, seq := range []uint64{0, 3} {
			if status := post(seq); status != http.StatusOK {
				t.Fatalf("POST %d returned %d", seq, status)
			}
		}
		result := make(chan int, 1)
		go func() { result <- post(1) }()
		synctest.Wait()
		select {
		case status := <-result:
			t.Fatalf("POST 1 completed before the queue drained: %d", status)
		default:
		}
		go ss.pump(s)
		var first [2]byte
		if _, err := io.ReadFull(s.input, first[:]); err != nil || first != [2]byte{0, 1} {
			t.Fatalf("initial upload = %v, %v", first, err)
		}
		if status := <-result; status != http.StatusOK {
			t.Fatalf("POST 1 returned %d after the queue drained", status)
		}
		if status := post(2); status != http.StatusOK {
			t.Fatalf("POST 2 returned %d", status)
		}
		var rest [2]byte
		if _, err := io.ReadFull(s.input, rest[:]); err != nil || rest != [2]byte{2, 3} {
			t.Fatalf("remaining upload = %v, %v", rest, err)
		}
	})
}

func TestUnpairedUploadExpiresAndReleasesSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/"}
		endpoint, err := p.endpoint()
		if err != nil {
			t.Fatal(err)
		}
		h := p.handler(t.Context(), endpoint, make(chan struct{}, 1), time.Second, func(context.Context, net.Conn) {
			t.Error("opened a stream without a download")
		})
		post := func(id string) int {
			req := httptest.NewRequest(http.MethodPost, "http://relay.test/"+id+"/0", nil)
			req.ProtoMajor = 2
			setDefaultXHTTPTestPadding(req)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			return w.Code
		}
		if got := post("first"); got != http.StatusOK {
			t.Fatalf("unpaired POST was not acknowledged: %d", got)
		}
		if got := post("second"); got != http.StatusServiceUnavailable {
			t.Fatalf("unpaired POST did not hold its session slot: %d", got)
		}
		time.Sleep(splitPairingTimeout)
		synctest.Wait()
		if got := post("first"); got != http.StatusOK {
			t.Fatalf("retry after expiry returned %d", got)
		}
	})
}

func TestXHTTP1RequiresTwoCarriers(t *testing.T) {
	for _, leg := range []string{"upload", "download"} {
		t.Run(leg, func(t *testing.T) {
			p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/", HTTP1: leg == "upload"}
			if leg == "download" {
				p.DownloadALPN = "http/1.1"
			}
			c, peer := net.Pipe()
			defer c.Close()    //nolint:errcheck
			defer peer.Close() //nolint:errcheck
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if conn, err := p.Client(ctx, c); err == nil || !strings.Contains(err.Error(), "separate upload and download") {
				if conn != nil {
					_ = conn.Close()
				}
				t.Fatalf("expected the split carrier error, got %v", err)
			}
			var data [1]byte
			_ = peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(data[:]); err != io.EOF {
				t.Fatalf("client retained an unusable carrier: %v", err)
			}
		})
	}
}

func TestHTTP1CanceledUploadWaitWithIncompleteBody(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/", HTTP1: true}
	handler := p.splitHandler(t.Context(), 16, time.Second, func(context.Context, net.Conn) {
		t.Error("opened a stream without a download")
	})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cancel the wait while keeping the HTTP connection and request body open.
		ctx, cancel := context.WithCancel(r.Context())
		cancel()
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
	defer peer.Close()
	c, err := new(net.Dialer).DialContext(t.Context(), "tcp", peer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(c, "POST /00112233-4455-4677-8899-aabbccddeeff/0?x_padding="+strings.Repeat("X", 128)+" HTTP/1.1\r\nHost: relay.test\r\nContent-Length: 4\r\n\r\na")
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusRequestTimeout || !resp.Close {
		t.Fatalf("incomplete POST received %s, close=%v", resp.Status, resp.Close)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		t.Fatalf("connection remained open after incomplete POST: %v", err)
	}
}

func TestHTTP1CanceledDownloadStopsActiveUpload(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "auto", Host: "relay.test", Path: "/", HTTP1: true}
	postDone := make(chan struct{})
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	handler := p.handler(t.Context(), endpoint, make(chan struct{}, 2), time.Second, func(_ context.Context, conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			defer close(postDone)
		}
		handler.ServeHTTP(w, r)
	}))
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request := func(ctx context.Context, method string, body io.Reader) *http.Request {
		req, err := http.NewRequestWithContext(ctx, method, peer.URL+"/00112233-4455-4677-8899-aabbccddeeff", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = p.Host
		setDefaultXHTTPTestPadding(req)
		return req
	}
	getCtx, closeGET := context.WithCancel(ctx)
	defer closeGET()
	body, write := io.Pipe()
	defer write.Close() //nolint:errcheck
	post, err := peer.Client().Do(request(ctx, http.MethodPost, body))
	if err != nil {
		t.Fatal(err)
	}
	defer post.Body.Close() //nolint:errcheck
	if post.StatusCode != http.StatusOK {
		t.Fatalf("POST: %s", post.Status)
	}
	get, err := peer.Client().Do(request(getCtx, http.MethodGet, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer get.Body.Close() //nolint:errcheck
	if get.StatusCode != http.StatusOK {
		t.Fatalf("GET: %s", get.Status)
	}
	if _, err := io.WriteString(write, "upload remains open"); err != nil {
		t.Fatal(err)
	}
	closeGET()
	select {
	case <-postDone:
	case <-ctx.Done():
		t.Fatal("canceling the GET left the POST waiting for its body")
	}
}

func TestPacketUploadOrderAndLimit(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/write", DownloadPath: "/read", MaxPostBytes: 4}
	received := make(chan string, 1)
	handler := p.splitHandler(t.Context(), 16, time.Second, func(ctx context.Context, c net.Conn) {
		for _, size := range []int{6, 3} {
			data := make([]byte, size)
			if _, err := io.ReadFull(c, data); err != nil {
				t.Error(err)
				return
			}
			received <- string(data)
		}
	})
	peer := httptest.NewUnstartedServer(handler)
	peer.EnableHTTP2 = true
	peer.StartTLS()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	request := func(method, path, body string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, peer.URL+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Host = "relay.test"
		setDefaultXHTTPTestPadding(req)
		return peer.Client().Do(req)
	}
	id := "00112233-4455-4677-8899-aabbccddeeff"
	post := func(seq, data string) int {
		resp, err := request(http.MethodPost, "/write/"+id+"/"+seq, data)
		if err != nil {
			t.Error(err)
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	second := make(chan int, 2)
	for range 2 {
		go func() { second <- post("1", "def") }()
	}
	// Both requests complete before the download connects.
	statuses := map[int]bool{<-second: true, <-second: true}
	if !statuses[http.StatusOK] || !statuses[http.StatusConflict] {
		t.Fatalf("queued duplicate returned %v", statuses)
	}
	if code := post("0", "abc"); code != http.StatusOK {
		t.Fatalf("first POST returned %d", code)
	}
	get, err := request(http.MethodGet, "/read/"+id, "")
	if err != nil {
		t.Fatal(err)
	}
	defer get.Body.Close() //nolint:errcheck
	select {
	case got := <-received:
		if got != "abcdef" {
			t.Fatalf("upload order = %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if code := post("1", "dup"); code != http.StatusConflict {
		t.Fatalf("completed duplicate returned %d", code)
	}
	// An empty POST advances the sequence without an application read.
	if code := post("2", ""); code != http.StatusOK {
		t.Fatalf("empty POST returned %d", code)
	}
	if code := post("3", "large"); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST returned %d", code)
	}
	if code := post("3", "ghi"); code != http.StatusOK {
		t.Fatalf("retried POST returned %d", code)
	}
	select {
	case got := <-received:
		if got != "ghi" {
			t.Fatalf("retried data = %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := io.ReadAll(get.Body); err != nil {
		t.Fatal(err)
	}
}

func setDefaultXHTTPTestPadding(r *http.Request) {
	r.Header.Set("Referer", "https://relay.test/?x_padding="+strings.Repeat("X", 128))
}
