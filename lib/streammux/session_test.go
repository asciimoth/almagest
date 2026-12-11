package streammux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

func TestMuxStreamLifecycle(t *testing.T) {
	for _, protocol := range []string{Xray, Yamux, H2mux, Smux} {
		t.Run(protocol, func(t *testing.T) {
			cfg := Config{Protocol: protocol, Connections: 1, Streams: 2, Padding: protocol != Xray}
			type target struct {
				net.Conn
				dst string
			}
			targets := make(chan target, 4)
			raw := make(chan net.Conn, 2)
			var dials atomic.Int32
			pool := NewPool(cfg, func(ctx context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				dials.Add(1)
				raw <- a
				go func() {
					defer b.Close() //nolint:errcheck
					server := cfg
					server.Padding = false // Optional padding must follow the client preface.
					server.Serve(t.Context(), b, func(_ context.Context, _, dst string) (net.Conn, error) {
						x, y := net.Pipe()
						targets <- target{y, dst}
						return x, nil
					})
				}()
				return a, nil
			})
			defer pool.Close()
			pool.idle = 20 * time.Millisecond
			open := func(dst string) (net.Conn, net.Conn) {
				t.Helper()
				c, err := pool.Dial(t.Context(), M.ParseSocksaddr(dst))
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				select {
				case target := <-targets:
					if target.dst != dst {
						t.Fatalf("got destination %s", target.dst)
					}
					_ = target.SetDeadline(time.Now().Add(5 * time.Second))
					return c, target
				case <-time.After(time.Second):
					t.Fatal("missing destination")
					return nil, nil
				}
			}
			a, first := open("one.example:443")
			defer first.Close() //nolint:errcheck
			b, second := open("two.example:80")
			defer second.Close() //nolint:errcheck
			if _, err := pool.Dial(t.Context(), M.ParseSocksaddr("full.test:1")); !errors.Is(err, errLimit) {
				t.Fatalf("capacity: %v", err)
			}
			if cfg.Sing() {
				if _, _, err := pool.OpenPacket(t.Context(), M.Socksaddr{}); !errors.Is(err, errLimit) {
					t.Fatalf("UDP bypassed the shared stream limit: %v", err)
				}
			}
			if dials.Load() != 1 {
				t.Fatal("streams used separate carriers")
			}

			// Leave the first destination unread while the second stream transfers data.
			blocked := make(chan error, 1)
			go func() {
				_, err := io.CopyN(a, bytes.NewReader(make([]byte, 12<<20)), 12<<20)
				blocked <- err
			}()
			data := []byte("independent response")
			go func() { _, _ = second.Write(data) }()
			buf := make([]byte, len(data))
			if _, err := io.ReadFull(b, buf); err != nil || !bytes.Equal(data, buf) {
				t.Fatalf("second stream: %q, %v", buf, err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-blocked:
				if err == nil {
					t.Fatal("blocked write completed before the destination read")
				}
			case <-time.After(time.Second):
				t.Fatal("blocked writer survived close")
			}
			if cfg.Sing() {
				_ = first.Close()
				udp, _, err := pool.OpenPacket(t.Context(), M.Socksaddr{})
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close() //nolint:errcheck
				_ = udp.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := udp.Read(buf); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("UDP was not rejected by the TCP-only server: %v", err)
				}
				_ = udp.Close()
			}
			go func() { _, _ = second.Write([]byte("still open")) }()
			if _, err := io.ReadFull(b, buf[:10]); err != nil || string(buf[:10]) != "still open" {
				t.Fatalf("surviving stream: %q, %v", buf[:10], err)
			}
			carrier := <-raw
			_ = carrier.Close()
			if _, err := b.Read(buf); err == nil {
				t.Fatal("read survived carrier failure")
			}
			_ = b.Close()
			c, third := open("after-failure.example:80")
			_ = third.Close()
			_ = c.Close()
			if dials.Load() != 2 {
				t.Fatal("failed carrier reused")
			}
			deadline := time.Now().Add(time.Second)
			for {
				pool.mu.Lock()
				empty := len(pool.entries) == 0
				pool.mu.Unlock()
				if empty {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("idle carrier stayed open")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}

func TestMuxRelayClosesLateBackend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, client := net.Pipe()
		defer client.Close() //nolint:errcheck
		target, backend := net.Pipe()
		defer backend.Close() //nolint:errcheck
		dst := M.ParseSocksaddr("target.test:80")
		done := make(chan struct{})
		go func() {
			defer close(done)
			Config{Protocol: H2mux}.relay(t.Context(), muxSetupStream{stream}, M.Socksaddr{}, func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return target, nil
			}, nil, nil)
		}()
		request := bytes.NewBuffer([]byte{0, 0})
		if err := M.SocksaddrSerializer.WriteAddrPort(request, dst); err != nil {
			t.Fatal(err)
		}
		if _, err := request.WriteTo(client); err != nil {
			t.Fatal(err)
		}
		var status [2]byte
		if n, err := client.Read(status[:]); err != nil || n != len(status) || status != [2]byte{1, 0} {
			t.Fatalf("late dial status = %v, %v", status[:n], err)
		}
		<-done
		if _, err := backend.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late backend remained open: %v", err)
		}
	})
}

// Keep the stream writable so the test can observe the relay's setup result
// independently of the mux stream's I/O deadline.
type muxSetupStream struct{ net.Conn }

func (muxSetupStream) SetDeadline(time.Time) error { return nil }

func TestMuxHalfClose(t *testing.T) {
	for _, tc := range []struct {
		name, client, server string
		padding              bool
	}{
		{Xray, Xray, Xray, false},
		{Yamux, Yamux, Yamux, false},
		{H2mux, H2mux, H2mux, false},
		{Smux, Smux, Smux, false},
		{"padded yamux with sing-auto", Yamux, SingAuto, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close() //nolint:errcheck
			cfg := Config{Protocol: tc.client, Connections: 1, Streams: 2, Padding: tc.padding}
			server := cfg
			server.Protocol = tc.server
			server.Padding = false
			pool := NewPool(cfg, func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close() //nolint:errcheck
					server.Serve(t.Context(), b, (&net.Dialer{}).DialContext)
				}()
				return a, nil
			})
			defer pool.Close()
			c, err := pool.Dial(t.Context(), M.ParseSocksaddr(target.Addr().String()))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close() //nolint:errcheck
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			err = c.(interface{ CloseWrite() error }).CloseWrite()
			if tc.client != Yamux {
				if !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("CloseWrite = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			peer, err := target.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close() //nolint:errcheck
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err = peer.Read(b[:]); err != io.EOF {
				t.Fatalf("target EOF: %v", err)
			}
			if _, err = peer.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(c, b[:]); err != nil || b[0] != 'x' {
				t.Fatalf("reply after FIN: %v", err)
			}
		})
	}
}

func TestMuxCancelSetup(t *testing.T) {
	cfg := Config{Protocol: Xray, Connections: 1, Streams: 1}
	started := make(chan struct{})
	p := NewPool(cfg, func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { _, err := p.Dial(t.Context(), M.ParseSocksaddr("one.test:80")); done <- err }()
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Dial(ctx, M.ParseSocksaddr("two.test:80")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	p.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("setup survived pool close")
	}
}

func TestMuxClosesLateCarrierBeforePreface(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer b.Close() //nolint:errcheck
	p := NewPool(Config{Protocol: Yamux, Connections: 1, Streams: 1}, func(context.Context) (net.Conn, error) {
		cancel()
		return muxPrefaceProbe{Conn: a, t: t}, nil
	})
	defer p.Close()
	if c, err := p.Dial(ctx, M.ParseSocksaddr("target.test:80")); c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("dial returned %v, %v", c, err)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := b.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("late carrier read returned %d, %v", n, err)
	}
}

type muxPrefaceProbe struct {
	net.Conn
	t *testing.T
}

func (c muxPrefaceProbe) Write([]byte) (int, error) {
	c.t.Error("wrote a mux preface after cancellation")
	return 0, net.ErrClosed
}

func TestSingMuxRejectsUnsupportedPreface(t *testing.T) {
	for _, tc := range []struct {
		name, protocol string
		padding        bool
		header         []byte
	}{
		{"fixed yamux with smux", Yamux, false, []byte{0, 0}},
		{"fixed yamux with h2mux", Yamux, false, []byte{0, 2}},
		{"truncated padding", Yamux, false, []byte{1, 1, 1, 0}},
		{"unsupported version", Yamux, false, []byte{2}},
		{"unknown protocol", SingAuto, false, []byte{0, 255}},
		{"missing required padding", SingAuto, true, []byte{0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			done := make(chan error, 1)
			go func() {
				cfg := Config{Protocol: tc.protocol, Padding: tc.padding, Streams: 1}
				_, err := cfg.start(b, true)
				done <- err
			}()
			_, _ = a.Write(tc.header)
			_ = a.Close()
			if err := <-done; err == nil {
				t.Errorf("accepted preface %x", tc.header)
			}
		})
	}
}

func TestMuxReusesSingleSlot(t *testing.T) {
	for _, protocol := range []string{Xray, Yamux, H2mux, Smux} {
		t.Run(protocol, func(t *testing.T) {
			cfg := Config{Protocol: protocol, Connections: 1, Streams: 1}
			pool := NewPool(cfg, func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close() //nolint:errcheck
					cfg.Serve(t.Context(), b, func(context.Context, string, string) (net.Conn, error) {
						x, y := net.Pipe()
						go func() { defer y.Close(); _, _ = io.Copy(y, y) }() //nolint:errcheck
						return x, nil
					})
				}()
				return a, nil
			})
			defer pool.Close()
			for i := 0; i < 30; i++ {
				c, err := pool.Dial(t.Context(), M.ParseSocksaddr("repeat.test:80"))
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(time.Second))
				value := []byte{byte(i)}
				if _, err = c.Write(value); err != nil {
					t.Fatal(i, err)
				}
				if _, err = io.ReadFull(c, value); err != nil || value[0] != byte(i) {
					t.Fatal(i, err)
				}
				if err = c.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

type blockedTarget struct {
	net.Conn
	writing chan struct{}
}

func (c blockedTarget) Write(b []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(b)
}

func TestXrayResetReleasesBlockedTarget(t *testing.T) {
	cfg := Config{Protocol: Xray, Connections: 1, Streams: 1}
	carrier, remote := net.Pipe()
	target, blocked := net.Pipe()
	writing := make(chan struct{})
	defer blocked.Close() //nolint:errcheck
	recovered, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	var dials atomic.Int32
	served := make(chan struct{})
	go func() {
		defer close(served)
		defer remote.Close() //nolint:errcheck
		cfg.Serve(t.Context(), remote, func(context.Context, string, string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return blockedTarget{target, writing}, nil
			}
			return recovered, nil
		})
	}()
	pool := NewPool(cfg, func(context.Context) (net.Conn, error) { return carrier, nil })
	defer func() { pool.Close(); <-served }()
	dst := M.ParseSocksaddr("blocked.example:443")
	c, err := pool.Dial(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writing:
	case <-time.After(time.Second):
		t.Fatal("relay did not start the destination write")
	}
	// The destination never reads. Filling the stream queue resets this
	// stream while its relay is blocked in the destination's Write.
	if _, err := c.Write(make([]byte, 1<<20)); err == nil {
		t.Fatal("expected the saturated stream to reset")
	}
	_ = c.Close()
	next, err := pool.Dial(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close() //nolint:errcheck
	_ = next.SetReadDeadline(time.Now().Add(time.Second))
	_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := peer.Write([]byte("ok")); err != nil {
		t.Fatalf("second destination: %v", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(next, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("second stream: %q, %v", reply, err)
	}
}

func TestYamuxCancelDuringPreface(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, server := net.Pipe()
	defer client.Close() //nolint:errcheck
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close() //nolint:errcheck
		Config{Protocol: Yamux, Connections: 1, Streams: 1}.Serve(ctx, server, nil)
	}()
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server still waiting for an incomplete yamux preface")
	}
}

type observedWriteConn struct {
	net.Conn
	started chan struct{}
	once    sync.Once
}

func (c *observedWriteConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	return c.Conn.Write(b)
}

func TestXrayCancelStreamOpen(t *testing.T) {
	cfg := Config{Protocol: Xray, Connections: 1, Streams: 2}
	client, server := net.Pipe()
	defer server.Close() //nolint:errcheck
	carrier := &observedWriteConn{Conn: client, started: make(chan struct{})}
	pool := NewPool(cfg, func(context.Context) (net.Conn, error) { return carrier, nil })
	defer pool.Close()
	dst := M.ParseSocksaddr("open.test:80")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := pool.Dial(ctx, dst)
		done <- err
	}()
	select {
	case <-carrier.started:
	case <-time.After(time.Second):
		t.Fatal("open frame was never written")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled open returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("open ignored cancellation")
	}

	// The pending write may finish after cancellation. Read its New and
	// End frames, then check that another destination can use the carrier.
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	var size [2]byte
	for _, status := range []byte{vmess.StatusNew, vmess.StatusEnd} {
		if _, err := io.ReadFull(server, size[:]); err != nil {
			t.Fatal(err)
		}
		meta := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(server, meta); err != nil || len(meta) < 4 || meta[2] != status {
			t.Fatalf("expected frame %d, got %x, %v", status, meta, err)
		}
	}
	target, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	go cfg.Serve(t.Context(), server, func(context.Context, string, string) (net.Conn, error) {
		return target, nil
	})
	c, err := pool.Dial(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _, _ = peer.Write([]byte("ok")) }()
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("reply after cancelled open: %q, %v", reply, err)
	}
}

func TestYamuxConcurrentWritesRespectWindow(t *testing.T) {
	cfg := Config{Protocol: Yamux, Connections: 1, Streams: 1}
	client, server := net.Pipe()
	target, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	go cfg.Serve(t.Context(), server, func(context.Context, string, string) (net.Conn, error) {
		return target, nil
	})
	pool := NewPool(cfg, func(context.Context) (net.Conn, error) { return client, nil })
	defer pool.Close()
	c, err := pool.Dial(t.Context(), M.ParseSocksaddr("receiver.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	// Keep the destination unread until all writers hit the same deadline.
	_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	const writers = 12
	data := make([]byte, 1<<20)
	start := make(chan struct{})
	results := make(chan error, writers)
	for range writers {
		go func() {
			<-start
			_, err := c.Write(data)
			results <- err
		}()
	}
	close(start)
	for range writers {
		if err := <-results; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked write returned %v", err)
		}
	}
	_ = c.SetDeadline(time.Now().Add(time.Second))
	// The carrier must still deliver a response on the same stream.
	go func() { _, _ = peer.Write([]byte("ok")) }()
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("reply after concurrent writes: %q, %v", reply, err)
	}
}

func TestXrayEndReleasesBlockedTarget(t *testing.T) {
	for _, destination := range []string{"stalled", "resumed"} {
		t.Run(destination, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := Config{Protocol: Xray, Connections: 1, Streams: 1}
				client, server := net.Pipe()
				target, peer := net.Pipe()
				defer peer.Close() //nolint:errcheck
				writing := make(chan struct{})
				go cfg.Serve(t.Context(), server, func(context.Context, string, string) (net.Conn, error) {
					return blockedTarget{target, writing}, nil
				})
				pool := NewPool(cfg, func(context.Context) (net.Conn, error) { return client, nil })
				defer pool.Close()
				c, err := pool.Dial(t.Context(), M.ParseSocksaddr("blocked.test:80"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write([]byte("pending")); err != nil {
					t.Fatal(err)
				}
				<-writing
				if err := c.Close(); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if destination == "resumed" {
					time.Sleep(drainTimeout / 2)
					_ = peer.SetReadDeadline(time.Now().Add(time.Second))
					var data [7]byte
					if _, err := io.ReadFull(peer, data[:]); err != nil || string(data[:]) != "pending" {
						t.Fatalf("pending payload: %q, %v", data, err)
					}
				} else {
					time.Sleep(drainTimeout)
				}
				synctest.Wait()
				_ = peer.SetReadDeadline(time.Now().Add(time.Second))
				if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("target survived stream close: %v", err)
				}
			})
		})
	}
}

func TestReverseControlDrain(t *testing.T) {
	a, b := net.Pipe()
	portal := (&xraySession{reverse: true}).start(a, 4)
	defer portal.Close() //nolint:errcheck
	service, app := net.Pipe()
	defer app.Close() //nolint:errcheck
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeReverseBridge(t.Context(), b, func(_ context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "app.test:80" {
				t.Errorf("unexpected service dial %s %s", network, address)
				return nil, net.ErrClosed
			}
			return service, nil
		}, nil)
	}()
	stream, err := portal.open(t.Context(), M.ParseSocksaddr("app.test:80"), streamTCP)
	if err != nil {
		t.Fatal(err)
	}
	control, err := portal.open(t.Context(), reverseControl, streamTCP)
	if err != nil {
		t.Fatal(err)
	}
	// Xray sends DRAIN on its UDP control stream and then closes that stream.
	if _, err = control.Write([]byte{8, 1}); err != nil {
		t.Fatal(err)
	}
	_ = control.Close()
	_ = stream.SetReadDeadline(time.Now().Add(time.Second))
	go func() { _, _ = app.Write([]byte("ok")) }()
	var data [2]byte
	if _, err := io.ReadFull(stream, data[:]); err != nil || string(data[:]) != "ok" {
		t.Fatal("active stream failed during drain", err)
	}
	_ = stream.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridge did not retire the drained carrier")
	}
}

func TestReverseRejectsInvalidUDPWithoutClosingTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a, b := net.Pipe()
		portal := (&xraySession{reverse: true}).start(a, 4)
		defer portal.Close() //nolint:errcheck
		target, service := net.Pipe()
		defer service.Close() //nolint:errcheck
		go ServeReverseBridgePackets(ctx, b, func(context.Context, string, string) (net.Conn, error) {
			return target, nil
		}, func(context.Context, net.PacketConn) {
			t.Error("invalid UDP destination reached the relay")
		}, nil)
		tcp, err := portal.open(ctx, M.ParseSocksaddr("service.test:80"), streamTCP)
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close() //nolint:errcheck

		st, err := portal.add(0, vmess.NetworkUDP, M.Socksaddr{Fqdn: "service.test"})
		if err != nil {
			t.Fatal(err)
		}
		incompatible, err := portal.openStream(ctx, st)
		if err != nil {
			t.Fatal(err)
		}
		defer incompatible.Close() //nolint:errcheck
		if _, err := incompatible.Read(make([]byte, 1)); err == nil || st.reset.Err() == nil {
			t.Fatalf("expected UDP reset, got %v", err)
		}
		go func() { _, _ = service.Write([]byte("ok")) }()
		var data [2]byte
		if _, err := io.ReadFull(tcp, data[:]); err != nil || string(data[:]) != "ok" {
			t.Fatalf("active TCP stream returned %q, %v", data, err)
		}
	})
}

func TestReversePortalConcurrentCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const carriers = 2
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var portal ReversePortal
		for range carriers {
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			go func() { _, _ = io.Copy(io.Discard, b) }()
			go portal.Serve(ctx, a)
		}
		synctest.Wait()
		dst := M.ParseSocksaddr("service.test:80")
		streams := make([]net.Conn, carriers*reverseStreams)
		start := make(chan struct{})
		var dials sync.WaitGroup
		for i := range streams {
			dials.Go(func() {
				<-start
				c, err := portal.Dial(ctx, dst)
				if err != nil {
					t.Errorf("dial with capacity available: %v", err)
					return
				}
				streams[i] = c
			})
		}
		close(start)
		dials.Wait()
		if t.Failed() {
			return
		}
		if _, err := portal.Dial(ctx, dst); !errors.Is(err, errLimit) {
			t.Fatalf("dial at capacity: %v", err)
		}
		_ = streams[0].Close()
		if _, err := portal.Dial(ctx, dst); err != nil {
			t.Fatalf("dial after releasing one slot: %v", err)
		}
	})
}

func TestReverseBridgeHeartbeatTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		portal := (&xraySession{reverse: true}).start(a, 1)
		defer portal.Close() //nolint:errcheck
		done := make(chan struct{})
		go func() {
			defer close(done)
			ServeReverseBridge(t.Context(), b, nil, nil)
		}()
		control, err := portal.open(t.Context(), reverseControl, streamTCP)
		if err != nil {
			t.Fatal(err)
		}
		defer control.Close() //nolint:errcheck
		for range 3 {
			time.Sleep(reverseHeartbeatTimeout / 2)
			if _, err := control.Write([]byte{8, 0}); err != nil {
				t.Fatal("live carrier expired", err)
			}
			synctest.Wait()
		}
		time.Sleep(reverseHeartbeatTimeout)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("silent portal kept its carrier")
		}
	})
}

func TestSingMuxRequiresPadding(t *testing.T) {
	for _, protocol := range []string{Yamux, H2mux, Smux} {
		t.Run(protocol, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close() //nolint:errcheck
			defer server.Close() //nolint:errcheck
			done := make(chan error, 1)
			go func() {
				_, _, err := (Config{Protocol: protocol, Padding: true}).singCarrier(server, true)
				done <- err
			}()
			if _, _, err := (Config{Protocol: protocol}).singCarrier(client, false); err != nil {
				t.Fatal(err)
			}
			if <-done == nil {
				t.Fatal("accepted unpadded carrier")
			}
		})
	}
}

func TestSmuxCancelBlockedOpen(t *testing.T) {
	for _, stage := range []string{"open", "destination"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer peer.Close() //nolint:errcheck
				s, err := newSmuxSession(client, false)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close() //nolint:errcheck
				ctx, cancel := context.WithCancel(t.Context())
				result := make(chan error, 1)
				go func() {
					_, err := s.open(ctx, M.ParseSocksaddr("one.example:80"), streamTCP)
					result <- err
				}()
				if stage == "destination" {
					var syn [8]byte
					if _, err := io.ReadFull(peer, syn[:]); err != nil {
						t.Fatal(err)
					}
				}
				synctest.Wait()
				cancel()
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("open after cancellation: %v", err)
					}
				default:
					t.Fatal("open still waits for an unread carrier")
				}
			})
		})
	}
}

func TestSmuxClosesCarrierOnProtocolError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		s, err := newSmuxSession(client, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close() //nolint:errcheck
		// An unsupported version stops the smux reader before another I/O call.
		if _, err := peer.Write([]byte{0xff, 0, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-s.CloseChan():
		default:
			t.Fatal("protocol error did not close the carrier")
		}
	})
}

func TestSingMuxPaddingPreface(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	done := make(chan error, 1)
	go func() {
		defer client.Close() //nolint:errcheck
		_, _, err := (Config{Protocol: Yamux, Padding: true}).singCarrier(client, false)
		done <- err
	}()
	var header [5]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil {
		t.Fatal(err)
	}
	size := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != 1 || header[1] != 1 || header[2] != 1 || size < 256 || size > 767 {
		t.Fatalf("unexpected padded preface %x", header)
	}
	padding := make([]byte, size)
	if _, err := io.ReadFull(peer, padding); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(padding, make([]byte, size)) {
		t.Fatal("carrier preface contains uninitialized padding")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestH2MuxCancelReleasesBlockedTarget(t *testing.T) {
	testCancelReleasesBlockedTarget(t, H2mux)
}

func TestSmuxCancelReleasesBlockedTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { testCancelReleasesBlockedTarget(t, Smux) })
}

func testCancelReleasesBlockedTarget(t *testing.T, protocol string) {
	t.Helper()
	cfg := Config{Protocol: protocol, Connections: 1, Streams: 1}
	client, server := net.Pipe()
	target, peer := net.Pipe()
	defer peer.Close() //nolint:errcheck
	next, reader := net.Pipe()
	defer reader.Close() //nolint:errcheck
	writing := make(chan struct{})
	var dials atomic.Int32
	served := make(chan struct{})
	go func() {
		defer close(served)
		cfg.Serve(t.Context(), server, func(context.Context, string, string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return blockedTarget{target, writing}, nil
			}
			return next, nil
		})
	}()
	pool := NewPool(cfg, func(context.Context) (net.Conn, error) { return client, nil })
	defer func() { pool.Close(); <-served }()
	dst := M.ParseSocksaddr("blocked.test:80")
	c, err := pool.Dial(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if _, err := c.Write([]byte("pending")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writing:
	case <-time.After(time.Second):
		t.Fatal("destination write did not start")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Keep the first destination unread. Its relay must release the only slot.
	reused, err := pool.Dial(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	defer reused.Close() //nolint:errcheck
	_ = reused.SetReadDeadline(time.Now().Add(setupTimeout))
	go func() { _, _ = reader.Write([]byte("ok")) }()
	var reply [2]byte
	if _, err := io.ReadFull(reused, reply[:]); err != nil || string(reply[:]) != "ok" {
		t.Fatalf("reply after cancellation: %q, %v", reply, err)
	}
}
