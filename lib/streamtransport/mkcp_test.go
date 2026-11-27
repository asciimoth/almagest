package streamtransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

func TestMKCPRejectsInvalidSeedBeforeOpeningRoute(t *testing.T) {
	for _, seed := range []string{"", "\xff"} {
		// A reject route returns an unrelated error if either entry point reaches it.
		route := &gonnect.RejectNetwork{}
		_, _, err := DialMKCP(t.Context(), t.Context(), route, "localhost:1", seed)
		if !errors.Is(err, errMKCPSeed) {
			t.Errorf("dial with invalid seed: %v", err)
		}
		err = ServeMKCP(t.Context(), route, "localhost:1", seed, 1, nil, nil)
		if !errors.Is(err, errMKCPSeed) {
			t.Errorf("listen with invalid seed: %v", err)
		}
	}
}

func TestMKCPGraphPacketLifetime(t *testing.T) {
	t.Run("seed", func(t *testing.T) {
		testMKCPGraphPacketLifetime(t, Profile{MKCPSeed: "seed"}, Profile{MKCPSeed: "different"})
	})
	t.Run("mask stack", func(t *testing.T) {
		const seed = `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
		const dtls = `{"type":"mkcp-legacy","settings":{"header":"dtls"}}`
		testMKCPGraphPacketLifetime(t,
			Profile{MKCPMasks: "[" + dtls + "," + seed + "]"},
			Profile{MKCPMasks: "[" + seed + "," + dtls + "]"})
	})
	t.Run("salamander", func(t *testing.T) {
		const seed = `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
		const salamander = `{"type":"salamander","settings":{"password":"password"}}`
		testMKCPGraphPacketLifetime(t,
			Profile{MKCPMasks: "[" + seed + "," + salamander + "]"},
			Profile{MKCPMasks: "[" + salamander + "," + seed + "]"})
	})
}

func TestMKCPXDNSGraphPacketRoute(t *testing.T) {
	const xdns = `{"type":"xdns","settings":{"domains":[{"names":["delegated.test"],"labelLimit":32}]%s}}`
	const seed = `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
	server := Profile{MKCPMasks: "[" + seed + "," + fmt.Sprintf(xdns, "") + "]"}
	route := &countedPacketRoute{Network: gonnect.NewLoopbackNetwork()}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	ready := make(chan net.Addr, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- server.ServeMKCP(ctx, route, "127.0.0.1:0", 1, func(addr net.Addr) { ready <- addr },
			func(_ context.Context, conn net.Conn) { _, _ = io.Copy(conn, conn) })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-stopped; !errors.Is(err, ctx.Err()) {
			t.Errorf("xdns listener shutdown: %v", err)
		}
	})
	var resolver net.Addr
	select {
	case resolver = <-ready:
	case <-ctx.Done():
		t.Fatal("xdns listener did not bind")
	}
	dial := fmt.Sprintf(`,"resolvers":[{"addrs":[%q]}]`, "udp://"+resolver.String())
	client := Profile{MKCPMasks: "[" + seed + "," + fmt.Sprintf(xdns, dial) + "]"}
	conn, abort, err := client.DialMKCP(ctx, ctx, route, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer abort()
	payload := bytes.Repeat([]byte("xdns graph route"), 256)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("xdns echo failed: %v", err)
	}
	if route.packets.Load() != 1 || conn.RemoteAddr().String() != resolver.String() {
		t.Fatal("xdns did not dial the resolver through the graph packet route")
	}
}

func testMKCPGraphPacketLifetime(t *testing.T, profile, mismatch Profile) {
	t.Helper()
	route := &countedPacketRoute{Network: gonnect.NewLoopbackNetwork()}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ready := make(chan net.Addr, 1)
	accepted := make(chan net.Conn, 1)
	stopped := make(chan error, 1)
	go func() {
		stopped <- profile.ServeMKCP(ctx, route, "127.0.0.1:0", 1, func(a net.Addr) { ready <- a },
			func(_ context.Context, conn net.Conn) {
				accepted <- conn
				_, _ = io.Copy(conn, conn)
			})
	}()
	var address string
	select {
	case addr := <-ready:
		address = addr.String()
	case err := <-stopped:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("mKCP did not bind the UDP route")
	}
	open := func(ctx context.Context, profile Profile) net.Conn {
		t.Helper()
		c, abort, err := profile.DialMKCP(t.Context(), ctx, route, address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(abort)
		return c
	}
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	bad := open(lifetime, mismatch)
	if _, err := bad.Write([]byte("mismatched masks")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
		t.Fatal("mKCP accepted a packet with the wrong masks")
	case <-time.After(250 * time.Millisecond):
	}
	c := open(lifetime, profile)
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("empty read with expired deadline: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	data := bytes.Repeat([]byte("mKCP graph route"), 12800)
	wrote := make(chan error, 1)
	go func() { _, err := c.Write(data); wrote <- err }()
	out := make([]byte, len(data))
	if _, err := io.ReadFull(c, out); err != nil || !bytes.Equal(data, out) {
		t.Fatalf("mKCP echo failed: %v", err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if route.packets.Load() != 2 {
		t.Fatal("mKCP did not dial both streams through the graph route")
	}
	cancel()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old client carrier survived replacement: %v", err)
	}
	if _, _, err := profile.DialMKCP(t.Context(), lifetime, route, address); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old client output accepted a new dial: %v", err)
	}
	stop()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mKCP listener did not release its UDP socket and streams")
	}
	bound, err := route.ListenPacket(t.Context(), "udp", address)
	if err != nil {
		t.Fatal(err)
	}
	_ = bound.Close()
}

func TestMKCPFullPeerWindow(t *testing.T) {
	c := newMKCPConn(t.Context(), nil, nil, 1, nil)
	payload := make([]byte, mkcpWindow*mkcpPayload)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Xray has all segments but its application has not read any data.
	acks := make([]byte, 4*mkcpWindow)
	for i := range mkcpWindow {
		binary.BigEndian.PutUint32(acks[4*i:], uint32(i))
	}
	c.receive([]mkcpSegment{{command: mkcpAck, receiveLimit: mkcpWindow, acks: acks}})
	var lastPing time.Time
	packets, _ := c.flush(time.Now(), &lastPing)
	if len(packets) != 1 || packets[0][2] != mkcpPing {
		t.Fatal("expected a ping while the peer window is full")
	}
	// Xray drops ACKs below SendingNext. It needs one outstanding ACK
	// to announce the new window after its application resumes reading.
	if first := binary.BigEndian.Uint32(packets[0][4:]); first != mkcpWindow-1 {
		t.Fatalf("ping SendingNext = %d, want %d", first, mkcpWindow-1)
	}

	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	if _, err := c.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write with a full window: %v", err)
	}
	c.receive([]mkcpSegment{{command: mkcpAck, receiveNext: 1, receiveLimit: mkcpWindow + 1}})
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatalf("write after window update: %v", err)
	}
}

func TestMKCPTerminationRetries(t *testing.T) {
	initiator := newMKCPConn(t.Context(), nil, nil, 1, nil)
	responder := newMKCPConn(t.Context(), nil, nil, 1, nil)
	now := time.Now()
	var initiatorPing, responderPing time.Time

	_ = initiator.Close()
	request, done := initiator.flush(now, &initiatorPing)
	if done || len(request) != 1 || request[0][2] != mkcpTerminate {
		t.Fatal("initiator did not start termination")
	}
	_, segments := parseMKCP(request[0])
	responder.receive(segments)
	received := responder.peerTerminatedAt

	reply, done := responder.flush(received, &responderPing)
	if done || len(reply) != 1 || reply[0][2] != mkcpTerminate {
		t.Fatal("responder did not send its first termination response")
	}
	if _, err := responder.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("responder did not report EOF while waiting to release the socket: %v", err)
	}

	// Lose the first response and deliver the retry.
	retry, done := responder.flush(received.Add(mkcpRetry), &responderPing)
	if done || len(retry) != 1 || !bytes.Equal(retry[0], reply[0]) {
		t.Fatal("responder did not retry its termination response")
	}
	_, segments = parseMKCP(retry[0])
	initiator.receive(segments)
	if packets, done := initiator.flush(initiator.peerTerminatedAt, &initiatorPing); !done || len(packets) != 0 {
		t.Fatal("initiator kept sending after the termination response")
	}
	if packets, done := responder.flush(received.Add(mkcpCloseLinger), &responderPing); !done || len(packets) != 0 {
		t.Fatal("responder kept sending after the termination grace period")
	}
}

func TestMKCPTerminationWithMissingData(t *testing.T) {
	conn := newMKCPConn(t.Context(), nil, nil, 1, nil)
	conn.receive([]mkcpSegment{
		{command: mkcpData, number: 0, data: []byte("first")},
		{command: mkcpData, number: 2, data: []byte("third")},
		{command: mkcpTerminate},
	})
	data, err := io.ReadAll(conn)
	if string(data) != "first" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read %q, %v after the peer closed with data missing", data, err)
	}
}

func TestMKCPCanceledLifetimeRejectsIO(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := newMKCPConn(lifetime, nil, nil, 1, nil)
	conn.receive([]mkcpSegment{{command: mkcpData, data: []byte("queued data")}})
	cancel()

	// Cancel before the packet workers can observe it or clear their queues.
	if n, err := conn.Read(make([]byte, 32)); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after lifetime cancellation = %d, %v", n, err)
	}
	if n, err := conn.Write([]byte("late write")); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after lifetime cancellation = %d, %v", n, err)
	}
}

func TestMKCPAbortClosesBlockedPacketSocket(t *testing.T) {
	route := &stalledPacketRoute{Network: gonnect.NewLoopbackNetwork(),
		stall: make(chan struct{}), writing: make(chan struct{}), closed: make(chan struct{}),
	}
	route.unblock = sync.OnceFunc(func() { close(route.closed) })
	defer route.unblock()
	target, err := route.Network.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close() //nolint:errcheck

	close(route.stall)
	conn, abort, err := DialMKCP(t.Context(), t.Context(), route, target.LocalAddr().String(), "seed")
	if err != nil {
		t.Fatal(err)
	}
	defer abort()
	if _, err := conn.Write([]byte("pending setup")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-route.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("the setup write did not reach the packet route")
	}

	abort()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stream remained active after aborting setup: %v", err)
	}
	_ = target.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := target.ReadFrom(make([]byte, mkcpMaxDatagram)); !gonnect.IsTimeout(err) {
		t.Fatalf("pending setup data reached the peer after abort: %v", err)
	}
}

func TestMKCPWriteTimeoutCancelsSession(t *testing.T) {
	route := &stalledPacketRoute{Network: gonnect.NewLoopbackNetwork(), server: true,
		stall: make(chan struct{}), writing: make(chan struct{}), closed: make(chan struct{}),
	}
	route.unblock = sync.OnceFunc(func() { close(route.closed) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	handled := make(chan error, 1)
	go func() {
		done <- ServeMKCP(ctx, route, "127.0.0.1:0", "seed", 1, func(a net.Addr) { ready <- a },
			func(session context.Context, conn net.Conn) {
				// The destination can be blocked on other I/O until the session ends.
				<-session.Done()
				handled <- session.Err()
			})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("mKCP listener shutdown: %v", err)
		}
	})
	var address net.Addr
	select {
	case address = <-ready:
	case <-ctx.Done():
		t.Fatal("mKCP listener did not bind")
	}
	close(route.stall)
	client, abort, err := DialMKCP(ctx, ctx, route, address.String(), "seed")
	if err != nil {
		t.Fatal(err)
	}
	defer abort()
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-route.writing:
	case <-ctx.Done():
		t.Fatal("mKCP server did not try to send an ACK")
	}
	select {
	case err := <-handled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("session ended with %v", err)
		}
	case <-time.After(2 * mkcpWriteWait):
		t.Fatal("blocked mKCP write kept the handler active")
	}
}
