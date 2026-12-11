package vless

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

var testGlobalID = [8]byte{1, 2, 3, 4, 5, 6, 7, 8}

func TestClientXUDPRecoveryClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, raw, peer := packetPipe(t, "xudp")
		late, latePeer := net.Pipe()
		t.Cleanup(func() { _ = late.Close(); _ = latePeer.Close() })
		started := make(chan struct{})
		var dials atomic.Int32
		client.upstream = &dialNetwork{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return raw, nil
			}
			close(started)
			<-ctx.Done()
			return late, nil
		}}
		received := make(chan error, 1)
		go func() {
			_, err := wire.ReadRequest(peer)
			if err == nil {
				_, err = readFrame(packetReader(peer), "xudp")
			}
			received <- err
		}()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		socket, err := client.PacketDial(ctx, "udp", "127.0.0.1:53")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close() //nolint:errcheck
		cancel()             // The context only applies to opening the socket.
		if _, err := socket.Write([]byte("first")); err != nil {
			t.Fatal(err)
		}
		if err := <-received; err != nil {
			t.Fatal(err)
		}
		read := make(chan error, 1)
		go func() { _, err := socket.Read(make([]byte, 8)); read <- err }()
		_ = peer.Close()
		synctest.Wait()
		write := make(chan error, 1)
		writeNext := func() { _, err := socket.Write([]byte("next")); write <- err }
		go writeNext()
		<-started
		p := socket.(*packetSocket)
		p.stateMu.Lock()
		attempt := p.recovery.attempt
		p.stateMu.Unlock()
		if attempt == nil {
			t.Fatal("missing replacement dial")
		}
		if err := socket.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := <-write; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write waiting for replacement: %v", err)
		}
		if err := socket.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		go writeNext()
		synctest.Wait()
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
		<-attempt.done
		if err := <-write; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after close: %v", err)
		}
		if err := <-read; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after close: %v", err)
		}
		if _, err := latePeer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("late carrier after close: %v", err)
		}
		if dials.Load() != 2 || client.packetCount.Load() != 0 {
			t.Fatalf("after close: %d dials and %d active sockets", dials.Load(), client.packetCount.Load())
		}
	})
}

func TestClientXUDPRecoversAfterWriteFailure(t *testing.T) {
	t.Run("partial", func(t *testing.T) { testClientXUDPRecoversAfterWriteFailure(t, true, os.ErrDeadlineExceeded) })
	t.Run("closed", func(t *testing.T) { testClientXUDPRecoversAfterWriteFailure(t, false, io.ErrClosedPipe) })
}

func testClientXUDPRecoversAfterWriteFailure(t *testing.T, partial bool, wantErr error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		client, raw, peer := packetPipe(t, "xudp")
		replacement, nextPeer := net.Pipe()
		t.Cleanup(func() { _ = replacement.Close(); _ = nextPeer.Close() })
		var dials atomic.Int32
		client.upstream = &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return raw, nil
			}
			return replacement, nil
		}}
		type result struct {
			frame packetFrame
			err   error
		}
		readNew := func(peer net.Conn) result {
			if _, err := wire.ReadRequest(peer); err != nil {
				return result{err: err}
			}
			f, err := readFrame(packetReader(peer), "xudp")
			return result{frame: f, err: err}
		}
		first, next := make(chan result, 1), make(chan result, 1)
		go func() {
			first <- readNew(peer)
			if !partial {
				_ = peer.Close()
				return
			}
			_, _ = io.ReadFull(peer, make([]byte, 1))
			_ = raw.SetWriteDeadline(time.Now())
		}()
		go func() {
			next <- readNew(nextPeer)
			_, _ = io.Copy(io.Discard, nextPeer)
		}()
		socket, err := client.PacketDial(t.Context(), "udp", "127.0.0.1:53")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close() //nolint:errcheck
		if _, err := socket.Write([]byte("first")); err != nil {
			t.Fatal(err)
		}
		before := <-first
		if before.err != nil || before.frame.status != vmess.StatusNew || before.frame.globalID == [8]byte{} {
			t.Fatalf("initial frame: %+v, %v", before.frame, before.err)
		}
		if _, err := socket.Write([]byte("failed")); !errors.Is(err, wantErr) {
			t.Fatalf("write on failed carrier: %v", err)
		}
		if dials.Load() != 1 {
			t.Fatal("failed datagram was retried")
		}
		if _, err := socket.Write([]byte("next")); err != nil {
			t.Fatal(err)
		}
		after := <-next
		if after.err != nil || after.frame.status != vmess.StatusNew ||
			after.frame.globalID != before.frame.globalID || string(after.frame.payload) != "next" {
			t.Fatalf("replacement frame: %+v, %v", after.frame, after.err)
		}
	})
}

func TestClientXUDPCloseReleasesServerAssociation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, _ := recoveryServer(t, proxy)
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		carrier, peer := net.Pipe()
		t.Cleanup(func() { _ = carrier.Close(); _ = peer.Close() })
		go server.serve(t.Context(), peer, handshakeTimeout)
		client := clientNetwork{
			credential: user, udpEnabled: true, packetEncoding: "xudp",
			upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
				return carrier, nil
			}},
		}
		socket, err := client.PacketDial(t.Context(), "udp", target.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close() //nolint:errcheck
		if _, err := socket.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		source := receive(t, target, "request")
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		server.xudp.mu.Lock()
		retained := len(server.xudp.sessions)
		server.xudp.mu.Unlock()
		if retained != 0 {
			t.Fatalf("server retained %d associations after client close", retained)
		}
		_, port, err := net.SplitHostPort(source.String())
		if err != nil {
			t.Fatal(err)
		}
		targetSocket(t, proxy, "udp4", net.JoinHostPort("0.0.0.0", port))
	})
}

func TestXUDPGlobalIDFrame(t *testing.T) {
	for _, address := range []string{"192.0.2.1:1234", "[2001:db8::1]:1234", "backend.test:1234"} {
		t.Run(address, func(t *testing.T) {
			f := packetFrame{id: 9, status: vmess.StatusNew, globalID: testGlobalID,
				destination: M.ParseSocksaddr(address), payload: []byte("packet")}
			var b bytes.Buffer
			if _, err := writeFrame(&b, "xudp", f); err != nil {
				t.Fatal(err)
			}
			got, err := readFrame(packetReader(&b), "xudp")
			if err != nil || got.globalID != f.globalID || got.destination != f.destination ||
				got.id != f.id || !bytes.Equal(got.payload, f.payload) {
				t.Fatalf("decoded %+v: %v", got, err)
			}
		})
	}
}

type recoveryCarrier struct {
	conn net.Conn
	read *bufio.Reader
	done <-chan struct{}
}

func openRecoveryCarrier(t *testing.T, s inbound, user uuid.UUID) recoveryCarrier {
	t.Helper()
	c, peer := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(t.Context(), peer, handshakeTimeout)
	}()
	t.Cleanup(func() { _ = c.Close(); <-done })
	carrier := newRecoveryCarrier(t, c, user)
	carrier.done = done
	return carrier
}

func newRecoveryCarrier(t *testing.T, c net.Conn, user uuid.UUID) recoveryCarrier {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn := wire.NewConn(c, user, vmess.CommandMux, M.Socksaddr{}, "")
	return recoveryCarrier{conn: conn, read: packetReader(conn)}
}

func (c recoveryCarrier) write(t *testing.T, f packetFrame) {
	t.Helper()
	if _, err := writeFrame(c.conn, "xudp", f); err != nil {
		t.Fatal(err)
	}
}

func (c recoveryCarrier) reply(t *testing.T, id uint16, status byte, failed bool, payload string) packetFrame {
	t.Helper()
	f, err := readFrame(c.read, "xudp")
	if err != nil || f.id != id || f.status != status || f.failed != failed || string(f.payload) != payload {
		t.Fatalf("received %+v (%q), want session %d status %d failed %t payload %q: %v",
			f, f.payload, id, status, failed, payload, err)
	}
	return f
}

func (c recoveryCarrier) drop(t *testing.T) {
	t.Helper()
	if err := c.conn.Close(); err != nil {
		t.Fatal(err)
	}
	<-c.done
}

func recoveryServer(t *testing.T, proxy gonnect.Network) (inbound, uuid.UUID, uuid.UUID) {
	t.Helper()
	first, second := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	registry := newXUDPAssociations(t.Context())
	t.Cleanup(registry.close)
	return inbound{proxy: proxy, users: map[uuid.UUID]account{first: {}, second: {}},
		udpEnabled: true, xudp: registry}, first, second
}

func recoveryRequest(id uint16, target net.Addr, payload string) packetFrame {
	return packetFrame{id: id, status: vmess.StatusNew, globalID: testGlobalID,
		destination: M.ParseSocksaddr(target.String()), payload: []byte(payload)}
}

func TestXUDPAssociationRecovery(t *testing.T) {
	proxy := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = proxy.Close() })
	server, user, _ := recoveryServer(t, proxy)
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	first := openRecoveryCarrier(t, server, user)
	first.write(t, recoveryRequest(1, target.LocalAddr(), "before"))
	source := receive(t, target, "before")
	first.drop(t)
	send(t, target, source, "delayed")

	second := openRecoveryCarrier(t, server, user)
	second.write(t, recoveryRequest(3, target.LocalAddr(), "after"))
	if next := receive(t, target, "after"); next.String() != source.String() {
		t.Fatalf("source changed from %v to %v", source, next)
	}
	reply := second.reply(t, 3, vmess.StatusKeep, false, "delayed")
	if reply.destination.String() != target.LocalAddr().String() {
		t.Fatalf("reply address = %v", reply.destination)
	}
	second.write(t, packetFrame{id: 3, status: vmess.StatusEnd})
	second.reply(t, 3, vmess.StatusEnd, false, "")
	third := openRecoveryCarrier(t, server, user)
	third.write(t, recoveryRequest(5, target.LocalAddr(), "after End"))
	if next := receive(t, target, "after End"); next.String() != source.String() {
		t.Fatalf("source changed after End from %v to %v", source, next)
	}
}

func TestXUDPRecoveryRetriesReplyFromClosedCarrier(t *testing.T) {
	t.Run("dedicated", func(t *testing.T) { testXUDPRecoveryRetriesReplyFromClosedCarrier(t, false) })
	t.Run("pooled", func(t *testing.T) { testXUDPRecoveryRetriesReplyFromClosedCarrier(t, true) })
}

func testXUDPRecoveryRetriesReplyFromClosedCarrier(t *testing.T, pooled bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, _ := recoveryServer(t, proxy)
		if pooled {
			server.mux = streammux.Config{Protocol: streammux.Xray, Connections: 1, Streams: 2}
			server.muxSlots = make(chan struct{}, server.mux.Connections)
		}
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		first := openRecoveryCarrier(t, server, user)
		first.write(t, recoveryRequest(1, target.LocalAddr(), "before"))
		source := receive(t, target, "before")
		// The reply cannot finish writing to the pipe until the peer reads it.
		send(t, target, source, "pending")
		synctest.Wait()
		first.drop(t)

		second := openRecoveryCarrier(t, server, user)
		second.write(t, recoveryRequest(3, target.LocalAddr(), "after"))
		if next := receive(t, target, "after"); next.String() != source.String() {
			t.Fatalf("source changed from %v to %v", source, next)
		}
		second.reply(t, 3, vmess.StatusKeep, false, "pending")
	})
}

func TestXUDPRecoveryAfterBlockedUDPWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, _ := recoveryServer(t, proxy)
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		congested := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		filler := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		deadline := time.Now().Add(time.Millisecond)
		if err := filler.SetWriteDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		// Fill the loopback receive queue without consuming any of its packets.
		for {
			_, err := filler.WriteTo([]byte("fill"), congested.LocalAddr())
			if err != nil {
				if time.Now().Before(deadline) {
					t.Fatalf("fill receive queue: %v", err)
				}
				break
			}
		}
		first := openRecoveryCarrier(t, server, user)
		first.write(t, recoveryRequest(1, target.LocalAddr(), "before"))
		source := receive(t, target, "before")
		first.write(t, packetFrame{id: 1, status: vmess.StatusKeep,
			destination: M.ParseSocksaddr(congested.LocalAddr().String()), payload: []byte("blocked")})
		synctest.Wait()
		start := time.Now()
		first.drop(t)
		if elapsed := time.Since(start); elapsed != handshakeTimeout {
			t.Fatalf("blocked write held the old carrier for %v, want %v", elapsed, handshakeTimeout)
		}

		_ = target.SetDeadline(time.Now().Add(time.Second))
		second := openRecoveryCarrier(t, server, user)
		second.write(t, recoveryRequest(3, target.LocalAddr(), "after"))
		if next := receive(t, target, "after"); next.String() != source.String() {
			t.Fatalf("source changed from %v to %v after a blocked write", source, next)
		}
		send(t, target, source, "reply")
		second.reply(t, 3, vmess.StatusKeep, false, "reply")
	})
}

type lateWriteFailureNetwork struct{ gonnect.Network }

func (p lateWriteFailureNetwork) ListenPacket(ctx context.Context, network, address string) (gonnect.PacketConn, error) {
	socket, err := p.Network.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return lateWriteFailureSocket{PacketConn: socket}, nil
}

type lateWriteFailureSocket struct{ gonnect.PacketConn }

func (p lateWriteFailureSocket) WriteTo([]byte, net.Addr) (int, error) {
	time.Sleep(handshakeTimeout)
	return 0, net.ErrClosed
}

func TestXUDPReportsSocketFailureAtWriteDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, _ := recoveryServer(t, lateWriteFailureNetwork{proxy})
		carrier := openRecoveryCarrier(t, server, user)
		if err := carrier.conn.SetReadDeadline(time.Now().Add(2 * handshakeTimeout)); err != nil {
			t.Fatal(err)
		}
		carrier.write(t, recoveryRequest(1, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, "request"))
		carrier.reply(t, 1, vmess.StatusEnd, true, "")
	})
}

func TestXUDPAssociationIsolation(t *testing.T) {
	proxy := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = proxy.Close() })
	server, user, otherUser := recoveryServer(t, proxy)
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	first := openRecoveryCarrier(t, server, user)
	first.write(t, recoveryRequest(1, target.LocalAddr(), "first"))
	source := receive(t, target, "first")

	collision := openRecoveryCarrier(t, server, user)
	collision.write(t, recoveryRequest(2, target.LocalAddr(), "duplicate"))
	collision.reply(t, 2, vmess.StatusEnd, true, "")
	first.write(t, packetFrame{id: 1, status: vmess.StatusKeep, destination: M.ParseSocksaddr(target.LocalAddr().String()), payload: []byte("still first")})
	if next := receive(t, target, "still first"); next.String() != source.String() {
		t.Fatalf("colliding carrier changed source to %v", next)
	}
	first.drop(t)
	send(t, target, source, "private reply")

	second := openRecoveryCarrier(t, server, otherUser)
	second.write(t, recoveryRequest(2, target.LocalAddr(), "other user"))
	next := receive(t, target, "other user")
	if next.String() == source.String() {
		t.Fatal("another user recovered the socket")
	}
	send(t, target, next, "other reply")
	second.reply(t, 2, vmess.StatusKeep, false, "other reply")

	recovered := openRecoveryCarrier(t, server, user)
	recovered.write(t, recoveryRequest(4, target.LocalAddr(), "same route"))
	if next := receive(t, target, "same route"); next.String() != source.String() {
		t.Fatalf("same route got new source %v", next)
	}
	recovered.reply(t, 4, vmess.StatusKeep, false, "private reply")
}

func TestXUDPAssociationListenerRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		listen, proxy := gonnect.NewLoopbackNetwork(), gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = listen.Close(); _ = proxy.Close() })
		user := uuid.Must(uuid.NewV4())
		server := inbound{proxy: proxy, users: map[uuid.UUID]account{user: {}}, udpEnabled: true}
		const address = "127.0.0.1:18888"
		start := func() func() {
			ctx, cancel := context.WithCancel(t.Context())
			ready := make(chan string, 1)
			done := make(chan struct{})
			var err error
			go func() {
				defer close(done)
				err = server.listen(ctx, listen, address, func(addr string) { ready <- addr })
			}()
			stop := func() { cancel(); <-done }
			t.Cleanup(stop)
			select {
			case <-done:
				t.Fatalf("listener stopped before ready: %v", err)
			case <-ready:
			}
			return stop
		}
		dial := func() recoveryCarrier {
			c, err := listen.Dial(t.Context(), "tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return newRecoveryCarrier(t, c, user)
		}
		stop := start()
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		first := dial()
		first.write(t, recoveryRequest(1, target.LocalAddr(), "before"))
		source := receive(t, target, "before")
		if err := first.conn.Close(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		_, port, err := net.SplitHostPort(source.String())
		if err != nil {
			t.Fatal(err)
		}
		bind := net.JoinHostPort("0.0.0.0", port)
		if c, err := proxy.ListenPacket(t.Context(), "udp4", bind); err == nil {
			_ = c.Close()
			t.Fatal("detachment closed the recoverable socket")
		}
		stop()
		// The old port must be available when shutdown returns. Keep it bound
		// so the new association cannot coincidentally select that port.
		targetSocket(t, proxy, "udp4", bind)
		start()
		second := dial()
		second.write(t, recoveryRequest(3, target.LocalAddr(), "after restart"))
		next := receive(t, target, "after restart")
		if next.String() == source.String() {
			t.Fatal("new listener used the old socket")
		}
		send(t, target, next, "new reply")
		second.reply(t, 3, vmess.StatusKeep, false, "new reply")
	})
}

type canceledPacketOpen struct {
	gonnect.Network
	cancel context.CancelFunc
	socket *packetSocketProbe
}

func (p canceledPacketOpen) ListenPacket(context.Context, string, string) (gonnect.PacketConn, error) {
	p.cancel()
	return p.socket, nil
}

type packetSocketProbe struct {
	gonnect.PacketConn
	closed, wrote atomic.Bool
}

func (p *packetSocketProbe) Close() error {
	p.closed.Store(true)
	return nil
}

func (p *packetSocketProbe) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }

func (p *packetSocketProbe) WriteTo(data []byte, _ net.Addr) (int, error) {
	p.wrote.Store(true)
	return len(data), nil
}

func TestXUDPDiscardSocketOpenedAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := &packetSocketProbe{}
	registry := newXUDPAssociations(t.Context())
	defer registry.close()
	relay := &packetRelay{encoding: "xudp", ctx: ctx, cancel: cancel,
		proxy: canceledPacketOpen{cancel: cancel, socket: socket}}
	frame := recoveryRequest(1, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}, "request")
	binding := registry.bind(relay, frame)
	if binding == nil {
		t.Fatal("association was not created")
	}
	if err := relay.forward(binding, frame); !errors.Is(err, context.Canceled) {
		t.Fatalf("forward returned %v, want context cancellation", err)
	}
	if !socket.closed.Load() || socket.wrote.Load() {
		t.Fatal("late socket must be closed without forwarding")
	}
}

func TestXUDPAssociationExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		proxy := gonnect.NewLoopbackNetwork()
		t.Cleanup(func() { _ = proxy.Close() })
		server, user, _ := recoveryServer(t, proxy)
		target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
		first := openRecoveryCarrier(t, server, user)
		first.write(t, recoveryRequest(1, target.LocalAddr(), "before"))
		source := receive(t, target, "before")
		time.Sleep(packetIdleTimeout / 2)
		first.drop(t)
		_ = target.SetDeadline(time.Now().Add(time.Second))
		send(t, target, source, "expired reply")
		time.Sleep(packetIdleTimeout / 2)
		synctest.Wait()
		server.xudp.mu.Lock()
		remaining := len(server.xudp.sessions)
		server.xudp.mu.Unlock()
		if remaining != 1 {
			t.Fatal("expiration did not start at detachment")
		}
		time.Sleep(packetIdleTimeout / 2)
		synctest.Wait()
		server.xudp.mu.Lock()
		remaining = len(server.xudp.sessions)
		server.xudp.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("%d associations survived detached expiry", remaining)
		}
		// The registry entry and its graph socket must both expire. Reserve
		// the old port before opening the replacement association.
		_, port, err := net.SplitHostPort(source.String())
		if err != nil {
			t.Fatal(err)
		}
		targetSocket(t, proxy, "udp4", net.JoinHostPort("0.0.0.0", port))
		_ = target.SetDeadline(time.Now().Add(time.Second))
		second := openRecoveryCarrier(t, server, user)
		second.write(t, recoveryRequest(3, target.LocalAddr(), "after expiry"))
		next := receive(t, target, "after expiry")
		send(t, target, next, "fresh reply")
		second.reply(t, 3, vmess.StatusKeep, false, "fresh reply")
		second.drop(t)
		server.xudp.close()
		synctest.Wait()
		server.xudp.mu.Lock()
		defer server.xudp.mu.Unlock()
		if len(server.xudp.sessions) != 0 {
			t.Fatal("route shutdown kept detached associations")
		}
	})
}

func TestXUDPRecoveryLimitIncludesDetachedAssociations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newXUDPAssociations(t.Context())
		defer registry.close()
		relay := &packetRelay{encoding: "xudp", user: uuid.Must(uuid.NewV4())}
		frame := recoveryRequest(1, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}, "request")
		for id := 1; id <= maxRecoverableXUDPAssociations; id++ {
			binary.BigEndian.PutUint64(frame.globalID[:], uint64(id))
			b := registry.bind(relay, frame)
			if b == nil {
				t.Fatalf("registry rejected ID %d below its limit", id)
			}
			b.release(true)
		}
		overflow := frame
		binary.BigEndian.PutUint64(overflow.globalID[:], maxRecoverableXUDPAssociations+1)
		if b := registry.bind(relay, overflow); b != nil {
			t.Fatal("registry accepted a new ID at its limit")
		}
		b := registry.bind(relay, frame)
		if b == nil {
			t.Fatal("registry rejected a returning ID at its limit")
		}
		b.release(false)
		if b := registry.bind(relay, overflow); b == nil {
			t.Fatal("registry did not free capacity after canceling an association")
		}
	})
}

func TestXUDPAssociationWithoutGlobalID(t *testing.T) {
	proxy := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = proxy.Close() })
	server, user, _ := recoveryServer(t, proxy)
	target := targetSocket(t, proxy, "udp4", "127.0.0.1:0")
	carrier := openRecoveryCarrier(t, server, user)
	f := recoveryRequest(1, target.LocalAddr(), "request")
	f.globalID = [8]byte{}
	carrier.write(t, f)
	source := receive(t, target, "request")
	send(t, target, source, "reply")
	carrier.reply(t, 1, vmess.StatusKeep, false, "reply")
	carrier.drop(t)
	// Rebinding the same port proves the ordinary XUDP socket was closed.
	_, port, err := net.SplitHostPort(source.String())
	if err != nil {
		t.Fatal(err)
	}
	targetSocket(t, proxy, "udp4", net.JoinHostPort("0.0.0.0", port))
	server.xudp.mu.Lock()
	defer server.xudp.mu.Unlock()
	if len(server.xudp.sessions) != 0 {
		t.Fatal("association without a global ID was retained")
	}
}
