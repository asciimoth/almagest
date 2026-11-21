package networknodes

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/gonnect"
)

func startTestMapping(t *testing.T, protocol, target string) net.Addr {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	network := gonnect.NativeConfig{}.Build()
	serve := serveMappingTCP
	if protocol == "udp" {
		serve = serveMappingUDP
	}
	go func() {
		done <- serve(ctx, network, network, "127.0.0.1:0", target, func(addr net.Addr) { ready <- addr })
	}()
	select {
	case addr := <-ready:
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) {
					t.Errorf("listener shutdown: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Error("mapping did not stop")
			}
		})
		return addr
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("mapping did not start")
	}
	return nil
}

func TestPortMappingTCPHalfClose(t *testing.T) {
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	addr := startTestMapping(t, "tcp", target.Addr().String())
	client, err := net.DialTCP("tcp", nil, addr.(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	_ = target.SetDeadline(time.Now().Add(3 * time.Second))
	server, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	request := bytes.Repeat([]byte("query"), 12000)
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(server)
	if err != nil || !bytes.Equal(data, request) {
		t.Fatalf("request length %d, error %v", len(data), err)
	}
	if _, err := server.Write([]byte("response after EOF")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err = io.ReadAll(client)
	if err != nil || string(data) != "response after EOF" {
		t.Fatalf("response %q, error %v", data, err)
	}
}

func TestPortMappingUDPDatagramsAndReplies(t *testing.T) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	addr := startTestMapping(t, "udp", target.LocalAddr().String()).(*net.UDPAddr)
	client := func() *net.UDPConn {
		t.Helper()
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	a, b := client(), client()
	_ = target.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65535)
	send := func(client *net.UDPConn, payload []byte) *net.UDPAddr {
		t.Helper()
		if _, err := client.Write(payload); err != nil {
			t.Fatal(err)
		}
		n, from, err := target.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], payload) {
			t.Fatalf("received length %d, want %d, error %v", n, len(payload), err)
		}
		return from
	}
	first := send(a, nil)
	second := send(b, bytes.Repeat([]byte{0xfa}, 60000))
	if first.String() == second.String() {
		t.Fatal("clients share a local socket")
	}
	if got := send(a, []byte("another request")); got.String() != first.String() {
		t.Fatal("client source port changed")
	}
	// Send more than one reply to A and return B's response out of order.
	for _, r := range []struct {
		addr   *net.UDPAddr
		client *net.UDPConn
		msg    string
	}{{second, b, "second"}, {first, a, "first"}, {first, a, ""}} {
		if _, err := target.WriteToUDP([]byte(r.msg), r.addr); err != nil {
			t.Fatal(err)
		}
		n, err := r.client.Read(buf)
		if err != nil || string(buf[:n]) != r.msg {
			t.Fatalf("reply %q, error %v", buf[:n], err)
		}
	}
}

// Advance the Go test clock so this exercises the production idle interval.
func TestPortMappingUDPIdlePeerReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := gonnect.NewLoopbackNetwork()
		defer func() { _ = local.Close() }()
		p := mappingUDPPeers{conns: make(map[string]*mappingUDPSession)}
		peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42}
		conn := p.connection(t.Context(), local, "127.0.0.1:53", nil, peer)
		if conn == nil {
			t.Fatal("no local UDP socket")
		}
		// Repeated requests without replies must keep the same local port.
		for range 4 {
			synctest.Wait()
			time.Sleep(mappingUDPIdle / 2)
			if got := p.connection(t.Context(), local, "127.0.0.1:53", nil, peer); got != conn {
				t.Fatal("active peer expired")
			}
		}
		time.Sleep(mappingUDPIdle + time.Second)
		p.workers.Wait()
		if len(p.conns) != 0 {
			t.Fatal("idle peer still registered")
		}
		second := p.connection(t.Context(), local, "127.0.0.1:53", nil, peer)
		if second == nil || conn == second {
			t.Fatal("idle peer did not get a fresh socket")
		}
		_ = second.Close()
		p.workers.Wait()
	})
}
