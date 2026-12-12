package vless

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

func FuzzVLESSReverseTCPBind(f *testing.F) {
	for _, seed := range []struct{ network, address string }{
		{"tcp", "example.test:0"},
		{"tcp4", "127.0.0.1:0"},
		{"tcp6", "[::1]:0"},
		{"tcp", ":0"},
		{"tcp", "127.0.0.1:65535"},
		{"tcp", "missing-port"},
		{"tcp", "127.0.0.1:bad"},
		{"udp", "127.0.0.1:53"},
	} {
		f.Add(seed.network, seed.address)
	}
	f.Fuzz(func(t *testing.T, network, address string) {
		if len(network)+len(address) > 1024 {
			return
		}
		n := newReverseNetwork()
		listener, err := n.Listen(t.Context(), network, address)
		_, _, parseErr := reverseBindAddress(network, address)
		validNetwork := network == "tcp" || network == "tcp4" || network == "tcp6"
		if (err == nil) != (validNetwork && parseErr == nil) {
			t.Fatalf("reverse TCP bind = %v, parser = %v", err, parseErr)
		}
		if err != nil {
			return
		}
		l := listener.(*reverseListener)
		defer l.Close() //nolint:errcheck
		if _, err := n.ListenTCP(t.Context(), network, l.Addr().String()); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("duplicate reverse TCP bind = %v", err)
		}
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := n.ListenTCP(cancelled, network, address); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled reverse TCP bind = %v", err)
		}
		if _, err := n.connect(t.Context(), "udp", l.Addr().String()); !errors.Is(err, gonnect.ErrUnsupported) {
			t.Fatalf("reverse TCP connection accepted a UDP network: %v", err)
		}
		if _, err := n.connect(t.Context(), "tcp", "missing.test:1"); err == nil {
			t.Fatal("reverse TCP connection reached a missing listener")
		}
		_ = l.SetDeadline(time.Now().Add(-time.Second))
		if _, err := l.AcceptTCP(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expired reverse accept = %v", err)
		}
		_ = l.SetDeadline(time.Time{})
		result := make(chan struct {
			conn net.Conn
			err  error
		}, 1)
		ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
		defer stop()
		go func() {
			conn, err := n.connect(ctx, "tcp", l.Addr().String())
			result <- struct {
				conn net.Conn
				err  error
			}{conn, err}
		}()
		_ = l.SetDeadline(time.Now().Add(3 * time.Second))
		peer, err := l.AcceptTCP()
		if err != nil {
			t.Fatalf("reverse TCP handoff failed: %v", err)
		}
		connected := <-result
		if connected.err != nil || connected.conn == nil || peer.LocalAddr().String() != l.Addr().String() {
			t.Fatalf("reverse TCP peer changed during handoff: %v", connected.err)
		}
		_ = peer.Close()
		_ = connected.conn.Close()
		_ = l.Close()
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed reverse TCP listener accepted a connection: %v", err)
		}
	})
}
