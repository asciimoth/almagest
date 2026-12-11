package vless

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

type listenNetwork struct {
	gonnect.Network
	listen func(context.Context, string, string) (net.Listener, error)
}

func (n listenNetwork) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return n.listen(ctx, network, address)
}

func TestCanceledVLESSSkipsGraphSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	address := "127.0.0.1:1234"
	route := listenNetwork{listen: func(context.Context, string, string) (net.Listener, error) {
		t.Error("opened a listener on a canceled context")
		return nil, context.Canceled
	}}
	if err := (inbound{}).listen(ctx, route, address, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("listen returned %v", err)
	}
	client := clientNetwork{address: address, upstream: &dialNetwork{dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed a carrier on a canceled context")
		return nil, context.Canceled
	}}}
	if _, err := client.Dial(ctx, "tcp", address); !errors.Is(err, context.Canceled) {
		t.Fatalf("dial returned %v", err)
	}
}

func TestServerClosesLateListenerBeforeReportingReady(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	route := listenNetwork{listen: func(context.Context, string, string) (net.Listener, error) {
		cancel()
		return listener, nil
	}}
	err = (inbound{}).listen(ctx, route, listener.Addr().String(), func(string) {
		t.Error("reported ready after listener setup was canceled")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("listener returned %v", err)
	}
	if err := listener.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late listener was left open: %v", err)
	}
}

func TestServerHTTPReadinessRequiresTLSSetup(t *testing.T) {
	s := inbound{
		stream: streamtransport.Profile{Network: "grpc", Host: "test.example"},
		tls:    &tls.Config{}, // No certificate or callback for ServeTLS.
	}
	err := s.listen(t.Context(), new(gonnect.NativeNetwork), "127.0.0.1:0", func(string) {
		t.Error("reported ready before HTTP TLS setup failed")
	})
	if err == nil {
		t.Fatal("HTTP listener unexpectedly started without a TLS certificate")
	}
}

func TestServerListenerStatusBelongsToCurrentNodeAndWorker(t *testing.T) {
	current := &serverNode{generation: 2}
	replaced := &serverNode{generation: 2}
	for _, tc := range []struct {
		owner      *serverNode
		generation uint64
		accepted   bool
	}{
		{replaced, 2, false},
		{current, 1, false},
		{current, 2, true},
	} {
		msg := serverStatus{owner: tc.owner, generation: tc.generation, label: "127.0.0.1:9000", ready: true}
		if err := current.OnInbox(pasta.InboxMessage{Payload: msg}); err != nil {
			t.Fatal(err)
		}
		if current.ready != tc.accepted || (current.boundLabel == msg.label) != tc.accepted {
			t.Fatalf("listener status applied = %t, want %t", current.ready, tc.accepted)
		}
	}
}
