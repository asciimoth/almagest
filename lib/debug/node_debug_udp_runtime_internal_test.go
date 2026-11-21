package debugnodes

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/asciimoth/almagest/lib/logging"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

type blockingUDPListenNetwork struct {
	gonnect.Network

	started  chan struct{}
	canceled chan struct{}
	once     sync.Once
}

func newBlockingUDPListenNetwork() *blockingUDPListenNetwork {
	return &blockingUDPListenNetwork{
		started:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
}

func (n *blockingUDPListenNetwork) ListenUDP(ctx context.Context, _, _ string) (gonnect.UDPConn, error) {
	n.once.Do(func() { close(n.started) })
	<-ctx.Done()
	close(n.canceled)
	return nil, ctx.Err()
}

func (*blockingUDPListenNetwork) Close() error { return nil }

func TestRunUDPPingServerWorkerStopCancelsBlockedOpen(t *testing.T) {
	network := newBlockingUDPListenNetwork()
	stop := make(chan struct{})
	done := make(chan struct{})
	logger := logging.NewDebugLogFactory(8).EngineLogger()
	cfg := udpPingConfig{
		network:    "udp4",
		socketMode: udpSocketListen,
		localHost:  "127.0.0.1",
		localPort:  9099,
	}

	go func() {
		defer close(done)
		runUDPPingServerWorker(context.Background(), logger, nil, 0, 0, stop, cfg, network)
	}()

	select {
	case <-network.started:
	case <-time.After(time.Second):
		t.Fatal("UDP server did not start opening the socket")
	}
	close(stop)
	select {
	case <-network.canceled:
	case <-time.After(time.Second):
		t.Fatal("UDP server stop did not cancel the blocked socket open")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP server worker did not stop after socket open was canceled")
	}
}

func TestRunUDPPingServerWorkerParentCancelCancelsBlockedOpen(t *testing.T) {
	network := newBlockingUDPListenNetwork()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	logger := logging.NewDebugLogFactory(8).EngineLogger()

	go func() {
		defer close(done)
		runUDPPingServerWorker(ctx, logger, nil, 0, 0, make(chan struct{}), udpPingConfig{
			network: "udp4", socketMode: udpSocketListen,
			localHost: "127.0.0.1", localPort: 9099,
		}, network)
	}()

	select {
	case <-network.started:
	case <-time.After(time.Second):
		t.Fatal("UDP server did not start opening the socket")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP server worker did not stop after parent context cancellation")
	}
	select {
	case <-network.canceled:
	default:
		t.Fatal("UDP socket open did not observe parent context cancellation")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("parent context error = %v, want context canceled", ctx.Err())
	}
}

type closeCountingUDPSocket struct {
	gonnect.UDPConn
	reading chan struct{}
	closed  chan struct{}
	closes  atomic.Int32
}

func (c *closeCountingUDPSocket) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (c *closeCountingUDPSocket) ReadFrom([]byte) (int, net.Addr, error) {
	close(c.reading)
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *closeCountingUDPSocket) Close() error {
	if c.closes.Add(1) == 1 {
		close(c.closed)
	}
	return nil
}

type singleSocketNetwork struct {
	NetworkCloser
	socket gonnect.UDPConn
}

func (n singleSocketNetwork) ListenUDP(context.Context, string, string) (gonnect.UDPConn, error) {
	return n.socket, nil
}

func TestUDPPingServerStopClosesSocketOnce(t *testing.T) {
	logs := logging.NewDebugLogFactory(8)
	w := pasta.NewWorkspace(logs)
	defer w.Close()
	conn := &closeCountingUDPSocket{reading: make(chan struct{}), closed: make(chan struct{})}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		runUDPPingServerWorker(t.Context(), logs.EngineLogger(), w, 0, 0, stop, udpPingConfig{socketMode: udpSocketListen}, singleSocketNetwork{socket: conn})
	}()
	select {
	case <-conn.reading:
	case <-time.After(time.Second):
		t.Fatal("server did not start reading")
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server did not stop")
	}
	if got := conn.closes.Load(); got != 1 {
		t.Fatalf("socket closed %d times", got)
	}
}
