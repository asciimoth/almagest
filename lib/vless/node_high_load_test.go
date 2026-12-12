package vless_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/logging"
	networknodes "github.com/asciimoth/almagest/lib/network"
	"github.com/asciimoth/almagest/lib/testkit"
	"github.com/asciimoth/almagest/lib/testkit/e2etest"
	"github.com/asciimoth/almagest/lib/testkit/networktest"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

func TestVLESSNodesHighLoad(t *testing.T) {
	for _, tc := range []struct{ transport, encoding string }{
		{transport: "raw", encoding: "native"},
		{transport: "ws", encoding: "xudp"},
		{transport: "xhttp", encoding: "packetaddr"},
	} {
		t.Run(tc.transport+"/"+tc.encoding, func(t *testing.T) {
			client, service := startVLESSLoadNodes(t, tc.transport, tc.encoding)
			tcpAddress := startVLESSLoadStreamEcho(t, service)
			udpAddress := startVLESSLoadPacketEcho(t, service)

			const workersPerProtocol = 32
			const sessionsPerWorker = 8
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			start := make(chan struct{})
			var workers sync.WaitGroup
			for worker := range 2 * workersPerProtocol {
				protocol, address := "tcp4", tcpAddress
				if worker >= workersPerProtocol {
					protocol, address = "udp4", udpAddress
				}
				workers.Go(func() {
					<-start
					for session := range sessionsPerWorker {
						if err := runVLESSLoadSession(ctx, client, protocol, address, worker, session); err != nil {
							t.Errorf("%s worker %d session %d: %v", protocol, worker, session, err)
							return
						}
					}
				})
			}
			close(start)
			workers.Wait()
		})
	}
}

func startVLESSLoadNodes(t *testing.T, transport, encoding string) (client, service gonnect.Network) {
	t.Helper()
	graph := newVLESSStack()
	// Use real loopback sockets for transport pooling and keep the echo
	// targets on a separate mock network reachable through the server.
	graph.nodes["carrier"] = map[string]any{"Class": networknodes.NodeTypeOutNetwork}
	graph.addVLESS(t, "carrier", "carrier", "service", stackLoopback, transport, encoding)
	graph.nodes["VLESS server"].(map[string]any)["address"] = stackAddress(stackLoopback, 0)
	sys := e2etest.NewDebugSystem()
	sys.OutNetwork = gonnect.DefaultNetwork(nil)
	logs := logging.NewDebugLogFactory(128)
	sink := isolationReceiverClass{created: make(chan *networktest.Receiver, 1)}
	cfg := configer.NewMemory(map[string]any{"nodes": graph.nodes})
	engine, err := almagest.BuildEngine(t.Context(), cfg, logs, sys, nil, nil, graph.secrets, nil,
		[]pasta.NodeClass{sink}, e2etest.NewTestDebugPool(t), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("close engine: %v", err)
		}
	})
	e := e2etest.NewNodeE2EFromEngine(t, engine, logs, sys, graph.secrets)
	capture := func(provider, name string) gonnect.Network {
		sinkID := e.AddNode(sink.ClassName(), name)
		r := <-sink.created
		e.MustAddTypedLinkByPortName(links.TypeNetwork, stackNode(e, provider), "left", "Network", sinkID, "right", "Network")
		return networktest.ReceivePayload(t, r.Events).Network
	}
	server := stackNode(e, "VLESS server")
	var address string
	testkit.Eventually(t, func() bool {
		state, ok := e.NodeSnapshot(e2etest.E2EWorkspace, server)
		host, port, err := net.SplitHostPort(state.Label)
		if ok && err == nil && host == stackLoopback && port != "0" {
			address = state.Label
			return true
		}
		return false
	}, "VLESS server to bind a loopback port")
	applyConfig(e, stackNode(e, "VLESS client"), map[string]any{"address": address})
	waitVLESSStack(e, address)
	return capture("VLESS client", "load driver"), capture("service", "load backend")
}

func startVLESSLoadStreamEcho(t *testing.T, service gonnect.Network) string {
	t.Helper()
	listener, err := service.Listen(t.Context(), "tcp4", stackAddress(stackLoopback, 0))
	if err != nil {
		t.Fatal(err)
	}
	var connections sync.WaitGroup
	connections.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Go(func() {
				defer conn.Close() //nolint:errcheck
				stop := context.AfterFunc(t.Context(), func() { _ = conn.Close() })
				defer stop()
				_, _ = io.Copy(conn, conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		connections.Wait()
	})
	return listener.Addr().String()
}

func startVLESSLoadPacketEcho(t *testing.T, service gonnect.Network) string {
	t.Helper()
	socket, err := service.ListenPacket(t.Context(), "udp4", stackAddress(stackLoopback, 0))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [1500]byte
		for {
			n, peer, err := socket.ReadFrom(packet[:])
			if err != nil {
				return
			}
			// A session can close while its last echo is being delivered.
			_, _ = socket.WriteTo(packet[:n], peer)
		}
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		<-done
	})
	return socket.LocalAddr().String()
}

func runVLESSLoadSession(parent context.Context, client gonnect.Network, protocol, address string, worker, session int) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, protocol, address)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close() //nolint:errcheck
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	packet := protocol == "udp4"
	size := 2048
	if packet {
		size = 1200
	}
	payload, reply := make([]byte, size), make([]byte, size+1)
	binary.BigEndian.PutUint32(payload, uint32(worker))
	binary.BigEndian.PutUint32(payload[4:], uint32(session))
	for i := 12; i < len(payload); i++ {
		payload[i] = byte(i + worker + session)
	}
	for sequence := range 16 {
		binary.BigEndian.PutUint32(payload[8:], uint32(sequence))
		if err := checkVLESSLoadEcho(conn, packet, payload, reply); err != nil {
			return fmt.Errorf("exchange %d: %w", sequence, err)
		}
	}
	return nil
}

func checkVLESSLoadEcho(conn net.Conn, packet bool, payload, reply []byte) error {
	n, err := conn.Write(payload)
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if n != len(payload) {
		return io.ErrShortWrite
	}
	if packet {
		n, err = conn.Read(reply)
	} else {
		n, err = io.ReadFull(conn, reply[:len(payload)])
	}
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if !bytes.Equal(reply[:n], payload) {
		return errors.New("echo payload mismatch")
	}
	return nil
}
