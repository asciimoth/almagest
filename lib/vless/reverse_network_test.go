package vless

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/gofrs/uuid/v5"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestReverseBridgeReplacesDrainingCarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		carriers := make(chan net.Conn)
		client := clientNetwork{upstream: &dialNetwork{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			a, b := net.Pipe()
			select {
			case carriers <- b:
				return a, nil
			case <-ctx.Done():
				_ = a.Close()
				_ = b.Close()
				return nil, ctx.Err()
			}
		}}}
		listeners := newReverseNetwork()
		listener, err := listeners.Listen(ctx, "tcp", "service.test:80")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close() //nolint:errcheck
		done := make(chan struct{})
		go func() {
			defer close(done)
			client.runReverse(ctx, listeners, func(string) {})
		}()
		register := func() net.Conn {
			t.Helper()
			select {
			case c := <-carriers:
				t.Cleanup(func() { _ = c.Close() })
				req, err := readRequest(c)
				if err != nil || req.Command != commandReverse {
					t.Fatal("expected reverse registration", err)
				}
				if _, err := c.Write([]byte{wire.Version, 0}); err != nil {
					t.Fatal(err)
				}
				return c
			case <-time.After(3 * time.Second):
				t.Fatal("bridge did not register a carrier")
				return nil
			}
		}
		peer := register()
		var header bytes.Buffer
		header.Write([]byte{0, 0, 0, 1, vmess.StatusNew, 0, vmess.NetworkTCP})
		if err := vmess.AddressSerializer.WriteAddrPort(&header, M.ParseSocksaddr(listener.Addr().String())); err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint16(header.Bytes(), uint16(header.Len()-2))
		if _, err := header.WriteTo(peer); err != nil {
			t.Fatal(err)
		}
		service, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close() //nolint:errcheck
		if _, err := writeFrame(peer, "xudp", packetFrame{id: 2, status: vmess.StatusNew, destination: M.Socksaddr{Fqdn: "reverse"}, payload: []byte{8, 1}}); err != nil {
			t.Fatal(err)
		}
		register()
		// The first stream still carries data after the replacement registers.
		if _, err := peer.Write([]byte{0, 4, 0, 1, vmess.StatusKeep, vmess.OptionData, 0, 2, 'o', 'k'}); err != nil {
			t.Fatal(err)
		}
		var data [2]byte
		if _, err := io.ReadFull(service, data[:]); err != nil || string(data[:]) != "ok" {
			t.Fatal("old service stream failed", err)
		}
		cancel()
		<-done
	})
}

func TestReverseFirstDialAfterRegistration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		peer, server := net.Pipe()
		defer peer.Close() //nolint:errcheck
		id := uuid.Must(uuid.NewV4())
		reverse := &reverseAccounts{ctx: ctx}
		reverse.replace(map[uuid.UUID]account{id: {Reverse: roleBridge}})
		s := inbound{reverse: reverse}
		go s.serve(ctx, server, handshakeTimeout)
		header := append([]byte{wire.Version}, id[:]...)
		if _, err := peer.Write(append(header, 0, commandReverse)); err != nil {
			t.Fatal(err)
		}
		if err := wire.ReadResponse(peer); err != nil {
			t.Fatal(err)
		}

		// Start the first service request as soon as registration succeeds,
		// before the bridge has consumed the portal's control frame.
		opened := make(chan error, 1)
		go func() {
			stream, err := reverse.lookup(id).portal.Dial(ctx, M.ParseSocksaddr("service.test:80"))
			opened <- err
			if stream != nil {
				_ = stream.Close()
			}
		}()
		synctest.Wait()
		target, app := net.Pipe()
		defer app.Close() //nolint:errcheck
		go streammux.ServeReverseBridge(ctx, peer, func(context.Context, string, string) (net.Conn, error) {
			return target, nil
		}, nil)
		if err := <-opened; err != nil {
			t.Fatal("first dial after registration", err)
		}
	})
}

func TestReverseAccessShutdown(t *testing.T) {
	serverTLS, clientTLS := testTLSConfigs(t)
	for _, cause := range []string{"service close", "carrier loss", "carrier loss during write"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				a, b := net.Pipe()
				bridgeID, accessID := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
				reverse := &reverseAccounts{ctx: ctx}
				reverse.replace(map[uuid.UUID]account{bridgeID: {Reverse: roleBridge}, accessID: {Reverse: roleAccess}})
				go reverse.lookup(bridgeID).portal.Serve(ctx, a)
				target, service := net.Pipe()
				defer service.Close() //nolint:errcheck
				go streammux.ServeReverseBridge(ctx, b, func(context.Context, string, string) (net.Conn, error) {
					return target, nil
				}, nil)
				synctest.Wait() // Wait for the portal to register the carrier.

				s := inbound{tls: serverTLS, reverse: reverse}
				raw, server := net.Pipe()
				client := tls.Client(raw, clientTLS)
				defer raw.Close() //nolint:errcheck
				done := make(chan struct{})
				go func() {
					defer close(done)
					s.serve(ctx, server, handshakeTimeout)
				}()
				req := wire.Request{UUID: accessID, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("service.test:80")}
				if err := wire.WriteRequest(client, req, nil); err != nil {
					t.Fatal(err)
				}
				if err := wire.ReadResponse(client); err != nil {
					t.Fatal(err)
				}
				if _, err := service.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait() // The access client has not read the service response.
				var data [2]byte
				if cause != "carrier loss during write" {
					if _, err := io.ReadFull(client, data[:]); err != nil || string(data[:]) != "ok" {
						t.Fatal("reverse service did not respond", err)
					}
				}
				if cause == "service close" {
					_ = service.Close()
					// The client reads EOF but leaves its upload open.
					if _, err := client.Read(data[:]); !errors.Is(err, io.EOF) {
						t.Fatalf("access stream after service close: %v", err)
					}
				} else {
					_ = b.Close()
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("server kept the access session")
				}
			})
		})
	}
}

func TestReverseAccessRevokedDuringUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		bridgeID, accessID := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
		bridge := account{Reverse: roleBridge}
		reverse := &reverseAccounts{ctx: ctx}
		reverse.replace(map[uuid.UUID]account{bridgeID: bridge, accessID: {Reverse: roleAccess}})
		carrier, peer := net.Pipe()
		defer peer.Close() //nolint:errcheck
		go reverse.lookup(bridgeID).portal.Serve(ctx, carrier)
		readFrameStatus := func() byte {
			t.Helper()
			var header [6]byte
			if _, err := io.ReadFull(peer, header[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, peer, int64(binary.BigEndian.Uint16(header[:2]))-4); err != nil {
				t.Fatal(err)
			}
			if header[5]&vmess.OptionData != 0 {
				var size [2]byte
				if _, err := io.ReadFull(peer, size[:]); err != nil {
					t.Fatal(err)
				}
				if _, err := io.CopyN(io.Discard, peer, int64(binary.BigEndian.Uint16(size[:]))); err != nil {
					t.Fatal(err)
				}
			}
			return header[4]
		}
		if readFrameStatus() != vmess.StatusNew || readFrameStatus() != vmess.StatusKeep {
			t.Fatal("expected reverse control stream")
		}

		client, raw := net.Pipe()
		defer client.Close() //nolint:errcheck
		s := inbound{reverse: reverse}
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.serve(ctx, raw, handshakeTimeout)
		}()
		req := wire.Request{UUID: accessID, Command: vmess.CommandTCP, Destination: M.ParseSocksaddr("service.test:80")}
		if err := wire.WriteRequest(client, req, nil); err != nil {
			t.Fatal(err)
		}
		if readFrameStatus() != vmess.StatusNew {
			t.Fatal("expected an access stream")
		}
		if err := wire.ReadResponse(client); err != nil {
			t.Fatal(err)
		}

		// Block the relay on the carrier with more data waiting on the access connection.
		go func() { _, _ = client.Write(make([]byte, 128*1024)) }()
		synctest.Wait()
		reverse.replace(map[uuid.UUID]account{bridgeID: bridge})
		synctest.Wait()
		if readFrameStatus() != vmess.StatusKeep {
			t.Fatal("expected the frame that was already in progress")
		}
		if got := readFrameStatus(); got != vmess.StatusEnd {
			t.Fatalf("expected the revoked stream to end, got frame status %d", got)
		}
		<-done
	})
}

func TestReverseListenerBindings(t *testing.T) {
	n := newReverseNetwork()
	ctx := t.Context()
	l, err := n.ListenTCP(ctx, "tcp", "Example.Test:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck
	address := l.Addr().String()
	if _, err := n.Listen(ctx, "tcp", address); err == nil {
		t.Fatal("duplicate bind succeeded")
	}
	if _, err := n.Dial(ctx, "tcp", address); err == nil {
		t.Fatal("provider allowed an outgoing dial")
	}
	if _, err := n.Listen(ctx, "udp", address); err == nil {
		t.Fatal("provider accepted a UDP listener")
	}
	if _, err := n.Listen(ctx, "tcp4", "[::1]:80"); err == nil {
		t.Fatal("IPv6 address accepted for TCP4")
	}
	if _, err := n.connect(ctx, "tcp", "unknown.test:80"); err == nil {
		t.Fatal("unbound destination accepted")
	}
	for _, tc := range []struct{ network, wildcard, loopback string }{
		{"tcp", "0.0.0.0", "127.0.0.1"},
		{"tcp", "::", "::1"},
		{"tcp6", "", "::1"},
		{"tcp6", "0:0:0:0:0:0:0:0", "::1"},
		{"tcp4", "::ffff:0.0.0.0", "127.0.0.1"},
	} {
		w, err := n.Listen(ctx, tc.network, net.JoinHostPort(tc.wildcard, "80"))
		if err != nil {
			t.Fatal(err)
		}
		if w.Addr().String() != net.JoinHostPort(tc.loopback, "80") {
			t.Fatalf("wildcard %q bound to %s", tc.wildcard, w.Addr())
		}
		_ = w.Close()
	}
	if err := l.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("accept after deadline: %v", err)
	}
	if err := l.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	pending, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := n.connect(pending, "tcp", address); result <- err }()
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("pending connection", err)
	}
	_ = l.Close()
	if _, err := l.AcceptTCP(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed listener accepted", err)
	}
	replacement, err := n.Listen(ctx, "tcp", address)
	if err != nil {
		t.Fatal("rebind", err)
	}
	defer replacement.Close() //nolint:errcheck
	_ = l.Close()
	go func() {
		c, err := n.connect(ctx, "tcp", address)
		if err == nil {
			_ = c.Close()
		}
		result <- err
	}()
	c, err := replacement.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if err := <-result; err != nil || c.LocalAddr().String() != address {
		t.Fatal("replacement listener", err, c.LocalAddr())
	}
}
