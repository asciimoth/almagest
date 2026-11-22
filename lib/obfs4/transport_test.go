package obfs4

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/asciimoth/almagest/lib/obfs4/internal/drbg"
	"github.com/asciimoth/almagest/lib/obfs4/internal/framing"
	"github.com/asciimoth/almagest/lib/obfs4/internal/probdist"
	"github.com/asciimoth/gonnect"
)

func peers(t *testing.T, mode int) (*network, *network) {
	t.Helper()
	cfg := config{iat: mode}
	cfg.generateIdentity()
	cfg.material.Seed = strings.Repeat("56", 24)
	s, err := cfg.buildServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	cert := s.server.certificate
	c, err := (config{cert: cert, iat: mode}).buildClient()
	if err != nil {
		t.Fatal(err)
	}
	raw := gonnect.NewLoopbackNetwork()
	t.Cleanup(func() { _ = raw.Close() })
	return &network{transport: c, upstream: raw}, &network{transport: s, upstream: raw}
}

func TestTransportRoundTrip(t *testing.T) {
	for mode := 0; mode <= 2; mode++ {
		for _, typed := range []bool{false, true} {
			t.Run(fmt.Sprintf("iat%d/typed%t", mode, typed), func(t *testing.T) {
				c, s := peers(t, mode)
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				var listener net.Listener
				var err error
				if typed {
					listener, err = s.ListenTCP(ctx, "tcp6", "[::1]:8181")
				} else {
					listener, err = s.Listen(ctx, "tcp6", "[::1]:8181")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = listener.Close() }()
				payload := bytes.Repeat([]byte("obfs4-data"), 1024)
				wrote := make(chan struct{})
				done := make(chan error, 1)
				go func() {
					var conn net.Conn
					var err error
					if typed {
						conn, err = listener.(gonnect.TCPListener).AcceptTCP()
					} else {
						conn, err = listener.Accept()
					}
					if err != nil {
						done <- err
						return
					}
					defer func() { _ = conn.Close() }()
					_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
					// A server-first greeting also installs the server padding seed on the client.
					b := make([]byte, len(payload))
					_, err = conn.Write([]byte{1})
					if err == nil {
						_, err = io.ReadFull(conn, b)
					}
					if err == nil {
						_, err = io.Copy(conn, bytes.NewReader(b))
					}
					done <- err
					select {
					case <-wrote:
					case <-ctx.Done():
					}
				}()
				var conn net.Conn
				if typed {
					conn, err = c.DialTCP(ctx, "tcp6", "", "[::1]:8181")
				} else {
					conn, err = c.Dial(ctx, "tcp6", "[::1]:8181")
				}
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				if err = conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(conn, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				if typed {
					_, err = conn.(gonnect.TCPConn).ReadFrom(bytes.NewReader(payload))
				} else {
					_, err = conn.Write(payload)
				}
				close(wrote)
				if err != nil {
					t.Fatal(err)
				}
				var got bytes.Buffer
				if typed {
					_, err = conn.(gonnect.TCPConn).WriteTo(&got)
				} else {
					_, err = io.CopyN(&got, conn, int64(len(payload)))
				}
				if err != nil || !bytes.Equal(got.Bytes(), payload) {
					t.Fatalf("response length %d, error %v", got.Len(), err)
				}
				if err = <-done; err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestConcurrentWritesShareOneEncoder(t *testing.T) {
	client, server := peers(t, 0)
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	s := serverConn(b, server.server)
	if err := s.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	const writers = 16
	const size = maxPacketPayloadLength + 1
	data := make([]byte, writers*size)
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(s, data)
		read <- err
	}()

	c, err := client.dial(t.Context(), func() (net.Conn, error) { return a, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	wrote := make(chan error, writers)
	for id := range writers {
		go func() {
			<-start
			_, err := c.Write(bytes.Repeat([]byte{byte(id)}, size))
			wrote <- err
		}()
	}
	close(start)
	for range writers {
		if err := <-wrote; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-read; err != nil {
		t.Fatal(err)
	}
	var seen [writers]bool
	for i := range writers {
		message := data[i*size : (i+1)*size]
		id := message[0]
		if id >= writers || seen[id] || bytes.Count(message, []byte{id}) != size {
			t.Fatal("concurrent writes lost or interleaved payload")
		}
		seen[id] = true
	}
}

func TestRejectedOperations(t *testing.T) {
	c, s := peers(t, 0)
	ctx := t.Context()
	if _, err := s.Dial(ctx, "tcp", "127.0.0.1:80"); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := c.Listen(ctx, "tcp", "127.0.0.1:80"); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := c.Dial(ctx, "udp", "127.0.0.1:80"); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
	if _, err := s.Listen(ctx, "udp", "127.0.0.1:80"); !errors.Is(err, gonnect.ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestWrongCertificateCancelsHandshake(t *testing.T) {
	client, _ := peers(t, 0)
	_, server := peers(t, 0)
	client.upstream = server.upstream
	listener, err := server.Listen(t.Context(), "tcp", "127.0.0.1:8182")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer func() { _ = conn.Close() }()
			_, err = conn.Read(make([]byte, 1))
		}
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if conn, err := client.Dial(ctx, "tcp", listener.Addr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial returned %v, %v", conn, err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("server accepted wrong certificate")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake still running")
	}
}

func TestConfigAndIdentity(t *testing.T) {
	for _, cfg := range []config{{}, {cert: "abc"}, {cert: "%"}, {iat: -1}, {iat: 3}} {
		if _, err := cfg.buildClient(); err == nil {
			t.Fatalf("accepted client config %+v", cfg)
		}
	}
	cfg := config{}
	cfg.generateIdentity()
	for _, field := range []func(*config, string){
		func(c *config, v string) { c.material.NodeID = v }, func(c *config, v string) { c.material.PrivateKey = v }, func(c *config, v string) { c.material.Seed = v },
	} {
		for _, v := range []string{"", "x", "01"} {
			next := cfg
			field(&next, v)
			if _, err := next.buildServer(nil); err == nil {
				t.Fatal("accepted invalid identity")
			}
		}
	}
}

func TestSlowPeerDoesNotBlockAccept(t *testing.T) {
	client, server := peers(t, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ln, err := server.Listen(ctx, "tcp", "127.0.0.1:8200")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	slow, err := server.upstream.Dial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slow.Close() }()
	first, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	waiting := make(chan error, 1)
	go func() { _, err := first.Read(make([]byte, 1)); waiting <- err }()
	served := make(chan error, 1)
	go func() {
		second, err := ln.Accept()
		if err == nil {
			defer func() { _ = second.Close() }()
			_, err = second.Write([]byte("ok"))
		}
		served <- err
	}()
	conn, err := client.Dial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	b := make([]byte, 2)
	if _, err = io.ReadFull(conn, b); err != nil || string(b) != "ok" {
		t.Fatalf("second peer received %q, %v", b, err)
	}
	if err = <-served; err != nil {
		t.Fatal(err)
	}
	if err = first.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waiting:
		if err == nil {
			t.Fatal("idle peer completed a handshake")
		}
	case <-ctx.Done():
		t.Fatal("read deadline ignored during handshake")
	}
}

type failedWriteConn struct{ net.Conn }

func (failedWriteConn) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
func TestFailedWriteClosesConnection(t *testing.T) {
	raw, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	c := &conn{Conn: raw, handshake: func() (net.Conn, error) { return failedWriteConn{raw}, nil }}
	if n, err := c.Write([]byte("test")); err == nil || n != 0 {
		t.Fatalf("write returned %d, %v", n, err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer read error %v", err)
	}
}

func TestBridgeIdentityUsesOnlyMemory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, filepath.Join(dir, "absent"))
	}
	cfg := config{material: identity{NodeID: strings.Repeat("12", 20), PrivateKey: strings.Repeat("34", 32), Seed: strings.Repeat("56", 24)}}
	srv, err := cfg.buildServer(nil)
	if err != nil {
		t.Fatal(err)
	}
	const cert = "EhISEhISEhISEhISEhISEhISEhL/yVGqby+gMJbR0bV5c1svb4QBn+L2F6pl/z1ocF8lJw"
	if srv.server.certificate != cert {
		t.Fatal("changed the certificate of the configured bridge")
	}
	if _, err := (config{cert: cert}).buildClient(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("unexpected state directory entries: %v, %v", files, err)
	}
}

func TestBufferedFramesSurviveReadDeadline(t *testing.T) {
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close(); _ = peer.Close() }()
	key := make([]byte, framing.KeyLength)
	reader := &obfs4Conn{Conn: raw, decoder: framing.NewDecoder(key)}
	writer := &obfs4Conn{encoder: framing.NewEncoder(key)}
	if err := writer.makePacket(&reader.receiveBuffer, packetTypePayload, []byte("first"), 0); err != nil {
		t.Fatal(err)
	}
	if err := raw.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	var buf [5]byte
	if _, err := io.ReadFull(reader, buf[:]); err != nil || string(buf[:]) != "first" {
		t.Fatalf("buffered handshake data: %q, %v", buf, err)
	}
	if _, err := reader.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline error: %v", err)
	}
	if err := raw.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- writer.makePacket(peer, packetTypePayload, []byte("again"), 0) }()
	if _, err := io.ReadFull(reader, buf[:]); err != nil || string(buf[:]) != "again" {
		t.Fatalf("read after deadline reset: %q, %v", buf, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestParanoidIATZeroSample(t *testing.T) {
	// For the range 0..1 this distribution contains only zero.
	seed, err := drbg.SeedFromHex("000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	dist := probdist.New(seed, 0, 1)
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close(); _ = peer.Close() }()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	key := make([]byte, framing.KeyLength)
	writer := &obfs4Conn{Conn: raw, encoder: framing.NewEncoder(key), lenDist: dist, iatDist: dist, iatMode: iatParanoid}
	reader := &obfs4Conn{Conn: peer, decoder: framing.NewDecoder(key)}
	done := make(chan error, 1)
	go func() { _, err := writer.Write([]byte("payload")); done <- err }()
	var got [7]byte
	if _, err = io.ReadFull(reader, got[:]); err != nil || string(got[:]) != "payload" {
		t.Fatalf("received %q, %v", got, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCorruptFrameStopsStream(t *testing.T) {
	key := make([]byte, framing.KeyLength)
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close(); _ = peer.Close() }()
	reader := &obfs4Conn{Conn: raw, decoder: framing.NewDecoder(key)}
	writer := &obfs4Conn{encoder: framing.NewEncoder(key)}
	for _, msg := range []string{"first", "second", "third"} {
		if err := writer.makePacket(&reader.receiveBuffer, packetTypePayload, []byte(msg), 0); err != nil {
			t.Fatal(err)
		}
		if msg == "second" {
			raw := reader.receiveBuffer.Bytes()
			raw[len(raw)-1] ^= 1
		}
	}
	var got [5]byte
	if _, err := io.ReadFull(reader, got[:]); err != nil || string(got[:]) != "first" {
		t.Fatalf("valid frame before corrupted frame: %q, %v", got, err)
	}
	for range 2 {
		if n, err := reader.Read(got[:]); n != 0 || !errors.Is(err, framing.ErrTagMismatch) {
			t.Fatalf("read returned %d, %v after authentication failure", n, err)
		}
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(got[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("peer still connected after authentication failure: %v", err)
	}
}

func TestEOFInsideFrame(t *testing.T) {
	key := make([]byte, framing.KeyLength)
	var wire bytes.Buffer
	writer := &obfs4Conn{encoder: framing.NewEncoder(key)}
	if err := writer.makePacket(&wire, packetTypePayload, []byte("test"), 0); err != nil {
		t.Fatal(err)
	}
	for cut := 1; cut < wire.Len(); cut++ {
		raw, peer := net.Pipe()
		reader := &obfs4Conn{Conn: raw, decoder: framing.NewDecoder(key), readErr: io.EOF}
		reader.receiveBuffer.Write(wire.Bytes()[:cut])
		n, err := reader.Read(make([]byte, 4))
		_ = raw.Close()
		_ = peer.Close()
		if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("EOF at byte %d returned %d, %v", cut, n, err)
		}
	}
}

func TestParanoidIATDrainsFinalPadding(t *testing.T) {
	seed, err := drbg.SeedFromHex("000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	// This seed selects only the lower value from each two-value range.
	const target = 40
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close(); _ = peer.Close() }()
	if err := raw.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	writer := &obfs4Conn{
		Conn: raw, encoder: framing.NewEncoder(make([]byte, framing.KeyLength)),
		lenDist: probdist.New(seed, target, target+1), iatDist: probdist.New(seed, 0, 1), iatMode: iatParanoid,
	}
	done := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte{'x'})
		_ = raw.Close()
		done <- err
	}()
	n, err := io.Copy(io.Discard, io.LimitReader(peer, 2*framing.MaximumSegmentLength))
	if err != nil || n != target+framing.MaximumSegmentLength {
		t.Fatalf("padded length %d, error %v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestBurstPaddingMatchesSample(t *testing.T) {
	writer := &obfs4Conn{encoder: framing.NewEncoder(make([]byte, framing.KeyLength))}
	for _, tail := range []int{0, 27, framing.MaximumSegmentLength - 1} {
		for target := 0; target <= framing.MaximumSegmentLength; target++ {
			var burst bytes.Buffer
			burst.Write(make([]byte, tail))
			if err := writer.padBurst(&burst, target); err != nil {
				t.Fatal(err)
			}
			if burst.Len()%framing.MaximumSegmentLength != target%framing.MaximumSegmentLength {
				t.Fatalf("padding %d to %d gave length %d", tail, target, burst.Len())
			}
		}
	}
}

func TestServerHandshakeDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := net.Pipe()
		defer func() { _ = raw.Close(); _ = peer.Close() }()
		s := &serverSocket{Conn: raw}
		now := time.Now()
		if err := s.setHandshakeDeadline(now); err != nil {
			t.Fatal(err)
		}
		if err := s.SetDeadline(now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := s.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("service extended the handshake deadline: %v", err)
		}
		if !time.Now().Equal(now) {
			t.Fatal("handshake did not expire at its original deadline")
		}
		if err := s.SetWriteDeadline(now); err != nil {
			t.Fatal(err)
		}
		if err := s.setHandshakeDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("clearing handshake deadline lost service deadline: %v", err)
		}
		go func() { _, _ = peer.Write([]byte{1}) }()
		if _, err := s.Read(b[:]); err != nil || b[0] != 1 {
			t.Fatalf("could not drain after timeout: %v", err)
		}
	})
}

func TestServerHalfCloseBeforeFirstIO(t *testing.T) {
	for _, method := range []string{"CloseRead", "CloseWrite"} {
		t.Run(method, func(t *testing.T) {
			client, server := peers(t, 0)
			// Use native loopback sockets to exercise independent TCP half-closes.
			raw := gonnect.NativeConfig{}.Build()
			client.upstream, server.upstream = raw, raw
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			ln, err := server.ListenTCP(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			readByte := func(c net.Conn) error {
				var buf [1]byte
				if _, err := io.ReadFull(c, buf[:]); err != nil {
					return err
				}
				if buf[0] != 'x' {
					return fmt.Errorf("received %q, want x", buf)
				}
				return nil
			}
			done := make(chan error, 1)
			go func() {
				c, err := ln.AcceptTCP()
				if err != nil {
					done <- err
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(deadline)
				if method == "CloseRead" {
					err = c.CloseRead()
					if err == nil {
						_, err = c.Write([]byte("x"))
					}
				} else {
					err = c.CloseWrite()
					if err == nil {
						err = readByte(c)
					}
				}
				done <- err
			}()
			c, err := client.Dial(ctx, "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(deadline)
			if method == "CloseRead" {
				err = readByte(c)
			} else {
				if err := readByte(c); !errors.Is(err, io.EOF) {
					t.Fatalf("read after server CloseWrite: %v", err)
				}
				_, err = c.Write([]byte("x"))
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A net.Conn can return the final bytes and EOF in the same read.
type finalReadConn struct{ net.Conn }

func (c finalReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func TestHandshakeWithFinalReadError(t *testing.T) {
	client, server := peers(t, 0)
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	done := make(chan error, 1)
	go func() {
		s := serverConn(finalReadConn{b}, server.server)
		_, err := s.Read(make([]byte, 1))
		done <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := client.dial(ctx, func() (net.Conn, error) { return finalReadConn{a}, nil })
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("client lost the final read error: %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("server lost the final read error: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("server blocked after the final handshake bytes")
	}
}
