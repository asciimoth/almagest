package streammux

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	yamux "github.com/libp2p/go-yamux/v5"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/smux"
)

// Finish a closed stream before the next stream times out waiting for a slot.
const drainTimeout = 5 * time.Second

type DialFunc func(context.Context, string, string) (net.Conn, error)

// PacketRelayFunc handles one UDP substream after its request has been accepted.
type PacketRelayFunc func(ctx context.Context, stream net.Conn, dst M.Socksaddr, addressed bool)

func (c Config) Serve(ctx context.Context, conn net.Conn, dial DialFunc) {
	c.ServePackets(ctx, conn, dial, nil)
}

// ServePackets relays TCP and dispatches sing-box UDP substreams to packets.
// A nil packets handler rejects UDP substreams.
func (c Config) ServePackets(ctx context.Context, conn net.Conn, dial DialFunc, packets PacketRelayFunc) {
	c.serve(ctx, conn, dial, packets, nil, nil)
}

// XrayPacketRelayFunc handles an addressed Mux.Cool UDP substream. A non-nil
// error resets the substream. The optional global ID is carried by its New frame.
type XrayPacketRelayFunc func(context.Context, net.PacketConn, M.Socksaddr, [8]byte) error

func (c Config) ServeXrayPackets(ctx context.Context, conn net.Conn, dial DialFunc, packets XrayPacketRelayFunc) {
	c.serve(ctx, conn, dial, nil, packets, nil)
}

func (c Config) serve(ctx context.Context, conn net.Conn, dial DialFunc, packets PacketRelayFunc, xrayPackets XrayPacketRelayFunc, draining chan<- struct{}) {
	_ = conn.SetDeadline(time.Now().Add(setupTimeout))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var s session
	if draining != nil {
		_ = conn.SetDeadline(time.Time{})
		_ = conn.SetReadDeadline(time.Now().Add(reverseHeartbeatTimeout))
		s = (&xraySession{server: true, reverse: true, drainStarted: draining}).start(conn, c.Streams+1)
	} else if xrayPackets != nil {
		s = (&xraySession{server: true, udp: true}).start(conn, c.Streams+1)
		_ = conn.SetDeadline(time.Time{})
	} else {
		var err error
		s, err = c.start(conn, true)
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
	}
	var workers sync.WaitGroup

	var mu sync.Mutex
	slots := make(chan struct{}, c.Streams)
	var timer *time.Timer
	arm := func() {
		if draining != nil {
			return
		}
		var t *time.Timer
		t = time.AfterFunc(idleTimeout, func() {
			mu.Lock()
			defer mu.Unlock()
			if timer == t && len(slots) == 0 {
				cancel()
			}
		})
		timer = t
	}
	mu.Lock()
	arm()
	mu.Unlock()
	defer func() {
		cancel()
		_ = s.Close()
		workers.Wait()
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		stream, dst, err := s.accept()
		if err != nil {
			return
		}
		// The peer can send its next open immediately after FIN. Give the
		// previous relay time to drain before rejecting the new stream.
		select {
		case slots <- struct{}{}:
		case <-s.CloseChan():
			_ = stream.Close()
			return
		case <-time.After(setupTimeout):
			_ = stream.Close()
			continue
		}
		mu.Lock()
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
		workers.Go(func() {
			defer func() {
				mu.Lock()
				<-slots
				if len(slots) == 0 && ctx.Err() == nil {
					arm()
				}
				mu.Unlock()
			}()
			c.relay(ctx, stream, dst, dial, packets, xrayPackets)
		})
	}
}

func (c Config) relay(ctx context.Context, stream net.Conn, dst M.Socksaddr, dial DialFunc, packets PacketRelayFunc, xrayPackets XrayPacketRelayFunc) {
	defer stream.Close() //nolint:errcheck
	ctx, cancelRelay := RelayContext(ctx, stream)
	defer cancelRelay()
	handshake, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	if c.Sing() {
		_ = stream.SetDeadline(time.Now().Add(setupTimeout))
		var flags [2]byte
		if _, err := io.ReadFull(stream, flags[:]); err != nil {
			return
		}
		var err error
		dst, err = M.SocksaddrSerializer.ReadAddrPort(stream)
		mode := streamFlags(binary.BigEndian.Uint16(flags[:]))
		if err != nil || !dst.IsValid() || (dst.Port == 0 && mode != streamUDPAddressed) {
			return
		}
		switch mode {
		case streamTCP:
		case streamUDP, streamUDPAddressed:
			if packets == nil {
				_, _ = stream.Write([]byte{1, 0})
				return
			}
			if _, err := stream.Write([]byte{0}); err != nil {
				return
			}
			_ = stream.SetDeadline(time.Time{})
			packets(ctx, stream, dst.Unwrap(), mode == streamUDPAddressed)
			return
		default:
			return
		}
	}
	if x, ok := stream.(*xrayConn); ok && x.stream.packets() {
		cancel()
		if xrayPackets == nil || xrayPackets(ctx, &xrayPacketConn{xrayConn: x}, dst, x.stream.globalID) != nil {
			x.stream.abort()
		}
		return
	}
	target, err := dial(handshake, "tcp", dst.String())
	if err == nil {
		err = handshake.Err()
		if err != nil {
			_ = target.Close()
		}
	}
	cancel()
	if err != nil {
		if x, ok := stream.(*xrayConn); ok {
			x.stream.abort()
		} else {
			_, _ = stream.Write([]byte{1, 0})
		}
		return
	}
	defer target.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = target.Close(); _ = stream.Close() })
	defer stop()
	if c.Sing() {
		if _, err = stream.Write([]byte{0}); err != nil {
			return
		}
		_ = stream.SetDeadline(time.Time{})
	}
	done := make(chan struct{})
	_, halfClose := stream.(*yamux.Stream)
	go func() { defer close(done); relayCopy(target, stream, halfClose) }()
	relayCopy(stream, target, halfClose)
	<-done
}

// RelayContext cancels a relay when its parent ends or the peer closes the stream.
// An orderly Xray End gives the relay time to deliver buffered data.
// Call cancel when the relay returns to release the watcher.
func RelayContext(parent context.Context, stream net.Conn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	switch s := stream.(type) {
	case *smux.Stream:
		// Smux v1 reports a received FIN on Write, including a zero-byte
		// write that sends no frame. A relay blocked on its destination
		// cannot observe FIN through Read until the destination resumes.
		go func() {
			ticker := time.NewTicker(drainTimeout)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if _, err := s.Write(nil); err != nil {
						cancel()
						return
					}
				}
			}
		}()
	case *h2ServerStream:
		stop := context.AfterFunc(s.request, cancel)
		return ctx, func() {
			stop()
			cancel()
		}
	case *xrayConn:
		go func() {
			select {
			case <-s.stream.peerEnd:
				select {
				case <-time.After(drainTimeout):
				case <-s.carrierDone:
				case <-s.stream.reset.Done():
				case <-ctx.Done():
				}
			case <-s.carrierDone:
			case <-s.stream.reset.Done():
			case <-ctx.Done():
			}
			cancel()
		}()
	}
	return ctx, cancel
}

func relayCopy(dst, src net.Conn, halfClose bool) {
	_, err := io.Copy(dst, src)
	if err == nil && halfClose {
		if w, ok := dst.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
			return
		}
	}
	_ = dst.Close()
	_ = src.Close()
}
