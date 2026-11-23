package streammux

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Finish a closed stream before the next stream times out waiting for a slot.
const drainTimeout = 5 * time.Second

type DialFunc func(context.Context, string, string) (net.Conn, error)

func (c Config) Serve(ctx context.Context, conn net.Conn, dial DialFunc) {
	_ = conn.SetDeadline(time.Now().Add(setupTimeout))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	s, err := c.start(conn, true)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	var workers sync.WaitGroup

	var mu sync.Mutex
	slots := make(chan struct{}, c.Streams)
	var timer *time.Timer
	arm := func() {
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
		timer.Stop()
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
		timer.Stop()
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
			c.relay(ctx, stream, dst, dial)
		})
	}
}

func (c Config) relay(ctx context.Context, stream net.Conn, dst M.Socksaddr, dial DialFunc) {
	defer stream.Close() //nolint:errcheck
	if x, ok := stream.(*xrayConn); ok {
		var cancelRelay context.CancelFunc
		ctx, cancelRelay = context.WithCancel(ctx)
		defer cancelRelay()
		go x.stream.watchRelay(ctx, cancelRelay)
	}
	handshake, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	if c.Protocol == Yamux {
		_ = stream.SetDeadline(time.Now().Add(setupTimeout))
		var flags [2]byte
		if _, err := io.ReadFull(stream, flags[:]); err != nil || flags != [2]byte{} {
			return
		}
		var err error
		dst, err = M.SocksaddrSerializer.ReadAddrPort(stream)
		if err != nil || !dst.IsValid() || dst.Port == 0 {
			return
		}
	}
	target, err := dial(handshake, "tcp", dst.String())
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
	if c.Protocol == Yamux {
		if _, err = stream.Write([]byte{0}); err != nil {
			return
		}
		_ = stream.SetDeadline(time.Time{})
	}
	done := make(chan struct{})
	go func() { defer close(done); relayCopy(target, stream, c.Protocol == Yamux) }()
	relayCopy(stream, target, c.Protocol == Yamux)
	<-done
}

// A relay blocked in destination I/O cannot observe a terminal mux frame.
// Reset stops it immediately. End gives buffered payload time to drain.
func (st *xrayStream) watchRelay(ctx context.Context, cancel context.CancelFunc) {
	select {
	case <-st.peerEnd:
		select {
		case <-time.After(drainTimeout):
		case <-st.reset.Done():
		case <-ctx.Done():
		}
	case <-st.reset.Done():
	case <-ctx.Done():
	}
	cancel()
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
