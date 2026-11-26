package vless

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/asciimoth/gonnect"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

// Each bridge has a private address space. The graph gets the listen methods.
type reverseNetwork struct {
	gonnect.RejectNetwork
	mu           sync.Mutex
	listeners    map[string]*reverseListener
	packets      map[string]*reversePacketSocket
	nextPeerPort uint16
}

func newReverseNetwork() *reverseNetwork {
	return &reverseNetwork{listeners: make(map[string]*reverseListener), packets: make(map[string]*reversePacketSocket), nextPeerPort: 49152}
}

func (n *reverseNetwork) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return n.ListenTCP(ctx, network, address)
}

func (n *reverseNetwork) ListenTCP(ctx context.Context, network, address string) (gonnect.TCPListener, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, gonnect.ErrUnsupported
	}
	dst, dynamic, err := reverseBindAddress(network, address)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for n.listeners[dst.String()] != nil {
		if !dynamic {
			return nil, syscall.EADDRINUSE
		}
		if dst.Port == 65535 {
			return nil, errors.New("no free reverse service port")
		}
		dst.Port++
	}
	l := &reverseListener{owner: n, addr: gonnect.NetAddr{Net: network, Addr: dst.String()}, incoming: make(chan gonnect.TCPConn), done: make(chan struct{}), deadline: pipe.MakeDeadline()}
	n.listeners[l.addr.Addr] = l
	return l, nil
}

func reverseBindAddress(network, address string) (M.Socksaddr, bool, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return M.Socksaddr{}, false, err
	}
	ip := net.ParseIP(host)
	if host == "" || ip.IsUnspecified() {
		if (host == "" && strings.HasSuffix(network, "6")) || (ip != nil && ip.To4() == nil) {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	// Port zero requests an available port in this virtual address space.
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return M.Socksaddr{}, false, err
	}
	candidate := int(number)
	if candidate == 0 {
		candidate = 49152
	}
	dst, err := parseDestination(network, net.JoinHostPort(strings.ToLower(host), strconv.Itoa(candidate)))
	return dst, number == 0, err
}

func (n *reverseNetwork) connect(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if network != "tcp" {
		return nil, gonnect.ErrUnsupported
	}
	n.mu.Lock()
	l := n.listeners[strings.ToLower(address)]
	n.mu.Unlock()
	if l == nil {
		return nil, gonnect.ConnRefused(network, address)
	}
	a, b := net.Pipe()
	c := &reverseConn{tcpStream: &tcpStream{Conn: b, transport: b}, local: l.Addr()}
	select {
	case l.incoming <- c:
		return a, nil
	case <-l.done:
	case <-ctx.Done():
	}
	_ = a.Close()
	_ = b.Close()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, net.ErrClosed
}

type reverseConn struct {
	*tcpStream
	local net.Addr
}

func (c *reverseConn) LocalAddr() net.Addr { return c.local }

type reverseListener struct {
	owner    *reverseNetwork
	addr     gonnect.NetAddr
	incoming chan gonnect.TCPConn
	done     chan struct{}
	deadline pipe.Deadline
}

func (l *reverseListener) Addr() net.Addr                { addr := l.addr; return &addr }
func (l *reverseListener) SetDeadline(t time.Time) error { l.deadline.Set(t); return nil }
func (l *reverseListener) Accept() (net.Conn, error)     { return l.AcceptTCP() }
func (l *reverseListener) AcceptTCP() (gonnect.TCPConn, error) {
	select {
	case c := <-l.incoming:
		// Close can race a handoff that already looked up the old listener.
		select {
		case <-l.done:
			_ = c.Close()
			return nil, net.ErrClosed
		default:
			return c, nil
		}
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.deadline.Wait():
		return nil, os.ErrDeadlineExceeded
	}
}
func (l *reverseListener) Close() error {
	n := l.owner
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.listeners[l.addr.Addr] == l {
		delete(n.listeners, l.addr.Addr)
		close(l.done)
		l.deadline.Set(time.Time{})
	}
	return nil
}
