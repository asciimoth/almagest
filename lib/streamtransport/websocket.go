package streamtransport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/sing/common/pipe"
)

func (p Profile) webSocketClient(ctx context.Context, u *url.URL, carrier net.Conn, cc requestConn) (net.Conn, error) {
	client := http.Client{Transport: cc, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	dial := func(ctx context.Context, early []byte) (net.Conn, error) {
		endpoint := *u
		headers, _ := p.requestHeaders()
		opts := &websocket.DialOptions{HTTPClient: &client, HTTPHeader: headers}
		if p.MaxEarlyData > 0 && strings.EqualFold(p.EarlyDataHeaderName, "User-Agent") {
			// Suppress net/http's default agent when there are no early bytes.
			headers.Set("User-Agent", "")
		}
		if len(early) > 0 {
			value := base64.RawURLEncoding.EncodeToString(early)
			switch {
			case p.EarlyDataHeaderName == "":
				appendPath(&endpoint, value)
			case strings.EqualFold(p.EarlyDataHeaderName, "Sec-WebSocket-Protocol"):
				opts.Subprotocols = []string{value}
			default:
				headers.Set(p.EarlyDataHeaderName, value)
			}
		}
		ws, _, err := websocket.Dial(ctx, endpoint.String(), opts)
		if err != nil {
			_ = cc.Close()
			return nil, err
		}
		return websocket.NetConn(context.WithoutCancel(ctx), ws, websocket.MessageBinary), nil
	}
	if p.MaxEarlyData == 0 {
		return dial(ctx, nil)
	}
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &earlyWebSocket{
		Conn: carrier, limit: p.MaxEarlyData, cancel: cancel,
		dial:  func(b []byte) (net.Conn, error) { return dial(lifetime, b) },
		ready: make(chan struct{}), readWait: pipe.MakeDeadline(), writeWait: pipe.MakeDeadline(),
	}, nil
}

// The first read or write starts the upgrade. Both operations can wait for it
// with independent deadlines. Only the first write can include early bytes.
type earlyWebSocket struct {
	net.Conn
	limit   int
	dial    func([]byte) (net.Conn, error)
	cancel  context.CancelFunc
	once    sync.Once
	ready   chan struct{}
	writeMu sync.Mutex

	mu                  sync.Mutex // Transfers deadlines to the stream when the upgrade finishes.
	readWait, writeWait pipe.Deadline
	readBy, writeBy     time.Time
	stream              net.Conn
	err                 error
}

func (c *earlyWebSocket) upgrade(b []byte, deadline *pipe.Deadline) (int, error) {
	select {
	case <-c.ready:
		return 0, c.err
	default:
	}
	timeout := deadline.Wait()
	select {
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	early := 0
	c.once.Do(func() {
		early = min(len(b), c.limit)
		data := bytes.Clone(b[:early])
		go func() { c.finishUpgrade(c.dial(data)) }()
	})
	select {
	case <-c.ready:
		return early, c.err
	case <-timeout:
		if early > 0 {
			// The peer may already have these bytes. A retry needs a new carrier.
			_ = c.Close()
		}
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *earlyWebSocket) finishUpgrade(stream net.Conn, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readWait.Set(time.Time{})
	c.writeWait.Set(time.Time{})
	if stream != nil {
		_ = stream.SetReadDeadline(c.readBy)
		_ = stream.SetWriteDeadline(c.writeBy)
	}
	c.stream, c.err = stream, err
	close(c.ready)
}

func (c *earlyWebSocket) Read(b []byte) (int, error) {
	if _, err := c.upgrade(nil, &c.readWait); err != nil {
		return 0, err
	}
	return c.stream.Read(b)
}

func (c *earlyWebSocket) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	early, err := c.upgrade(b, &c.writeWait)
	if err != nil {
		return 0, err
	}
	if early == len(b) {
		return early, nil
	}
	n, err := c.stream.Write(b[early:])
	return early + n, err
}

func (c *earlyWebSocket) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream != nil {
		return c.stream.SetReadDeadline(t)
	}
	if c.err != nil {
		return c.err
	}
	c.readBy = t
	c.readWait.Set(t)
	return nil
}

func (c *earlyWebSocket) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream != nil {
		return c.stream.SetWriteDeadline(t)
	}
	if c.err != nil {
		return c.err
	}
	c.writeBy = t
	c.writeWait.Set(t)
	return nil
}

func (c *earlyWebSocket) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *earlyWebSocket) Close() error {
	c.cancel()
	err := c.Conn.Close()
	c.once.Do(func() { c.finishUpgrade(nil, net.ErrClosed) })
	<-c.ready
	if c.stream != nil {
		_ = c.stream.Close()
	}
	return err
}

func (p Profile) serveWebSocket(ctx context.Context, w http.ResponseWriter, r *http.Request, path string, timeout time.Duration, handle func(context.Context, net.Conn)) {
	actual := r.URL.EscapedPath()
	encoded := ""
	if p.MaxEarlyData > 0 && p.EarlyDataHeaderName == "" && strings.HasPrefix(actual, path) {
		encoded = actual[len(path):]
	} else if actual != path {
		http.NotFound(w, r)
		return
	} else if p.MaxEarlyData > 0 {
		encoded = r.Header.Get(p.EarlyDataHeaderName)
	}
	if len(encoded) > base64.RawURLEncoding.EncodedLen(p.MaxEarlyData) {
		http.Error(w, "early data too large", http.StatusBadRequest)
		return
	}
	early, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		http.Error(w, "invalid early data", http.StatusBadRequest)
		return
	}
	var opts *websocket.AcceptOptions
	if len(early) > 0 && strings.EqualFold(p.EarlyDataHeaderName, "Sec-WebSocket-Protocol") {
		opts = &websocket.AcceptOptions{Subprotocols: []string{encoded}}
	}
	clear := handshakeWriteDeadline(http.NewResponseController(w).SetWriteDeadline, timeout)
	ws, err := websocket.Accept(w, r, opts)
	clear()
	if err != nil {
		return
	}
	defer ws.CloseNow() //nolint:errcheck
	stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	if len(early) > 0 {
		stream = &bufferedConn{Conn: stream, reader: io.MultiReader(bytes.NewReader(early), stream)}
	}
	handle(ctx, stream)
}
