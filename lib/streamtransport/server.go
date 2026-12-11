package streamtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"
)

// Serve accepts carriers only from listener. Limit physical connections and
// HTTP requests independently because an HTTP/2 client can multiplex requests.
func (p Profile) Serve(ctx context.Context, listener net.Listener, cfg *tls.Config, limit int, timeout time.Duration, handle func(context.Context, net.Conn)) error {
	return p.ServeReady(ctx, listener, cfg, limit, timeout, nil, handle)
}

// ServeReady calls ready after HTTP and TLS setup and listener registration.
func (p Profile) ServeReady(ctx context.Context, listener net.Listener, cfg *tls.Config, limit int, timeout time.Duration, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	if p.Network == "quic" || p.UsesHTTP3() {
		_ = listener.Close()
		return errors.New("QUIC requires a packet listener")
	}
	if err := p.Validate(); err != nil {
		_ = listener.Close()
		return err
	}
	endpoint, err := p.endpoint()
	if err != nil {
		_ = listener.Close()
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	slots := make(chan struct{}, limit)
	srv := &http.Server{Protocols: p.tcpProtocols(cfg != nil), TLSConfig: cfg, ReadHeaderTimeout: timeout, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10,
		BaseContext: func(l net.Listener) context.Context {
			if ready != nil && ctx.Err() == nil {
				ready(l.Addr())
			}
			return ctx
		},
		Handler: p.handler(ctx, endpoint, slots, timeout, handle),
	}
	limited := netutil.LimitListener(listener, limit)
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	if cfg != nil {
		err = srv.ServeTLS(limited, "", "")
	} else {
		err = srv.Serve(limited)
	}
	cancel()
	_ = srv.Close()
	stop()
	// Drain handlers, including hijacked WebSockets, before releasing the worker.
	for range limit {
		slots <- struct{}{}
	}
	return err
}

func (p Profile) tcpProtocols(tlsEnabled bool) *http.Protocols {
	up, down := p.ALPN(), p.ALPN()
	if p.Split() {
		down = p.downloadProfile().ALPN()
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(up == "http/1.1" || down == "http/1.1")
	h2 := up == "h2" || down == "h2"
	protocols.SetHTTP2(h2 && tlsEnabled)
	protocols.SetUnencryptedHTTP2(h2 && !tlsEnabled)
	return protocols
}

func (p Profile) handler(ctx context.Context, endpoint *url.URL, slots chan struct{}, timeout time.Duration, handle func(context.Context, net.Conn)) http.Handler {
	path := endpoint.EscapedPath()
	var alternatePath string
	if p.Network == "grpc" {
		gun, multi, _ := p.grpcPaths() // The endpoint has already validated both methods.
		alternatePath = multi
		if p.GRPCMode == "multi" {
			alternatePath = gun
		}
	}
	var split http.Handler
	if p.Network == "xhttp" {
		split = p.splitHandler(ctx, cap(slots), timeout, handle)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if split != nil {
			split.ServeHTTP(w, r)
			return
		}
		host := r.Host
		if endpoint.Port() == "" {
			host = strings.TrimSuffix(host, ":")
		}
		if ctx.Err() != nil || !strings.EqualFold(host, endpoint.Host) || !matchesQuery(endpoint, r.URL) {
			http.NotFound(w, r)
			return
		}
		if p.Network == "ws" {
			p.serveWebSocket(ctx, w, r, path, timeout, handle)
			return
		}
		grpcMulti := p.GRPCMode == "multi"
		if requestPath := r.URL.EscapedPath(); requestPath != path {
			if p.Network != "grpc" || requestPath != alternatePath {
				http.NotFound(w, r)
				return
			}
			grpcMulti = !grpcMulti
		}
		if p.Network == "httpupgrade" || p.Network == "http" && !p.HTTP2 {
			p.serveHTTP1(ctx, w, r, timeout, handle)
			return
		}
		method := http.MethodPost
		if p.Network == "http" {
			method = p.httpMethod()
		}
		if r.Method != method || !p.acceptsHTTPVersion(r) || p.HTTP1 {
			http.NotFound(w, r)
			return
		}
		if p.Network == "grpc" {
			contentType := grpcProtoContentType(r.Header.Get("Content-Type"))
			if contentType == "" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Trailer", "Grpc-Status")
		}
		ctrl := http.NewResponseController(w)
		if flushHandshake(ctrl, timeout) != nil {
			return
		}
		stream := &serverStream{body: r.Body, reader: r.Body, writer: w, ctrl: ctrl, local: r.Context().Value(http.LocalAddrContextKey).(net.Addr), remote: httpAddr(r.RemoteAddr)}
		if p.Network == "grpc" {
			stream.reader = &hunkReader{source: r.Body, multi: grpcMulti}
			stream.writer = hunkWriter{w, grpcMulti}
		}
		stream.serve(r.Context(), handle)
		if p.Network == "grpc" {
			w.Header().Set("Grpc-Status", "0")
		}
	})
}

// The request header timeout ends before the handler writes its response.
// Bound that write independently and clear the deadline before relaying data.
func handshakeWriteDeadline(setDeadline func(time.Time) error, timeout time.Duration) func() {
	if timeout <= 0 || setDeadline(time.Now().Add(timeout)) != nil {
		return func() {}
	}
	return func() { _ = setDeadline(time.Time{}) }
}

func flushHandshake(ctrl *http.ResponseController, timeout time.Duration) error {
	defer handshakeWriteDeadline(ctrl.SetWriteDeadline, timeout)()
	return ctrl.Flush()
}

type httpAddr string

func (a httpAddr) Network() string { return "tcp" }
func (a httpAddr) String() string  { return string(a) }

type serverStream struct {
	body            io.ReadCloser
	reader          io.Reader
	writer          io.Writer
	ctrl            *http.ResponseController
	local, remote   net.Addr
	readMu, writeMu sync.Mutex
	mu              sync.Mutex
	closed, writing bool

	interruptBodyRead bool
}

func (c *serverStream) serve(ctx context.Context, handle func(context.Context, net.Conn)) {
	defer func() {
		_ = c.Close()
		// net/http releases the response writer when the handler returns.
		// Wait for I/O that began before Close.
		c.readMu.Lock()
		defer c.readMu.Unlock()
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
	}()
	handle(ctx, c)
}

func (c *serverStream) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return c.reader.Read(b)
}
func (c *serverStream) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.writing = true
	c.mu.Unlock()
	n, err := c.writer.Write(b)
	if err == nil {
		err = c.ctrl.Flush()
	}
	c.mu.Lock()
	c.writing = false
	c.mu.Unlock()
	return n, err
}
func (c *serverStream) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.writing {
		_ = c.ctrl.SetWriteDeadline(time.Now())
	}
	if c.interruptBodyRead {
		// Closing an HTTP/1.1 request body can wait for a pending read or
		// drain an unfinished upload. Interrupt the socket read first.
		_ = c.ctrl.SetReadDeadline(time.Now())
	}
	return c.body.Close()
}
func (c *serverStream) LocalAddr() net.Addr  { return c.local }
func (c *serverStream) RemoteAddr() net.Addr { return c.remote }
func (c *serverStream) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *serverStream) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if upload, ok := c.body.(net.Conn); ok {
		return upload.SetReadDeadline(t)
	}
	return c.ctrl.SetReadDeadline(t)
}

func (c *serverStream) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.ctrl.SetWriteDeadline(t)
}
