package streamtransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type requestConn interface {
	http.RoundTripper
	Close() error
}

// Client takes ownership of one connection after the outer TLS handshake.
// Use a Pool for split XHTTP with HTTP/1.1, or SplitClient with two TCP carriers.
// A ClientConn restricts HTTP to this carrier, including on peer errors.
func (p Profile) Client(ctx context.Context, carrier net.Conn) (net.Conn, error) {
	if p.Network == "quic" || p.UsesHTTP3() {
		_ = carrier.Close()
		return nil, errors.New("QUIC requires a packet connection")
	}
	if err := p.Validate(); err != nil {
		_ = carrier.Close()
		return nil, err
	}
	if p.Split() && (p.HTTP1 || p.DownloadALPN == "http/1.1") {
		_ = carrier.Close()
		return nil, errors.New("HTTP/1.1 XHTTP requires separate upload and download connections")
	}
	endpoint, err := p.endpoint()
	if err != nil {
		_ = carrier.Close()
		return nil, err
	}
	if p.Network == "httpupgrade" || p.Network == "http" && !p.HTTP2 {
		stop := context.AfterFunc(ctx, func() { _ = carrier.Close() })
		c, err := p.http1Client(endpoint, carrier)
		if !stop() || ctx.Err() != nil {
			_ = carrier.Close()
			return nil, ctx.Err()
		}
		if err != nil {
			_ = carrier.Close()
		}
		return c, err
	}
	cc, err := p.clientConn(ctx, endpoint, carrier)
	if err != nil {
		_ = carrier.Close()
		return nil, err
	}
	return p.openHTTP(ctx, endpoint, carrier, cc)
}
func (p Profile) openHTTP(ctx context.Context, endpoint *url.URL, carrier net.Conn, cc requestConn) (net.Conn, error) {
	if p.Split() {
		return p.splitClient(ctx, carrier, cc, cc)
	}
	if p.Network == "ws" {
		return p.webSocketClient(ctx, endpoint, carrier, cc)
	}
	body, upload := net.Pipe()
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	method := http.MethodPost
	if p.Network == "http" {
		method = p.httpMethod()
	}
	var req *http.Request
	if p.Network == "xhttp" {
		req = p.xhttpRequest(lifetime, p.XHTTP.defaults().Method, endpoint, "", "", body, nil)
	} else {
		var err error
		req, err = http.NewRequestWithContext(lifetime, method, endpoint.String(), body)
		if err != nil {
			cancel()
			_ = cc.Close()
			return nil, err
		}
	}
	switch p.Network {
	case "http":
		req.Header, _ = p.requestHeaders()
	case "grpc":
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
	}
	download, response := net.Pipe()
	shutdown := sync.OnceFunc(func() {
		cancel()
		_ = body.Close()
		_ = cc.Close()
	})
	c := &clientStream{Conn: carrier, upload: upload, download: download, shutdown: shutdown, done: make(chan struct{})}
	c.writer = upload
	if p.Network == "grpc" {
		c.writer = hunkWriter{upload, p.GRPCMode == "multi"}
	}
	// A gRPC peer can wait for the first VLESS bytes before sending headers.
	go func() {
		c.downloadErr = p.readResponse(cc, req, response)
		close(c.done)
		_ = response.Close()
		shutdown()
	}()
	return c, nil
}

func (p Profile) readResponse(cc requestConn, req *http.Request, dst io.Writer) error {
	result, err := cc.RoundTrip(req)
	if err != nil {
		return err
	}
	defer result.Body.Close() //nolint:errcheck
	if result.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s rejected with status %d", req.Method, result.StatusCode)
	}
	var reader io.Reader = result.Body
	if p.Network == "grpc" {
		if grpcProtoContentType(result.Header.Get("Content-Type")) == "" {
			return errors.New("expected a gRPC stream")
		}
		// A trailers-only RPC ends in the first header block. net/http
		// exposes its status in Header and leaves Trailer empty.
		if status := result.Header.Get("Grpc-Status"); status != "" {
			if status != "0" {
				return errors.New("gRPC stream failed")
			}
			var probe [1]byte
			if _, err := io.ReadFull(reader, probe[:]); err != io.EOF {
				if err != nil {
					return err
				}
				return errors.New("unexpected data after final gRPC status")
			}
			return nil
		}
		reader = &hunkReader{source: reader, multi: p.GRPCMode == "multi"}
	}
	if _, err := io.Copy(dst, reader); err != nil {
		return err
	}
	if p.Network == "grpc" && result.Trailer.Get("Grpc-Status") != "0" {
		return errors.New("gRPC stream failed")
	}
	return nil
}

type clientStream struct {
	net.Conn
	upload, download net.Conn
	writeMu          sync.Mutex
	downloadErr      error
	done             chan struct{}
	writer           io.Writer
	shutdown         func()
}

func (c *clientStream) Read(b []byte) (int, error) {
	n, err := c.download.Read(b)
	if err == io.EOF {
		<-c.done
		if c.downloadErr != nil {
			return n, c.downloadErr
		}
	}
	return n, err
}
func (c *clientStream) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.writer.Write(b)
	// A partial frame cannot be retried. Other write errors leave the
	// response readable, including a write after the upload was closed.
	if errors.Is(err, errPartialHunk) {
		_ = c.Close()
	}
	return n, err
}
func (c *clientStream) SetReadDeadline(t time.Time) error  { return c.download.SetReadDeadline(t) }
func (c *clientStream) SetWriteDeadline(t time.Time) error { return c.upload.SetWriteDeadline(t) }
func (c *clientStream) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *clientStream) CloseWrite() error { return c.upload.Close() }
func (c *clientStream) Close() error {
	_ = c.upload.Close()
	_ = c.download.Close()
	c.shutdown()
	return nil
}

func (p Profile) clientConn(ctx context.Context, endpoint *url.URL, carrier net.Conn) (*http.ClientConn, error) {
	if p.HTTP3 {
		return nil, errors.New("HTTP/3 requires a packet connection")
	}
	// The HTTP/2 preface is a write on an already-open graph connection.
	// A canceled dial must also interrupt that write on an unbuffered carrier.
	stop := context.AfterFunc(ctx, func() { _ = carrier.Close() })
	protocols := new(http.Protocols)
	http1 := p.Network == "ws" || p.HTTP1
	protocols.SetHTTP1(http1)
	protocols.SetUnencryptedHTTP2(!http1)
	transport := http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return carrier, nil }}
	// Keep net/http from sending "gzip" as early data on an empty upgrade.
	transport.DisableCompression = p.Network == "ws" && p.MaxEarlyData > 0 && strings.EqualFold(p.EarlyDataHeaderName, "Accept-Encoding")
	period := p.Xmux.KeepAlive
	if period == 0 {
		period = 45
	}
	if p.Network == "xhttp" && !http1 && period > 0 {
		transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: time.Duration(period) * time.Second}
	}
	port := endpoint.Port()
	if port == "" {
		port = "80"
	}
	cc, err := transport.NewClientConn(ctx, "http", net.JoinHostPort(endpoint.Hostname(), port))
	if !stop() || ctx.Err() != nil {
		if cc != nil {
			_ = cc.Close()
		}
		return nil, ctx.Err()
	}
	return cc, err
}

// SplitClient takes ownership of both graph carriers, including on setup failure.
func (p Profile) SplitClient(ctx context.Context, up, down net.Conn) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) {
		_ = up.Close()
		_ = down.Close()
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return fail(err)
	}
	if !p.Split() {
		return fail(errors.New("select a split XHTTP mode"))
	}
	endpoint, _ := p.endpoint()
	upload, err := p.clientConn(ctx, endpoint, up)
	if err != nil {
		return fail(err)
	}
	downloadProfile := p.downloadProfile()
	endpoint, _ = downloadProfile.endpoint()
	download, err := downloadProfile.clientConn(ctx, endpoint, down)
	if err != nil {
		_ = upload.Close()
		return fail(err)
	}
	return p.splitClient(ctx, up, upload, download)
}
