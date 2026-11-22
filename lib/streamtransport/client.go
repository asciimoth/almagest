package streamtransport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Client takes ownership of one connection after the outer TLS handshake.
// A ClientConn restricts HTTP to this carrier, including on peer errors.
func (p Profile) Client(ctx context.Context, carrier net.Conn) (net.Conn, error) {
	endpoint, err := p.endpoint()
	if err != nil {
		_ = carrier.Close()
		return nil, err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(p.Network == "ws")
	protocols.SetUnencryptedHTTP2(p.Network != "ws")
	transport := http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return carrier, nil }}
	port := endpoint.Port()
	if port == "" {
		port = "80"
	}
	cc, err := transport.NewClientConn(ctx, "http", net.JoinHostPort(endpoint.Hostname(), port))
	if err != nil {
		_ = carrier.Close()
		return nil, err
	}
	if p.Network == "ws" {
		client := http.Client{Transport: cc, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		ws, _, err := websocket.Dial(ctx, endpoint.String(), &websocket.DialOptions{HTTPClient: &client})
		if err != nil {
			_ = cc.Close()
			return nil, err
		}
		return websocket.NetConn(context.WithoutCancel(ctx), ws, websocket.MessageBinary), nil
	}
	body, upload := net.Pipe()
	req, err := http.NewRequest(http.MethodPost, endpoint.String(), body)
	if err != nil {
		_ = cc.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	if p.Network == "grpc" {
		req.Header.Set("TE", "trailers")
	} else {
		endpoint.RawQuery = "x_padding=" + strings.Repeat("X", 128)
		req.Header.Set("Referer", endpoint.String())
	}
	download, response := net.Pipe()
	c := &clientStream{Conn: carrier, upload: upload, download: download, connection: cc, done: make(chan struct{})}
	c.writer = upload
	if p.Network == "grpc" {
		c.writer = hunkWriter{upload}
	}
	// A gRPC peer can wait for the first VLESS bytes before sending headers.
	go func() {
		c.downloadErr = p.readResponse(cc, req, response)
		close(c.done)
		_ = response.Close()
		_ = body.Close()
	}()
	return c, nil
}

func (p Profile) readResponse(cc *http.ClientConn, req *http.Request, dst io.Writer) error {
	result, err := cc.RoundTrip(req)
	if err != nil {
		return err
	}
	defer result.Body.Close() //nolint:errcheck
	if result.StatusCode != http.StatusOK {
		return errors.New("HTTP stream rejected")
	}
	var reader io.Reader = result.Body
	if p.Network == "grpc" {
		if result.Header.Get("Content-Type") != "application/grpc" {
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
		reader = &hunkReader{source: reader}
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
	connection       *http.ClientConn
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
	return c.connection.Close()
}
