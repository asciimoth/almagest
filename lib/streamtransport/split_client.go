package streamtransport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
)

// The GET and POST requests have the same lifetime as the returned stream.
// Each request uses an explicit ClientConn so HTTP cannot redial outside the graph.
func (p Profile) splitClient(ctx context.Context, carrier net.Conn, up, down *http.ClientConn) (net.Conn, error) {
	id, err := uuid.NewV4()
	if err != nil {
		_ = up.Close()
		_ = down.Close()
		return nil, err
	}
	uploadURL, _ := p.endpoint()
	downloadURL, _ := p.downloadProfile().endpoint()
	uploadURL.Path += id.String()
	downloadURL.Path += id.String()
	lifetime, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	body, upload := net.Pipe()
	download, response := net.Pipe()
	var once sync.Once
	shutdown := func() {
		once.Do(func() {
			cancel(nil)
			_ = body.Close()
			_ = up.Close()
			if up != down {
				_ = down.Close()
			}
		})
	}
	c := &clientStream{Conn: carrier, upload: upload, download: download, writer: upload, connection: up, done: make(chan struct{}), shutdown: shutdown}
	// Keep the response pipe open until the reader consumes the last bytes.
	go func() {
		req := splitRequest(lifetime, http.MethodGet, *downloadURL, nil)
		c.downloadErr = p.readResponse(down, req, response)
		if cause := context.Cause(lifetime); cause != nil {
			c.downloadErr = cause
		}
		close(c.done)
		_ = response.Close()
		shutdown()
	}()
	go func() {
		var err error
		if p.Mode == "stream-up" {
			req := splitRequest(lifetime, http.MethodPost, *uploadURL, body)
			req.Header.Set("Content-Type", "application/grpc")
			err = p.readResponse(up, req, io.Discard)
		} else {
			err = p.sendPosts(lifetime, up, *uploadURL, body)
		}
		if err != nil {
			cancel(err)
			_ = response.Close()
			shutdown()
		}
	}()
	if p.Mode == "packet-up" {
		return packetStream{c}, nil
	}
	return c, nil
}

// Numbered POSTs have no end-of-upload marker on the wire.
type packetStream struct{ *clientStream }

func (packetStream) CloseWrite() error { return errors.ErrUnsupported }

func splitRequest(ctx context.Context, method string, endpoint url.URL, body io.Reader) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	endpoint.RawQuery = "x_padding=" + strings.Repeat("X", 128)
	req.Header.Set("Referer", endpoint.String())
	return req
}

// Wait for each acknowledgement before sending the next numbered POST.
func (p Profile) sendPosts(ctx context.Context, cc *http.ClientConn, endpoint url.URL, body io.Reader) error {
	buf := make([]byte, min(64<<10, p.postSize()))
	var next time.Time
	for seq := uint64(0); ; seq++ {
		n, err := body.Read(buf)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if delay := time.Until(next); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		next = time.Now().Add(time.Duration(p.postIntervalMS()) * time.Millisecond)
		packet := endpoint
		packet.Path += "/" + strconv.FormatUint(seq, 10)
		req := splitRequest(ctx, http.MethodPost, packet, bytes.NewReader(bytes.Clone(buf[:n])))
		if err := p.readResponse(cc, req, io.Discard); err != nil {
			return err
		}
	}
}
