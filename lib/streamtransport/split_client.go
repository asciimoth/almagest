package streamtransport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// The GET and POST requests have the same lifetime as the returned stream.
// Each request uses an explicit ClientConn so HTTP cannot redial outside the graph.
func (p Profile) splitClient(ctx context.Context, carrier net.Conn, up, down requestConn) (net.Conn, error) {
	x := p.XHTTP.defaults()
	id, err := x.newSessionID()
	if err != nil {
		_ = up.Close()
		_ = down.Close()
		return nil, err
	}
	uploadURL, _ := p.endpoint()
	downProfile := p.downloadProfile()
	downloadURL, _ := downProfile.endpoint()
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
	c := &clientStream{Conn: carrier, upload: upload, download: download, writer: upload, done: make(chan struct{}), shutdown: shutdown}
	// Keep the response pipe open until the reader consumes the last bytes.
	go func() {
		req := downProfile.xhttpRequest(lifetime, http.MethodGet, downloadURL, id, "", nil, nil)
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
			req := p.xhttpRequest(lifetime, x.Method, uploadURL, id, "", body, nil)
			// Xray sends keepalive padding on the POST. Only the GET carries
			// the tunnel response. Leave the POST body open while draining it.
			err = p.readResponse(up, req, io.Discard)
		} else {
			err = p.sendPackets(lifetime, up, uploadURL, id, body)
		}
		if err != nil {
			cancel(err)
			_ = response.Close()
			shutdown()
		}
	}()
	if p.Mode != "stream-up" {
		return packetStream{c}, nil
	}
	return c, nil
}

// Numbered POSTs have no end-of-upload marker on the wire.
type packetStream struct{ *clientStream }

func (packetStream) CloseWrite() error { return errors.ErrUnsupported }

// Wait for each acknowledgement before sending the next numbered upload.
func (p Profile) sendPackets(ctx context.Context, cc requestConn, endpoint *url.URL, id string, body io.Reader) error {
	x := p.XHTTP.defaults()
	// Use one size per stream, as Xray does. Small writes can send less.
	size := min(64<<10, p.postSizes().pick())
	if x.Data == "header" || x.Data == "cookie" {
		// Leave room for base64 expansion, padding and request fields in
		// the 8 KiB header limit of an Xray listener.
		size = min(size, 4<<10)
	}
	buf := make([]byte, size)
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
		next = time.Now().Add(p.postInterval())
		req := p.xhttpRequest(ctx, x.Method, endpoint, id, strconv.FormatUint(seq, 10), nil, buf[:n])
		if err := p.readResponse(cc, req, io.Discard); err != nil {
			return err
		}
	}
}

func (p Profile) postInterval() time.Duration {
	return time.Duration(p.postIntervals().pick()) * time.Millisecond
}
