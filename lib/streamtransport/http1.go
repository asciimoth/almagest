package streamtransport

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // RFC 6455 upgrade response.
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

func (p Profile) httpMethod() string {
	if p.Network == "httpupgrade" {
		return http.MethodGet
	}
	if p.Method == "" {
		return http.MethodPut
	}
	return p.Method
}

func reservedHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case "Host", "Connection", "Upgrade", "Transfer-Encoding", "Content-Length", "Trailer":
		return true
	}
	return strings.HasPrefix(strings.ToLower(name), "sec-websocket-")
}

func invalidMultiplexedHeader(name, value string) bool {
	switch name {
	case "Keep-Alive", "Proxy-Connection":
		return true
	case "Te":
		return !strings.EqualFold(value, "trailers")
	default:
		return false
	}
}

func (p Profile) requestHeaders() (http.Header, error) {
	h := make(http.Header)
	for line := range strings.SplitSeq(p.Headers, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		value = strings.Trim(value, " \t")
		reserved := reservedHeader(name)
		if p.RawHTTP() {
			// RAW HTTP is a preface. Framing headers have no effect on VLESS.
			reserved = strings.EqualFold(name, "Host")
		}
		if !ok || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) || reserved {
			return nil, errors.New("invalid or reserved HTTP request header")
		}
		if p.Network == "ws" && p.MaxEarlyData > 0 && strings.EqualFold(name, p.EarlyDataHeaderName) {
			return nil, errors.New("the early data header cannot also be a request header")
		}
		name = http.CanonicalHeaderKey(name)
		if name == "User-Agent" && h[name] != nil && !p.RawHTTP() {
			return nil, errors.New("specify User-Agent only once")
		}
		if p.Network == "http" && p.HTTP2 && invalidMultiplexedHeader(name, value) {
			return nil, fmt.Errorf("invalid HTTP/2 request header %s", name)
		}
		h.Add(name, value)
	}
	return h, nil
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
	readMu sync.Mutex
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.Read(b)
}
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func upgradeHeaders(h http.Header) bool {
	upgrade := h.Values("Upgrade")
	return len(upgrade) == 1 && strings.EqualFold(upgrade[0], "websocket") && httpguts.HeaderValuesContainsToken(h.Values("Connection"), "upgrade")
}

func (p Profile) http1Client(endpoint *url.URL, c net.Conn) (net.Conn, error) {
	headers, _ := p.requestHeaders()
	req := &http.Request{Method: p.httpMethod(), URL: endpoint, Header: headers}
	status := http.StatusOK
	if p.Network == "httpupgrade" {
		status = http.StatusSwitchingProtocols
		headers.Set("Connection", "Upgrade")
		headers.Set("Upgrade", "websocket")
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	// Limit response headers while retaining bytes read past the handshake.
	limit := &io.LimitedReader{R: c, N: 32 << 10}
	reader := bufio.NewReader(limit)
	for {
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			return nil, err
		}
		if resp.ProtoMajor == 1 && resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			continue
		}
		if resp.ProtoMajor != 1 || resp.StatusCode != status || p.Network == "httpupgrade" && (resp.ProtoMinor != 1 || !upgradeHeaders(resp.Header)) {
			return nil, fmt.Errorf("invalid %s handshake response (%d)", p.Network, resp.StatusCode)
		}
		return &bufferedConn{Conn: c, reader: io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), c)}, nil
	}
}

func (p Profile) serveHTTP1(ctx context.Context, w http.ResponseWriter, r *http.Request, timeout time.Duration, handle func(context.Context, net.Conn)) {
	if r.Method != p.httpMethod() || r.ProtoMajor != 1 || len(r.TransferEncoding) != 0 || p.Network == "httpupgrade" && (r.ProtoMinor != 1 || !upgradeHeaders(r.Header) || r.ContentLength > 0) {
		http.NotFound(w, r)
		return
	}
	response := "HTTP/1.1 200 OK\r\n"
	if p.Network == "httpupgrade" {
		response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
		if keys := r.Header.Values("Sec-WebSocket-Key"); len(keys) != 0 {
			key, err := base64.StdEncoding.Strict().DecodeString(keys[0])
			if len(keys) != 1 || err != nil || len(key) != 16 {
				http.NotFound(w, r)
				return
			}
			digest := sha1.Sum([]byte(keys[0] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // Required by RFC 6455.
			response += "Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(digest[:]) + "\r\n"
		}
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	clear := handshakeWriteDeadline(conn.SetWriteDeadline, timeout)
	_, err = io.WriteString(conn, response+"\r\n")
	clear()
	if err == nil {
		handle(ctx, &bufferedConn{Conn: conn, reader: rw.Reader})
	}
}
