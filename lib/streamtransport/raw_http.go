package streamtransport

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/asciimoth/gonnect"
	"golang.org/x/net/http/httpguts"
)

const rawHTTPHeaderLimit = 8192

var errRawHTTPHeaderTooLong = errors.New("RAW HTTP header exceeds 8192 bytes")

func (p Profile) rawHTTPHeader() (string, error) {
	u, err := p.endpoint()
	if err != nil {
		return "", err
	}
	if !httpguts.ValidHostHeader(u.Host) {
		return "", errors.New("enter a valid RAW HTTP host")
	}
	header := "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: keep-alive\r\n\r\n"
	if len(header) > rawHTTPHeaderLimit {
		return "", errors.New("RAW HTTP request header exceeds 8192 bytes")
	}
	return header, nil
}

// RawHTTPClient adds the Xray RAW header to the first write. Xray sends its
// response header with its first VLESS reply.
func (p Profile) RawHTTPClient(conn net.Conn) (net.Conn, error) {
	header, err := p.rawHTTPHeader()
	if err != nil {
		return nil, err
	}
	return &rawHTTPConn{Conn: conn, reader: bufio.NewReaderSize(conn, rawHTTPHeaderLimit), writeHeader: header, checkHeader: checkRawHTTPResponse}, nil
}

// RawHTTPServer checks the route before the caller can read the VLESS request.
// The response header goes out with the first VLESS reply.
func (p Profile) RawHTTPServer(conn net.Conn) (net.Conn, error) {
	route, err := p.endpoint()
	if err != nil {
		return nil, err
	}
	check := func(r *bufio.Reader) error {
		request, err := http.ReadRequest(r)
		if err != nil || request.ProtoMajor != 1 || !strings.HasPrefix(request.RequestURI, "/") {
			return errors.New("invalid RAW HTTP request header")
		}
		host := request.Host
		if route.Port() == "" {
			host = strings.TrimSuffix(host, ":")
		}
		if !strings.EqualFold(host, route.Host) || request.URL.Path != route.Path || !matchesQuery(route, request.URL) {
			return errors.New("RAW HTTP route mismatch")
		}
		return nil
	}
	const header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n"
	return &rawHTTPConn{Conn: conn, reader: bufio.NewReaderSize(conn, rawHTTPHeaderLimit), writeHeader: header, checkHeader: check}, nil
}

func checkRawHTTPResponse(r *bufio.Reader) error {
	response, err := http.ReadResponse(r, nil)
	if err != nil || response.ProtoMajor != 1 || response.StatusCode != http.StatusOK {
		return errors.New("invalid RAW HTTP response header")
	}
	return nil
}

type rawHTTPConn struct {
	net.Conn
	reader      *bufio.Reader
	checkHeader func(*bufio.Reader) error
	readErr     error
	writeHeader string
	readMu      sync.Mutex
	writeMu     sync.Mutex
}

func (c *rawHTTPConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.checkHeader != nil {
		if err := c.readHeader(); err != nil {
			return 0, err
		}
	}
	return c.reader.Read(p)
}

func (c *rawHTTPConn) readHeader() error {
	if c.readErr != nil {
		return c.readErr
	}
	const end = "\r\n\r\n"
	var scanned int
	for {
		_, err := c.reader.Peek(scanned + 1)
		data, _ := c.reader.Peek(c.reader.Buffered())
		start := max(scanned-len(end)+1, 0)
		if offset := bytes.Index(data[start:], []byte(end)); offset >= 0 {
			size := start + offset + len(end)
			// Parse only the header. An HTTP body reader would interpret raw
			// VLESS bytes as chunk lengths when the peer advertises chunked.
			c.readErr = c.checkHeader(bufio.NewReader(bytes.NewReader(data[:size])))
			if c.readErr == nil {
				_, _ = c.reader.Discard(size)
				c.checkHeader = nil
			}
			return c.readErr
		}
		scanned = len(data)
		if scanned == rawHTTPHeaderLimit {
			c.readErr = errRawHTTPHeaderTooLong
			return c.readErr
		}
		if err != nil {
			if err == io.EOF && scanned != 0 {
				c.readErr = io.ErrUnexpectedEOF
				return c.readErr
			}
			// Peek leaves partial headers in the buffer if the read times out.
			return err
		}
	}
}

func (c *rawHTTPConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeHeader != "" {
		n, err := io.WriteString(c.Conn, c.writeHeader)
		c.writeHeader = c.writeHeader[n:]
		if err != nil {
			return 0, err
		}
		if c.writeHeader != "" {
			return 0, io.ErrShortWrite
		}
	}
	return c.Conn.Write(p)
}

func (c *rawHTTPConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return gonnect.ErrUnsupported
}

func (c *rawHTTPConn) CloseRead() error {
	if conn, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return gonnect.ErrUnsupported
}
