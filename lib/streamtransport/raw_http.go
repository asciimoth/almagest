package streamtransport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/asciimoth/gonnect"
	"golang.org/x/net/http/httpguts"
)

const rawHTTPHeaderLimit = 8192

var errRawHTTPHeaderTooLong = errors.New("RAW HTTP header exceeds 8192 bytes")

type rawHTTPSettings struct {
	routes          []*url.URL
	request         http.Header
	response        http.Header
	requestFields   string
	responsePreface string
	status          int
}

func (p Profile) rawHTTPSettings() (rawHTTPSettings, error) {
	var settings rawHTTPSettings
	var paths []string
	for path := range strings.SplitSeq(p.RawHTTPPaths, "\n") {
		if path = strings.TrimSpace(path); path != "" {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		paths = []string{p.Path}
	}
	var err error
	settings.request, err = p.requestHeaders()
	if err != nil {
		return settings, err
	}
	responseProfile := Profile{Network: "raw", HeaderType: "http", Headers: p.RawHTTPResponseHeaders}
	settings.response, err = responseProfile.requestHeaders()
	if err != nil {
		return settings, fmt.Errorf("RAW HTTP response: %w", err)
	}
	settings.status = p.RawHTTPStatus
	if settings.status == 0 {
		settings.status = http.StatusOK
	}
	if settings.status < 100 || settings.status > 599 {
		return settings, errors.New("RAW HTTP response status must be between 100 and 599, or zero for 200")
	}
	if !httpguts.ValidHeaderFieldName(p.rawHTTPMethod()) {
		return settings, errors.New("invalid RAW HTTP request method")
	}
	var fields strings.Builder
	writeRawHTTPFields(&fields, settings.request)
	settings.requestFields = fields.String()
	fields.Reset()
	_, _ = fmt.Fprintf(&fields, "HTTP/1.1 %d %s\r\n", settings.status, http.StatusText(settings.status))
	response := settings.response.Clone()
	if len(response.Values("Content-Type")) == 0 {
		response.Set("Content-Type", "application/octet-stream")
	}
	writeRawHTTPFields(&fields, response)
	settings.responsePreface = fields.String()
	if len(settings.responsePreface) > rawHTTPHeaderLimit {
		return settings, errors.New("RAW HTTP response header exceeds 8192 bytes")
	}
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		p.Path = path
		route, err := p.endpoint()
		if err != nil {
			return settings, err
		}
		if !httpguts.ValidHostHeader(route.Host) {
			return settings, errors.New("enter a valid RAW HTTP host")
		}
		if len(settings.requestPreface(p.rawHTTPMethod(), route)) > rawHTTPHeaderLimit {
			return settings, errors.New("RAW HTTP request header exceeds 8192 bytes")
		}
		if uri := route.RequestURI(); !seen[uri] {
			seen[uri] = true
			settings.routes = append(settings.routes, route)
		}
	}
	return settings, nil
}

func writeRawHTTPFields(dst *strings.Builder, headers http.Header) {
	_ = headers.Write(dst)
	if len(headers.Values("Connection")) == 0 {
		dst.WriteString("Connection: keep-alive\r\n")
	}
	dst.WriteString("\r\n")
}

func (p Profile) rawHTTPMethod() string {
	if p.Method == "" {
		return http.MethodGet
	}
	return p.Method
}

func (s rawHTTPSettings) requestPreface(method string, route *url.URL) string {
	return method + " " + route.RequestURI() + " HTTP/1.1\r\nHost: " + route.Host + "\r\n" + s.requestFields
}

func (p Profile) activeRawHTTP() Profile {
	settings, err := p.rawHTTPSettings()
	active := Profile{Network: "raw", HeaderType: "http", Host: p.Host, Path: p.Path,
		Method: p.Method, RawHTTPPaths: p.RawHTTPPaths, Headers: p.Headers,
		RawHTTPResponseHeaders: p.RawHTTPResponseHeaders, RawHTTPStatus: p.RawHTTPStatus}
	if err != nil {
		return active
	}
	var fields strings.Builder
	_ = settings.request.Write(&fields)
	active.Headers = fields.String()
	fields.Reset()
	_ = settings.response.Write(&fields)
	active.RawHTTPResponseHeaders = fields.String()
	active.RawHTTPStatus = settings.status
	active.Host = strings.ToLower(settings.routes[0].Host)
	paths := make([]string, 0, len(settings.routes))
	for _, route := range settings.routes {
		paths = append(paths, route.RequestURI())
	}
	slices.Sort(paths)
	active.Path, active.RawHTTPPaths = paths[0], ""
	if len(paths) > 1 {
		active.RawHTTPPaths = strings.Join(paths, "\n")
	}
	return active
}

// RawHTTPClient adds the Xray RAW header to the first write. Xray sends its
// response header with its first VLESS reply.
func (p Profile) RawHTTPClient(conn net.Conn) (net.Conn, error) {
	settings, err := p.rawHTTPSettings()
	if err != nil {
		return nil, err
	}
	route := settings.routes[rand.IntN(len(settings.routes))]
	check := func(r *bufio.Reader) error {
		line, headers, err := readRawHTTPFields(r)
		version, rest, _ := strings.Cut(line, " ")
		status, _, _ := strings.Cut(strings.TrimLeft(rest, " "), " ")
		if err != nil || !isRawHTTPVersion(version) || status != strconv.Itoa(settings.status) {
			return errors.New("invalid RAW HTTP response header")
		}
		if !rawHTTPHeadersMatch(headers, settings.response) {
			return errors.New("RAW HTTP response headers do not match")
		}
		return nil
	}
	return &rawHTTPConn{Conn: conn, reader: bufio.NewReaderSize(conn, rawHTTPHeaderLimit),
		writeHeader: settings.requestPreface(p.rawHTTPMethod(), route), checkHeader: check}, nil
}

// RawHTTPServer checks the route before the caller can read the VLESS request.
// The response header goes out with the first VLESS reply.
func (p Profile) RawHTTPServer(conn net.Conn) (net.Conn, error) {
	settings, err := p.rawHTTPSettings()
	if err != nil {
		return nil, err
	}
	check := func(r *bufio.Reader) error {
		line, headers, err := readRawHTTPFields(r)
		method, rest, _ := strings.Cut(line, " ")
		target, version, _ := strings.Cut(rest, " ")
		if err != nil || !httpguts.ValidHeaderFieldName(method) || !isRawHTTPVersion(version) || !strings.HasPrefix(target, "/") {
			return errors.New("invalid RAW HTTP request header")
		}
		request, err := url.ParseRequestURI(target)
		if err != nil || len(headers.Values("Host")) != 1 {
			return errors.New("invalid RAW HTTP request header")
		}
		if p.Method != "" && method != p.Method || !rawHTTPHeadersMatch(headers, settings.request) {
			return errors.New("RAW HTTP request method or headers do not match")
		}
		for _, route := range settings.routes {
			host := headers.Get("Host")
			if route.Port() == "" {
				host = strings.TrimSuffix(host, ":")
			}
			if strings.EqualFold(host, route.Host) && request.Path == route.Path && matchesQuery(route, request) {
				return nil
			}
		}
		return errors.New("RAW HTTP route mismatch")
	}
	return &rawHTTPConn{Conn: conn, reader: bufio.NewReaderSize(conn, rawHTTPHeaderLimit),
		writeHeader: settings.responsePreface, checkHeader: check}, nil
}

func readRawHTTPFields(r *bufio.Reader) (string, http.Header, error) {
	reader := textproto.NewReader(r)
	line, err := reader.ReadLine()
	if err != nil {
		return "", nil, err
	}
	headers, err := reader.ReadMIMEHeader()
	return line, http.Header(headers), err
}

func isRawHTTPVersion(version string) bool {
	major, _, ok := http.ParseHTTPVersion(version)
	return ok && major == 1
}

func rawHTTPHeadersMatch(received, configured http.Header) bool {
	for name, values := range configured {
		if !slices.Equal(received.Values(name), values) {
			return false
		}
	}
	return true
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
			// VLESS begins immediately after the header, even when the peer
			// advertises HTTP body framing.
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
