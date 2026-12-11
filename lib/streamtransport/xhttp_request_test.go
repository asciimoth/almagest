package streamtransport

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestXHTTPPacketPostIntervalRange(t *testing.T) {
	p := Profile{PostIntervalMSRange: LimitRange{Min: 7, Max: 11}}
	for range 128 {
		if interval := p.postInterval(); interval < 7*time.Millisecond || interval > 11*time.Millisecond {
			t.Fatalf("selected interval %v outside 7–11 ms", interval)
		}
	}
	p.PostIntervalMSRange = LimitRange{}
	p.MinPostIntervalMS = 13
	if interval := p.postInterval(); interval != 13*time.Millisecond {
		t.Fatalf("selected interval %v for scalar 13 ms", interval)
	}
	p.Network, p.Mode, p.Host, p.Path = "xhttp", "packet-up", "peer.test", "/"
	p.PostBytesRange = LimitRange{Min: 512, Max: 512}
	active := p.Active()
	if active.MaxPostBytes != 512 || active.MinPostIntervalMS != 13 || active.Active() != active {
		t.Fatalf("unexpected active profile %+v", active)
	}
}

func TestXHTTPIndependentRequestLayout(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", HTTP1: true, Host: "relay.test", Path: "/write?route=up",
		MaxPostBytes: 256, DownloadPath: "/read?route=down", IndependentDownloadLayout: true,
		XHTTP: XHTTPLayout{Method: "GET", Session: "header", Sequence: "cookie", Data: "header",
			ChunkSize: LimitRange{64, 64}, PaddingObfs: true, PaddingWhere: "header", Padding: LimitRange{211, 229}},
		DownloadXHTTP: XHTTPLayout{Session: "cookie", SessionKey: "session", Sequence: "query",
			PaddingObfs: true, PaddingWhere: "query", Padding: LimitRange{241, 241}, Headers: "X-Route: download"},
	}
	handler := p.splitHandler(t.Context(), 16, time.Second, func(_ context.Context, c net.Conn) { _, _ = io.Copy(c, c) })
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/read" && r.Header.Get("X-Route") != "download" {
			t.Error("download request omitted the independent header")
		}
		handler.ServeHTTP(w, r)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("response for %s allowed caching", r.URL.Path)
		}
	}))
	defer peer.Close()
	pool, err := NewPool(p, false, func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", peer.Listener.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, err := pool.Open(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	data := bytes.Repeat([]byte{0, 128, 255}, 210)
	sent := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		sent <- err
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(data, got) {
		t.Fatalf("echo mismatch: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestXHTTPOverlappingDownloadRoute(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", HTTP1: true, Host: "relay.test", Path: "/packet",
		XHTTP:                     XHTTPLayout{Method: "GET", Session: "header", Sequence: "path", Data: "header"},
		IndependentDownloadLayout: true}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	opened := false
	handler := p.splitHandler(t.Context(), 16, time.Second, func(context.Context, net.Conn) { opened = true })
	ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, new(net.TCPAddr))
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://relay.test/packet/12345", nil)
	r.Header.Set("Referer", "http://relay.test/packet/?x_padding="+strings.Repeat("X", 128))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !opened {
		t.Fatalf("download returned %d, stream opened: %t", w.Code, opened)
	}
}

func TestXHTTPActiveUsesUnmodifiedDownloadPath(t *testing.T) {
	p := Profile{Network: "xhttp", Mode: "packet-up", Host: "relay.test", Path: "/packet",
		IndependentDownloadLayout: true, DownloadXHTTP: XHTTPLayout{Session: "header", Sequence: "query"}}
	active := p.Active()
	if active.Path != "/packet/" || active.DownloadPath != "/packet" {
		t.Fatalf("wrong paths: upload %q, download %q", active.Path, active.DownloadPath)
	}
	if active.Active() != active {
		t.Fatal("normalizing the active route again changed its layout")
	}
	p.Path = "/packet/"
	if p.Active() == active {
		t.Fatal("a download path change must replace the runtime")
	}
}

func TestXHTTPDownloadPreservesRequiredEmptyQuery(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test", Path: "/packet?", Mode: "packet-up",
		XHTTP: XHTTPLayout{Session: "header", Sequence: "query"}}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	request := p.xhttpRequest(t.Context(), http.MethodGet, endpoint, "example", "", nil, nil)
	var id, seq string
	layout := p.XHTTP.defaults()
	if !layout.matchRequest(request, endpoint, &id, &seq) {
		t.Fatal("the generated download request did not match the route")
	}
	request.URL.ForceQuery = false
	if layout.matchRequest(request, endpoint, &id, &seq) {
		t.Fatal("the download matched without the required empty query")
	}
}

func TestXHTTPQueryPlacementKeepsConfiguredQuery(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test", Path: "/packet?route=a;b", Mode: "packet-up",
		XHTTP: XHTTPLayout{Sequence: "query"}}
	if err := p.Validate(); err == nil {
		t.Fatal("accepted a configured query that metadata encoding would discard")
	}
	p.Path = "/packet?route=a%3Bb"
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	request := p.xhttpRequest(t.Context(), http.MethodPost, endpoint, "session", "0", nil, []byte("data"))
	layout := p.XHTTP.defaults()
	var id, seq string
	if !layout.matchRequest(request, endpoint, &id, &seq) || id != "session" || seq != "0" {
		t.Fatal("the upload did not preserve the configured query")
	}
	request.URL.RawQuery += "&unexpected=a;b"
	if layout.matchRequest(request, endpoint, &id, &seq) {
		t.Fatal("matched an upload with a malformed extra query parameter")
	}
}

func TestXHTTPRequestLayoutValidation(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		layout     XHTTPLayout
	}{
		{"GET in auto mode", "auto", XHTTPLayout{Method: "GET"}},
		{"cookie upload in auto mode", "auto", XHTTPLayout{Data: "cookie"}},
		{"static sequence header", "packet-up", XHTTPLayout{Sequence: "header", Headers: "X-Seq: 0"}},
		{"static upload header", "packet-up", XHTTPLayout{Data: "header", Headers: "X-Data-1: YQ"}},
		{"static session cookie", "packet-up", XHTTPLayout{Session: "cookie", Headers: "Cookie: x_session=static"}},
		{"one possible session ID", "packet-up", XHTTPLayout{SessionTable: "a", SessionLength: LimitRange{1, 1}}},
		{"repeated session characters", "packet-up", XHTTPLayout{SessionTable: strings.Repeat("a", 16), SessionLength: LimitRange{12, 12}}},
		{"HTTP/2 connection header", "packet-up", XHTTPLayout{Headers: "Keep-Alive: timeout=30"}},
		{"HTTP/2 invalid TE", "packet-up", XHTTPLayout{Headers: "TE: gzip"}},
		{"HTTP/2 metadata uses TE", "packet-up", XHTTPLayout{Sequence: "header", SequenceKey: "TE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Profile{Network: "xhttp", Host: "relay.test", Path: "/packet", Mode: tc.mode, XHTTP: tc.layout}
			if err := p.Validate(); err == nil {
				t.Fatal("accepted conflicting layout")
			}
		})
	}
}

func TestXHTTPHeaderValidationUsesEachLegProtocol(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test", Path: "/packet", Mode: "packet-up", HTTP1: true,
		XHTTP: XHTTPLayout{Headers: "Keep-Alive: timeout=30", SessionTable: "hex", SessionLength: LimitRange{8, 8}}}
	if err := p.Validate(); err != nil {
		t.Fatalf("HTTP/1.1: %v", err)
	}
	p.DownloadALPN = "h2"
	if err := p.Validate(); err == nil {
		t.Fatal("accepted the inherited connection header on the HTTP/2 download leg")
	}
	p.IndependentDownloadLayout = true
	p.DownloadXHTTP = XHTTPLayout{Headers: "TE: trailers"}
	if err := p.Validate(); err != nil {
		t.Fatalf("HTTP/2 download with independent headers: %v", err)
	}
}

func TestXHTTPRejectsWrongPaddingAndLayout(t *testing.T) {
	p := Profile{Network: "xhttp", HTTP1: true, Host: "relay.test", Path: "/packet", Mode: "packet-up",
		XHTTP: XHTTPLayout{Session: "header", Sequence: "query", Data: "cookie",
			PaddingObfs: true, PaddingWhere: "queryInHeader", PaddingHeader: "X-Link", Padding: LimitRange{210, 235}}}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	handler := p.splitHandler(t.Context(), 16, time.Second, func(context.Context, net.Conn) { t.Error("unexpected stream") })
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing padding", func(r *http.Request) { r.Header.Del("X-Link") }, http.StatusBadRequest},
		{"wrong size", func(r *http.Request) { r.Header.Set("X-Link", "?x_padding="+strings.Repeat("X", 128)) }, http.StatusBadRequest},
		{"wrong padding placement", func(r *http.Request) {
			r.Header.Del("X-Link")
			r.AddCookie(&http.Cookie{Name: "x_padding", Value: strings.Repeat("X", 220)})
		}, http.StatusBadRequest},
		{"wrong session placement", func(r *http.Request) {
			r.Header.Del("X-Session")
			q := r.URL.Query()
			q.Set("x_session", "abcdef012345")
			r.URL.RawQuery = q.Encode()
		}, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := p.xhttpRequest(t.Context(), http.MethodPost, endpoint, "abcdef012345", "0", nil, []byte("abc"))
			tc.change(r)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
		})
	}
	// An upload body cannot substitute for configured cookie chunks.
	bad := httptest.NewRequest(http.MethodPost, "http://relay.test/packet", strings.NewReader("abc"))
	if _, status := p.packetPayload(httptest.NewRecorder(), bad); status != http.StatusBadRequest {
		t.Fatalf("body returned %d", status)
	}
	bad = p.xhttpRequest(t.Context(), http.MethodPost, endpoint, "abcdef012345", "0", nil, []byte("abc"))
	bad.Body = io.NopCloser(strings.NewReader("unexpected body"))
	bad.ContentLength = -1
	if _, status := p.packetPayload(httptest.NewRecorder(), bad); status != http.StatusBadRequest {
		t.Fatalf("body without a content length returned %d", status)
	}
}

func TestXHTTPPacketChunkOrdering(t *testing.T) {
	for _, placement := range []string{"header", "cookie"} {
		t.Run(placement, func(t *testing.T) {
			p := Profile{XHTTP: XHTTPLayout{Data: placement}}
			x := p.XHTTP.defaults()
			for _, tc := range []struct {
				name    string
				indices []int
				want    int
			}{
				{"out of order", []int{1, 0}, http.StatusOK},
				{"gap", []int{0, 2}, http.StatusBadRequest},
				{"duplicate", []int{0, 0}, http.StatusBadRequest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodGet, "/", nil)
					for _, i := range tc.indices {
						key := x.dataField(placement, i).key
						value := []string{"YWJj", "ZA", "ZA"}[i]
						if placement == "cookie" {
							r.AddCookie(&http.Cookie{Name: key, Value: value})
						} else {
							r.Header.Add(key, value)
						}
					}
					data, status := p.packetPayload(httptest.NewRecorder(), r)
					if status != tc.want || status == http.StatusOK && string(data) != "abcd" {
						t.Fatalf("got status %d and data %q", status, data)
					}
				})
			}
		})
	}
}

func TestXHTTPTokenishPaddingAndStreamMethod(t *testing.T) {
	p := Profile{Network: "xhttp", Host: "relay.test", Path: "/stream", Mode: "stream-one",
		XHTTP: XHTTPLayout{Method: "PATCH", NoGRPCHeader: true, PaddingObfs: true, PaddingWhere: "cookie",
			PaddingMethod: "tokenish", Padding: LimitRange{300, 300}, Headers: "X-Custom: tokenish", NoSSEHeader: true}}
	endpoint, err := p.endpoint()
	if err != nil {
		t.Fatal(err)
	}
	x := p.XHTTP.defaults()
	for range 20 {
		r := p.xhttpRequest(t.Context(), x.Method, endpoint, "", "", strings.NewReader("data"), nil)
		if r.Method != http.MethodPatch || r.Header.Get("Content-Type") != "" ||
			r.Header.Get("X-Custom") != "tokenish" || !x.validPadding(r) {
			t.Fatalf("incorrect request: %s %+v", r.Method, r.Header)
		}
	}
	ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, new(net.TCPAddr))
	r := p.xhttpRequest(ctx, x.Method, endpoint, "", "", strings.NewReader("data"), nil)
	r.ProtoMajor = 2
	w := httptest.NewRecorder()
	handler := p.splitHandler(ctx, 16, time.Second, func(_ context.Context, c net.Conn) { _, _ = io.Copy(c, c) })
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "data" || w.Header().Get("Content-Type") != "" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("incorrect stream response: %d %q %+v", w.Code, w.Body, w.Header())
	}
}
