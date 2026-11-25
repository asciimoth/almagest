package streammux

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/http2"
)

type h2Session struct {
	net.Conn
	client    *http.ClientConn
	incoming  chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newH2Session(conn net.Conn, server bool, limit int) (session, error) {
	s := &h2Session{Conn: conn, incoming: make(chan net.Conn), done: make(chan struct{})}
	if server {
		cfg := &http.Server{Handler: s, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: limit}}
		go func() {
			// The VLESS handshake already accepted this individual carrier.
			new(http2.Server).ServeConn(conn, &http2.ServeConnOpts{BaseConfig: cfg}) //nolint:staticcheck
			_ = s.Close()
		}()
	} else {
		protocols := new(http.Protocols)
		protocols.SetUnencryptedHTTP2(true)
		transport := &http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) { return s, nil }}
		c, err := transport.NewClientConn(context.Background(), "http", "localhost:80")
		if err != nil {
			return nil, err
		}
		s.client = c
	}
	return s, nil
}

func (s *h2Session) Close() error {
	s.closeOnce.Do(func() { close(s.done); _ = s.Conn.Close() })
	return nil
}

func (s *h2Session) CloseChan() <-chan struct{} { return s.done }

func (s *h2Session) IsClosed() bool {
	if s.client != nil && s.client.Err() != nil {
		return true
	}
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *h2Session) accept() (net.Conn, M.Socksaddr, error) {
	select {
	case c := <-s.incoming:
		return c, M.Socksaddr{}, nil
	case <-s.done:
		return nil, M.Socksaddr{}, net.ErrClosed
	}
}

type h2Stream struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *h2Stream) Close() error { c.cancel(); return c.Conn.Close() }

func (s *h2Session) open(ctx context.Context, dst M.Socksaddr, flags streamFlags) (net.Conn, error) {
	lifetime, cancel := context.WithCancel(context.Background())
	app, body := net.Pipe()
	stream := &h2Stream{app, cancel}
	req := (&http.Request{Method: http.MethodConnect, Header: make(http.Header), URL: &url.URL{Scheme: "http", Host: "localhost"}, Body: body}).WithContext(lifetime)
	go func() {
		defer body.Close() //nolint:errcheck
		resp, err := s.client.RoundTrip(req)
		if err != nil {
			return
		}
		defer resp.Body.Close() //nolint:errcheck
		if resp.StatusCode == http.StatusOK {
			_, _ = io.Copy(body, resp.Body)
		}
	}()
	return openSing(ctx, dst, flags, stream, stream.Close)
}

// The request context reports a peer reset even while the relay is blocked
// writing to its destination and cannot read EOF from the stream.
type h2ServerStream struct {
	net.Conn
	request context.Context
}

func (s *h2Session) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	app, bridge := net.Pipe()
	defer bridge.Close() //nolint:errcheck
	defer app.Close()    //nolint:errcheck
	w.WriteHeader(http.StatusOK)
	ctrl := http.NewResponseController(w)
	if ctrl.Flush() != nil {
		return
	}
	select {
	case s.incoming <- &h2ServerStream{app, r.Context()}:
	case <-s.done:
		return
	case <-r.Context().Done():
		return
	}
	stop := context.AfterFunc(r.Context(), func() { _ = bridge.Close() })
	defer stop()
	go func() { _, _ = io.Copy(bridge, r.Body); _ = bridge.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := bridge.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if ctrl.Flush() != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
