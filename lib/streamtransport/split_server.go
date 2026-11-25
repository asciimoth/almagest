package streamtransport

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
)

// Each waiting upload retains one bounded HTTP request slot. In packet-up mode
// later POSTs wait for their sequence number before writing to the stream.
type splitSession struct {
	input, upload net.Conn
	ctx           context.Context
	cancel        context.CancelFunc
	changed       chan struct{}
	next          uint64
	pending       map[uint64]bool
	downloading   bool
}

type splitSessions struct {
	sync.Mutex
	sessions map[string]*splitSession
}

func (ss *splitSessions) acquire(ctx context.Context, id string, download bool, seq uint64, limit int) *splitSession {
	ss.Lock()
	defer ss.Unlock()
	s := ss.sessions[id]
	if s == nil {
		input, upload := net.Pipe()
		lifetime, cancel := context.WithCancel(ctx)
		s = &splitSession{pending: make(map[uint64]bool), input: input, upload: upload, ctx: lifetime, cancel: cancel, changed: make(chan struct{})}
		ss.sessions[id] = s
	}
	if download {
		if s.downloading {
			return nil
		}
		s.downloading = true
		s.notify()
	} else {
		queued := len(s.pending)
		if s.pending[s.next] {
			queued-- // The current POST can write as soon as the download attaches.
		}
		if seq < s.next || s.pending[seq] || (seq > s.next && queued >= limit) {
			return nil
		}
		s.pending[seq] = true
	}
	return s
}

func (ss *splitSessions) finish(id string, s *splitSession) {
	ss.Lock()
	defer ss.Unlock()
	if ss.sessions[id] == s {
		delete(ss.sessions, id)
		s.cancel()
		_ = s.input.Close()
		_ = s.upload.Close()
	}
}

// Caller holds the session table lock while advancing the upload sequence
// or attaching the download.
func (s *splitSession) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// A POST can reach another frontend before the GET or an earlier POST.
func (ss *splitSessions) waitUpload(ctx context.Context, s *splitSession, seq uint64) int {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		ss.Lock()
		ready := s.downloading && seq == s.next
		changed := s.changed
		ss.Unlock()
		if ready {
			return http.StatusOK
		}
		select {
		case <-changed:
		case <-s.ctx.Done():
			return http.StatusGone
		case <-wait.Done():
			return http.StatusRequestTimeout
		}
	}
}

func (p Profile) splitHandler(ctx context.Context, handle func(context.Context, net.Conn)) http.Handler {
	ss := &splitSessions{sessions: make(map[string]*splitSession)}
	up, _ := p.endpoint()
	downProfile := p.downloadProfile()
	down, _ := downProfile.endpoint()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		download := r.Method == http.MethodGet
		profile := p
		endpoint := up
		if download {
			profile = downProfile
			endpoint = down
		}
		suffix, ok := strings.CutPrefix(r.URL.EscapedPath(), endpoint.EscapedPath())
		id, sequence, numbered := strings.Cut(suffix, "/")
		parsed, err := uuid.FromString(id)
		host := r.Host
		if endpoint.Port() == "" {
			host = strings.TrimSuffix(host, ":")
		}
		if ctx.Err() != nil || !ok || err != nil || parsed.String() != id || !strings.EqualFold(host, endpoint.Host) || !matchesQuery(endpoint, r.URL) || !profile.acceptsHTTPVersion(r) ||
			(!download && r.Method != http.MethodPost) || (download && numbered || !download && p.Mode != "auto" && numbered != (p.Mode == "packet-up")) {
			http.NotFound(w, r)
			return
		}
		var seq uint64
		if numbered {
			seq, err = strconv.ParseUint(sequence, 10, 64)
			if err != nil {
				http.NotFound(w, r)
				return
			}
		}
		s := ss.acquire(ctx, id, download, seq, p.bufferedPosts())
		if s == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		finish := func() { ss.finish(id, s) }
		if download {
			defer finish()
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Accel-Buffering", "no")
			w.Header().Set("Content-Type", "text/event-stream")
			ctrl := http.NewResponseController(w)
			if ctrl.Flush() != nil {
				return
			}
			conn := &serverStream{body: s.input, reader: s.input, writer: w, ctrl: ctrl, local: r.Context().Value(http.LocalAddrContextKey).(net.Addr), remote: httpAddr(r.RemoteAddr)}
			stop := context.AfterFunc(r.Context(), finish)
			defer stop()
			handle(s.ctx, conn)
			return
		}
		ctrl := http.NewResponseController(w)
		if status := ss.waitUpload(r.Context(), s, seq); status != http.StatusOK {
			finish()
			if p.HTTP1 {
				// net/http can drain an unread body before sending the response.
				w.Header().Set("Connection", "close")
				_ = ctrl.SetReadDeadline(time.Now())
			}
			w.WriteHeader(status)
			return
		}
		// A stalled request body must be interrupted when its download closes.
		stop := context.AfterFunc(r.Context(), finish)
		defer stop()
		body := r.Body
		bodyClosed := make(chan struct{})
		closeBody := context.AfterFunc(s.ctx, func() {
			if p.HTTP1 {
				_ = ctrl.SetReadDeadline(time.Now())
			}
			_ = body.Close()
			close(bodyClosed)
		})
		defer func() {
			if !closeBody() {
				<-bodyClosed
			}
		}()
		if !numbered {
			if p.HTTP1 && ctrl.EnableFullDuplex() != nil {
				finish()
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if ctrl.Flush() != nil {
				finish()
				return
			}
			_, err = io.Copy(s.upload, r.Body)
			_ = s.upload.Close()
			if err != nil {
				finish()
			}
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(p.postSize())))
		if err != nil {
			finish()
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if len(data) > 0 {
			if _, err = s.upload.Write(data); err != nil {
				finish()
				w.WriteHeader(http.StatusGone)
				return
			}
		}
		ss.Lock()
		s.next++
		delete(s.pending, seq)
		s.notify()
		ss.Unlock()
	})
}
