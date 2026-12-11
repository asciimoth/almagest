package streamtransport

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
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

func (p Profile) splitHandler(ctx context.Context, timeout time.Duration, handle func(context.Context, net.Conn)) http.Handler {
	ss := &splitSessions{sessions: make(map[string]*splitSession)}
	up, _ := p.endpoint()
	downProfile := p.downloadProfile()
	down, _ := downProfile.endpoint()
	layout, downLayout := p.XHTTP.defaults(), downProfile.XHTTP.defaults()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			http.NotFound(w, r)
			return
		}
		var id, sequence string
		var seq uint64
		var one, upload bool
		if r.Method == layout.Method && p.acceptsHTTPVersion(r) && layout.matchRequest(r, up, &id, &sequence) {
			switch {
			case id != "" && sequence != "" && (p.Mode == "auto" || p.Mode == "packet-up"):
				var err error
				seq, err = strconv.ParseUint(sequence, 10, 64)
				upload = err == nil
			case sequence == "" && r.Method != http.MethodGet:
				one = id == "" && (p.Mode == "auto" || p.Mode == "stream-one")
				upload = one || id != "" && (p.Mode == "auto" || p.Mode == "stream-up")
			}
		}
		download := false
		requestLayout := layout
		if !upload {
			id, sequence = "", ""
			download = p.Split() && r.Method == http.MethodGet && downProfile.acceptsHTTPVersion(r) &&
				downLayout.matchRequest(r, down, &id, &sequence) && id != "" && sequence == ""
			requestLayout = downLayout
		}
		if !upload && !download {
			http.NotFound(w, r)
			return
		}
		if !requestLayout.validPadding(r) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requestLayout.writePadding(w)
		// Upload acknowledgments can share a URL when the sequence is in a header or cookie.
		w.Header().Set("Cache-Control", "no-store")
		if one || download {
			w.Header().Set("X-Accel-Buffering", "no")
			if !requestLayout.NoSSEHeader {
				w.Header().Set("Content-Type", "text/event-stream")
			}
		}
		ctrl := http.NewResponseController(w)
		if p.HTTP1 && upload && sequence == "" && ctrl.EnableFullDuplex() != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if one {
			if p.HTTP1 {
				w.Header().Set("Connection", "close")
			}
			if flushHandshake(ctrl, timeout) == nil {
				stream := &serverStream{body: r.Body, reader: r.Body, writer: w, ctrl: ctrl,
					local: r.Context().Value(http.LocalAddrContextKey).(net.Addr), remote: httpAddr(r.RemoteAddr),
					interruptBodyRead: p.HTTP1}
				stream.serve(r.Context(), handle)
			}
			return
		}
		s := ss.acquire(ctx, id, download, seq, p.bufferedPosts())
		if s == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		finish := func() { ss.finish(id, s) }
		if download {
			defer finish()
			if flushHandshake(ctrl, timeout) != nil {
				return
			}
			conn := &serverStream{body: s.input, reader: s.input, writer: w, ctrl: ctrl, local: r.Context().Value(http.LocalAddrContextKey).(net.Addr), remote: httpAddr(r.RemoteAddr)}
			stop := context.AfterFunc(r.Context(), finish)
			defer stop()
			conn.serve(s.ctx, handle)
			return
		}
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
		if sequence == "" {
			if flushHandshake(ctrl, timeout) != nil {
				finish()
				return
			}
			_, err := io.Copy(s.upload, r.Body)
			_ = s.upload.Close()
			if err != nil {
				finish()
			}
			return
		}
		data, status := p.packetPayload(w, r)
		if status != http.StatusOK {
			finish()
			w.WriteHeader(status)
			return
		}
		if len(data) > 0 {
			if _, err := s.upload.Write(data); err != nil {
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
