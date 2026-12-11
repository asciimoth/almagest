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

const splitPairingTimeout = 30 * time.Second

type splitSession struct {
	input, upload          net.Conn
	ctx                    context.Context
	cancel                 context.CancelFunc
	changed                chan struct{}
	next                   uint64
	pending                map[uint64][]byte
	downloading, streaming bool
	expiry                 *time.Timer
}

type splitSessions struct {
	sync.Mutex
	sessions map[string]*splitSession
	limit    int
	queued   int
}

// Call with the table locked. Numbered uploads can outlive the request that
// supplied them, so pending sessions need a separate limit and expiry.
func (ss *splitSessions) get(ctx context.Context, id string) *splitSession {
	if s := ss.sessions[id]; s != nil {
		return s
	}
	if ctx.Err() != nil || len(ss.sessions) >= ss.limit {
		return nil
	}
	input, upload := net.Pipe()
	lifetime, cancel := context.WithCancel(ctx)
	s := &splitSession{pending: make(map[uint64][]byte), input: input, upload: upload, ctx: lifetime, cancel: cancel, changed: make(chan struct{})}
	ss.sessions[id] = s
	s.expiry = time.AfterFunc(splitPairingTimeout, func() {
		ss.Lock()
		defer ss.Unlock()
		if !s.downloading {
			ss.finishLocked(id, s)
		}
	})
	context.AfterFunc(lifetime, func() { ss.finish(id, s) })
	return s
}

func (ss *splitSessions) attach(ctx context.Context, id string, download bool) *splitSession {
	ss.Lock()
	defer ss.Unlock()
	s := ss.get(ctx, id)
	if s == nil {
		return nil
	}
	if download {
		if s.downloading {
			return nil
		}
		s.downloading = true
		s.expiry.Stop()
		s.notify()
	} else {
		if s.streaming || s.next != 0 || len(s.pending) != 0 {
			return nil
		}
		s.streaming = true
		s.notify()
	}
	return s
}

// Keep one slot for the next expected POST in each session so out-of-order
// traffic cannot fill its queue and prevent that POST from making progress.
func (ss *splitSessions) enqueue(ctx, request context.Context, id string, seq uint64, data []byte, limit int) int {
	ss.Lock()
	s := ss.get(ctx, id)
	if s == nil {
		ss.Unlock()
		return http.StatusServiceUnavailable
	}
	wait, cancel := context.WithTimeout(request, splitPairingTimeout)
	defer cancel()
	for {
		if s.ctx.Err() != nil {
			ss.Unlock()
			return http.StatusGone
		}
		_, duplicate := s.pending[seq]
		if s.streaming || seq < s.next || duplicate {
			ss.Unlock()
			return http.StatusConflict
		}
		queued := len(s.pending)
		_, head := s.pending[s.next]
		if head {
			queued--
		}
		if seq == s.next || queued < limit && ss.queued < ss.limit {
			s.pending[seq] = data
			ss.queued++
			s.notify()
			ss.Unlock()
			return http.StatusOK
		}
		// A connected, in-order uploader can run ahead of its destination.
		// Wait for the queue to drain if all preceding packets are present.
		inOrder := seq-s.next <= uint64(len(s.pending))
		if inOrder {
			for i := s.next; i < seq; i++ {
				if _, present := s.pending[i]; !present {
					inOrder = false
					break
				}
			}
		}
		changed := s.changed
		downloading := s.downloading
		ss.Unlock()
		if !downloading || !inOrder {
			return http.StatusServiceUnavailable
		}
		select {
		case <-changed:
		case <-s.ctx.Done():
			return http.StatusGone
		case <-wait.Done():
			return http.StatusRequestTimeout
		}
		ss.Lock()
	}
}

func (ss *splitSessions) pump(s *splitSession) {
	for {
		ss.Lock()
		data, ready := s.pending[s.next]
		changed, streaming := s.changed, s.streaming
		ss.Unlock()
		if streaming || s.ctx.Err() != nil {
			return
		}
		if !ready {
			select {
			case <-changed:
				continue
			case <-s.ctx.Done():
				return
			}
		}
		if len(data) > 0 {
			if _, err := s.upload.Write(data); err != nil {
				return
			}
		}
		ss.Lock()
		if _, queued := s.pending[s.next]; queued {
			delete(s.pending, s.next)
			ss.queued--
			s.next++
			s.notify()
		}
		ss.Unlock()
	}
}

func (ss *splitSessions) finish(id string, s *splitSession) {
	ss.Lock()
	defer ss.Unlock()
	ss.finishLocked(id, s)
}

func (ss *splitSessions) finishLocked(id string, s *splitSession) {
	if ss.sessions[id] == s {
		delete(ss.sessions, id)
		s.expiry.Stop()
		ss.queued -= len(s.pending)
		clear(s.pending)
		s.cancel()
		_ = s.input.Close()
		_ = s.upload.Close()
	}
}

// Caller holds the session table lock.
func (s *splitSession) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (p Profile) splitHandler(ctx context.Context, limit int, timeout time.Duration, handle func(context.Context, net.Conn)) http.Handler {
	ss := &splitSessions{sessions: make(map[string]*splitSession), limit: limit}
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
				one = id == "" && p.Mode != "packet-up"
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
		if sequence == "" {
			w.Header().Set("X-Accel-Buffering", "no")
		}
		if (one || download) && !requestLayout.NoSSEHeader {
			w.Header().Set("Content-Type", "text/event-stream")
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
		if upload && sequence != "" {
			status := http.StatusRequestTimeout
			if r.Context().Err() == nil {
				_ = ctrl.SetReadDeadline(time.Now().Add(splitPairingTimeout))
				data, payloadStatus := p.packetPayload(w, r)
				status = payloadStatus
				if status == http.StatusOK {
					_ = ctrl.SetReadDeadline(time.Time{})
					w.WriteHeader(ss.enqueue(ctx, r.Context(), id, seq, data, p.bufferedPosts()))
					return
				}
			}
			if p.HTTP1 {
				// net/http can drain an unread body before sending the response.
				w.Header().Set("Connection", "close")
				_ = ctrl.SetReadDeadline(time.Now())
			}
			w.WriteHeader(status)
			return
		}
		s := ss.attach(ctx, id, download)
		if s == nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		finish := func() { ss.finish(id, s) }
		if download {
			if flushHandshake(ctrl, timeout) != nil {
				finish()
				return
			}
			pumped := make(chan struct{})
			go func() {
				defer close(pumped)
				ss.pump(s)
			}()
			defer func() {
				finish()
				<-pumped
			}()
			conn := &serverStream{body: s.input, reader: s.input, writer: w, ctrl: ctrl, local: r.Context().Value(http.LocalAddrContextKey).(net.Addr), remote: httpAddr(r.RemoteAddr)}
			stop := context.AfterFunc(r.Context(), finish)
			defer stop()
			conn.serve(s.ctx, handle)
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
		if flushHandshake(ctrl, timeout) != nil {
			finish()
			return
		}
		// Acknowledge the streaming request before its download has to attach.
		// The pipe blocks uploads while the receiver is absent.
		_, err := io.Copy(s.upload, r.Body)
		_ = s.upload.Close()
		if err != nil {
			finish()
		}
	})
}
