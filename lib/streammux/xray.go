package streammux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

type xraySession struct {
	conn              net.Conn
	reverse, draining bool
	drainStarted      chan<- struct{}
	server            bool
	limit             int
	done              chan struct{}
	incoming          chan *xrayStream
	write             chan struct{}
	mu                sync.Mutex
	streams           map[uint16]*xrayStream
	next              uint16
}

type xrayStream struct {
	id          uint16
	dst         M.Socksaddr
	local, pump net.Conn
	queue       chan []byte
	done        chan struct{}
	retired     chan struct{}
	peerEnd     chan struct{}
	reset       context.Context
	abort       context.CancelFunc
}

func (s *xraySession) start(c net.Conn, limit int) *xraySession {
	s.conn, s.limit = c, limit
	s.done = make(chan struct{})
	s.incoming = make(chan *xrayStream, limit)
	s.write = make(chan struct{}, 1)
	s.streams = make(map[uint16]*xrayStream)
	go s.receive()
	return s
}

func (s *xraySession) CloseChan() <-chan struct{} { return s.done }

func (s *xraySession) IsClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *xraySession) Close() error {
	s.mu.Lock()
	if s.IsClosed() {
		s.mu.Unlock()
		return nil
	}
	close(s.done)
	for _, st := range s.streams {
		_ = st.pump.Close()
	}
	s.mu.Unlock()
	return s.conn.Close()
}

func (s *xraySession) send(ctx context.Context, id uint16, status, flags byte, dst M.Socksaddr, payload []byte) error {
	select {
	case <-s.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case s.write <- struct{}{}:
	}
	defer func() { <-s.write }()
	if err := ctx.Err(); err != nil {
		return err
	}
	var b bytes.Buffer
	b.Write([]byte{0, 4, byte(id >> 8), byte(id), status, flags})
	if status == vmess.StatusNew {
		if s.reverse && dst == reverseControl {
			b.WriteByte(vmess.NetworkUDP)
		} else {
			b.WriteByte(vmess.NetworkTCP)
		}
		if err := vmess.AddressSerializer.WriteAddrPort(&b, dst); err != nil {
			return err
		}
		binary.BigEndian.PutUint16(b.Bytes(), uint16(b.Len()-2))
	}
	if len(payload) > 0 {
		b.Bytes()[5] |= vmess.OptionData
		b.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload))))
		b.Write(payload)
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(setupTimeout))
	_, err := b.WriteTo(s.conn)
	if err != nil {
		_ = s.Close()
	}
	return err
}

func (s *xraySession) add(id uint16, dst M.Socksaddr) (*xrayStream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.IsClosed() {
		return nil, net.ErrClosed
	}
	if s.draining || len(s.streams) >= s.limit {
		return nil, errLimit
	}
	if !s.server {
		for {
			s.next++
			id = s.next
			if s.streams[id] == nil {
				break
			}
		}
	}
	if s.streams[id] != nil {
		return nil, errors.New("duplicate Xray stream")
	}
	local, pump := net.Pipe()
	reset, abort := context.WithCancel(context.Background())
	st := &xrayStream{reset: reset, abort: abort, id: id, dst: dst, local: local, pump: pump, queue: make(chan []byte, 32), done: make(chan struct{}), retired: make(chan struct{})}
	if s.server || s.reverse {
		st.peerEnd = make(chan struct{}, 1)
	}
	s.streams[id] = st
	return st, nil
}

func (st *xrayStream) download() {
	defer st.pump.Close() //nolint:errcheck
	for {
		select {
		case data := <-st.queue:
			if data == nil {
				return
			}
			if _, err := st.pump.Write(data); err != nil {
				return
			}
		case <-st.done:
			return
		}
	}
}

func (s *xraySession) upload(ctx context.Context, st *xrayStream, opened chan<- error) {
	defer close(st.retired)
	defer func() {
		_ = st.pump.Close()
		close(st.done)
		s.mu.Lock()
		delete(s.streams, st.id)
		drained := s.draining && len(s.streams) == 0
		s.mu.Unlock()
		if drained {
			_ = s.Close()
		}
	}()
	if opened != nil {
		err := s.send(ctx, st.id, vmess.StatusNew, 0, st.dst, nil)
		opened <- err
		if err != nil {
			return
		}
	}
	data := make([]byte, 8192)
	for {
		n, err := st.pump.Read(data)
		if n > 0 && s.send(context.Background(), st.id, vmess.StatusKeep, 0, M.Socksaddr{}, data[:n]) != nil {
			break
		}
		if err != nil {
			break
		}
	}
	flags := byte(0)
	if st.reset.Err() != nil {
		flags = vmess.OptionError
	}
	_ = s.send(context.Background(), st.id, vmess.StatusEnd, flags, M.Socksaddr{}, nil)
}

func (s *xraySession) open(ctx context.Context, dst M.Socksaddr, _ streamFlags) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	st, err := s.add(0, dst)
	if err != nil {
		return nil, err
	}
	return s.openStream(ctx, st)
}

func (s *xraySession) openStream(ctx context.Context, st *xrayStream) (net.Conn, error) {
	opened := make(chan error, 1)
	go s.upload(ctx, st, opened)
	go st.download()
	var err error
	select {
	case err = <-opened:
		if err == nil {
			return &xrayConn{Conn: st.local, stream: st, carrierDone: s.done}, nil
		}
	case <-ctx.Done():
		err = ctx.Err()
	}
	// A carrier write can already be in progress. Let it finish and send
	// End. Interrupting a partial frame would also break sibling streams.
	_ = st.local.Close()
	return nil, err
}

// Wait until the end frame is sent before the pool reuses this stream slot.
type xrayConn struct {
	net.Conn
	stream      *xrayStream
	carrierDone <-chan struct{}
}

func (c *xrayConn) Close() error {
	err := c.Conn.Close()
	<-c.stream.retired
	return err
}
func (c *xrayConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && c.stream.reset.Err() != nil {
		return n, errors.New("peer reset the Xray mux stream")
	}
	return n, err
}

func (s *xraySession) accept() (net.Conn, M.Socksaddr, error) {
	select {
	case st := <-s.incoming:
		return &xrayConn{Conn: st.local, stream: st, carrierDone: s.done}, st.dst, nil
	case <-s.done:
		return nil, M.Socksaddr{}, net.ErrClosed
	}
}

func (s *xraySession) receive() {
	defer s.Close() //nolint:errcheck
	r := bufio.NewReader(s.conn)
	var meta [512]byte
	var controlID uint16
	var control bool
	for {
		if _, err := io.ReadFull(r, meta[:2]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(meta[:]))
		if size < 4 || size > len(meta) {
			return
		}
		if _, err := io.ReadFull(r, meta[:size]); err != nil {
			return
		}
		id, status, flags := binary.BigEndian.Uint16(meta[:]), meta[2], meta[3]
		var data []byte
		if flags&vmess.OptionData != 0 {
			var length [2]byte
			if _, err := io.ReadFull(r, length[:]); err != nil {
				return
			}
			data = make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(r, data); err != nil {
				return
			}
		}
		if status == vmess.StatusKeepAlive {
			continue
		}
		s.mu.Lock()
		st := s.streams[id]
		s.mu.Unlock()
		if control && id == controlID {
			switch status {
			case vmess.StatusEnd:
				control = false
			case vmess.StatusKeep:
				if !s.reverseHeartbeat(data) {
					return
				}
			default:
				return
			}
			continue
		}
		switch status {
		case vmess.StatusNew:
			if !s.server || size < 6 || st != nil {
				return
			}
			dst, err := vmess.AddressSerializer.ReadAddrPort(bytes.NewReader(meta[5:size]))
			if err == nil && s.reverse && meta[4] == vmess.NetworkUDP && dst == reverseControl && !control {
				controlID, control = id, true
				if !s.reverseHeartbeat(data) {
					return
				}
				continue
			}
			if s.reverse && err == nil && meta[4] == vmess.NetworkUDP {
				_ = s.send(context.Background(), id, vmess.StatusEnd, vmess.OptionError, M.Socksaddr{}, nil)
				continue
			}
			if err != nil || !dst.IsValid() || dst.Port == 0 || meta[4] != vmess.NetworkTCP {
				return
			}
			st, err = s.add(id, dst)
			if err != nil {
				_ = s.send(context.Background(), id, vmess.StatusEnd, vmess.OptionError, M.Socksaddr{}, nil)
				continue
			}
			go s.upload(context.Background(), st, nil)
			go st.download()
			select {
			case s.incoming <- st:
			case <-s.done:
				return
			}
		case vmess.StatusKeep:
			if st == nil {
				_ = s.send(context.Background(), id, vmess.StatusEnd, vmess.OptionError, M.Socksaddr{}, nil)
				continue
			}
		case vmess.StatusEnd:
			if st == nil {
				continue
			}
			if flags&vmess.OptionError != 0 {
				st.abort()
				_ = st.pump.Close()
				continue
			}
			select {
			case st.peerEnd <- struct{}{}:
			default:
			}
			data = nil
		default:
			return
		}
		if len(data) == 0 && status != vmess.StatusEnd {
			continue
		}
		// Mux.Cool has no receive window. Drop the saturated stream so it
		// cannot stall delivery to the other destinations on this carrier.
		select {
		case st.queue <- data:
		default:
			st.abort()
			_ = st.pump.Close()
		}
	}
}
