package vless

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
)

type reverseRelayFuzzEvent struct {
	address net.Addr
	data    []byte
}

type reverseRelayFuzzStream struct {
	events    []reverseRelayFuzzEvent
	read      int
	last      []byte
	writes    int
	fail      bool
	ready     chan struct{}
	closed    chan struct{}
	replyOnce sync.Once
	closeOnce sync.Once
}

func (s *reverseRelayFuzzStream) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.read < len(s.events) {
		event := s.events[s.read]
		s.read++
		return copy(p, event.data), event.address, nil
	}
	select {
	case <-s.ready:
	case <-s.closed:
	}
	return 0, nil, io.EOF
}

func (s *reverseRelayFuzzStream) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.writes++
	if s.fail {
		return 0, io.ErrClosedPipe
	}
	s.last = bytes.Clone(p)
	s.replyOnce.Do(func() { close(s.ready) })
	return len(p), nil
}

func (s *reverseRelayFuzzStream) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (*reverseRelayFuzzStream) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (*reverseRelayFuzzStream) SetDeadline(time.Time) error      { return nil }
func (*reverseRelayFuzzStream) SetReadDeadline(time.Time) error  { return nil }
func (*reverseRelayFuzzStream) SetWriteDeadline(time.Time) error { return nil }

func FuzzVLESSReversePacketRelay(f *testing.F) {
	for _, seed := range []struct {
		mode    uint8
		address string
	}{
		{0, ""}, {1, "bad-address"}, {2, "[::1]:53"},
		{3, "relay.test:53"}, {4, "invalid"}, {5, "192.0.2.1:53"},
		{8, ""}, {11, "bad-address"},
	} {
		f.Add(seed.mode, seed.address, []byte("query"), []byte("reply"))
	}
	f.Fuzz(func(t *testing.T, mode uint8, address string, request, reply []byte) {
		if len(address) > 512 || len(request)+len(reply) > 4096 {
			return
		}
		family, bind := "udp4", "127.0.0.1:53"
		switch mode % 4 {
		case 1:
			bind = "relay.test:53"
		case 2:
			family, bind = "udp6", "[::1]:53"
		case 3:
			family, bind = "udp6", "relay.test:53"
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		n := newReverseNetwork()
		service, err := n.ListenPacket(ctx, family, bind)
		if err != nil {
			t.Fatal(err)
		}
		defer service.Close() //nolint:errcheck
		_ = service.SetReadDeadline(time.Now().Add(time.Second))
		stream := &reverseRelayFuzzStream{ready: make(chan struct{}), closed: make(chan struct{}), fail: mode&8 != 0}
		if mode&4 != 0 {
			stream.events = append(stream.events, reverseRelayFuzzEvent{
				address: &gonnect.NetAddr{Net: "udp", Addr: address}, data: request,
			})
		}
		stream.events = append(stream.events, reverseRelayFuzzEvent{
			address: service.LocalAddr(), data: request,
		})
		result := make(chan error, 1)
		go func() {
			buffer := make([]byte, len(request)+1)
			count, from, err := service.ReadFrom(buffer)
			if err == nil && !bytes.Equal(buffer[:count], request) {
				err = errors.New("reverse relay changed the request")
			}
			if err == nil {
				_, err = service.WriteTo(reply, from)
			}
			result <- err
		}()
		n.relayPackets(ctx, stream)
		if err := <-result; err != nil {
			t.Fatalf("reverse service did not receive the datagram: %v", err)
		}
		if stream.writes == 0 || !stream.fail && !bytes.Equal(stream.last, reply) {
			t.Fatalf("reverse relay wrote %d replies, last = %q", stream.writes, stream.last)
		}
	})
}
