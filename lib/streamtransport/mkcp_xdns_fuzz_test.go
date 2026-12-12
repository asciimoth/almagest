package streamtransport

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/asciimoth/gonnect"
	"golang.org/x/net/dns/dnsmessage"
)

type xdnsQuerySocket struct {
	gonnect.PacketConn
	query, reply []byte
}

func (s *xdnsQuerySocket) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.query == nil {
		return 0, nil, io.EOF
	}
	n := copy(p, s.query)
	s.query = nil
	return n, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, nil
}

func (*xdnsQuerySocket) SetWriteDeadline(time.Time) error { return nil }

func (s *xdnsQuerySocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.reply = bytes.Clone(p)
	return len(p), nil
}

func FuzzMKCPXDNSQuery(f *testing.F) {
	domain := xdnsDomain{name: "tunnel.test.", labelLimit: 63, lenLimit: 255, edns0: 1232}
	profile := &xdnsProfile{domains: []xdnsDomain{domain}}
	addQuery := func(name dnsmessage.Name, typ dnsmessage.Type, opt bool) {
		f.Helper()
		query := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 1},
			Questions: []dnsmessage.Question{{Name: name, Type: typ, Class: dnsmessage.ClassINET}},
		}
		if opt {
			query.Additionals = []dnsmessage.Resource{xdnsOPT(1232)}
		}
		wire, err := query.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	for _, nonce := range []byte{xdnsDataNonce, xdnsPollNonce, xdnsFragmentFlag | xdnsDataNonce, 0} {
		payload := make([]byte, xdnsDataHeader)
		payload[0], payload[xdnsClientIDSize] = xdnsTXTCode, nonce
		switch nonce {
		case xdnsDataNonce:
			payload = append(payload, []byte("mKCP datagram")...)
		case xdnsPollNonce:
			payload = append(payload, make([]byte, xdnsPollSize-len(payload))...)
		case xdnsFragmentFlag | xdnsDataNonce:
			payload = append(payload, 3, 0, 2, 'x')
		}
		name, err := domain.encode(payload)
		if err != nil {
			f.Fatal(err)
		}
		addQuery(name, dnsmessage.TypeTXT, true)
	}
	addQuery(dnsmessage.MustNewName(domain.name), dnsmessage.TypeNS, false)
	addQuery(dnsmessage.MustNewName("outside.test."), dnsmessage.TypeTXT, false)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		socket := &xdnsQuerySocket{query: data}
		s := newXDNSServer(socket, profile, 4)
		buf := make([]byte, 1024)
		n, addr, err := s.read(buf)
		if err == nil {
			id, ok := addr.(xdnsClientID)
			if !ok || id[0]&3 != 0 || n == 0 || n >= len(data) || len(socket.reply) == 0 {
				t.Fatalf("invalid delivered datagram with length %d, sender %v and reply length %d", n, addr, len(socket.reply))
			}
		} else if err != io.EOF {
			t.Fatal(err)
		}
		if len(socket.reply) != 0 {
			var query, reply dnsmessage.Message
			if query.Unpack(data) != nil || reply.Unpack(socket.reply) != nil || !reply.Response || query.Response ||
				query.ID != reply.ID || len(query.Questions) != 1 || len(reply.Questions) != 1 || query.Questions[0] != reply.Questions[0] {
				t.Fatal("reply did not match the query")
			}
		}
	})
}
