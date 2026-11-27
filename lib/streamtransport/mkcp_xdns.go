package streamtransport

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/idna"
)

const (
	// Leave room for a full DNS question and the TXT record with a 512-byte UDP limit.
	xdnsServerMTU = 210
	xdnsClientMTU = 130
	xdnsTTL       = 4 * time.Second

	xdnsTXTCode      = 2
	xdnsClientIDSize = 8
	xdnsDataNonce    = 3
	xdnsPollNonce    = 8
	xdnsDataHeader   = xdnsClientIDSize + 1 + xdnsDataNonce
	xdnsPollSize     = xdnsClientIDSize + 1 + xdnsPollNonce
	xdnsFragmentFlag = 0xc0
	xdnsFragmentHead = xdnsDataHeader + 3
)

var xdnsBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type xdnsDomainGroup struct {
	Names      []string `json:"names"`
	LenLimit   int      `json:"lenLimit,omitempty"`
	LabelLimit int      `json:"labelLimit,omitempty"`
	Types      []uint16 `json:"types,omitempty"`
	EDNS0      uint16   `json:"edns0,omitempty"`
}

type xdnsResolver struct {
	Addrs []string `json:"addrs"`
}

type xdnsDomain struct {
	name                           string
	lenLimit, labelLimit, capacity int
	edns0                          uint16
}

type xdnsProfile struct {
	domains  []xdnsDomain
	resolver string
}

func newXDNSProfile(mask MKCPMask) (*xdnsProfile, error) {
	s := mask.Settings
	if s.Header != "" || s.Value != "" || s.Password != "" {
		return nil, errors.New("invalid xdns mask settings")
	}
	profile := new(xdnsProfile)
	for _, group := range s.Domains {
		if group.LenLimit == 0 {
			group.LenLimit = 255
		}
		if group.LabelLimit == 0 {
			group.LabelLimit = 63
		}
		if group.LenLimit < 1 || group.LenLimit > 255 || group.LabelLimit < 1 || group.LabelLimit > 63 {
			return nil, errors.New("invalid xdns domain or label length limit")
		}
		if group.EDNS0 != 0 && (group.EDNS0 < 512 || group.EDNS0 > 4096) {
			return nil, errors.New("xdns edns0 must be zero or between 512 and 4096")
		}
		for _, typ := range group.Types {
			if typ != uint16(dnsmessage.TypeTXT) {
				return nil, errors.New("xdns supports TXT records")
			}
		}
		for _, name := range group.Names {
			ascii, err := idna.Lookup.ToASCII(strings.TrimSuffix(name, "."))
			if err != nil || ascii == "" {
				return nil, errors.New("invalid xdns domain name")
			}
			fqdn := strings.ToLower(ascii) + "."
			if _, ok := dns.IsDomainName(fqdn); !ok {
				return nil, errors.New("invalid xdns domain name")
			}
			space := group.LenLimit - len(fqdn) - 1
			full, tail := space/(group.LabelLimit+1), space%(group.LabelLimit+1)
			capacity := xdnsBase32.DecodedLen(full*group.LabelLimit + max(0, tail-1))
			if capacity < xdnsDataHeader+mkcpDataHeader+1 {
				return nil, errors.New("xdns domain leaves too little space for mKCP")
			}
			profile.domains = append(profile.domains, xdnsDomain{
				name: fqdn, lenLimit: group.LenLimit, labelLimit: group.LabelLimit,
				capacity: capacity, edns0: group.EDNS0,
			})
		}
	}
	if len(profile.domains) == 0 {
		return nil, errors.New("xdns requires a delegated domain")
	}
	for _, group := range s.Resolvers {
		if len(group.Addrs) != 1 || profile.resolver != "" {
			return nil, errors.New("xdns supports one UDP resolver")
		}
		address, err := xdnsResolverAddress(group.Addrs[0])
		if err != nil {
			return nil, err
		}
		profile.resolver = address
	}
	return profile, nil
}

func xdnsResolverAddress(address string) (string, error) {
	if !strings.Contains(address, "://") {
		if ip, err := netip.ParseAddr(address); err == nil {
			return net.JoinHostPort(ip.String(), "53"), nil
		}
		address = "udp://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "udp" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("xdns requires a UDP resolver address")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is6() && !strings.HasPrefix(u.Host, "[") {
			return "", errors.New("enclose an IPv6 resolver in brackets after udp://")
		}
		host = ip.String()
	} else {
		ascii, err := idna.Lookup.ToASCII(host)
		if _, ok := dns.IsDomainName(ascii); err != nil || !ok || ascii == "." || strings.Contains(host, ":") {
			return "", errors.New("invalid xdns resolver host")
		}
		host = strings.ToLower(ascii)
	}
	port := u.Port()
	if port == "" {
		port = "53"
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", errors.New("invalid xdns resolver port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}

func (p *xdnsProfile) clientMTU() int {
	mtu := xdnsClientMTU
	for _, d := range p.domains {
		mtu = min(mtu, d.capacity-xdnsDataHeader)
	}
	return mtu
}

func (d xdnsDomain) encode(data []byte) (dnsmessage.Name, error) {
	encoded := strings.ToLower(xdnsBase32.EncodeToString(data))
	var name strings.Builder
	for len(encoded) != 0 {
		n := min(len(encoded), d.labelLimit)
		name.WriteString(encoded[:n])
		name.WriteByte('.')
		encoded = encoded[n:]
	}
	name.WriteString(d.name)
	return dnsmessage.NewName(name.String())
}

func xdnsOPT(size uint16) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: dnsmessage.Class(size)},
		Body:   &dnsmessage.OPTResource{},
	}
}

type xdnsQuery struct {
	question dnsmessage.Question
	expires  time.Time
}

type xdnsClient struct {
	socket     gonnect.PacketConn
	profile    *xdnsProfile
	id         xdnsClientID
	mu         sync.Mutex
	queries    map[uint16]xdnsQuery
	nextDomain int
	packets    [][]byte // Owned by the mKCP receive loop.
}

func newXDNSClient(socket gonnect.PacketConn, profile *xdnsProfile) *xdnsClient {
	c := &xdnsClient{socket: socket, profile: profile, queries: make(map[uint16]xdnsQuery)}
	_, _ = rand.Read(c.id[:])
	c.id[0] = c.id[0]&0xfc | xdnsTXTCode
	return c
}

func (c *xdnsClient) send(packet []byte) error {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, query := range c.queries {
		if now.After(query.expires) {
			delete(c.queries, id)
		}
	}
	// An unresponsive resolver must not cause unbounded outstanding queries.
	if len(c.queries) >= 1024 {
		return nil
	}
	randomSize := xdnsDataNonce
	if len(packet) == 0 {
		randomSize = xdnsPollNonce
	}
	var nonce [10]byte
	_, _ = rand.Read(nonce[:])
	id := binary.BigEndian.Uint16(nonce[:])
	for {
		if _, exists := c.queries[id]; !exists {
			break
		}
		id++
	}
	// Each question starts with the client ID, nonce length, and nonce.
	// A data question then carries the masked mKCP packet.
	data := append(make([]byte, 0, xdnsClientIDSize+1+randomSize+len(packet)), c.id[:]...)
	data = append(data, byte(randomSize))
	data = append(data, nonce[2:2+randomSize]...)
	data = append(data, packet...)
	domain := c.profile.domains[c.nextDomain]
	c.nextDomain = (c.nextDomain + 1) % len(c.profile.domains)
	name, err := domain.encode(data)
	if err != nil {
		return err
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	if domain.edns0 != 0 {
		msg.Additionals = []dnsmessage.Resource{xdnsOPT(domain.edns0)}
	}
	wire, err := msg.Pack()
	if err != nil {
		return err
	}
	c.queries[id] = xdnsQuery{question: question, expires: now.Add(xdnsTTL)}
	return writeMKCPPacket(c.socket, nil, wire)
}

func (c *xdnsClient) read(buf []byte) (int, error) {
	for len(c.packets) == 0 {
		n, err := c.socket.Read(buf)
		if err != nil {
			return 0, err
		}
		var reply dnsmessage.Message
		if reply.Unpack(buf[:n]) != nil || !reply.Response || reply.OpCode != 0 ||
			reply.Truncated || reply.RCode != dnsmessage.RCodeSuccess ||
			len(reply.Questions) != 1 {
			continue
		}
		question := reply.Questions[0]
		c.mu.Lock()
		query, ok := c.queries[reply.ID]
		ok = ok && time.Now().Before(query.expires) && question.Type == query.question.Type &&
			question.Class == query.question.Class && strings.EqualFold(question.Name.String(), query.question.Name.String())
		if ok {
			delete(c.queries, reply.ID)
		}
		c.mu.Unlock()
		if !ok || len(reply.Answers) != 1 {
			continue
		}
		answer := reply.Answers[0]
		txt, ok := answer.Body.(*dnsmessage.TXTResource)
		if ok && answer.Header.Class == dnsmessage.ClassINET &&
			strings.EqualFold(answer.Header.Name.String(), question.Name.String()) {
			c.packets = xdnsResponsePackets([]byte(strings.Join(txt.TXT, "")))
		}
	}
	n := copy(buf, c.packets[0])
	c.packets = c.packets[1:]
	return n, nil
}

func xdnsResponsePackets(data []byte) [][]byte {
	var packets [][]byte
	for len(data) >= 2 {
		field := binary.BigEndian.Uint16(data)
		size := int(field & 0x3fff)
		last := field&0xc000 == 0xc000
		data = data[2:]
		if size == 0 || size > len(data) || last && size != len(data) {
			return nil
		}
		packets = append(packets, data[:size:size])
		if last {
			return packets
		}
		data = data[size:]
	}
	return nil
}

type xdnsClientID [xdnsClientIDSize]byte

func (id xdnsClientID) Network() string { return "xdns" }
func (id xdnsClientID) String() string  { return xdnsBase32.EncodeToString(id[:]) }

type xdnsReplyQueue struct {
	packets [][]byte
	expires time.Time
}

type xdnsFragmentKey struct {
	client xdnsClientID
	nonce  [xdnsDataNonce]byte
	id     byte
}

type xdnsFragments struct {
	parts   [][]byte
	count   int
	size    int
	expires time.Time
}

type xdnsServer struct {
	socket  gonnect.PacketConn
	profile *xdnsProfile
	mu      sync.Mutex
	replies map[xdnsClientID]*xdnsReplyQueue
	limit   int

	// The mKCP receive loop owns fragment reassembly.
	fragments map[xdnsFragmentKey]*xdnsFragments
	nextPrune time.Time
}

func newXDNSServer(socket gonnect.PacketConn, profile *xdnsProfile, limit int) *xdnsServer {
	return &xdnsServer{
		socket: socket, profile: profile, limit: limit,
		replies: make(map[xdnsClientID]*xdnsReplyQueue), fragments: make(map[xdnsFragmentKey]*xdnsFragments),
	}
}

func (s *xdnsServer) read(buf []byte) (int, net.Addr, error) {
	for {
		n, peer, err := s.socket.ReadFrom(buf)
		if err != nil {
			return 0, nil, err
		}
		var msg dnsmessage.Message
		if peer == nil || n > 512 || msg.Unpack(buf[:n]) != nil || msg.Response || msg.OpCode != 0 ||
			len(msg.Questions) != 1 || msg.Questions[0].Class != dnsmessage.ClassINET {
			continue
		}
		name := strings.ToLower(msg.Questions[0].Name.String())
		domain, found := s.profile.matchDomain(name)
		if !found {
			continue
		}
		// A resolver can ask for NS records before querying the full name.
		// Answer within the delegated zone without consuming a client reply.
		if name == domain.name || msg.Questions[0].Type != dnsmessage.TypeTXT {
			s.reply(msg, domain, peer, nil)
			continue
		}
		prefix := strings.TrimSuffix(name, domain.name)
		payload, err := xdnsBase32.DecodeString(strings.ToUpper(strings.ReplaceAll(prefix, ".", "")))
		if err != nil || len(payload) <= xdnsClientIDSize || payload[0]&3 != xdnsTXTCode {
			continue
		}
		id := xdnsClientID(payload[:xdnsClientIDSize])
		id[0] &= 0xfc
		now := time.Now()
		s.prune(now)
		var packet []byte
		switch payload[xdnsClientIDSize] {
		case xdnsPollNonce:
			if len(payload) != xdnsPollSize {
				continue
			}
		case xdnsDataNonce:
			if len(payload) <= xdnsDataHeader {
				continue
			}
			packet = payload[xdnsDataHeader:]
		case xdnsFragmentFlag | xdnsDataNonce:
			if len(payload) <= xdnsFragmentHead || payload[xdnsDataHeader+2] < 2 || payload[xdnsDataHeader+1] >= payload[xdnsDataHeader+2] {
				continue
			}
			packet = s.reassemble(now, id, payload)
		default:
			continue
		}
		s.reply(msg, domain, peer, &id)
		if len(packet) != 0 {
			return copy(buf, packet), id, nil
		}
	}
}

func (p *xdnsProfile) matchDomain(name string) (xdnsDomain, bool) {
	var best xdnsDomain
	for _, d := range p.domains {
		if len(d.name) > len(best.name) && (name == d.name || strings.HasSuffix(name, "."+d.name)) {
			best = d
		}
	}
	return best, best.name != ""
}

func (s *xdnsServer) prune(now time.Time) {
	if now.Before(s.nextPrune) {
		return
	}
	s.nextPrune = now.Add(time.Second)
	for key, parts := range s.fragments {
		if now.After(parts.expires) {
			delete(s.fragments, key)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, queue := range s.replies {
		if now.After(queue.expires) {
			delete(s.replies, id)
		}
	}
}

func (s *xdnsServer) reassemble(now time.Time, id xdnsClientID, payload []byte) []byte {
	// The fragment header contains the ID, zero-based index and total count.
	key := xdnsFragmentKey{id, [xdnsDataNonce]byte(payload[xdnsClientIDSize+1 : xdnsDataHeader]), payload[xdnsDataHeader]}
	index, count := int(payload[xdnsDataHeader+1]), int(payload[xdnsDataHeader+2])
	part := payload[xdnsFragmentHead:]
	fragments := s.fragments[key]
	if fragments == nil || now.After(fragments.expires) {
		if fragments == nil && len(s.fragments) >= 1024 {
			return nil
		}
		fragments = &xdnsFragments{parts: make([][]byte, count), expires: now.Add(xdnsTTL)}
		s.fragments[key] = fragments
	}
	if len(fragments.parts) != count || fragments.parts[index] != nil || fragments.size+len(part) > mkcpMaxDatagram {
		return nil
	}
	fragments.parts[index] = part
	fragments.size += len(part)
	fragments.count++
	fragments.expires = now.Add(xdnsTTL)
	if fragments.count != count {
		return nil
	}
	delete(s.fragments, key)
	packet := make([]byte, 0, fragments.size)
	for _, data := range fragments.parts {
		packet = append(packet, data...)
	}
	return packet
}

func (s *xdnsServer) send(peer net.Addr, packet []byte) error {
	id := peer.(xdnsClientID)
	s.mu.Lock()
	defer s.mu.Unlock()
	queue := s.replies[id]
	if queue == nil {
		// Bound queued state even when clients disconnect with replies pending.
		if len(s.replies) >= s.limit+64 {
			return nil
		}
		queue = new(xdnsReplyQueue)
		s.replies[id] = queue
	}
	if len(queue.packets) < 2*mkcpWindow {
		queue.packets = append(queue.packets, packet)
		queue.expires = time.Now().Add(xdnsTTL)
	}
	return nil
}

func (s *xdnsServer) reply(query dnsmessage.Message, domain xdnsDomain, peer net.Addr, id *xdnsClientID) {
	limit, advertised := 512, uint16(0)
	for _, extra := range query.Additionals {
		if extra.Header.Type == dnsmessage.TypeOPT {
			advertised = min(max(uint16(extra.Header.Class), 512), max(domain.edns0, 512))
			limit = int(advertised)
			break
		}
	}
	question := query.Questions[0]
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: query.ID, Response: true, Authoritative: true, RecursionDesired: query.RecursionDesired,
		},
		Questions: query.Questions,
	}
	if advertised != 0 {
		msg.Additionals = []dnsmessage.Resource{xdnsOPT(advertised)}
		limit -= 11
	}
	var data []byte
	if id != nil {
		// DNS header, uncompressed question, and compressed TXT record header.
		capacity := limit - 12 - int(question.Name.Length) - 1 - 4 - 12
		data = s.takeReplies(*id, capacity, time.Now())
	}
	if len(data) != 0 {
		var txt []string
		for len(data) != 0 {
			n := min(len(data), 255)
			txt = append(txt, string(data[:n]))
			data = data[n:]
		}
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: txt},
		}}
	}
	if wire, err := msg.Pack(); err == nil {
		_ = writeMKCPPacket(s.socket, peer, wire)
	}
}

func (s *xdnsServer) takeReplies(id xdnsClientID, capacity int, now time.Time) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	queue := s.replies[id]
	if queue == nil {
		return nil
	}
	if now.After(queue.expires) {
		delete(s.replies, id)
		return nil
	}
	var data []byte
	var last int
	for i, packet := range queue.packets {
		size := len(data) + 2 + len(packet)
		if size+(size+254)/255 > capacity {
			queue.packets = queue.packets[i:]
			break
		}
		last = len(data)
		data = binary.BigEndian.AppendUint16(data, uint16(len(packet)))
		data = append(data, packet...)
		sent := i+1 == len(queue.packets)
		queue.packets[i] = nil
		if sent {
			delete(s.replies, id)
		}
	}
	if len(data) != 0 {
		data[last] |= 0xc0
	}
	return data
}
