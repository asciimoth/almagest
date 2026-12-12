package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/gonnect"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/transport/vless/encryption"
	utls "github.com/metacubex/utls"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/bufio/deadline"
	M "github.com/sagernet/sing/common/metadata"
)

const handshakeTimeout = 10 * time.Second

var errInvalidResponse = errors.New("invalid VLESS response")
var errInvalidResponseVersion = fmt.Errorf("%w version", errInvalidResponse)

type clientNetwork struct {
	mkcpLifetime           context.Context
	cancelMKCP             context.CancelFunc
	quic                   *streamtransport.V2RayQUICClient
	mux                    streammux.Config
	pool                   *streammux.Pool
	httpPool, downloadPool *streamtransport.Pool
	gonnect.RejectNetwork
	stream                   streamtransport.Profile
	encryption               *encryption.ClientInstance
	upstream                 gonnect.Network
	address, downloadAddress string
	flow                     string
	reality                  *realityProfile
	tls                      *tls.Config
	ech, downloadECH         *echDiscovery
	hello, downloadHello     utls.ClientHelloID
	credential               uuid.UUID
	client                   *wire.Client
	packetCount              atomic.Int32
	udpEnabled               bool
	packetEncoding           string
}

func (n *clientNetwork) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if isUDP(network) {
		return n.PacketDial(ctx, network, address)
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, gonnect.ErrUnsupported
	}
	dst, err := parseDestination(network, address)
	if err != nil {
		return nil, err
	}
	if n.pool != nil {
		c, err := n.pool.Dial(ctx, dst)
		if err != nil {
			return nil, err
		}
		return &tcpStream{Conn: c, transport: c}, nil
	}
	return n.open(ctx, func(stream net.Conn, response *responseConn) (net.Conn, error) {
		if usesVision(n.flow) {
			v, err := n.openVision(stream, response, vmess.CommandTCP, dst)
			if err != nil {
				return nil, err
			}
			return &tcpStream{Conn: withReadDeadline(v), transport: v}, nil
		}
		conn, err := n.client.DialConn(response, dst)
		if err != nil {
			return nil, err
		}
		return &tcpStream{Conn: conn, transport: stream}, nil
	})
}

func (n *clientNetwork) openVision(stream net.Conn, response *responseConn, command byte, dst M.Socksaddr) (*visionStream, error) {
	protocol := wire.NewConn(response, n.credential, command, dst, visionFlow)
	v, err := newVisionStream(protocol, stream, n.credential, command == vmess.CommandTCP)
	if err != nil {
		return nil, err
	}
	_, err = protocol.Write(nil)
	return v, err
}

func (n *clientNetwork) open(ctx context.Context, handshake func(net.Conn, *responseConn) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	carrier, abort, err := n.openTransport(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		abort()
		return nil, err
	}
	stop := context.AfterFunc(ctx, abort)
	stream := carrier
	var encrypted *encryptedStream
	var resumed *encryption.ClientInstance
	if n.encryption != nil {
		encrypted, err = newEncryptedClientStream(carrier, n.encryption)
		if err == nil {
			resumed = encrypted.Client
			stream = encrypted
			// Vision applies its deadline above both framed and direct reads.
			if !usesVision(n.flow) {
				stream = withReadDeadline(stream)
			}
		}
	}
	var conn net.Conn
	if err == nil {
		response := &responseConn{Conn: stream, reader: bufio.NewReaderSize(stream, 2+255)}
		conn, err = handshake(stream, response)
	}
	if !stop() {
		return nil, ctx.Err() // Cancellation owns carrier cleanup.
	}
	if ctx.Err() != nil {
		abort()
		return nil, ctx.Err()
	}
	if encrypted != nil {
		if err != nil {
			// Reading a peer's record header can clear Client before the
			// record authenticates. Keep the original ticket for a failed
			// handshake. Cancellation has already been handled above.
			encrypted.pendingTicket.Store(resumed)
			encrypted.discardUnconfirmedTicket()
		} else {
			encrypted.pendingTicket.Store(encrypted.Client)
		}
	}
	if err != nil {
		abort()
		return nil, err
	}
	return conn, nil
}

// openTransport returns the stream for the VLESS handshake and a function to abort it.
func (n *clientNetwork) openTransport(ctx context.Context) (net.Conn, func(), error) {
	if n.stream.Network == "kcp" {
		return n.stream.DialMKCP(ctx, n.mkcpLifetime, n.upstream, n.address)
	}
	if n.stream.Network == "quic" {
		c, err := n.quic.Open(ctx)
		return c, func() { _ = c.Close() }, err
	}
	if n.stream.Network == "xhttp" {
		c, err := n.httpPool.Open(ctx, n.downloadPool)
		return c, func() { _ = c.Close() }, err
	}
	raw, stream, err := n.dialCarrier(ctx, n.address, n.tls, n.reality, n.hello, n.ech)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if n.stream.RawHTTP() {
		stream, err = n.stream.RawHTTPClient(stream)
	} else if n.stream.HTTP() {
		stream, err = n.stream.Client(ctx, stream)
		if err == nil && n.stream.Network == "ws" {
			// The WebSocket adapter closes the carrier when a pending
			// read times out. Keep that read alive across graph deadlines.
			stream = withReadDeadline(stream)
		}
	}
	if err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	return stream, func() {
		_ = raw.Close()
		_ = stream.Close()
	}, nil
}

func (n *clientNetwork) initTransportPools(downloadTLS *tls.Config, downloadReality *realityProfile) error {
	if n.stream.Network == "kcp" {
		n.mkcpLifetime, n.cancelMKCP = context.WithCancel(context.Background())
		return nil
	}
	if n.stream.Network == "quic" {
		var err error
		if n.ech == nil {
			n.quic, err = n.stream.NewV2RayQUICClient(n.upstream, n.address, n.tls)
			return err
		}
		n.quic, err = n.stream.NewV2RayQUICClientWithTLS(n.upstream, n.address, func(ctx context.Context) (*tls.Config, error) {
			return n.ech.tlsConfig(ctx, n.upstream, n.tls)
		})
		return err
	}
	if n.stream.Network != "xhttp" {
		return nil
	}
	uploadHTTPS := n.tls != nil || n.reality != nil
	downloadHTTPS := uploadHTTPS
	if n.downloadAddress != "" {
		downloadHTTPS = downloadTLS != nil || downloadReality != nil
	}
	profile := n.stream.WithXHTTPSecurity(uploadHTTPS, downloadHTTPS)
	var err error
	makePool := func(down bool, address string, cfg *tls.Config, r *realityProfile) (*streamtransport.Pool, error) {
		h3 := n.stream.HTTP3
		if down && n.stream.DownloadALPN != "" {
			h3 = n.stream.DownloadALPN == "h3"
		}
		hello, ech := n.hello, n.ech
		if down {
			hello, ech = n.downloadHello, n.downloadECH
		}
		if h3 {
			if ech == nil {
				return streamtransport.NewHTTP3Pool(profile, down, n.upstream, address, cfg)
			}
			return streamtransport.NewHTTP3PoolWithTLS(profile, down, n.upstream, address, func(ctx context.Context) (*tls.Config, error) {
				return ech.tlsConfig(ctx, n.upstream, cfg)
			})
		}
		return streamtransport.NewPool(profile, down, func(ctx context.Context) (net.Conn, error) {
			return n.dialHTTP(ctx, address, cfg, r, hello, ech)
		})
	}
	n.httpPool, err = makePool(false, n.address, n.tls, n.reality)
	if err != nil || n.downloadAddress == "" {
		return err
	}
	n.downloadPool, err = makePool(true, n.downloadAddress, downloadTLS, downloadReality)
	return err
}

type httpCarrier struct {
	net.Conn
	raw net.Conn
}

func (c httpCarrier) Close() error { return c.raw.Close() }

func (n *clientNetwork) dialHTTP(ctx context.Context, address string, cfg *tls.Config, reality *realityProfile, hello utls.ClientHelloID, ech *echDiscovery) (net.Conn, error) {
	raw, stream, err := n.dialCarrier(ctx, address, cfg, reality, hello, ech)
	if err != nil {
		return nil, err
	}
	return httpCarrier{stream, raw}, nil
}

// Keep the graph connection so failed setup can abort it without waiting for
// a TLS close notification on a peer that has stopped reading.
func (n *clientNetwork) dialCarrier(ctx context.Context, address string, cfg *tls.Config, r *realityProfile, hello utls.ClientHelloID, ech *echDiscovery) (net.Conn, net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	cfg, err := ech.tlsConfig(ctx, n.upstream, cfg)
	if err != nil {
		return nil, nil, err
	}
	raw, err := n.upstream.Dial(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = raw.Close()
		return nil, nil, err
	}

	stream := raw
	if r != nil {
		stream, err = r.client(ctx, raw)
		if err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
	} else if cfg != nil {
		var protocol string
		if hello.Client == "" {
			conn := tls.Client(raw, cfg)
			err = conn.HandshakeContext(ctx)
			stream, protocol = conn, conn.ConnectionState().NegotiatedProtocol
		} else {
			var conn *utls.UConn
			conn, err = fingerprintHandshake(ctx, raw, cfg, hello)
			if err == nil {
				stream, protocol = conn, conn.ConnectionState().NegotiatedProtocol
			}
		}
		if err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		if n.stream.HTTP() && len(cfg.NextProtos) == 1 && cfg.NextProtos[0] == "h2" && protocol != "h2" {
			_ = raw.Close()
			return nil, nil, errors.New("peer did not negotiate HTTP/2")
		}
	}
	return raw, stream, nil
}

func (n *clientNetwork) DialTCP(ctx context.Context, network, laddr, raddr string) (gonnect.TCPConn, error) {
	if laddr != "" || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, gonnect.ErrUnsupported
	}
	conn, err := n.Dial(ctx, network, raddr)
	if err != nil {
		return nil, err
	}
	return conn.(*tcpStream), nil
}

// The upstream decoder restarts the response header after a read error. Keep
// its two fixed bytes and length-prefixed addons together across deadlines.
type responseConn struct {
	net.Conn
	reader      *bufio.Reader
	headerReady bool
}

func (c *responseConn) Read(p []byte) (int, error) {
	if !c.headerReady {
		version, err := c.reader.Peek(1)
		if err != nil {
			return 0, err
		}
		if version[0] != wire.Version {
			return 0, errInvalidResponseVersion
		}
		header, err := peekFull(c.reader, 2)
		if err != nil {
			return 0, err
		}
		header, err = peekFull(c.reader, 2+int(header[1]))
		if err != nil {
			return 0, err
		}
		if _, err := addonsFlow(header[2:]); err != nil {
			return 0, fmt.Errorf("%w addons: %w", errInvalidResponse, err)
		}
		c.headerReady = true
	}
	return c.reader.Read(p)
}

// Keep the decoder running if a caller resets its deadline in the middle
// of a framed stream. Closing the carrier stops the read.
type framedClientConn struct {
	net.Conn
	transport net.Conn
}

func withReadDeadline(c net.Conn) framedClientConn {
	return framedClientConn{deadline.NewConn(c), c}
}

func (c framedClientConn) CloseWrite() error { return closeWrite(c.transport) }

func (c framedClientConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// sing's first Read consumes the VLESS response header. Serialize concurrent
// readers and route half-close to the layer that owns the TLS session.
type tcpStream struct {
	net.Conn
	transport    net.Conn
	readMu       sync.Mutex
	readClosed   atomic.Bool
	deadlineMu   sync.Mutex
	readDeadline time.Time
}

func (c *tcpStream) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	// The response decoder can satisfy a read without touching the carrier.
	c.deadlineMu.Lock()
	deadline := c.readDeadline
	c.deadlineMu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Read(p)
}

func (c *tcpStream) SetDeadline(t time.Time) error {
	return c.setReadDeadline(t, c.Conn.SetDeadline)
}

func (c *tcpStream) SetReadDeadline(t time.Time) error {
	return c.setReadDeadline(t, c.Conn.SetReadDeadline)
}

func (c *tcpStream) setReadDeadline(t time.Time, set func(time.Time) error) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if err := set(t); err != nil {
		return err
	}
	c.readDeadline = t
	return nil
}

func (c *tcpStream) Close() error {
	c.readClosed.Store(true)
	return c.Conn.Close()
}

func (c *tcpStream) CloseWrite() error { return closeWrite(c.transport) }

func (c *tcpStream) CloseRead() error {
	if v, ok := c.transport.(interface{ CloseRead() error }); ok {
		if err := v.CloseRead(); err != nil {
			return err
		}
		c.readClosed.Store(true)
		return nil
	}
	return gonnect.ErrUnsupported
}

func (c *tcpStream) ReadFrom(r io.Reader) (int64, error) { return io.Copy(c.Conn, r) }

func (c *tcpStream) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, struct{ io.Reader }{c}) }

func (*tcpStream) SetKeepAlive(bool) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetKeepAliveConfig(net.KeepAliveConfig) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetKeepAlivePeriod(time.Duration) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetLinger(int) error { return gonnect.ErrUnsupported }

func (*tcpStream) SetNoDelay(bool) error { return gonnect.ErrUnsupported }

func closeWrite(c net.Conn) error {
	if v, ok := c.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return gonnect.ErrUnsupported
}

type inbound struct {
	reverse    *reverseAccounts
	fallbacks  fallbackTable
	fallback   gonnect.Network
	mux        streammux.Config
	muxSlots   chan struct{}
	stream     streamtransport.Profile
	decryption *encryption.ServerInstance
	reality    *realityProfile
	tls        *tls.Config
	users      map[uuid.UUID]account
	proxy      gonnect.Network
	udpEnabled bool
	xudp       *xudpAssociations
	vlessRoute bool
	routes     map[uint16]links.NetworkCloser
}

func (s inbound) serve(ctx context.Context, raw net.Conn, timeout time.Duration) {
	defer raw.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	handshake, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	expire := context.AfterFunc(handshake, func() { _ = raw.Close() })
	defer expire()
	finishHandshake := func() bool {
		if !expire() || handshake.Err() != nil {
			return false
		}
		cancel()
		return true
	}
	conn := raw
	if s.reality != nil {
		var err error
		conn, err = s.reality.server(handshake, raw, s.proxy)
		if err != nil {
			return
		}
	} else if s.tls != nil {
		secure := tls.Server(raw, s.tls)
		if secure.HandshakeContext(handshake) != nil {
			return
		}
		conn = secure
	}
	if s.stream.RawHTTP() {
		var err error
		conn, err = s.stream.RawHTTPServer(conn)
		if err != nil {
			return
		}
	}
	if s.decryption != nil {
		hello := newEncryptionHelloConn(conn, s.decryption.RelaysLength)
		decrypted, err := s.decryption.Handshake(hello, nil)
		if err != nil {
			return
		}
		hello.finish(0)
		conn = &encryptedStream{CommonConn: decrypted}
	}
	carrier := conn // Vision uses the TLS or VLESS Encryption connection for direct transfer.
	if len(s.fallbacks) > 0 {
		first := make([]byte, 2048)
		count, _ := conn.Read(first)
		if count == 0 {
			return
		}
		// A TLS record boundary can split a VLESS request before the UUID
		// and addon length are available. Finish that prefix before routing.
		const requestPrefixLen = 18
		if first[0] == wire.Version && count < requestPrefixLen {
			if _, err := io.ReadFull(conn, first[count:requestPrefixLen]); err != nil {
				return
			}
			count = requestPrefixLen
		}
		first = first[:count]
		conn = prefixConn{Conn: carrier, reader: io.MultiReader(bytes.NewReader(first), carrier)}
		var known bool
		if first[0] == wire.Version {
			key := accountKey(uuid.UUID(first[1:17]), s.vlessRoute)
			_, known = s.users[key]
			known = known || s.reverse.lookup(key) != nil
		}
		if !known {
			var state tls.ConnectionState
			if secure, ok := carrier.(*tls.Conn); ok {
				state = secure.ConnectionState()
			}
			s.serveFallback(ctx, handshake, conn, state, first, finishHandshake)
			return
		}
	}
	req, err := readRequest(conn)
	if err != nil {
		return
	}
	identity := accountKey(req.UUID, s.vlessRoute)
	user, ok := s.users[identity]
	var reverse *reverseAccount
	if !ok {
		reverse = s.reverse.lookup(identity)
		if reverse == nil {
			return
		}
		user = reverse.account
	}
	flow := user.Flow
	if flow != req.Flow || handshake.Err() != nil {
		return
	}
	if reverse != nil {
		var cancelSession context.CancelFunc
		ctx, cancelSession = context.WithCancel(ctx)
		defer cancelSession()
		stopAccount := context.AfterFunc(reverse.ctx, func() {
			// Cancel the relay even if neither direction is waiting on raw I/O.
			cancelSession()
			cancel()
			_ = raw.Close()
		})
		defer stopAccount()
		if reverse.ctx.Err() != nil {
			return
		}
	}
	if user.Reverse == roleBridge {
		if req.Command != commandReverse {
			return
		}
		var payload net.Conn = &muxResponse{Conn: conn}
		if flow == visionFlow {
			payload, err = newVisionStream(payload, carrier, req.UUID, false)
			if err != nil {
				return
			}
		}
		if finishHandshake() {
			reverse.portal.Serve(ctx, payload)
		}
		return
	}
	var portal *streammux.ReversePortal
	if user.Reverse == roleAccess {
		portal = reverse.portal
		if portal == nil {
			return
		}
	}
	var route uint16
	if s.vlessRoute && user.Reverse == "" {
		route = binary.BigEndian.Uint16(req.UUID[6:8])
		if network, listed := s.routes[route]; listed {
			if !links.NetworkIsReady(network) {
				return
			}
			s.proxy = network
		}
	}
	// Packetaddr opens a UDP association at the reserved hostname and port zero.
	packetAddrRequest := req.Command == vmess.CommandUDP && req.Destination == packetAddrEndpoint
	if req.Command != vmess.CommandMux && !packetAddrRequest {
		if !validDestination(req.Destination) {
			return
		}
		req.Destination = req.Destination.Unwrap()
	}
	var encoding string
	var useXrayMux bool
	switch req.Command {
	case vmess.CommandTCP:
	case vmess.CommandUDP:
		if !s.udpEnabled || flow != "" {
			return
		}
		encoding = "native"
		if packetAddrRequest {
			encoding = "packetaddr"
		}
	case vmess.CommandMux:
		useXrayMux = portal == nil && flow == "" && s.mux.Protocol == streammux.Xray
		if useXrayMux && s.udpEnabled {
			conn, useXrayMux, err = muxCarrier(conn)
			if err != nil {
				return
			}
		}
		if !useXrayMux {
			if !s.udpEnabled {
				return
			}
			encoding = "xudp"
		}
	default:
		return
	}
	payload := conn
	if flow == visionFlow {
		payload, err = newVisionStream(conn, carrier, req.UUID, req.Command == vmess.CommandTCP)
		if err != nil {
			return
		}
	}
	if req.Command == vmess.CommandTCP && req.Destination.String() == streammux.SingEndpoint {
		if user.Reverse == "" && s.mux.Sing() && finishHandshake() {
			s.serveMux(ctx, conn, identity, route)
		}
		return
	}
	if req.Command != vmess.CommandTCP {
		if finishHandshake() {
			if useXrayMux {
				s.serveMux(ctx, conn, identity, route)
			} else {
				s.servePackets(ctx, conn, payload, encoding, req.Destination, identity, route, portal)
			}
		}
		return
	}
	var target net.Conn
	if portal != nil {
		target, err = portal.Dial(handshake, req.Destination)
	} else {
		target, err = s.proxy.Dial(handshake, "tcp", req.Destination.String())
	}
	if err != nil {
		return
	}
	defer target.Close() //nolint:errcheck
	if handshake.Err() != nil {
		return
	}
	if portal != nil {
		// Carrier loss must interrupt an access client blocked in either I/O direction.
		var cancelRelay context.CancelFunc
		ctx, cancelRelay = streammux.RelayContext(ctx, target)
		defer cancelRelay()
	}
	stopRelay := context.AfterFunc(ctx, func() { _ = raw.Close(); _ = target.Close() })
	defer stopRelay()
	// A client can send its header and first payload in one blocking write.
	// Read the upload while writing the response, even on unbuffered streams.
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(target, payload)
	}()
	if _, err = conn.Write([]byte{wire.Version, 0}); err == nil && finishHandshake() {
		copyStream(payload, target)
		if portal != nil {
			// An Xray reverse stream ends in both directions. Release the
			// upload even if the access client keeps its TCP write side open.
			_ = raw.Close()
		}
	} else {
		_ = raw.Close()
		_ = target.Close()
	}
	<-done
}

func copyStream(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err != nil {
		// Either direction can be blocked in Write when the other one fails.
		_ = src.Close()
		_ = dst.Close()
		return
	}
	if closeWrite(dst) != nil {
		_ = dst.Close()
	}
}
