package streamtransport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	"github.com/quic-go/quic-go"
)

// PacketDial returns a connected socket. QUIC uses the PacketConn methods.
type connectedPacket struct{ net.Conn }

func (p connectedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}
func (p connectedPacket) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }

func limitedQUICTransport(socket net.PacketConn, carriers chan struct{}) *quic.Transport {
	// Reserve capacity before TLS starts, including handshakes that never
	// reach Accept. QUIC cancels connCtx when setup fails or the peer closes.
	return &quic.Transport{
		Conn: socket,
		ConnContext: func(connCtx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			select {
			case carriers <- struct{}{}:
				context.AfterFunc(connCtx, func() { <-carriers })
				return connCtx, nil
			default:
				return nil, errors.New("QUIC connection limit reached")
			}
		},
	}
}

func (c quicPacketCodec) configure(options *quic.Config) {
	if c.active() {
		// Leave room for the outer header and AEAD on the UDP path.
		options.InitialPacketSize = 1200
		options.DisablePathMTUDiscovery = true
	}
}

// Give QUIC time to send CONNECTION_CLOSE before interrupting a blocked graph write.
const quicCloseGrace = time.Second

type quicCarrier struct {
	*quic.Conn
	socket         net.Conn
	closeTransport func()
}

func requireQUICVersion(cfg *tls.Config) error {
	if cfg.MinVersion > tls.VersionTLS13 || (cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13) {
		return errors.New("QUIC requires a TLS policy that permits TLS 1.3")
	}
	return nil
}

func (c *quicCarrier) close(code quic.ApplicationErrorCode) error {
	timer := time.AfterFunc(quicCloseGrace, c.closeTransport)
	defer timer.Stop()
	err := c.CloseWithError(code, "")
	c.closeTransport()
	return err
}

func dialQUIC(ctx context.Context, network gonnect.Network, address string, cfg *tls.Config, options *quic.Config, packet quicPacketCodec) (*quicCarrier, error) {
	if err := requireQUICVersion(cfg); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	socket, err := network.PacketDial(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = socket.Close()
		return nil, err
	}
	transport := &quic.Transport{Conn: packet.wrap(connectedPacket{socket})}
	closeTransport := sync.OnceFunc(func() {
		_ = socket.Close()
		_ = transport.Close()
	})
	// Dial waits for the QUIC send queue to drain on cancellation. Wake a
	// blocked graph write even when the handshake has no connection to close yet.
	stop := context.AfterFunc(ctx, closeTransport)
	conn, err := transport.Dial(ctx, socket.RemoteAddr(), cfg, options)
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		closeTransport()
		return nil, err
	}
	context.AfterFunc(conn.Context(), closeTransport)
	return &quicCarrier{conn, socket, closeTransport}, nil
}

// V2RayQUICClient owns a shared carrier for one graph route and TLS identity.
type V2RayQUICClient struct {
	network      gonnect.Network
	address      string
	configureTLS func(context.Context) (*tls.Config, error)
	packet       quicPacketCodec
	lifetime     context.Context
	cancel       context.CancelFunc
	gate         chan struct{}
	active       *quicCarrier
}

func quicTLS(cfg *tls.Config) *tls.Config {
	cfg = cfg.Clone()
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h3"}
	}
	return cfg
}

func NewV2RayQUICClient(network gonnect.Network, address string, cfg *tls.Config) (*V2RayQUICClient, error) {
	return (Profile{}).NewV2RayQUICClient(network, address, cfg)
}

func (p Profile) NewV2RayQUICClient(network gonnect.Network, address string, cfg *tls.Config) (*V2RayQUICClient, error) {
	if network == nil || cfg == nil {
		return nil, errors.New("V2Ray QUIC requires a graph network and TLS")
	}
	if err := requireQUICVersion(cfg); err != nil {
		return nil, err
	}
	cfg = cfg.Clone()
	return p.NewV2RayQUICClientWithTLS(network, address, func(context.Context) (*tls.Config, error) { return cfg, nil })
}

// NewV2RayQUICClientWithTLS gets a TLS configuration for each new carrier.
func (p Profile) NewV2RayQUICClientWithTLS(network gonnect.Network, address string, configureTLS func(context.Context) (*tls.Config, error)) (*V2RayQUICClient, error) {
	if network == nil || configureTLS == nil {
		return nil, errors.New("V2Ray QUIC requires a graph network and TLS")
	}
	packet, err := p.QUICPacket.codec()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &V2RayQUICClient{
		network: network, address: address, configureTLS: configureTLS, packet: packet,
		lifetime: ctx, cancel: cancel, gate: make(chan struct{}, 1),
	}, nil
}

func (c *V2RayQUICClient) carrier(ctx context.Context, failed *quic.Conn) (*quic.Conn, error) {
	select {
	case c.gate <- struct{}{}:
		defer func() { <-c.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.lifetime.Err() != nil {
		return nil, net.ErrClosed
	}
	if c.active != nil {
		if c.active.Conn != failed && c.active.Context().Err() == nil {
			return c.active.Conn, nil
		}
		// A failed carrier can still be writing its final packet.
		c.active.closeTransport()
		c.active = nil
	}
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifetime, cancel)
	defer stop()
	cfg, err := c.configureTLS(dial)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("V2Ray QUIC requires TLS")
	}
	// V2Ray uses only bidirectional streams opened by the client.
	options := &quic.Config{MaxIncomingStreams: -1, MaxIncomingUniStreams: -1}
	c.packet.configure(options)
	carrier, err := dialQUIC(dial, c.network, c.address, quicTLS(cfg), options, c.packet)
	if err != nil {
		return nil, err
	}
	if c.lifetime.Err() != nil {
		carrier.closeTransport()
		return nil, net.ErrClosed
	}
	c.active = carrier
	return carrier.Conn, nil
}

func (c *V2RayQUICClient) Open(ctx context.Context) (net.Conn, error) {
	var failed *quic.Conn
	for {
		conn, err := c.carrier(ctx, failed)
		if err != nil {
			return nil, err
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err == nil {
			err = ctx.Err()
			if err == nil && c.lifetime.Err() != nil {
				err = net.ErrClosed
			}
			if err != nil {
				stream.CancelRead(0)
				stream.CancelWrite(0)
				return nil, err
			}
			return &quicStream{Stream: stream, conn: conn}, nil
		}
		// Stream creation can observe carrier loss before Conn.Context is canceled.
		// Retry once, while no application bytes have been sent.
		if failed != nil || ctx.Err() != nil {
			return nil, err
		}
		failed = conn
	}
}

func (c *V2RayQUICClient) Close() {
	c.cancel()
	c.gate <- struct{}{}
	defer func() { <-c.gate }()
	if c.active != nil {
		_ = c.active.close(0)
		c.active = nil
	}
}

type quicStream struct {
	*quic.Stream
	conn       *quic.Conn
	writeMu    sync.Mutex
	deadlineMu sync.Mutex
}

func (s *quicStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *quicStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *quicStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.Stream.Write(p)
}
func (s *quicStream) CloseRead() error {
	s.CancelRead(0)
	return nil
}
func (s *quicStream) SetWriteDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	return s.Stream.SetWriteDeadline(t)
}
func (s *quicStream) SetDeadline(t time.Time) error {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	return s.Stream.SetDeadline(t)
}
func (s *quicStream) CloseWrite() error {
	// Wake a flow-controlled writer. Keep the deadline in force until FIN
	// is queued so a concurrent deadline reset cannot strand the close.
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	_ = s.Stream.SetWriteDeadline(time.Now())
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.Stream.Close()
}
func (s *quicStream) Close() error {
	s.CancelRead(0)
	return s.CloseWrite()
}

// ServeV2RayQUIC passes each bidirectional stream directly to the protocol handler.
func ServeV2RayQUIC(ctx context.Context, network gonnect.Network, address string, cfg *tls.Config, limit int, timeout time.Duration, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	return (Profile{}).ServeV2RayQUIC(ctx, network, address, cfg, limit, timeout, ready, handle)
}

func (p Profile) ServeV2RayQUIC(ctx context.Context, network gonnect.Network, address string, cfg *tls.Config, limit int, timeout time.Duration, ready func(net.Addr), handle func(context.Context, net.Conn)) error {
	if network == nil || cfg == nil || limit <= 0 {
		return errors.New("V2Ray QUIC requires a graph network, TLS and a positive session limit")
	}
	if err := requireQUICVersion(cfg); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	packet, err := p.QUICPacket.codec()
	if err != nil {
		return err
	}
	socket, err := network.ListenPacket(ctx, "udp", address)
	if err != nil {
		return err
	}
	closeSocket := sync.OnceFunc(func() { _ = socket.Close() })
	if err := ctx.Err(); err != nil {
		closeSocket()
		return err
	}
	transport := limitedQUICTransport(packet.wrap(socket), make(chan struct{}, limit))
	defer func() {
		closeSocket()
		_ = transport.Close()
	}()
	options := &quic.Config{MaxIncomingStreams: int64(limit), MaxIncomingUniStreams: -1, HandshakeIdleTimeout: timeout}
	packet.configure(options)
	listener, err := transport.Listen(quicTLS(cfg), options)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		timer := time.AfterFunc(quicCloseGrace, closeSocket)
		defer timer.Stop()
		cancel()
		_ = listener.Close()
		workers.Wait()
	}()
	slots := make(chan struct{}, limit)
	if err := ctx.Err(); err != nil {
		return err
	}
	if ready != nil {
		ready(socket.LocalAddr())
	}
	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		workers.Go(func() {
			defer conn.CloseWithError(0, "") //nolint:errcheck
			for {
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				select {
				case slots <- struct{}{}:
					workers.Go(func() {
						defer func() { <-slots }()
						c := &quicStream{Stream: stream, conn: conn}
						defer c.Close() //nolint:errcheck
						handle(conn.Context(), c)
					})
				default:
					stream.CancelRead(0)
					stream.CancelWrite(0)
				}
			}
		})
	}
}
