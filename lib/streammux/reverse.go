package streammux

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

const reverseStreams = 64
const reverseHeartbeatTimeout = time.Minute

var reverseControl = M.Socksaddr{Fqdn: "reverse"}

// ServeReverseBridge accepts TCP streams and consumes the portal's private
// UDP control stream locally. It closes draining when the portal asks for
// a replacement. Existing streams continue until they close or ctx ends.
func ServeReverseBridge(ctx context.Context, conn net.Conn, dial DialFunc, draining chan<- struct{}) {
	ServeReverseBridgePackets(ctx, conn, dial, nil, draining)
}

// ServeReverseBridgePackets also accepts addressed UDP associations.
func ServeReverseBridgePackets(ctx context.Context, conn net.Conn, dial DialFunc, packets func(context.Context, net.PacketConn), draining chan<- struct{}) {
	if draining == nil {
		draining = make(chan struct{})
	}
	var relay XrayPacketRelayFunc
	if packets != nil {
		relay = func(ctx context.Context, stream net.PacketConn, _ M.Socksaddr, _ [8]byte) error {
			packets(ctx, stream)
			return nil
		}
	}
	(Config{Protocol: Xray, Streams: reverseStreams}).serve(ctx, conn, dial, nil, relay, draining)
}

// Xray sends one protobuf Control per datagram. A DRAIN retires the
// carrier after the last application stream closes.
func (s *xraySession) reverseHeartbeat(data []byte) bool {
	for len(data) > 0 {
		number, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return false
		}
		data = data[n:]
		if number == 1 && typ == protowire.VarintType {
			state, n := protowire.ConsumeVarint(data)
			if n < 0 {
				return false
			}
			if state == 1 {
				s.mu.Lock()
				if !s.draining {
					s.draining = true
					close(s.drainStarted)
				}
				empty := len(s.streams) == 0
				s.mu.Unlock()
				if empty {
					return false
				}
			}
		}
		n = protowire.ConsumeFieldValue(number, typ, data)
		if n < 0 {
			return false
		}
		data = data[n:]
	}
	// The portal stops sending heartbeats after DRAIN.
	if s.draining {
		_ = s.conn.SetReadDeadline(time.Time{})
	} else {
		_ = s.conn.SetReadDeadline(time.Now().Add(reverseHeartbeatTimeout))
	}
	return true
}

// ReversePortal owns carriers registered with one authenticated bridge identity.
type ReversePortal struct {
	mu       sync.Mutex
	sessions map[*xraySession]struct{}
}

func (p *ReversePortal) Serve(ctx context.Context, conn net.Conn) {
	s := (&xraySession{reverse: true}).start(conn, reverseStreams+1)
	defer s.Close() //nolint:errcheck
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	// Reserve the control slot and publish the carrier before the first
	// outbound frame acknowledges VLESS registration to the bridge.
	stream, err := s.add(0, vmess.NetworkUDP, reverseControl)
	if err != nil {
		return
	}
	p.mu.Lock()
	if p.sessions == nil {
		p.sessions = make(map[*xraySession]struct{})
	}
	p.sessions[s] = struct{}{}
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.sessions, s); p.mu.Unlock() }()
	control, err := s.openStream(ctx, stream)
	if err != nil {
		return
	}
	defer control.Close() //nolint:errcheck
	// State=ACTIVE. Keep the reserved UDP stream open for this carrier.
	heartbeat := []byte{8, 0}
	if _, err = control.Write(heartbeat); err != nil {
		return
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if _, err := control.Write(heartbeat); err != nil {
				return
			}
		}
	}
}

func (p *ReversePortal) Dial(ctx context.Context, dst M.Socksaddr) (net.Conn, error) {
	stream, err := p.dial(ctx, vmess.NetworkTCP, dst)
	if err != nil {
		return nil, err
	}
	return stream, nil
}

// DialPacket opens a UDP association on a registered carrier.
func (p *ReversePortal) DialPacket(ctx context.Context, dst M.Socksaddr) (gonnect.PacketConn, error) {
	dst = dst.Unwrap()
	if !validXrayPacketAddress(dst) {
		return nil, errXrayPacketAddress
	}
	stream, err := p.dial(ctx, vmess.NetworkUDP, dst)
	if err != nil {
		return nil, err
	}
	return &xrayPacketConn{xrayConn: stream}, nil
}

func (p *ReversePortal) dial(ctx context.Context, network byte, dst M.Socksaddr) (*xrayConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	var selected *xraySession
	fewest := reverseStreams + 1
	for s := range p.sessions {
		s.mu.Lock()
		count := len(s.streams)
		if !s.IsClosed() && count < fewest && count < s.limit {
			selected = s
			fewest = count
		}
		s.mu.Unlock()
	}
	if selected == nil {
		p.mu.Unlock()
		return nil, errLimit
	}
	// Reserve capacity before another dial selects a carrier. Release the
	// portal lock before writing the opening frame to the peer.
	st, err := selected.add(0, network, dst)
	p.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return selected.openStream(ctx, st)
}
