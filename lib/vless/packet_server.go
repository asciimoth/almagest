package vless

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/gonnect"
	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

const packetIdleTimeout = time.Minute
const maxMuxAssociations = 16

type packetRelay struct {
	stream       net.Conn
	proxy        gonnect.Network
	mux          bool
	cancel       context.CancelFunc
	idle         *time.Timer
	writeMu      sync.Mutex
	headerWriter net.Conn
	sessions     map[uint16]*packetAssociation
}

type packetAssociation struct {
	id          uint16
	destination M.Socksaddr
	ctx         context.Context
	cancel      context.CancelFunc
	idle        *time.Timer
	sockets     map[string]gonnect.PacketConn
	workers     sync.WaitGroup
}

func (a *packetAssociation) close() {
	a.cancel()
	a.workers.Wait()
	a.idle.Stop()
}

func (s inbound) servePackets(parent context.Context, headerWriter, stream net.Conn, req *wire.Request) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	relay := packetRelay{
		headerWriter: headerWriter, stream: stream, proxy: s.proxy, mux: req.Command == vmess.CommandMux,
		cancel: cancel, idle: time.AfterFunc(packetIdleTimeout, cancel),
		sessions: make(map[uint16]*packetAssociation),
	}
	defer func() {
		cancel()
		_ = stream.Close()
		for _, a := range relay.sessions {
			a.close()
		}
		relay.idle.Stop()
		stop()
	}()
	reader := packetReader(stream)
	for {
		f, err := readFrame(reader, relay.mux)
		if err != nil {
			return
		}
		if !relay.mux {
			f.destination = req.Destination
		}
		if relay.handleFrame(ctx, f) != nil {
			return
		}
	}
}

func (r *packetRelay) handleFrame(ctx context.Context, f packetFrame) error {
	a := r.sessions[f.id]
	if r.mux {
		switch f.status {
		case vmess.StatusNew:
			// Release expired IDs before admitting a new association.
			for id, old := range r.sessions {
				if old.ctx.Err() != nil {
					old.close()
					delete(r.sessions, id)
				}
			}
			a = r.sessions[f.id]
			if a != nil || !validDestination(f.destination) {
				return errPacketFrame
			}
			if len(r.sessions) >= maxMuxAssociations {
				return r.end(f.id, true)
			}
		case vmess.StatusKeep:
			if a == nil || a.ctx.Err() != nil {
				return r.end(f.id, true)
			}
		case vmess.StatusKeepAlive:
			return nil
		case vmess.StatusEnd:
			if a == nil {
				return nil
			}
			a.close()
			delete(r.sessions, f.id)
			return r.end(f.id, false)
		default:
			return errPacketFrame
		}
	}
	if a == nil {
		sessionCtx, cancel := context.WithCancel(ctx)
		a = &packetAssociation{
			id: f.id, destination: f.destination, ctx: sessionCtx, cancel: cancel,
			idle: time.AfterFunc(packetIdleTimeout, cancel), sockets: make(map[string]gonnect.PacketConn),
		}
		r.sessions[f.id] = a
	}
	if f.payload == nil {
		return nil
	}
	err := r.forward(a, f)
	if err != nil && r.mux {
		a.close()
		delete(r.sessions, f.id)
		return r.end(f.id, true)
	}
	return err
}

// Native framing uses a connected graph socket. XUDP keeps one socket per IP
// family so packets to different peers can share the same source port.
func (r *packetRelay) forward(a *packetAssociation, f packetFrame) error {
	ctx, cancel := context.WithTimeout(a.ctx, handshakeTimeout)
	defer cancel()
	dst := f.destination
	if !dst.IsValid() {
		dst = a.destination
	}
	family := "udp"
	if r.mux {
		if dst.IsFqdn() {
			ips, err := r.proxy.LookupNetIP(ctx, "ip", dst.Fqdn)
			if err != nil || len(ips) == 0 {
				return nil
			}
			dst = M.Socksaddr{Addr: ips[0].Unmap(), Port: dst.Port}
		}
		family = "udp6"
		if dst.IsIPv4() {
			family = "udp4"
		}
	}
	socket := a.sockets[family]
	var err error
	if socket == nil {
		if r.mux {
			bind := "[::]:0"
			if family == "udp4" {
				bind = "0.0.0.0:0"
			}
			socket, err = r.proxy.ListenPacket(ctx, family, bind)
		} else {
			socket, err = r.proxy.PacketDial(ctx, family, dst.String())
		}
		if err != nil {
			return err
		}
		a.sockets[family] = socket
		a.workers.Go(func() { r.readReplies(a, socket) })
	}
	if r.mux {
		_, err = socket.WriteTo(f.payload, dst.UDPAddr())
	} else {
		_, err = socket.Write(f.payload)
	}
	if err == nil {
		r.active(a)
	}
	return err
}

func (r *packetRelay) active(a *packetAssociation) {
	a.idle.Reset(packetIdleTimeout)
	r.idle.Reset(packetIdleTimeout)
}

func (r *packetRelay) readReplies(a *packetAssociation, socket gonnect.PacketConn) {
	closeSocket := context.AfterFunc(a.ctx, func() { _ = socket.Close() })
	defer closeSocket()
	defer socket.Close() //nolint:errcheck
	data := make([]byte, maxDatagram)
	for {
		source := a.destination
		var n int
		var err error
		if r.mux {
			var addr net.Addr
			n, addr, err = socket.ReadFrom(data)
			if err == nil {
				source = M.SocksaddrFromNet(addr).Unwrap()
				if !validDestination(source) {
					continue
				}
			}
		} else {
			n, err = socket.Read(data)
		}
		if err != nil {
			if a.ctx.Err() == nil {
				a.cancel()
				if !r.mux || r.end(a.id, true) != nil {
					r.cancel()
				}
			}
			return
		}
		if err = r.reply(packetFrame{id: a.id, status: vmess.StatusKeep, destination: source, payload: data[:n]}); err != nil {
			r.cancel()
			return
		}
		r.active(a)
	}
}

func (r *packetRelay) end(id uint16, failed bool) error {
	return r.reply(packetFrame{id: id, status: vmess.StatusEnd, failed: failed})
}

func (r *packetRelay) reply(f packetFrame) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	// Limit a blocked reply even while other associations receive traffic.
	if err := r.stream.SetWriteDeadline(time.Now().Add(packetIdleTimeout)); err != nil {
		return err
	}
	if r.headerWriter != nil {
		if _, err := r.headerWriter.Write([]byte{wire.Version, 0}); err != nil {
			return err
		}
		r.headerWriter = nil
	}
	_, err := writeFrame(r.stream, r.mux, f)
	return err
}
