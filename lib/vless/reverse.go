package vless

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/asciimoth/almagest/lib/streammux"

	vmess "github.com/sagernet/sing-vmess"
	wire "github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
)

const (
	commandReverse byte = 4
	roleBridge          = "bridge"
	roleAccess          = "access"
)

func (c config) validateReverse() error {
	reverse := c.reverseEnabled
	encrypted := c.encryption != "none" || c.decryption != "none"
	checkFlow := func(flow string) error {
		if flow != "" && (flow != visionFlow || !encrypted) {
			return errors.New("reverse Vision requires VLESS Encryption")
		}
		return nil
	}
	if reverse {
		if c.mux.Enabled() || c.udpEnabled {
			return errors.New("reverse bridge requires forward UDP and forward mux to be disabled")
		}
		if c.server {
			return errors.New("reverseEnabled requires a VLESS client")
		}
		if err := checkFlow(c.flow); err != nil {
			return err
		}
	}
	bridges := make(map[string]bool)
	for _, u := range c.users {
		if u.Reverse != "" {
			reverse = true
			if err := checkFlow(u.Flow); err != nil {
				return err
			}
			if u.Reverse == roleBridge {
				if bridges[u.ReverseTag] {
					return errors.New("reverse bridge tags must be unique")
				}
				bridges[u.ReverseTag] = true
			}
		} else if u.ReverseTag != "" {
			return errors.New("a reverse tag requires a bridge or access role")
		}
	}
	if len(bridges) > 1 && bridges[""] {
		return errors.New("each bridge needs a reverse tag when there are multiple bridges")
	}
	if len(bridges) > 1 {
		for _, u := range c.users {
			if u.Reverse == roleAccess && u.ReverseTag == "" {
				return errors.New("each access user needs a reverse tag when there are multiple bridges")
			}
		}
	}
	if !reverse {
		return nil
	}
	if encrypted {
		if !c.stream.Raw() || c.stream.RawHTTP() || c.tlsEnabled || c.security != "" {
			return errors.New("reverse with VLESS Encryption requires raw TCP without outer TLS or an HTTP header")
		}
		return nil
	}
	if c.stream.Raw() && (c.security == "" || c.security == "reality" && !c.stream.RawHTTP()) {
		return nil
	}
	if c.tlsEnabled && c.security == "" {
		switch c.stream.Network {
		case "ws", "grpc":
			return nil
		case "xhttp":
			if c.stream.Mode == "stream-one" && (c.alpn == "" || c.alpn == "h2") {
				return nil
			}
		}
	}
	return errors.New("reverse requires raw TCP, TLS WebSocket, TLS gRPC, or TLS HTTP/2 XHTTP stream-one")
}

// Supply a destination-free mux command so the upstream decoder can validate
// the addons immediately, even if the peer has not sent its command yet.
func readRequest(r io.Reader) (*wire.Request, error) {
	var header [19 + 255]byte
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return nil, err
	}
	if header[0] != wire.Version {
		return nil, errors.New("invalid VLESS version")
	}
	if _, err := io.ReadFull(r, header[1:18]); err != nil {
		return nil, err
	}
	end := 18 + int(header[17])
	if _, err := io.ReadFull(r, header[18:end]); err != nil {
		return nil, err
	}
	header[end] = vmess.CommandMux
	req, err := wire.ReadRequest(bytes.NewReader(header[:end+1]))
	if err != nil {
		return nil, err
	}
	var command [1]byte
	if _, err = io.ReadFull(r, command[:]); err != nil {
		return nil, err
	}
	req.Command = command[0]
	switch req.Command {
	case commandReverse, vmess.CommandMux:
	case vmess.CommandTCP, vmess.CommandUDP:
		req.Destination, err = vmess.AddressSerializer.ReadAddrPort(r)
	default:
		return nil, errors.New("invalid VLESS command")
	}
	return req, err
}

type reverseStatus struct {
	network *clientNetwork
	label   string
}

func (n *clientNetwork) openReverse(ctx context.Context) (net.Conn, error) {
	return n.open(ctx, func(stream net.Conn, response *responseConn) (net.Conn, error) {
		// The shared encoder omits the destination only for Mux. Reverse
		// uses the same header layout with a different command byte.
		req := wire.Request{UUID: n.credential, Command: vmess.CommandMux, Flow: n.flow}
		header := buf.NewSize(wire.RequestLen(req))
		defer header.Release()
		if err := wire.EncodeRequest(req, header); err != nil {
			return nil, err
		}
		data := header.Bytes()
		data[len(data)-1] = commandReverse
		if _, err := stream.Write(data); err != nil {
			return nil, err
		}
		if err := wire.ReadResponse(response); err != nil {
			return nil, err
		}
		if n.flow == visionFlow {
			v, err := newVisionStream(response, stream, n.credential)
			if err != nil {
				return nil, err
			}
			return withReadDeadline(v), nil
		}
		return response, nil
	})
}

func (n *clientNetwork) runReverse(ctx context.Context, listeners *reverseNetwork, status func(string)) {
	// Keep one replacement available while an old carrier finishes its streams.
	slots := make(chan struct{}, 2)
	var workers sync.WaitGroup
	defer workers.Wait()
	for ctx.Err() == nil {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		conn, err := n.openReverse(ctx)
		if err == nil {
			status("reverse bridge connected")
			draining, done := make(chan struct{}), make(chan struct{})
			workers.Go(func() {
				defer close(done)
				defer func() { <-slots }()
				streammux.ServeReverseBridgePackets(ctx, conn, listeners.connect, listeners.relayPackets, draining)
				_ = conn.Close()
			})
			select {
			case <-ctx.Done():
				return
			case <-draining:
			case <-done:
			}
			status("connecting reverse bridge")
		} else {
			<-slots
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}
