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
)

const (
	commandReverse byte = 4
	roleBridge          = "bridge"
	roleAccess          = "access"
)

func (c config) validateReverse() error {
	reverse := c.reverseEnabled
	if reverse {
		if c.mux.Enabled() || c.udpEnabled {
			return errors.New("reverse bridge requires UDP and forward mux to be disabled")
		}
		if c.server {
			return errors.New("reverseEnabled requires a VLESS client")
		}
	}
	bridges := 0
	for _, u := range c.users {
		if u.Reverse != "" {
			reverse = true
			if u.Flow != "" {
				return errors.New("reverse roles require empty flow")
			}
			if u.Reverse == roleBridge {
				bridges++
			}
		}
	}
	if bridges > 1 {
		return errors.New("select one reverse bridge per server")
	}
	if reverse && (c.flow != "" || c.security != "" || !c.stream.Raw() || c.encryption != "none" || c.decryption != "none") {
		return errors.New("reverse requires raw TCP and empty flow")
	}
	return nil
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
		conn, err := n.open(ctx, func(stream net.Conn, _ *responseConn) (net.Conn, error) {
			var header [19]byte
			header[0] = wire.Version
			copy(header[1:17], n.credential[:])
			header[18] = commandReverse
			if _, err := stream.Write(header[:]); err != nil {
				return nil, err
			}
			return stream, wire.ReadResponse(stream)
		})
		if err == nil {
			status("reverse bridge connected")
			draining, done := make(chan struct{}), make(chan struct{})
			workers.Go(func() {
				defer close(done)
				defer func() { <-slots }()
				streammux.ServeReverseBridge(ctx, conn, listeners.connect, draining)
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
