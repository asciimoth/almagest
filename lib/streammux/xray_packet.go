package streammux

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"syscall"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

const xrayMaxDatagram = 65535
const xrayPacketBuffer = xrayMaxDatagram + 2 + 1 + 1 + 255

var errXrayPacketAddress = errors.New("invalid Xray packet address")

func validXrayPacketAddress(dst M.Socksaddr) bool {
	return dst.IsValid() && dst.Port != 0 && dst.Addr.Zone() == "" && len(dst.Fqdn) <= 255
}

func (st *xrayStream) packets() bool {
	return st.network == vmess.NetworkUDP && st.dst != reverseControl
}

// Each pipe write contains one address and datagram. Both pipe readers use a
// buffer large enough to receive one complete write, even for a short ReadFrom.
func encodeXrayPacket(dst M.Socksaddr, payload []byte) ([]byte, error) {
	var b bytes.Buffer
	b.Grow(vmess.AddressSerializer.AddrPortLen(dst) + len(payload))
	if err := vmess.AddressSerializer.WriteAddrPort(&b, dst); err != nil {
		return nil, err
	}
	b.Write(payload)
	return b.Bytes(), nil
}

func splitXrayPacket(data []byte) (M.Socksaddr, []byte, error) {
	r := bytes.NewReader(data)
	dst, err := vmess.AddressSerializer.ReadAddrPort(r)
	return dst.Unwrap(), data[len(data)-r.Len():], err
}

func xrayPacketAddr(dst M.Socksaddr) net.Addr {
	if dst.IsIP() {
		return dst.UDPAddr()
	}
	return dst
}

type xrayPacketConn struct {
	*xrayConn
	readMu sync.Mutex
	read   []byte
}

func (c *xrayPacketConn) RemoteAddr() net.Addr { return xrayPacketAddr(c.stream.dst) }

func (c *xrayPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *xrayPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.read == nil {
		c.read = make([]byte, xrayPacketBuffer)
	}
	n, err := c.xrayConn.Read(c.read)
	if err != nil {
		return 0, nil, err
	}
	dst, payload, err := splitXrayPacket(c.read[:n])
	if err != nil {
		return 0, nil, err
	}
	return copy(p, payload), xrayPacketAddr(dst), nil
}

func (c *xrayPacketConn) Write(p []byte) (int, error) {
	return c.WriteTo(p, c.RemoteAddr())
}

func (c *xrayPacketConn) WriteTo(p []byte, address net.Addr) (int, error) {
	if len(p) > xrayMaxDatagram {
		return 0, syscall.EMSGSIZE
	}
	if address == nil {
		return 0, errXrayPacketAddress
	}
	dst := M.ParseSocksaddr(address.String()).Unwrap()
	if !validXrayPacketAddress(dst) {
		return 0, errXrayPacketAddress
	}
	if send := c.stream.sendPacket; send != nil {
		if err := send(dst, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	data, err := encodeXrayPacket(dst, p)
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(data); err != nil {
		return 0, err
	}
	return len(p), nil
}
