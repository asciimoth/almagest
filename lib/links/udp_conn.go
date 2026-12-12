package links

import (
	"net"
	"net/netip"

	"github.com/asciimoth/gonnect"
)

// PacketUDPConn exposes the UDP operations supported by a graph packet connection.
type PacketUDPConn struct{ gonnect.PacketConn }

func (c *PacketUDPConn) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	n, addr, err := c.ReadFrom(b)
	if err != nil {
		return n, nil, err
	}
	udp, ok := addr.(*net.UDPAddr)
	if !ok {
		return n, nil, gonnect.ErrUnsupported
	}
	return n, udp, nil
}
func (c *PacketUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, addr, err := c.ReadFromUDP(b)
	if err != nil {
		return n, netip.AddrPort{}, err
	}
	return n, addr.AddrPort(), nil
}
func (c *PacketUDPConn) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	return c.WriteTo(b, addr)
}
func (c *PacketUDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.WriteTo(b, net.UDPAddrFromAddrPort(addr))
}

// ReadMsgUDP returns the datagram without ancillary data or socket flags.
func (c *PacketUDPConn) ReadMsgUDP(b, _ []byte) (int, int, int, *net.UDPAddr, error) {
	n, addr, err := c.ReadFromUDP(b)
	return n, 0, 0, addr, err
}
func (c *PacketUDPConn) ReadMsgUDPAddrPort(b, _ []byte) (int, int, int, netip.AddrPort, error) {
	n, addr, err := c.ReadFromUDPAddrPort(b)
	return n, 0, 0, addr, err
}
func (c *PacketUDPConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if len(oob) != 0 {
		return 0, 0, gonnect.ErrUnsupported
	}
	if addr == nil {
		n, err := c.Write(b)
		return n, 0, err
	}
	n, err := c.WriteTo(b, addr)
	return n, 0, err
}
func (c *PacketUDPConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	if !addr.IsValid() {
		return c.WriteMsgUDP(b, oob, nil)
	}
	return c.WriteMsgUDP(b, oob, net.UDPAddrFromAddrPort(addr))
}

var _ gonnect.UDPConn = (*PacketUDPConn)(nil)
