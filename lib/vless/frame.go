package vless

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"unicode/utf8"

	"github.com/asciimoth/almagest/lib/streammux"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/packetaddr"
	wire "github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

func readRequest(r io.Reader) (*wire.Request, error) {
	var prefix [18]byte
	if _, err := io.ReadFull(r, prefix[:1]); err != nil {
		return nil, err
	}
	if prefix[0] != wire.Version {
		return nil, errors.New("invalid VLESS version")
	}
	if _, err := io.ReadFull(r, prefix[1:]); err != nil {
		return nil, err
	}
	var addons [255]byte
	if _, err := io.ReadFull(r, addons[:prefix[17]]); err != nil {
		return nil, err
	}
	flow, err := addonsFlow(addons[:prefix[17]])
	if err != nil {
		return nil, err
	}
	var command [1]byte
	if _, err := io.ReadFull(r, command[:]); err != nil {
		return nil, err
	}
	req := &wire.Request{UUID: [16]byte(prefix[1:17]), Command: command[0], Flow: flow}
	switch req.Command {
	case commandReverse, vmess.CommandMux:
	case vmess.CommandTCP, vmess.CommandUDP:
		req.Destination, err = vmess.AddressSerializer.ReadAddrPort(r)
	default:
		return nil, errors.New("invalid VLESS command")
	}
	return req, err
}

// Flow is a protobuf string in field 1. Skip whole fields we do not use,
// including the optional seed, so peers can extend the addons message.
func addonsFlow(addons []byte) (string, error) {
	var flow string
	for len(addons) > 0 {
		num, typ, n := protowire.ConsumeTag(addons)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		if num > protowire.MaxValidNumber {
			return "", errors.New("invalid VLESS addon field number")
		}
		addons = addons[n:]
		if num == 1 && typ == protowire.BytesType {
			value, size := protowire.ConsumeBytes(addons)
			if size < 0 {
				return "", protowire.ParseError(size)
			}
			if !utf8.Valid(value) {
				return "", errors.New("invalid VLESS addon flow encoding")
			}
			flow, n = string(value), size
		} else {
			n = protowire.ConsumeFieldValue(num, typ, addons)
			if n < 0 {
				return "", protowire.ParseError(n)
			}
		}
		addons = addons[n:]
	}
	return flow, nil
}

var packetAddrEndpoint = M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress}

const maxDatagram = 65535

type packetFrame struct {
	id          uint16
	globalID    [8]byte
	status      byte
	failed      bool
	destination M.Socksaddr
	payload     []byte
}

var errPacketFrame = errors.New("invalid VLESS packet frame")

func validDestination(dst M.Socksaddr) bool {
	return dst.IsValid() && dst.Port != 0 && len(dst.Fqdn) <= 255 && dst.Addr.Zone() == ""
}

func matchesFamily(network string, dst M.Socksaddr) bool {
	switch network {
	case "tcp4", "udp4":
		return dst.IsFqdn() || dst.Addr.Unmap().Is4()
	case "tcp6", "udp6":
		return dst.IsFqdn() || dst.Addr.Unmap().Is6()
	default:
		return true
	}
}

func parseDestination(network, address string) (M.Socksaddr, error) {
	if err := validateAddress(address, false); err != nil {
		return M.Socksaddr{}, err
	}
	dst := M.ParseSocksaddr(address)
	if !validDestination(dst) || !matchesFamily(network, dst) {
		return M.Socksaddr{}, errors.New("invalid VLESS destination")
	}
	return dst.Unwrap(), nil
}

// Keep the IPv6 zone until validation. The wire formats cannot carry it.
func packetDestination(network string, addr net.Addr) (M.Socksaddr, error) {
	if udp, ok := addr.(*net.UDPAddr); ok {
		if udp == nil || udp.Port <= 0 || udp.Port > 65535 || udp.Zone != "" {
			return M.Socksaddr{}, errPacketFrame
		}
		dst := M.SocksaddrFromNetIP(udp.AddrPort()).Unwrap()
		if !dst.IsIP() || !matchesFamily(network, dst) {
			return M.Socksaddr{}, errPacketFrame
		}
		return dst, nil
	}
	if addr == nil {
		return M.Socksaddr{}, errPacketFrame
	}
	return parseDestination(network, addr.String())
}

func packetReader(r io.Reader) *bufio.Reader {
	return bufio.NewReaderSize(r, 2+streammux.XrayMaxMetadataSize+2+maxDatagram)
}

// Peek keeps partial data across deadlines. EOF is clean only between frames.
func peekFull(r *bufio.Reader, n int) ([]byte, error) {
	b, err := r.Peek(n)
	if err == io.EOF && len(b) > 0 {
		return b, io.ErrUnexpectedEOF
	}
	return b, err
}

// A sing-box addressed datagram starts with a SOCKS address before its length.
const singPacketEncoding = "sing-mux"

func peekSingAddress(r *bufio.Reader) (M.Socksaddr, int, error) {
	header, err := peekFull(r, 1)
	if err != nil {
		return M.Socksaddr{}, 0, err
	}
	var size int
	switch header[0] {
	case 1: // IPv4
		size = 1 + 4 + 2
	case 4: // IPv6
		size = 1 + 16 + 2
	case 3: // Domain
		header, err = peekFull(r, 2)
		if err != nil {
			return M.Socksaddr{}, 0, err
		}
		size = 2 + int(header[1]) + 2
	default:
		return M.Socksaddr{}, 0, errPacketFrame
	}
	header, err = peekFull(r, size)
	if err != nil {
		return M.Socksaddr{}, 0, err
	}
	dst, err := M.SocksaddrSerializer.ReadAddrPort(bytes.NewReader(header))
	if err != nil || !validDestination(dst) {
		return M.Socksaddr{}, 0, errPacketFrame
	}
	return dst.Unwrap(), size, nil
}

// Peek before consuming any bytes so a read deadline can interrupt a partial
// frame. The payload remains valid until the next read from r.
func readFrame(r *bufio.Reader, encoding string) (packetFrame, error) {
	var f packetFrame
	offset := 0
	if encoding == singPacketEncoding {
		var err error
		f.destination, offset, err = peekSingAddress(r)
		if err != nil {
			return f, err
		}
	}
	if encoding == "xudp" {
		prefix, err := peekFull(r, 2)
		if err != nil {
			return f, err
		}
		size := int(binary.BigEndian.Uint16(prefix))
		if size < 4 || size > streammux.XrayMaxMetadataSize {
			return f, errPacketFrame
		}
		offset = 2 + size
		header, err := peekFull(r, offset)
		if err != nil {
			return f, err
		}
		f.id = binary.BigEndian.Uint16(header[2:])
		f.status = header[4]
		flags := header[5]
		// Keep may use the destination from New and carry only padding
		// after its flags. End and KeepAlive have no address fields.
		if f.status == vmess.StatusNew || f.status == vmess.StatusKeep && size > 4 && header[6] == vmess.NetworkUDP {
			if size < 5 || header[6] != vmess.NetworkUDP {
				return f, errPacketFrame
			}
			address := bytes.NewReader(header[7:])
			f.destination, err = vmess.AddressSerializer.ReadAddrPort(address)
			if err != nil || !validDestination(f.destination) {
				return f, errPacketFrame
			}
			f.destination = f.destination.Unwrap()
			if f.status == vmess.StatusNew && flags&vmess.OptionData != 0 && address.Len() >= len(f.globalID) {
				_, _ = address.Read(f.globalID[:])
			}
		}
		f.failed = flags&vmess.OptionError != 0
		if f.failed && f.status != vmess.StatusEnd {
			return f, errPacketFrame
		}
		if flags&vmess.OptionData == 0 {
			_, err = r.Discard(offset)
			return f, err
		}
	}
	header, err := peekFull(r, offset+2)
	if err != nil {
		return f, err
	}
	size := int(binary.BigEndian.Uint16(header[offset:]))
	frame, err := peekFull(r, offset+2+size)
	if err != nil {
		return f, err
	}
	f.payload = frame[offset+2:]
	if encoding == "packetaddr" {
		body := bytes.NewReader(f.payload)
		addr, err := packetaddr.AddressSerializer.ReadAddrPort(body)
		if err != nil || !validDestination(addr) {
			return packetFrame{}, errPacketFrame
		}
		f.destination = addr.Unwrap()
		f.payload = f.payload[len(f.payload)-body.Len():]
	}
	_, err = r.Discard(len(frame))
	return f, err
}

func writeFrame(w io.Writer, encoding string, f packetFrame) (int64, error) {
	if encoding == "xudp" && f.status == vmess.StatusEnd {
		frame := [6]byte{0, 4, 0, 0, vmess.StatusEnd, 0}
		binary.BigEndian.PutUint16(frame[2:4], f.id)
		if f.failed {
			frame[5] = vmess.OptionError
		}
		return bytes.NewReader(frame[:]).WriteTo(w)
	}
	var frame bytes.Buffer
	if encoding == "xudp" {
		size := 5 + vmess.AddressSerializer.AddrPortLen(f.destination)
		hasGlobalID := f.status == vmess.StatusNew && f.globalID != [8]byte{}
		if hasGlobalID {
			size += len(f.globalID)
		}
		frame.Grow(2 + size + 2 + len(f.payload))
		frame.Write(binary.BigEndian.AppendUint16(nil, uint16(size)))
		frame.Write(binary.BigEndian.AppendUint16(nil, f.id))
		frame.WriteByte(f.status)
		frame.WriteByte(vmess.OptionData)
		frame.WriteByte(vmess.NetworkUDP)
		if err := vmess.AddressSerializer.WriteAddrPort(&frame, f.destination); err != nil {
			return 0, err
		}
		if hasGlobalID {
			frame.Write(f.globalID[:])
		}
	}
	if encoding == singPacketEncoding {
		if !validDestination(f.destination) {
			return 0, errPacketFrame
		}
		if err := M.SocksaddrSerializer.WriteAddrPort(&frame, f.destination); err != nil {
			return 0, err
		}
	}
	size := len(f.payload)
	if encoding == "packetaddr" {
		if !f.destination.IsIP() || !validDestination(f.destination) {
			return 0, errPacketFrame
		}
		size += packetaddr.AddressSerializer.AddrPortLen(f.destination)
	}
	if size > maxDatagram {
		return 0, errPacketFrame
	}
	frame.Write(binary.BigEndian.AppendUint16(nil, uint16(size)))
	if encoding == "packetaddr" {
		if err := packetaddr.AddressSerializer.WriteAddrPort(&frame, f.destination); err != nil {
			return 0, err
		}
	}
	frame.Write(f.payload)
	return frame.WriteTo(w)
}
