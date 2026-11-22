package vless

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	vmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

const maxDatagram = 65535

// The longest XUDP header contains a domain address and an eight-byte global ID.
const maxMuxHeader = 4 + 1 + 1 + 2 + 1 + 255 + 8

type packetFrame struct {
	id          uint16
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

func packetReader(r io.Reader) *bufio.Reader {
	return bufio.NewReaderSize(r, 2+maxMuxHeader+2+maxDatagram)
}

// Peek keeps partial data across deadlines. EOF is clean only between frames.
func peekFull(r *bufio.Reader, n int) ([]byte, error) {
	b, err := r.Peek(n)
	if err == io.EOF && len(b) > 0 {
		return b, io.ErrUnexpectedEOF
	}
	return b, err
}

// Peek before consuming any bytes so a read deadline can interrupt a partial
// frame. The payload remains valid until the next read from r.
func readFrame(r *bufio.Reader, mux bool) (packetFrame, error) {
	var f packetFrame
	offset := 0
	if mux {
		prefix, err := peekFull(r, 2)
		if err != nil {
			return f, err
		}
		size := int(binary.BigEndian.Uint16(prefix))
		if size < 4 || size > maxMuxHeader {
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
		if size > 4 {
			if header[6] != vmess.NetworkUDP {
				return f, errPacketFrame
			}
			f.destination, err = vmess.AddressSerializer.ReadAddrPort(bytes.NewReader(header[7:]))
			if err != nil || !validDestination(f.destination) {
				return f, errPacketFrame
			}
			f.destination = f.destination.Unwrap()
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
	_, err = r.Discard(len(frame))
	return f, err
}

func writeFrame(w io.Writer, mux bool, f packetFrame) (int64, error) {
	if mux && f.status == vmess.StatusEnd {
		frame := [6]byte{0, 4, 0, 0, vmess.StatusEnd, 0}
		binary.BigEndian.PutUint16(frame[2:4], f.id)
		if f.failed {
			frame[5] = vmess.OptionError
		}
		return bytes.NewReader(frame[:]).WriteTo(w)
	}
	var frame bytes.Buffer
	if mux {
		size := 5 + vmess.AddressSerializer.AddrPortLen(f.destination)
		frame.Grow(2 + size + 2 + len(f.payload))
		frame.Write(binary.BigEndian.AppendUint16(nil, uint16(size)))
		frame.Write(binary.BigEndian.AppendUint16(nil, f.id))
		frame.WriteByte(f.status)
		frame.WriteByte(vmess.OptionData)
		frame.WriteByte(vmess.NetworkUDP)
		if err := vmess.AddressSerializer.WriteAddrPort(&frame, f.destination); err != nil {
			return 0, err
		}
	}
	frame.Write(binary.BigEndian.AppendUint16(nil, uint16(len(f.payload))))
	frame.Write(f.payload)
	return frame.WriteTo(w)
}
