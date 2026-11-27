package streamtransport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	randv2 "math/rand/v2"
	"net"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

// QUICPacketProfile selects the V2Fly UDP framing around each QUIC datagram.
type QUICPacketProfile struct {
	Security, Key, HeaderType string
}

func (p QUICPacketProfile) active() QUICPacketProfile {
	if p.Security == "none" || p.Security == "" {
		p.Security, p.Key = "", ""
	}
	if p.HeaderType == "none" {
		p.HeaderType = ""
	}
	return p
}

func (p QUICPacketProfile) headerSize() (int, error) {
	switch p.HeaderType {
	case "", "none":
		return 0, nil
	case "srtp", "utp", "wireguard":
		return 4, nil
	case "dtls", "wechat-video":
		return 13, nil
	default:
		return 0, errors.New("unsupported QUIC packet header type")
	}
}

func (p QUICPacketProfile) validate() error {
	if _, err := p.headerSize(); err != nil {
		return err
	}
	switch p.Security {
	case "", "none":
		return nil
	case "aes-128-gcm", "chacha20-poly1305":
		if !utf8.ValidString(p.Key) {
			return errors.New("invalid QUIC packet key text")
		}
		return nil
	default:
		return errors.New("unsupported QUIC packet security")
	}
}

type quicPacketCodec struct {
	aead       cipher.AEAD
	headerType string
	headerSize int
}

func (p QUICPacketProfile) codec() (quicPacketCodec, error) {
	if err := p.validate(); err != nil {
		return quicPacketCodec{}, err
	}
	p = p.active()
	size, _ := p.headerSize()
	codec := quicPacketCodec{headerType: p.HeaderType, headerSize: size}
	var err error
	if p.Security != "" {
		// V2Fly hashes the key and salt as one byte string.
		key := sha256.Sum256([]byte(p.Key + "v2ray-quic-salt"))
		if p.Security == "aes-128-gcm" {
			block, _ := aes.NewCipher(key[:16])
			codec.aead, err = cipher.NewGCM(block)
		} else {
			codec.aead, err = chacha20poly1305.New(key[:])
		}
	}
	return codec, err
}

func (c quicPacketCodec) active() bool { return c.aead != nil || c.headerSize != 0 }

func (c quicPacketCodec) wrap(socket net.PacketConn) net.PacketConn {
	if !c.active() {
		return socket
	}
	id := uint16(randv2.Uint32())
	p := &quicPacketConn{PacketConn: socket, quicPacketCodec: c, id: id, length: 17}
	if c.headerType == "srtp" || c.headerType == "wechat-video" {
		p.sequence = uint32(id)
	}
	return p
}

type quicPacketConn struct {
	net.PacketConn
	quicPacketCodec
	id       uint16
	writeMu  sync.Mutex
	sequence uint32
	length   uint16
}

const quicWechatSuffix = "\x00\x10\x11\x18\x30\x22\x30"

func (p *quicPacketConn) writeHeader(header []byte) {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	switch p.headerType {
	case "srtp":
		p.sequence++
		binary.BigEndian.PutUint16(header, 0xb5e8)
		binary.BigEndian.PutUint16(header[2:], uint16(p.sequence))
	case "utp":
		binary.BigEndian.PutUint16(header, p.id)
		header[2] = 1
	case "wechat-video":
		p.sequence++
		header[0], header[1] = 0xa1, 0x08
		binary.BigEndian.PutUint32(header[2:], p.sequence)
		copy(header[6:], quicWechatSuffix)
	case "dtls":
		header[0], header[1], header[2] = 23, 254, 253
		binary.BigEndian.PutUint16(header[3:], p.id)
		binary.BigEndian.PutUint32(header[7:], p.sequence)
		p.sequence++
		binary.BigEndian.PutUint16(header[11:], p.length)
		p.length += 17
		if p.length > 100 {
			p.length -= 50
		}
	case "wireguard":
		header[0] = 4
	}
}

func (p *quicPacketConn) matchesHeader(header []byte) bool {
	// Check fixed header bytes in addition to the header length.
	switch p.headerType {
	case "srtp":
		return header[0] == 0xb5 && header[1] == 0xe8
	case "utp":
		return header[2] == 1 && header[3] == 0
	case "wechat-video":
		return header[0] == 0xa1 && header[1] == 0x08 && string(header[6:]) == quicWechatSuffix
	case "dtls":
		return header[0] == 23 && header[1] == 254 && header[2] == 253 && header[5] == 0 && header[6] == 0
	case "wireguard":
		return binary.BigEndian.Uint32(header) == 0x04000000
	default:
		return true
	}
}

func (p *quicPacketConn) WriteTo(packet []byte, addr net.Addr) (int, error) {
	size, capacity := p.headerSize, p.headerSize+len(packet)
	if p.aead != nil {
		size += p.aead.NonceSize()
		capacity += p.aead.NonceSize() + p.aead.Overhead()
	}
	wire := make([]byte, size, capacity)
	if p.headerSize > 0 {
		p.writeHeader(wire[:p.headerSize])
	}
	if p.aead == nil {
		wire = append(wire, packet...)
	} else {
		nonce := wire[p.headerSize:]
		_, _ = rand.Read(nonce)
		wire = p.aead.Seal(wire, nonce, packet, nil)
	}
	n, err := p.PacketConn.WriteTo(wire, addr)
	if err != nil {
		return 0, err
	}
	if n != len(wire) {
		return 0, io.ErrShortWrite
	}
	return len(packet), nil
}

func (p *quicPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	overhead := p.headerSize
	if p.aead != nil {
		overhead += p.aead.NonceSize() + p.aead.Overhead()
	}
	// An extra byte detects datagrams that the socket truncated.
	wire := make([]byte, len(packet)+overhead+1)
	for {
		n, addr, err := p.PacketConn.ReadFrom(wire)
		if err != nil {
			return 0, addr, err
		}
		if n <= overhead || n == len(wire) || !p.matchesHeader(wire[:p.headerSize]) {
			continue
		}
		payload := wire[p.headerSize:n]
		if p.aead == nil {
			return copy(packet, payload), addr, nil
		}
		nonce := payload[:p.aead.NonceSize()]
		decoded, err := p.aead.Open(packet[:0], nonce, payload[len(nonce):], nil)
		if err == nil {
			return len(decoded), addr, nil
		}
	}
}
