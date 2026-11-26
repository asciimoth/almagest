package streamtransport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	mkcpAck byte = iota
	mkcpData
	mkcpTerminate
	mkcpPing
)

const (
	mkcpMTU        = 1350
	mkcpDataHeader = 18
	mkcpPayload    = mkcpMTU - mkcpDataHeader
)

var errMKCPSeed = errors.New("mKCP requires a non-empty UTF-8 seed")

func validateMKCPSeed(seed string) error {
	if seed == "" || !utf8.ValidString(seed) {
		return errMKCPSeed
	}
	return nil
}

func mkcpMask(seed string) cipher.AEAD {
	key := sha256.Sum256([]byte(seed))
	block, _ := aes.NewCipher(key[:16])
	// Xray's seeded mkcp-legacy mask prefixes a random 12-byte nonce
	// to the AES-128-GCM ciphertext and its 16-byte authentication tag.
	mask, _ := cipher.NewGCMWithRandomNonce(block)
	return mask
}

type mkcpSegment struct {
	command      byte
	close        bool
	timestamp    uint32
	number       uint32
	receiveNext  uint32
	receiveLimit uint32
	acks, data   []byte
}

func parseMKCP(packet []byte) (uint16, []mkcpSegment) {
	if len(packet) < 4 {
		return 0, nil
	}
	conv := binary.BigEndian.Uint16(packet)
	var segments []mkcpSegment
	for len(packet) != 0 {
		if len(packet) < 4 || binary.BigEndian.Uint16(packet) != conv || packet[3] > 1 {
			return 0, nil
		}
		s := mkcpSegment{command: packet[2], close: packet[3] == 1}
		size := 16
		switch s.command {
		case mkcpData:
			if len(packet) < mkcpDataHeader {
				return 0, nil
			}
			s.timestamp = binary.BigEndian.Uint32(packet[4:])
			s.number = binary.BigEndian.Uint32(packet[8:])
			size = mkcpDataHeader + int(binary.BigEndian.Uint16(packet[16:]))
			if size <= mkcpDataHeader || size > len(packet) {
				return 0, nil
			}
			s.data = packet[mkcpDataHeader:size]
		case mkcpAck:
			if len(packet) < 17 {
				return 0, nil
			}
			s.receiveLimit = binary.BigEndian.Uint32(packet[4:])
			s.receiveNext = binary.BigEndian.Uint32(packet[8:])
			size = 17 + int(packet[16])*4
			if size > len(packet) {
				return 0, nil
			}
			s.acks = packet[17:size]
		case mkcpPing, mkcpTerminate:
			if len(packet) < size {
				return 0, nil
			}
			s.receiveNext = binary.BigEndian.Uint32(packet[8:])
		default:
			return 0, nil
		}
		segments = append(segments, s)
		packet = packet[size:]
	}
	return conv, segments
}

func (c *mkcpConn) header(command byte, size int) []byte {
	p := make([]byte, size)
	binary.BigEndian.PutUint16(p, c.conv)
	p[2] = command
	return p
}

func (c *mkcpConn) dataSegment(number, first, timestamp uint32, data []byte) []byte {
	p := c.header(mkcpData, mkcpDataHeader+len(data))
	binary.BigEndian.PutUint32(p[4:], timestamp)
	binary.BigEndian.PutUint32(p[8:], number)
	binary.BigEndian.PutUint32(p[12:], first)
	binary.BigEndian.PutUint16(p[16:], uint16(len(data)))
	copy(p[18:], data)
	return p
}

func (c *mkcpConn) ackSegment() []byte {
	// Xray accepts up to 128 selective ACKs per segment.
	p := c.header(mkcpAck, 17+4*len(c.incoming))
	binary.BigEndian.PutUint32(p[4:], c.receiveNext+mkcpWindow)
	binary.BigEndian.PutUint32(p[8:], c.receiveNext)
	binary.BigEndian.PutUint32(p[12:], c.ackTimestamp)
	p[16] = byte(len(c.incoming))
	n := 17
	for number := range c.incoming {
		binary.BigEndian.PutUint32(p[n:], number)
		n += 4
	}
	return p
}

func (c *mkcpConn) controlSegment(command byte, first uint32) []byte {
	p := c.header(command, 16)
	if command == mkcpTerminate {
		p[3] = 1
	}
	binary.BigEndian.PutUint32(p[4:], first)
	binary.BigEndian.PutUint32(p[8:], c.receiveNext)
	binary.BigEndian.PutUint32(p[12:], uint32(mkcpRetry.Milliseconds()))
	return p
}

func (c *mkcpConn) receive(segments []mkcpSegment) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished || !c.peerTerminatedAt.IsZero() {
		return
	}
	c.lastInput = time.Now()
	for _, s := range segments {
		switch s.command {
		case mkcpData:
			if s.number-c.receiveNext < mkcpWindow && c.incoming[s.number] == nil {
				c.incoming[s.number] = slices.Clone(s.data)
			}
			c.ackTimestamp = s.timestamp
			c.ackPending = true
		case mkcpTerminate, mkcpAck, mkcpPing:
			if s.receiveNext-c.sendBase <= c.sendNext-c.sendBase {
				for ; c.sendBase != s.receiveNext; c.sendBase++ {
					delete(c.outgoing, c.sendBase)
				}
			}
			for a := s.acks; len(a) > 0; a = a[4:] {
				delete(c.outgoing, binary.BigEndian.Uint32(a))
			}
			for c.sendBase != c.sendNext && c.outgoing[c.sendBase].data == nil {
				c.sendBase++
			}
			if s.command == mkcpAck && int32(s.receiveLimit-c.sendLimit) > 0 {
				c.sendLimit = s.receiveLimit
			}
		}
		if s.command == mkcpTerminate {
			c.peerTerminatedAt = c.lastInput
		} else if s.close {
			// Xray may set Close on data that arrived ahead of an older
			// segment. Continue reading until it sends Terminate.
			c.peerClosing = true
		}
	}
	c.signalLocked()
}
