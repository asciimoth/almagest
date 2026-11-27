package streamtransport

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"
)

const (
	mkcpLegacy           = "mkcp-legacy"
	mkcpDefaultDNSDomain = "www.baidu.com"
	mkcpOriginalOverhead = 6
	salamanderSaltSize   = 8
)

var errMKCPSeed = errors.New("mKCP requires a non-empty UTF-8 seed")

// MKCPMask is one UDP FinalMask entry in an Xray mKCP profile.
type MKCPMask struct {
	Type     string `json:"type"`
	Settings struct {
		Header    string            `json:"header,omitempty"`
		Value     string            `json:"value,omitempty"`
		Password  string            `json:"password,omitempty"`
		Domains   []xdnsDomainGroup `json:"domains,omitempty"`
		Resolvers []xdnsResolver    `json:"resolvers,omitempty"`
	} `json:"settings"`
}

// MKCPMaskList returns the explicit masks, or one legacy mask using MKCPSeed.
func (p Profile) MKCPMaskList() ([]MKCPMask, error) {
	if strings.TrimSpace(p.MKCPMasks) == "" {
		mask := MKCPMask{Type: mkcpLegacy}
		mask.Settings.Value = p.MKCPSeed
		return []MKCPMask{mask}, nil
	}
	var masks []MKCPMask
	dec := json.NewDecoder(strings.NewReader(p.MKCPMasks))
	dec.DisallowUnknownFields()
	if !utf8.ValidString(p.MKCPMasks) || dec.Decode(&masks) != nil || dec.Decode(new(any)) != io.EOF || len(masks) == 0 {
		return nil, errors.New("mKCP masks must be a non-empty JSON array of UDP masks")
	}
	return masks, nil
}

func (p Profile) activeMKCPMasks() string {
	masks, err := p.MKCPMaskList()
	if err != nil {
		return p.MKCPMasks
	}
	for i := range masks {
		settings := &masks[i].Settings
		switch masks[i].Type {
		case mkcpLegacy:
			settings.Header = strings.ToLower(settings.Header)
			switch settings.Header {
			case "":
			case "dns":
				if settings.Value == "" {
					settings.Value = mkcpDefaultDNSDomain
				}
			default:
				settings.Value = ""
			}
		case "xdns":
			profile, err := newXDNSProfile(masks[i])
			if err != nil {
				return p.MKCPMasks
			}
			// Compare the effective DNS settings. Share links use the
			// original fields, with their grouping and spelling intact.
			settings.Domains = make([]xdnsDomainGroup, 0, len(profile.domains))
			for _, domain := range profile.domains {
				settings.Domains = append(settings.Domains, xdnsDomainGroup{
					Names: []string{domain.name}, LenLimit: domain.lenLimit,
					LabelLimit: domain.labelLimit, EDNS0: domain.edns0,
				})
			}
			if profile.resolver != "" {
				endpoint := url.URL{Scheme: "udp", Host: profile.resolver}
				settings.Resolvers = []xdnsResolver{{Addrs: []string{endpoint.String()}}}
			}
		}
	}
	encoded, _ := json.Marshal(masks)
	return string(encoded)
}

type mkcpPacketMask struct {
	aead     cipher.AEAD
	header   []byte
	kind     string
	password string
	seq      uint32
	length   uint16
}

type mkcpPacketMasks []mkcpPacketMask

type mkcpMaskStack struct {
	mkcpPacketMasks
	xdns     *xdnsProfile
	overhead int
}

func (p Profile) mkcpPacketMasks() (mkcpMaskStack, error) {
	settings, err := p.MKCPMaskList()
	if err != nil {
		return mkcpMaskStack{}, err
	}
	var stack mkcpMaskStack
	for i, entry := range settings {
		s := entry.Settings
		var mask mkcpPacketMask
		var overhead int
		var err error
		switch entry.Type {
		case mkcpLegacy:
			if s.Password != "" || s.Domains != nil || s.Resolvers != nil {
				err = errors.New("invalid legacy mask settings")
			} else {
				mask, overhead, err = newMKCPPacketMask(strings.ToLower(s.Header), s.Value)
			}
		case "salamander":
			switch {
			case len(s.Password) < 4:
				err = errors.New("salamander requires a password of at least 4 bytes")
			case s.Header != "" || s.Value != "" || s.Domains != nil || s.Resolvers != nil:
				err = errors.New("invalid Salamander settings")
			}
			mask.password, overhead = s.Password, salamanderSaltSize
		case "xdns":
			if i != len(settings)-1 {
				err = errors.New("xdns must be the outermost UDP mask")
			} else {
				stack.xdns, err = newXDNSProfile(entry)
			}
		default:
			err = errors.New("unsupported UDP mask type")
		}
		if err != nil {
			return mkcpMaskStack{}, fmt.Errorf("mKCP mask %d: %w", i+1, err)
		}
		if entry.Type != "xdns" {
			stack.mkcpPacketMasks = append(stack.mkcpPacketMasks, mask)
			stack.overhead += overhead
		}
	}
	if mkcpMTU+stack.overhead > mkcpMaxDatagram ||
		stack.xdns != nil && stack.xdns.clientMTU()-stack.overhead < mkcpDataHeader+1 {
		return mkcpMaskStack{}, errors.New("mKCP mask stack exceeds the UDP packet size limit")
	}
	return stack, nil
}

func newMKCPPacketMask(header, value string) (mkcpPacketMask, int, error) {
	mask := mkcpPacketMask{kind: header}
	switch header {
	case "":
		if !utf8.ValidString(value) {
			return mask, 0, errMKCPSeed
		}
		if value == "" {
			return mask, mkcpOriginalOverhead, nil
		}
		key := sha256.Sum256([]byte(value))
		block, _ := aes.NewCipher(key[:16])
		mask.aead, _ = cipher.NewGCMWithRandomNonce(block)
		return mask, mask.aead.Overhead(), nil
	case "dns":
		var err error
		mask.header, err = mkcpDNSHeader(value)
		return mask, len(mask.header), err
	case "dtls":
		mask.header = []byte{23, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	case "srtp", "utp":
		mask.header = make([]byte, 4)
	case "wechat":
		mask.header = []byte{0xa1, 0x08, 0, 0, 0, 0, 0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30}
	case "wireguard":
		mask.header = []byte{4, 0, 0, 0}
	default:
		return mask, 0, fmt.Errorf("unsupported legacy header %q", header)
	}
	return mask, len(mask.header), nil
}

func mkcpDNSHeader(domain string) ([]byte, error) {
	if domain == "" {
		domain = mkcpDefaultDNSDomain
	}
	name := []byte{0}
	label := 0
	escaped := false
	for i := range len(domain) {
		b := domain[i]
		switch {
		case !escaped && b == '\\':
			escaped = true
			continue
		case !escaped && b == '.':
			name = append(name, 0)
			label = len(name) - 1
		default:
			name = append(name, b)
			escaped = false
			n := len(name) - label - 1
			if n > 63 {
				return nil, errors.New("mKCP DNS header label exceeds 63 bytes")
			}
			name[label] = byte(n)
		}
		if len(name) >= 255 {
			return nil, errors.New("mKCP DNS header name exceeds 255 bytes")
		}
	}
	if escaped {
		return nil, errors.New("mKCP DNS header has an incomplete domain escape")
	}
	header := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	header = append(header, name...)
	return append(header, 0, 0, 1, 0, 1), nil
}

func (m mkcpPacketMasks) seal(packet []byte) []byte {
	// Xray lists masks from the innermost to the outermost layer.
	for i := range m {
		mask := &m[i]
		switch {
		case mask.aead != nil:
			packet = mask.aead.Seal(nil, nil, packet, nil)
		case mask.password != "":
			wire := make([]byte, salamanderSaltSize+len(packet))
			_, _ = cryptorand.Read(wire[:salamanderSaltSize])
			copy(wire[salamanderSaltSize:], packet)
			salamanderXOR(mask.password, wire)
			packet = wire
		case mask.header != nil:
			wire := make([]byte, len(mask.header)+len(packet))
			header := wire[:len(mask.header)]
			copy(header, mask.header)
			switch mask.kind {
			case "dns":
				binary.BigEndian.PutUint16(header, uint16(rand.Uint32()))
			case "dtls":
				binary.BigEndian.PutUint32(header[7:], mask.seq)
				mask.seq++
				binary.BigEndian.PutUint16(header[11:], mask.length)
				mask.length += 17
				if mask.length > 100 {
					mask.length -= 50
				}
			case "srtp":
				mask.seq++
				binary.BigEndian.PutUint16(header[2:], uint16(mask.seq))
			case "wechat":
				mask.seq++
				binary.BigEndian.PutUint32(header[2:], mask.seq)
			}
			copy(wire[len(header):], packet)
			packet = wire
		default:
			packet = sealMKCPOriginal(packet)
		}
	}
	return packet
}

func (m mkcpPacketMasks) open(packet []byte) []byte {
	for i := len(m) - 1; i >= 0; i-- {
		mask := &m[i]
		switch {
		case mask.aead != nil:
			var err error
			packet, err = mask.aead.Open(packet[:0], nil, packet, nil)
			if err != nil {
				return nil
			}
		case mask.password != "":
			if len(packet) <= salamanderSaltSize {
				return nil
			}
			salamanderXOR(mask.password, packet)
			packet = packet[salamanderSaltSize:]
		case mask.header != nil:
			// Legacy headers have no checksum. Xray strips their fixed length.
			if len(packet) < len(mask.header) {
				return nil
			}
			packet = packet[len(mask.header):]
		default:
			packet = openMKCPOriginal(packet)
			if packet == nil {
				return nil
			}
		}
	}
	return packet
}

func salamanderXOR(password string, packet []byte) {
	key := blake2b.Sum256(append([]byte(password), packet[:salamanderSaltSize]...))
	for i := range packet[salamanderSaltSize:] {
		packet[salamanderSaltSize+i] ^= key[i%len(key)]
	}
}

func sealMKCPOriginal(packet []byte) []byte {
	wire := make([]byte, mkcpOriginalOverhead+len(packet))
	binary.BigEndian.PutUint16(wire[4:], uint16(len(packet)))
	copy(wire[mkcpOriginalOverhead:], packet)
	binary.BigEndian.PutUint32(wire, mkcpChecksum(wire[4:]))
	for i := 4; i < len(wire); i++ {
		wire[i] ^= wire[i-4]
	}
	return wire
}

func openMKCPOriginal(packet []byte) []byte {
	if len(packet) < mkcpOriginalOverhead {
		return nil
	}
	for i := len(packet) - 1; i >= 4; i-- {
		packet[i] ^= packet[i-4]
	}
	if int(binary.BigEndian.Uint16(packet[4:])) != len(packet)-mkcpOriginalOverhead ||
		binary.BigEndian.Uint32(packet) != mkcpChecksum(packet[4:]) {
		return nil
	}
	return packet[mkcpOriginalOverhead:]
}

func mkcpChecksum(packet []byte) uint32 {
	sum := fnv.New32a()
	_, _ = sum.Write(packet)
	return sum.Sum32()
}
