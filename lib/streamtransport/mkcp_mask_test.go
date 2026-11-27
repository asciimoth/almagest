package streamtransport

import (
	"bytes"
	"testing"
)

func TestMKCPMaskPacketOrder(t *testing.T) {
	const dns = `{"type":"mkcp-legacy","settings":{"header":"dns","value":"carrier.test"}}`
	const seeded = `{"type":"mkcp-legacy","settings":{"value":"seed"}}`
	stack, err := (Profile{MKCPMasks: "[" + dns + "," + seeded + "]"}).mkcpPacketMasks()
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := (Profile{MKCPMasks: "[" + seeded + "," + dns + "]"}).mkcpPacketMasks()
	if err != nil {
		t.Fatal(err)
	}
	packet := []byte("test payload")
	wire := stack.seal(packet)
	// The DNS transaction ID varies. The rest of the question is fixed.
	question := []byte("\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07carrier\x04test\x00\x00\x01\x00\x01")
	inner, err := stack.mkcpPacketMasks[1].aead.Open(nil, nil, wire, nil)
	if err != nil || len(inner) < 2 || !bytes.HasPrefix(inner[2:], question) {
		t.Fatal("the seeded mask must wrap the DNS header and its payload")
	}
	if reversed.open(bytes.Clone(wire)) != nil {
		t.Fatal("the reverse mask order accepted the packet")
	}
	for n := range len(wire) {
		if stack.open(bytes.Clone(wire[:n])) != nil {
			t.Fatalf("the mask stack accepted a truncated packet of %d bytes", n)
		}
	}
	if got := stack.open(wire); !bytes.Equal(got, packet) {
		t.Fatalf("decoded %q, want %q", got, packet)
	}

	wire = reversed.seal(packet)
	if !bytes.HasPrefix(wire[2:], question) {
		t.Fatal("the outer DNS mask must prefix the seeded packet")
	}
	if got := reversed.open(wire); !bytes.Equal(got, packet) {
		t.Fatalf("decoded %q, want %q", got, packet)
	}
}

func TestMKCPHeaderBytes(t *testing.T) {
	// The first two packets for each header follow Xray 26.11.9.
	for _, tc := range []struct {
		header, first, second string
	}{
		{"dtls", "\x17\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "\x17\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x01\x00\x11"},
		{"srtp", "\x00\x00\x00\x01", "\x00\x00\x00\x02"},
		{"utp", "\x00\x00\x00\x00", "\x00\x00\x00\x00"},
		{"wechat", "\xa1\x08\x00\x00\x00\x01\x00\x10\x11\x18\x30\x22\x30", "\xa1\x08\x00\x00\x00\x02\x00\x10\x11\x18\x30\x22\x30"},
		{"wireguard", "\x04\x00\x00\x00", "\x04\x00\x00\x00"},
	} {
		t.Run(tc.header, func(t *testing.T) {
			mask, _, err := newMKCPPacketMask(tc.header, "")
			if err != nil {
				t.Fatal(err)
			}
			masks := mkcpPacketMasks{mask}
			for _, header := range []string{tc.first, tc.second} {
				if packet := masks.seal([]byte("body")); string(packet) != header+"body" {
					t.Fatalf("got %x, want %x", packet, header+"body")
				}
			}
		})
	}
}

func TestMKCPOriginalPacket(t *testing.T) {
	body := []byte("abc")
	// FNV-1a of the big-endian payload length and the payload, followed by
	// the length and payload XORed with the preceding four wire bytes.
	wire := []byte{0x88, 0x40, 0x88, 0x3c, 0x88, 0x43, 0xe9, 0x5e, 0xeb}
	if got := sealMKCPOriginal(body); !bytes.Equal(got, wire) {
		t.Fatalf("encoded %x, want %x", got, wire)
	}
	if got := openMKCPOriginal(bytes.Clone(wire)); !bytes.Equal(got, body) {
		t.Fatalf("decoded %q, want %q", got, body)
	}
	wire[len(wire)-1] ^= 1
	if openMKCPOriginal(wire) != nil {
		t.Fatal("accepted a packet with a damaged checksum")
	}
}
