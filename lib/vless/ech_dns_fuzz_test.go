package vless

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"testing"
	"testing/iotest"

	"github.com/miekg/dns"
)

func FuzzVLESSDoHResponse(f *testing.F) {
	const dnsMessage = "application/dns-message"
	f.Add(uint16(200), dnsMessage, uint32(15), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), "Application/DNS-Message; charset=binary", ^uint32(0), uint8(1), []byte("dns"), uint32(dns.MaxMsgSize), false)
	f.Add(uint16(200), dnsMessage, uint32(0), uint8(2), []byte("dns"), uint32(dns.MaxMsgSize+2), false)
	f.Add(uint16(200), dnsMessage, uint32(42), uint8(3), []byte("dns"), uint32(0), true)
	f.Add(uint16(200), dnsMessage, uint32(42), uint8(3), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), dnsMessage+"; broken", uint32(0), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(200), "text/html", uint32(0), uint8(0), []byte("dns"), uint32(0), false)
	f.Add(uint16(302), dnsMessage, uint32(0), uint8(0), []byte("dns"), uint32(0), false)

	f.Fuzz(func(t *testing.T, status uint16, contentType string, age uint32, ageForm uint8, data []byte, minSize uint32, failRead bool) {
		if len(contentType) > 512 || len(data) > 4096 {
			return
		}
		data = repeatFuzzPayload(data, int(minSize%(dns.MaxMsgSize+3)))
		source := bytes.NewReader(data)
		var body io.Reader = source
		if failRead {
			body = io.MultiReader(source, iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		resp := &http.Response{
			StatusCode: int(status),
			Header:     http.Header{"Content-Type": {contentType}},
			Body:       io.NopCloser(body),
		}
		wantAge := age
		switch ageForm % 4 {
		case 0:
			resp.Header.Set("Age", strconv.FormatUint(uint64(age), 10))
		case 1:
			resp.Header.Set("Age", "00"+strconv.FormatUint(uint64(age), 10))
		case 2:
			wantAge = 0
		case 3:
			resp.Header.Set("Age", "invalid")
			wantAge = 0
		}

		reply, gotAge, err := readDoHResponse(resp)
		media, _, mediaErr := mime.ParseMediaType(contentType)
		validHeader := status == http.StatusOK && mediaErr == nil && media == dnsMessage
		if validHeader && len(data) <= dns.MaxMsgSize && !failRead {
			if err != nil || !bytes.Equal(reply, data) || gotAge != wantAge || source.Len() != 0 {
				t.Fatalf("DoH reply = %d bytes, age %d, %v; want %d bytes and age %d", len(reply), gotAge, err, len(data), wantAge)
			}
			return
		}
		if err == nil || reply != nil || gotAge != 0 {
			t.Fatalf("rejected DoH response returned %d bytes, age %d, %v", len(reply), gotAge, err)
		}
		if !validHeader && source.Len() != len(data) {
			t.Fatal("read the body before validating the DoH response headers")
		}
		if validHeader && len(data) > dns.MaxMsgSize && len(data)-source.Len() != dns.MaxMsgSize+1 {
			t.Fatal("read beyond the DoH body size check")
		}
		if validHeader && len(data) <= dns.MaxMsgSize && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("body read failure returned %v", err)
		}
	})
}
