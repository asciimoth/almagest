package vless

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/vless/encryption"
)

func TestEncryptedReadResumesPartialRecord(t *testing.T) {
	client, relay := net.Pipe()
	sender, capture := net.Pipe()
	for _, c := range []net.Conn{client, relay, sender, capture} {
		t.Cleanup(func() { _ = c.Close() })
	}
	key := make([]byte, 32)
	tx := &encryption.CommonConn{Conn: sender, AEAD: encryption.NewAEAD(nil, key, false)}
	rx := withReadDeadline(&encryptedStream{CommonConn: &encryption.CommonConn{Conn: client, PeerAEAD: encryption.NewAEAD(nil, key, false)}})
	// Capture one complete record, then deliver its first two bytes separately.
	go func() { _, _ = tx.Write([]byte("reply")); _ = sender.Close() }()
	record, err := io.ReadAll(capture)
	if err != nil || len(record) <= 2 {
		t.Fatal("missing record", err)
	}
	read := make(chan error, 1)
	var got [5]byte
	go func() { _, err := io.ReadFull(rx, got[:]); read <- err }()
	if err := relay.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := relay.Write(record[:2]); err != nil {
		t.Fatal(err)
	}
	if err := rx.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial record: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("deadline did not interrupt the read")
	}
	if err := rx.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = relay.Write(record[2:]) }()
	if _, err := io.ReadFull(rx, got[:]); err != nil || string(got[:]) != "reply" {
		t.Fatalf("resumed read = %q, %v", got, err)
	}
}

func TestEncryptedWriteCountsCompleteRecords(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close() //nolint:errcheck
	defer b.Close() //nolint:errcheck
	key := make([]byte, 32)
	tx := &encryptedStream{CommonConn: &encryption.CommonConn{Conn: a, AEAD: encryption.NewAEAD(nil, key, false)}}
	rx := &encryption.CommonConn{Conn: b, PeerAEAD: encryption.NewAEAD(nil, key, false)}
	received := make(chan int, 1)
	go func() {
		data := make([]byte, 32<<10)
		n, _ := rx.Read(data)
		_ = b.Close()
		received <- n
	}()
	data := make([]byte, 32<<10)
	n, err := tx.Write(data)
	if got := <-received; err == nil || n != got || n == 0 || n >= len(data) {
		t.Fatalf("write = %d, %v; peer received %d bytes", n, err, got)
	}
}
