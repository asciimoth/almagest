package vless

import (
	"errors"
	"strings"
	"sync"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/metacubex/mihomo/transport/vless/encryption"
)

const encPrefix = "mlkem768x25519plus.native.1rtt."
const decryptionProfile = "mlkem768x25519plus.native.0s"

func (c config) encryptionClient() (*encryption.ClientInstance, error) {
	if c.encryption == "none" {
		return nil, nil
	}
	key, ok := strings.CutPrefix(c.encryption, encPrefix)
	if _, err := decodeKey(key); !ok || err != nil {
		return nil, errors.New("select native 1-RTT encryption with one X25519 public key")
	}
	instance, err := encryption.NewClient(c.encryption)
	if err != nil {
		return nil, errors.New("invalid VLESS encryption settings")
	}
	return instance, nil
}

func (c config) decryptionServer(base *nodekit.Base) (*encryption.ServerInstance, string, error) {
	if c.decryption == "none" {
		return nil, "", nil
	}
	key, ok := nodeSecret(base, c.decryptionSecret)
	if !ok {
		return nil, "", errors.New("VLESS decryption key unavailable")
	}
	if _, err := decodeKey(key); err != nil {
		return nil, "", errors.New("invalid VLESS decryption key")
	}
	instance, err := encryption.NewServer(decryptionProfile + "." + key)
	if err != nil {
		return nil, "", errors.New("invalid VLESS decryption settings")
	}
	return instance, key, nil
}

// Xray's record writer advances an AEAD nonce on every write. A network client
// can write from multiple goroutines on the same connection.
type encryptedStream struct {
	*encryption.CommonConn
	writes sync.Mutex
}

func (c *encryptedStream) Write(p []byte) (int, error) {
	c.writes.Lock()
	defer c.writes.Unlock()
	// CommonConn returns zero if any record in a multi-record write fails.
	// Submit one record at a time to keep the count of completed payload bytes.
	written := 0
	for written < len(p) {
		end := written + min(len(p)-written, 8192)
		n, err := c.CommonConn.Write(p[written:end])
		if err != nil {
			// The nonce advanced even if the carrier accepted only a partial record.
			_ = c.Close()
			return written, err
		}
		written += n
	}
	return written, nil
}

func (c *encryptedStream) CloseWrite() error { return closeWrite(c.Conn) }
