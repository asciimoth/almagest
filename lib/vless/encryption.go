package vless

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/metacubex/mihomo/transport/vless/encryption"
)

const encMethod = "mlkem768x25519plus"

// The backend sleeps between padding fragments. Bound the total delay so a
// stopped worker can finish even when its carrier closes during a sleep.
const maxPaddingDelayMS = 1000
const maxPaddingLength = 18 + 65535

// Xray treats fields shorter than 20 bytes as padding blocks.
const maxPaddingBlockLength = 19

func validateEncryptionProfile(fields []string, server bool) error {
	if len(fields) < 3 || fields[0] != encMethod {
		return errors.New("invalid VLESS encryption method")
	}
	switch fields[1] {
	case "native", "xorpub", "random":
	default:
		return errors.New("invalid VLESS encryption mode")
	}
	if server {
		if _, err := ticketLifetime(fields[2]); err != nil {
			return err
		}
	} else if fields[2] != "1rtt" && fields[2] != "0rtt" {
		return errors.New("invalid VLESS session mode")
	}
	return validateEncryptionPadding(fields[3:])
}

// ticketLifetime returns the upper bound encoded in the two-byte ticket field.
func ticketLifetime(field string) (uint64, error) {
	lifetime, ok := strings.CutSuffix(field, "s")
	from, to, ranged := strings.Cut(lifetime, "-")
	minimum, err := strconv.ParseUint(from, 10, 16)
	if !ok || err != nil {
		return 0, errors.New("invalid VLESS ticket lifetime")
	}
	if !ranged {
		return minimum, nil
	}
	maximum, err := strconv.ParseUint(to, 10, 16)
	if err != nil || maximum < minimum {
		return 0, errors.New("invalid VLESS ticket lifetime range")
	}
	return maximum, nil
}

func validateEncryptionPadding(padding []string) error {
	if len(padding) != 0 && len(padding)%2 == 0 {
		return errors.New("VLESS padding must end with a length")
	}
	var totalLength, totalDelay uint64
	for i, block := range padding {
		parts := strings.Split(block, "-")
		if len(parts) != 3 || len(block) > maxPaddingBlockLength {
			return errors.New("invalid VLESS padding block")
		}
		chance, e1 := strconv.ParseUint(parts[0], 10, 8)
		low, e2 := strconv.ParseUint(parts[1], 10, 32)
		high, e3 := strconv.ParseUint(parts[2], 10, 32)
		if e1 != nil || e2 != nil || e3 != nil || chance > 100 || low > high {
			return errors.New("invalid VLESS padding range")
		}
		if i == 0 && (chance != 100 || low < 35) {
			return errors.New("first VLESS padding block requires 100 percent and at least 35 bytes")
		}
		if i%2 == 0 {
			totalLength += high
		} else {
			totalDelay += high
		}
		if totalLength > maxPaddingLength || totalDelay > maxPaddingDelayMS {
			return errors.New("VLESS padding exceeds the length or delay limit")
		}
	}
	return nil
}

func encryptionKey(key string, kemSize int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil || (len(raw) != 32 && len(raw) != kemSize) || strings.ContainsAny(key, "\r\n") {
		return nil, errors.New("invalid VLESS encryption key")
	}
	return raw, nil
}

// Mihomo compares each parsed threshold with a draw from 0 through 99 using
// >=. Lower the threshold by one to give explicitly configured percentages
// their exact meaning, including 0%. Empty slices still use backend defaults.
func setPaddingProbabilityThresholds(lengths, delays [][3]int) {
	for i := range lengths {
		lengths[i][0]--
	}
	for i := range delays {
		delays[i][0]--
	}
}

func (c config) encryptionClient() (*encryption.ClientInstance, error) {
	if c.encryption == "none" {
		return nil, nil
	}
	fields := strings.Split(c.encryption, ".")
	if len(fields) < 4 {
		return nil, errors.New("invalid VLESS encryption profile")
	}
	// Xray puts optional padding blocks before the ordered public keys.
	firstKey := 3
	for firstKey < len(fields) && len(fields[firstKey]) <= maxPaddingBlockLength {
		firstKey++
	}
	if err := validateEncryptionProfile(fields[:firstKey], false); err != nil {
		return nil, err
	}
	if firstKey == len(fields) {
		return nil, errors.New("VLESS encryption requires a public key")
	}
	for _, key := range fields[firstKey:] {
		if _, err := encryptionKey(key, encryption.MLKEM768ClientLength); err != nil {
			return nil, err
		}
	}
	instance, err := encryption.NewClient(c.encryption)
	if err != nil {
		return nil, errors.New("invalid VLESS encryption settings")
	}
	setPaddingProbabilityThresholds(instance.PaddingLens, instance.PaddingGaps)
	return instance, nil
}

func (c config) decryptionKeySequence(base *nodekit.Base) (string, error) {
	if c.decryption == "none" {
		return "", nil
	}
	keys, ok := nodeSecret(base, c.decryptionSecret)
	if !ok {
		return "", errors.New("VLESS decryption key unavailable")
	}
	for key := range strings.SplitSeq(keys, ".") {
		if _, err := encryptionKey(key, encryption.MLKEM768SeedLength); err != nil {
			return "", errors.New("invalid VLESS decryption key")
		}
	}
	return keys, nil
}

func (c config) decryptionServer(base *nodekit.Base) (*encryption.ServerInstance, string, error) {
	keys, err := c.decryptionKeySequence(base)
	if err != nil || keys == "" {
		return nil, "", err
	}
	instance, err := encryption.NewServer(c.decryption + "." + keys)
	if err != nil {
		return nil, "", errors.New("invalid VLESS decryption settings")
	}
	setPaddingProbabilityThresholds(instance.PaddingLens, instance.PaddingGaps)
	return instance, keys, nil
}

// Each peer can write its entire hello before it reads the other peer's
// padding. Read ahead during the handshake so two writes can cross even on
// a graph connection with no socket buffer. After the hello, reads go
// directly to the carrier once the buffered bytes have been consumed.
type encryptionHelloConn struct {
	net.Conn
	ready    *sync.Cond
	pending  bytes.Buffer
	received int
	limit    int
	done     bool
	err      error
}

func newEncryptionHelloConn(conn net.Conn, relaysLength int) *encryptionHelloConn {
	// In addition to the client's relay sequence, allow room for the peer's
	// ephemeral key exchange, ticket, framing and padding.
	c := &encryptionHelloConn{Conn: conn, ready: sync.NewCond(new(sync.Mutex)), limit: maxPaddingLength + 4096 + relaysLength}
	go c.readHello()
	return c
}

func (c *encryptionHelloConn) readHello() {
	var chunk [4096]byte
	c.ready.L.Lock()
	defer c.ready.L.Unlock()
	for c.received < c.limit && c.err == nil {
		size := min(len(chunk), c.limit-c.received)
		c.ready.L.Unlock()
		n, err := c.Conn.Read(chunk[:size])
		c.ready.L.Lock()
		c.pending.Write(chunk[:n])
		c.received += n
		c.err = err
		c.ready.Signal()
	}
	c.done = true
	if c.pending.Len() == 0 {
		c.pending = bytes.Buffer{}
	}
	c.ready.Broadcast()
}

// The client backend leaves peer padding for its first application read.
// Let the peer finish sending those bytes while the client writes its request.
func (c *encryptionHelloConn) finish(padding int) {
	c.ready.L.Lock()
	c.limit = c.received - c.pending.Len() + padding
	c.ready.L.Unlock()
}

func (c *encryptionHelloConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.ready.L.Lock()
	for c.pending.Len() == 0 && !c.done {
		c.ready.Wait()
	}
	if c.pending.Len() != 0 {
		n, err := c.pending.Read(p)
		if c.done && c.pending.Len() == 0 {
			c.pending = bytes.Buffer{}
		}
		c.ready.L.Unlock()
		return n, err
	}
	err := c.err
	c.err = nil
	c.ready.L.Unlock()
	if err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c *encryptionHelloConn) CloseWrite() error { return closeWrite(c.Conn) }

// Xray's record writer advances an AEAD nonce on every write. A network client
// can write from multiple goroutines on the same connection.
type encryptedStream struct {
	*encryption.CommonConn
	writes      sync.Mutex
	writeClosed bool
	// Only a resumed client stream has a ticket awaiting peer confirmation.
	pendingTicket atomic.Pointer[encryption.ClientInstance]
}

func newEncryptedClientStream(carrier net.Conn, client *encryption.ClientInstance) (*encryptedStream, error) {
	hello := newEncryptionHelloConn(carrier, 0)
	conn, err := client.Handshake(hello)
	if err != nil {
		return nil, err
	}
	hello.finish(len(conn.PeerPadding))
	return &encryptedStream{CommonConn: conn}, nil
}

func (c *encryptedStream) discardUnconfirmedTicket() {
	client := c.pendingTicket.Swap(nil)
	if client == nil {
		return
	}
	client.RWLock.Lock()
	defer client.RWLock.Unlock()
	// A concurrent full handshake can install a newer ticket. The backend
	// prefixes each resumed connection's UnitedKey with the ticket's PfsKey.
	if bytes.HasPrefix(c.UnitedKey, client.PfsKey) {
		client.Expire = time.Time{}
	}
}

func (c *encryptedStream) Read(p []byte) (int, error) {
	n, err := c.CommonConn.Read(p)
	if n > 0 {
		c.pendingTicket.Store(nil)
	} else if err != nil {
		// A server that disables tickets may close without a rejection record.
		c.discardUnconfirmedTicket()
	}
	return n, err
}

func (c *encryptedStream) Close() error {
	// Local shutdown can interrupt a read or write before peer confirmation.
	// Keep the shared ticket available to other dials.
	c.pendingTicket.Store(nil)
	return c.CommonConn.Close()
}

func (c *encryptedStream) Write(p []byte) (int, error) {
	c.writes.Lock()
	defer c.writes.Unlock()
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	// CommonConn returns zero if any record in a multi-record write fails.
	// Submit one record at a time to keep the count of completed payload bytes.
	written := 0
	for written < len(p) {
		end := written + min(len(p)-written, 8192)
		n, err := c.CommonConn.Write(p[written:end])
		if err != nil {
			c.discardUnconfirmedTicket()
			// The nonce advanced even if the carrier accepted only a partial record.
			_ = c.Close()
			return written, err
		}
		written += n
	}
	return written, nil
}

func (c *encryptedStream) CloseWrite() error {
	c.writes.Lock()
	defer c.writes.Unlock()
	carrier := c.Conn
	if xor, ok := carrier.(*encryption.XorConn); ok {
		carrier = xor.Conn
	}
	if err := closeWrite(carrier); err != nil {
		return err
	}
	c.writeClosed = true
	return nil
}
