package vless

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Absent lists use the scalar fields from existing listener profiles.
func (c config) listenerNames() []string {
	if c.serverNames == nil {
		return []string{c.serverName}
	}
	return c.serverNames
}

func (c config) listenerIDs() []string {
	if c.shortIDs == nil {
		return []string{c.shortID}
	}
	return c.shortIDs
}

func realityList(raw any) ([]string, error) {
	switch values := raw.(type) {
	case []string:
		return append([]string{}, values...), nil
	case []any:
		result := make([]string, len(values))
		for i, value := range values {
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("expected a list of strings")
			}
			result[i] = s
		}
		return result, nil
	case string: // Multiline form. Two quotes identify an explicit empty ID.
		fields := nodekit.SplitListText(values)
		for i, field := range fields {
			if field == `""` {
				fields[i] = ""
			}
		}
		return fields, nil
	default:
		return nil, errors.New("expected a list of strings")
	}
}

func formatRealityList(values []string) string {
	lines := slices.Clone(values)
	for i, value := range lines {
		if value == "" {
			lines[i] = `""`
		}
	}
	return strings.Join(lines, "\n")
}

func validRealityName(name string) bool {
	ascii, err := realityServerName.ToASCII(name)
	return err == nil && name != "" && len(ascii) == len(name) && strings.EqualFold(ascii, name) && !strings.HasSuffix(ascii, ".") && net.ParseIP(ascii) == nil
}

func realityVersion(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	version := make([]byte, 3)
	for i, part := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(part, 10, 8)
		if i >= len(version) || err != nil {
			return nil, errors.New("enter a REALITY client version with up to three components from 0 to 255")
		}
		version[i] = byte(n)
	}
	return version, nil
}

type realityPolicy struct {
	names                  map[string]bool
	ids                    map[[8]byte]bool
	minVersion, maxVersion []byte
	maxTimeDiff            time.Duration
}

func (p realityPolicy) equal(q realityPolicy) bool {
	return maps.Equal(p.names, q.names) && maps.Equal(p.ids, q.ids) &&
		bytes.Equal(p.minVersion, q.minVersion) && bytes.Equal(p.maxVersion, q.maxVersion) && p.maxTimeDiff == q.maxTimeDiff
}

func (c config) listenerPolicy() (p realityPolicy, err error) {
	p.names, p.ids = make(map[string]bool), make(map[[8]byte]bool)
	for _, name := range c.listenerNames() {
		if !validRealityName(name) {
			return p, errors.New("enter a REALITY DNS server name")
		}
		p.names[name] = true
	}
	for _, s := range c.listenerIDs() {
		id, err := decodeShortID(s)
		if err != nil {
			return p, err
		}
		p.ids[id] = true
	}
	if len(p.names) == 0 || len(p.ids) == 0 {
		return p, errors.New("enter at least one REALITY server name and short ID")
	}
	if p.minVersion, err = realityVersion(c.minClientVer); err != nil {
		return p, err
	}
	if p.maxVersion, err = realityVersion(c.maxClientVer); err != nil {
		return p, err
	}
	if p.maxVersion != nil && bytes.Compare(p.minVersion, p.maxVersion) > 0 {
		return p, errors.New("minimum REALITY client version exceeds maximum")
	}
	if c.maxTimeDiff < 0 || int64(c.maxTimeDiff) > math.MaxInt64/int64(time.Millisecond) {
		return p, errors.New("invalid REALITY clock difference in milliseconds")
	}
	p.maxTimeDiff = time.Duration(c.maxTimeDiff) * time.Millisecond
	return p, nil
}

func verificationKey(s string) (*mldsa65.PublicKey, error) {
	if s == "" {
		return nil, nil
	}
	b, err := decodeRealityKey(s, mldsa65.PublicKeySize)
	var key mldsa65.PublicKey
	if err != nil || key.UnmarshalBinary(b) != nil {
		return nil, errors.New("invalid ML-DSA-65 verification key")
	}
	return &key, nil
}
