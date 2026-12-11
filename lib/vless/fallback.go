package vless

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/asciimoth/formular"
)

// fallbackRule selects a fixed service. It never uses the VLESS destination.
type fallbackRule struct {
	ID, Name, ALPN, Path, Dest string
	Xver                       int
}

func parseFallbacks(raw any, stored bool) ([]fallbackRule, error) {
	var rows []formular.ArrayElementValue
	if stored {
		var err error
		rows, err = storedRows(raw)
		if err != nil {
			return nil, errors.New("invalid fallback list")
		}
	} else {
		var ok bool
		rows, ok = formular.ArrayElementValuesFromAny(raw)
		if !ok {
			return nil, errors.New("invalid fallback list")
		}
	}
	if len(rows) > 64 {
		return nil, errors.New("at most 64 fallback rules are supported")
	}
	var rules []fallbackRule
	ids := map[string]bool{}
	for _, row := range rows {
		if row.ID == "" || ids[row.ID] || (row.Template != "" && row.Template != "fallback") {
			return nil, errors.New("fallback rows require unique IDs")
		}
		ids[row.ID] = true
		if network, exists := row.Values["type"]; exists && network != "" && network != "tcp" {
			return nil, errors.New("fallback destinations require TCP")
		}
		r := fallbackRule{ID: row.ID}
		for key, dst := range map[string]*string{"name": &r.Name, "alpn": &r.ALPN, "path": &r.Path} {
			if value, exists := row.Values[key]; exists {
				text, ok := formular.StringValue(value)
				if !ok {
					return nil, fmt.Errorf("invalid fallback %s", key)
				}
				*dst = strings.TrimSpace(text)
			}
		}
		if value, exists := row.Values["xver"]; exists {
			v, ok := formular.IntValue(value)
			if !ok {
				return nil, errors.New("invalid fallback PROXY protocol version")
			}
			r.Xver = v
		}
		r.Name, r.ALPN = strings.ToLower(r.Name), strings.ToLower(r.ALPN)
		var err error
		r.Dest, err = fallbackDestination(row.Values["dest"])
		if err != nil {
			return nil, err
		}
		if r.Xver < 0 || r.Xver > 2 {
			return nil, errors.New("fallback PROXY protocol version must be 0, 1, or 2")
		}
		if r.Path != "" && !strings.HasPrefix(r.Path, "/") {
			return nil, errors.New("fallback path must start with /")
		}
		if len(r.ALPN) > 255 || strings.ContainsAny(r.Name+r.ALPN+r.Path, "\r\n\x00") {
			return nil, errors.New("invalid fallback selection rule")
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func fallbackDestination(value any) (string, error) {
	dest, _ := formular.StringValue(value)
	dest = strings.TrimSpace(dest)
	if port, ok := formular.IntValue(value); ok {
		dest = strconv.Itoa(port)
	}
	if port, err := strconv.ParseUint(dest, 10, 16); err == nil {
		dest = net.JoinHostPort("127.0.0.1", strconv.FormatUint(port, 10))
	}
	if err := validateShareEndpoint(dest); err != nil {
		return "", errors.New("fallback destination: enter a host and numeric port")
	}
	return dest, nil
}

func (c config) validateFallbacks() error {
	if len(c.fallbacks) == 0 {
		return nil
	}
	if c.stream.RawHTTP() {
		return errors.New("VLESS fallback routing requires RAW header type none")
	}
	if !c.server || !c.tlsEnabled || c.security != "" || !c.stream.Raw() || c.decryption != "none" {
		return errors.New("fallback routing requires a server with raw transport, built-in TLS, and decryption none")
	}
	return nil
}

func fallbackValues(rules []fallbackRule) []any {
	rows := make([]any, 0, len(rules))
	for _, r := range rules {
		rows = append(rows, map[string]any{"id": r.ID, "name": r.Name, "alpn": r.ALPN, "path": r.Path, "dest": r.Dest, "xver": r.Xver})
	}
	return rows
}

type fallbackKey struct{ name, alpn, path string }
type fallbackTable map[fallbackKey]fallbackRule

func newFallbackTable(rules []fallbackRule) fallbackTable {
	if len(rules) == 0 {
		return nil
	}
	table := make(fallbackTable, len(rules))
	for _, r := range rules {
		r.ID = ""
		table[fallbackKey{r.Name, r.ALPN, r.Path}] = r
	}
	return table
}

// Xray selects a name group, then an ALPN group, then a path. Specific groups
// inherit missing paths from their defaults. Duplicate keys use the last row.
func (t fallbackTable) selectRule(state tls.ConnectionState, first []byte) (fallbackRule, bool) {
	name, alpn := strings.ToLower(state.ServerName), strings.ToLower(state.NegotiatedProtocol)
	match := ""
	for key := range t {
		if key.name == name && name != "" {
			match = name
			break
		}
		if key.name != "" && strings.Contains(name, key.name) && (len(key.name) > len(match) || len(key.name) == len(match) && key.name < match) {
			match = key.name
		}
	}
	// Xray first inherits paths within each name, then copies whole ALPN
	// groups from the default name. A named-only ALPN therefore cannot
	// inherit paths from the global default group.
	var namedALPN, globalALPN bool
	for key := range t {
		if key.alpn == alpn {
			namedALPN = namedALPN || key.name == match
			globalALPN = globalALPN || key.name == ""
		}
	}
	if !namedALPN && !globalALPN {
		alpn = ""
	}
	keys := []fallbackKey{{match, alpn, ""}, {match, "", ""}}
	if globalALPN || alpn == "" {
		keys = append(keys, fallbackKey{"", alpn, ""}, fallbackKey{"", "", ""})
	}
	path := fallbackPath(first)
	if path != "" {
		for _, key := range keys {
			key.path = path
			if r, ok := t[key]; ok {
				return r, true
			}
		}
	}
	for _, key := range keys {
		if r, ok := t[key]; ok {
			return r, true
		}
	}
	return fallbackRule{}, false
}

// Match Xray 25.3.6's bounded HTTP/1 path probe, including query removal.
func fallbackPath(first []byte) string {
	if len(first) < 18 || first[4] == '*' {
		return ""
	}
	for i := 4; i <= 8; i++ {
		if first[i] != '/' || first[i-1] != ' ' {
			continue
		}
		for j := i + 1; j < min(len(first), 64); j++ {
			switch first[j] {
			case '\r', '\n':
				return ""
			case '?', ' ':
				return string(first[i:j])
			}
		}
		break
	}
	return ""
}

// Replay the inspected bytes before reading the rest of the connection.
type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (c prefixConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c prefixConn) CloseWrite() error          { return closeWrite(c.Conn) }

func (s inbound) serveFallback(ctx, handshake context.Context, conn net.Conn, state tls.ConnectionState, first []byte, release func() bool) {
	rule, ok := s.fallbacks.selectRule(state, first)
	if !ok || s.fallback == nil || handshake.Err() != nil {
		return
	}
	target, err := s.fallback.Dial(handshake, "tcp", rule.Dest)
	if err != nil {
		return
	}
	defer target.Close() //nolint:errcheck
	if handshake.Err() != nil {
		return
	}
	if header := fallbackProxyHeader(rule.Xver, conn.RemoteAddr(), conn.LocalAddr()); len(header) > 0 {
		stop := context.AfterFunc(handshake, func() { _ = target.Close() })
		_, err := target.Write(header)
		if !stop() || err != nil {
			return
		}
	}
	if !release() {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = target.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(target, conn)
	}()
	copyStream(conn, target)
	<-done
}

func fallbackProxyHeader(version int, remote, local net.Addr) []byte {
	if version == 0 {
		return nil
	}
	parse := func(addr net.Addr) netip.AddrPort {
		if addr == nil {
			return netip.AddrPort{}
		}
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}
		}
		return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	}
	source, dest := parse(remote), parse(local)
	valid := source.IsValid() && dest.IsValid() && source.Addr().Is4() == dest.Addr().Is4()
	if version == 1 {
		if !valid {
			return []byte("PROXY UNKNOWN\r\n")
		}
		family := "TCP6"
		if source.Addr().Is4() {
			family = "TCP4"
		}
		return fmt.Appendf(nil, "PROXY %s %s %s %d %d\r\n", family, source.Addr(), dest.Addr(), source.Port(), dest.Port())
	}
	header := []byte("\r\n\r\n\x00\r\nQUIT\n")
	if !valid {
		return append(header, 0x20, 0, 0, 0)
	}
	family, size := byte(0x21), byte(36)
	if source.Addr().Is4() {
		family, size = 0x11, 12
	}
	header = append(header, 0x21, family, 0, size)
	header = append(header, source.Addr().AsSlice()...)
	header = append(header, dest.Addr().AsSlice()...)
	header = binary.BigEndian.AppendUint16(header, source.Port())
	return binary.BigEndian.AppendUint16(header, dest.Port())
}

func fallbackField(rules []fallbackRule) formular.Item {
	template := formular.ArrayTemplate{Name: "fallback", Label: "Fallback", Items: []formular.Item{
		formular.TextField("name", "TLS SNI match", ""),
		formular.TextField("alpn", "Negotiated ALPN match", ""),
		formular.TextField("path", "HTTP path match", ""),
		formular.TextField("dest", "Destination (fallback Network)", ""),
		formular.IntField("xver", "PROXY protocol version", 0),
	}}
	field := &formular.Field{Kind: formular.FieldArray, Templates: []formular.ArrayTemplate{template}}
	for _, r := range rules {
		field.Elements = append(field.Elements, formular.InstantiateArrayTemplate(template, r.ID, map[string]any{"name": r.Name, "alpn": r.ALPN, "path": r.Path, "dest": r.Dest, "xver": r.Xver}))
	}
	return formular.Item{Type: formular.ItemField, ID: "fallbacks", Label: "Fallback rules", Help: "Raw TCP with built-in TLS and decryption none. Empty matches are defaults. Connect the fallback Network before adding rules.", Field: field}
}
