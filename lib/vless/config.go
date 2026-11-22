// Package vless implements TCP and UDP for VLESS version 0.
package vless

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/gofrs/uuid/v5"
)

type user struct{ ID, Name, Secret string }

type config struct {
	server, udpEnabled                               bool
	packetEncoding                                   string
	address, uuidSecret, tlsConfig, serverName, alpn string
	tlsEnabled                                       bool
	users                                            []user
}

// Display names, row order and inactive TLS fields do not affect open sessions.
func (c config) sameRuntime(next config) bool {
	if c.udpEnabled != next.udpEnabled || (c.udpEnabled && c.packetEncoding != next.packetEncoding) {
		return false
	}
	if c.address != next.address || c.uuidSecret != next.uuidSecret || c.tlsEnabled != next.tlsEnabled {
		return false
	}
	if c.tlsEnabled && (c.tlsConfig != next.tlsConfig || c.serverName != next.serverName || c.alpn != next.alpn) {
		return false
	}
	if len(c.users) != len(next.users) {
		return false
	}
	selectors := make(map[string]int, len(c.users))
	for _, u := range c.users {
		selectors[u.Secret]++
	}
	for _, u := range next.users {
		if selectors[u.Secret] == 0 {
			return false
		}
		selectors[u.Secret]--
	}
	return true
}

func defaults(server bool) config {
	c := config{server: server, address: "127.0.0.1:8443", tlsEnabled: true, packetEncoding: "native"}
	if server {
		c.serverName = "127.0.0.1"
	}
	return c
}

func readConfig(cfg configer.Config, server bool) (config, error) {
	c := defaults(server)
	if cfg == nil {
		return c, nil
	}
	values, _ := cfg.Snapshot().(map[string]any)
	return c.withValues(values, true)
}

func (c config) withValues(values map[string]any, stored bool) (config, error) {
	for _, field := range []struct {
		id  string
		ptr *string
	}{
		{"address", &c.address},
		{"uuidSecret", &c.uuidSecret},
		{"tlsConfig", &c.tlsConfig},
		{"serverName", &c.serverName},
		{"alpn", &c.alpn},
	} {
		if raw, ok := values[field.id]; ok {
			value, ok := formular.StringValue(raw)
			if !ok {
				return c, fmt.Errorf("invalid %s", field.id)
			}
			*field.ptr = strings.TrimSpace(value)
		}
	}
	if c.tlsConfig == nodekit.DefaultTLSConfigName {
		// An explicit default and the empty selector resolve to the same policy.
		c.tlsConfig = ""
	}
	c.alpn = nodekit.NormalizeListText(c.alpn)
	if raw, ok := values["tlsEnabled"]; ok {
		v, ok := formular.BoolValue(raw)
		if !ok {
			return c, errors.New("invalid TLS mode")
		}
		c.tlsEnabled = v
	}
	if raw, ok := values["udpEnabled"]; ok {
		v, ok := formular.BoolValue(raw)
		if !ok {
			return c, errors.New("invalid UDP mode")
		}
		c.udpEnabled = v
	}
	if raw, ok := values["packetEncoding"]; ok {
		v, ok := formular.StringValue(raw)
		if !ok || (v != "native" && v != "xudp") {
			return c, errors.New("select native or xudp packet encoding")
		}
		c.packetEncoding = v
	}
	if err := validateProfile(values, c.tlsEnabled); err != nil {
		return c, err
	}
	if raw, ok := values["users"]; ok && c.server {
		users, err := parseUsers(raw, stored)
		if err != nil {
			return c, err
		}
		c.users = users
	}
	return c, nil
}

// Reject unsupported profiles at both entry points. In particular, an edit
// must never silently downgrade a requested flow or TLS security mode.
func validateProfile(values map[string]any, builtin bool) error {
	for _, key := range []string{"network", "encryption", "decryption", "flow", "security", "reality", "realitySettings"} {
		raw, exists := values[key]
		if !exists {
			continue
		}
		value, ok := raw.(string)
		if ok {
			switch key {
			case "network":
				if value == "tcp" || value == "raw" {
					continue
				}
			case "encryption", "decryption":
				if value == "none" {
					continue
				}
			case "flow":
				if value == "" {
					continue
				}
			case "security":
				if (builtin && value == "tls") || (!builtin && value == "none") {
					continue
				}
			}
		}
		return fmt.Errorf("unsupported VLESS %s for the selected TLS mode", key)
	}
	return nil
}

func storedRows(raw any) ([]formular.ArrayElementValue, error) {
	var rows []map[string]any
	switch list := raw.(type) {
	case []map[string]any:
		rows = list
	case []any:
		for _, v := range list {
			row, ok := v.(map[string]any)
			if !ok {
				return nil, errors.New("invalid user row")
			}
			rows = append(rows, row)
		}
	default:
		return nil, errors.New("invalid users list")
	}
	out := make([]formular.ArrayElementValue, 0, len(rows))
	for i, row := range rows {
		id, _ := row["id"].(string)
		if id == "" {
			id = fmt.Sprintf("user-%d", i+1)
		}
		out = append(out, formular.ArrayElementValue{ID: id, Values: row})
	}
	return out, nil
}

func parseUsers(raw any, stored bool) ([]user, error) {
	var rows []formular.ArrayElementValue
	if stored {
		var err error
		rows, err = storedRows(raw)
		if err != nil {
			return nil, err
		}
	} else {
		var ok bool
		rows, ok = formular.ArrayElementValuesFromAny(raw)
		if !ok {
			return nil, errors.New("invalid users list")
		}
	}
	var users []user
	ids := map[string]bool{}
	for _, row := range rows {
		if row.ID == "" || ids[row.ID] || (row.Template != "" && row.Template != "user") {
			return nil, errors.New("user rows require unique IDs")
		}
		ids[row.ID] = true
		if flow, exists := row.Values["flow"]; exists && flow != "" {
			return nil, errors.New("unsupported VLESS user flow")
		}
		name, _ := formular.StringValue(row.Values["name"])
		secret, _ := formular.StringValue(row.Values["uuidSecret"])
		users = append(users, user{row.ID, strings.TrimSpace(name), strings.TrimSpace(secret)})
	}
	return users, nil
}

func (c config) values() map[string]any {
	v := map[string]any{"address": c.address, "udpEnabled": c.udpEnabled, "packetEncoding": c.packetEncoding, "tlsEnabled": c.tlsEnabled, "serverName": c.serverName, "alpn": c.alpn}
	if !c.server {
		v["tlsConfig"] = c.tlsConfig
		v["uuidSecret"] = c.uuidSecret
		return v
	}
	rows := make([]any, 0, len(c.users))
	for _, u := range c.users {
		rows = append(rows, map[string]any{"id": u.ID, "name": u.Name, "uuidSecret": u.Secret})
	}
	v["users"] = rows
	return v
}

func validateAddress(address string, listen bool) error {
	host, p, err := net.SplitHostPort(address)
	port, perr := strconv.ParseUint(p, 10, 16)
	if err != nil || perr != nil || (!listen && (port == 0 || host == "")) {
		return errors.New("enter a host and numeric port")
	}
	return nil
}

func (c config) validate() error {
	if err := validateAddress(c.address, c.server); err != nil {
		return err
	}
	if c.tlsEnabled {
		if c.server && c.serverName == "" {
			return errors.New("enter a fallback certificate name")
		}
		total := 0
		for _, p := range nodekit.SplitListText(c.alpn) {
			total += 1 + len(p)
			if len(p) > 255 || total > 65535 {
				return errors.New("invalid ALPN protocol list")
			}
		}
	}
	return nil
}

func resolveUUID(base *nodekit.Base, selector string) (uuid.UUID, error) {
	store := base.SecretsStorage()
	if selector == "" || store == nil || base.W == nil {
		return uuid.Nil, errors.New("UUID secret unavailable")
	}
	snapshot, ok := base.W.NodeSnapshotLocked(base.ID)
	if !ok {
		return uuid.Nil, errors.New("UUID secret unavailable")
	}
	secret, err := store.GetSecret(selector, snapshot.Name)
	if err != nil {
		return uuid.Nil, errors.New("UUID secret unavailable")
	}
	id, err := uuid.FromString(secret.Value)
	if err != nil || !strings.EqualFold(secret.Value, id.String()) {
		return uuid.Nil, errors.New("secret must contain a canonical UUID")
	}
	return id, nil
}

// Each worker owns an immutable table. If two rows resolve to the same UUID,
// disable both until the operator resolves the conflict.
func (c config) credentials(base *nodekit.Base) (map[uuid.UUID]bool, map[string]string) {
	ids := map[uuid.UUID]bool{}
	issues := map[string]string{}
	owner := map[uuid.UUID]string{}
	for _, u := range c.users {
		id, err := resolveUUID(base, u.Secret)
		if err != nil {
			issues[u.ID] = err.Error()
			continue
		}
		if prev, ok := owner[id]; ok {
			issues[prev] = "duplicate UUID"
			issues[u.ID] = "duplicate UUID"
			delete(ids, id)
			continue
		}
		owner[id] = u.ID
		ids[id] = true
	}
	return ids, issues
}

func (c config) tlsSettings(base *nodekit.Base) (*tls.Config, string, error) {
	if !c.tlsEnabled {
		return nil, "", nil
	}
	protocols := nodekit.SplitListText(c.alpn)
	if c.server {
		ca, err := nodekit.ResolveTLSLocalCA(base)
		if err != nil {
			return nil, "", err
		}
		cfg, err := nodekit.LocalTLSServerConfig(ca, 0, c.serverName, protocols)
		return cfg, "", err
	}
	peer := c.serverName
	if peer == "" {
		peer, _, _ = net.SplitHostPort(c.address)
	}
	result, err := nodekit.ResolveTLSClientConfigForServer(base, c.tlsConfig, peer)
	if err != nil {
		return nil, result.EffectiveName, err
	}
	cfg := result.Config
	if c.serverName != "" {
		cfg.ServerName = c.serverName
	} else if cfg.ServerName == "" {
		cfg.ServerName = peer
	}
	if len(protocols) > 0 {
		cfg.NextProtos = protocols
	}
	return cfg, result.EffectiveName, nil
}
