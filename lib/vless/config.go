// Package vless implements TCP and UDP for VLESS version 0.
package vless

import (
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/gofrs/uuid/v5"
)

type user struct{ ID, Name, Secret, Flow, Reverse, ReverseTag string }

type account struct {
	Flow, Reverse, ReverseTag string
}

type downloadOptions struct {
	downloadSecurity, downloadServerName, downloadTLSConfig  string
	downloadTLSFingerprint, downloadECHConfigList            string
	downloadPublicKey, downloadShortID, downloadFingerprint  string
	downloadCertPins, downloadVerifyNames, downloadVerifyKey string
}

type config struct {
	reverseEnabled  bool
	vlessRoute      bool
	routes          []uint16
	fallbacks       []fallbackRule
	mux             streammux.Config
	stream          streamtransport.Profile
	downloadAddress string
	downloadOptions
	encryption, decryption, decryptionSecret string
	profile
	server, udpEnabled                                           bool
	packetEncoding                                               string
	address, uuidSecret, tlsConfig, serverName, alpn, shareLabel string
	hwid                                                         string
	tlsFingerprint, certPins, verifyNames, realitySpiderX        string
	echConfigList, echKeySecret                                  string
	rawHTTPMethod, rawHTTPRequestHeaders                         string
	tlsEnabled                                                   bool
	users                                                        []user
}

// Display names, row order and inactive TLS fields do not affect open sessions.
func (c config) sameRuntime(next config) bool {
	return c.sameRuntimeExceptUsers(next) && maps.Equal(c.userSelectors(), next.userSelectors())
}

func (c config) sameRuntimeExceptUsers(next config) bool {
	if c.reverseEnabled != next.reverseEnabled || c.vlessRoute != next.vlessRoute ||
		(c.vlessRoute && !slices.Equal(c.routes, next.routes)) {
		return false
	}
	if !maps.Equal(newFallbackTable(c.fallbacks), newFallbackTable(next.fallbacks)) {
		return false
	}
	if c.mux.Protocol != next.mux.Protocol ||
		(c.mux.Enabled() && (c.mux.Connections != next.mux.Connections || c.mux.Streams != next.mux.Streams)) ||
		(c.mux.Sing() && c.mux.Padding != next.mux.Padding) {
		return false
	}
	if c.udpEnabled != next.udpEnabled || (c.udpEnabled && !c.mux.Sing() && c.packetEncoding != next.packetEncoding) {
		return false
	}
	if c.effectiveDownloadAddress() != next.effectiveDownloadAddress() {
		return false
	}
	if c.effectiveDownloadAddress() != "" && !c.sameDownloadSecurity(next) {
		return false
	}
	if c.activeStream() != next.activeStream() || c.encryption != next.encryption || c.decryption != next.decryption || (c.decryption != "none" && c.decryptionSecret != next.decryptionSecret) {
		return false
	}
	if c.address != next.address || c.uuidSecret != next.uuidSecret || c.runtimeFlow() != next.runtimeFlow() {
		return false
	}
	return c.sameSecurity(next)
}

func (c config) sameSecurity(next config) bool {
	if c.security != next.security || c.tlsEnabled != next.tlsEnabled {
		return false
	}
	if c.security == "reality" {
		if c.server {
			a, _ := c.listenerPolicy()
			b, _ := next.listenerPolicy()
			return a.equal(b) && c.target == next.target && c.privateKeySecret == next.privateKeySecret && c.seedSecret == next.seedSecret
		}
		currentID, _ := decodeShortID(c.shortID)
		nextID, _ := decodeShortID(next.shortID)
		if currentID != nextID || c.verifyKey != next.verifyKey || c.publicKey != next.publicKey || c.fingerprint != next.fingerprint {
			return false
		}
	}
	if c.tlsEnabled && c.serverName != next.serverName {
		return false
	}
	if c.tlsEnabled && c.security != "reality" && (c.tlsConfig != next.tlsConfig || c.effectiveALPN() != next.effectiveALPN()) {
		return false
	}
	if c.tlsEnabled && c.security != "reality" {
		if c.echConfigList != next.echConfigList || c.echKeySecret != next.echKeySecret {
			return false
		}
		pins, _ := decodeCertPins(c.certPins)
		nextPins, _ := decodeCertPins(next.certPins)
		if c.clientHello() != next.clientHello() || !maps.Equal(pins, nextPins) || c.verifyNames != next.verifyNames {
			return false
		}
	}
	return true
}

func (c config) sameDownloadSecurity(next config) bool {
	if c.downloadSecurity != next.downloadSecurity {
		return false
	}
	if c.downloadSecurity == "" {
		return c.downloadProfile().clientHello() == next.downloadProfile().clientHello()
	}
	if c.downloadSecurity == "tls" {
		pins, _ := c.downloadPins()
		nextPins, _ := next.downloadPins()
		if !maps.Equal(pins, nextPins) || c.downloadVerifyNames != next.downloadVerifyNames {
			return false
		}
	}
	return c.downloadProfile().sameSecurity(next.downloadProfile())
}

func (c config) downloadProfile() config {
	if c.downloadSecurity == "" {
		if c.stream.DownloadALPN != "" {
			c.alpn = c.stream.DownloadALPN
		}
		return c
	}
	c.address = c.effectiveDownloadAddress()
	c.alpn = c.stream.DownloadALPN
	c.security = ""
	c.tlsEnabled = c.downloadSecurity != "none"
	if c.downloadSecurity == "reality" {
		c.security = "reality"
	}
	c.verifyKey = c.downloadVerifyKey
	c.tlsFingerprint, c.certPins, c.verifyNames = c.downloadTLSFingerprint, "", ""
	if c.downloadECHConfigList != "" {
		c.echConfigList = c.downloadECHConfigList
	}
	c.serverName, c.tlsConfig, c.publicKey, c.shortID, c.fingerprint = c.downloadServerName, c.downloadTLSConfig, c.downloadPublicKey, c.downloadShortID, c.downloadFingerprint
	if c.fingerprint == "" {
		c.fingerprint = "chrome120"
	}
	c.downloadSecurity, c.downloadAddress, c.downloadECHConfigList = "", "", ""
	return c
}

func (c config) effectiveDownloadAddress() string {
	if c.server || !c.stream.Split() {
		return ""
	}
	if c.downloadAddress == "" && (c.stream.DownloadALPN != "" || c.downloadSecurity != "" || c.stream.DownloadHost != "" || c.stream.DownloadPath != "" || c.stream.IndependentDownloadLayout) {
		return c.address
	}
	return c.downloadAddress
}

func (c config) hasSeparateDownloadSecurity() bool {
	return c.effectiveDownloadAddress() != "" && (c.downloadSecurity != "" || c.stream.DownloadALPN != "")
}

func (c config) configuredStream() streamtransport.Profile {
	stream := c.stream
	stream.HTTP2 = stream.Network == "http" && (c.alpn == "h2" || c.tlsEnabled && c.alpn == "")
	if stream.RawHTTP() {
		stream.Method, stream.Headers = c.rawHTTPMethod, c.rawHTTPRequestHeaders
	} else if c.server {
		stream.Headers = ""
	}
	stream.HTTP1 = stream.Network == "xhttp" && c.alpn == "http/1.1"
	stream.HTTP3 = stream.Network == "xhttp" && c.alpn == "h3"
	if (stream.HTTP1 || stream.HTTP3) && c.downloadSecurity != "" && stream.DownloadALPN == "" {
		stream.DownloadALPN = "h2"
	}
	return stream
}

// Resolve auto before comparing client settings or opening its carriers.
// A server in auto mode accepts all three request patterns.
func (c config) runtimeStream() streamtransport.Profile {
	stream := c.configuredStream()
	if !c.server && stream.Network == "xhttp" && stream.Mode == "auto" {
		switch {
		case c.security != "reality":
			stream.Mode = "packet-up"
		case c.effectiveDownloadAddress() != "":
			stream.Mode = "stream-up"
		default:
			stream.Mode = "stream-one"
		}
	}
	return stream
}

func (c config) runtimeFlow() string {
	if !c.udpEnabled && c.flow == visionUDP443 {
		return visionFlow
	}
	return c.flow
}

func (c config) activeStream() streamtransport.Profile {
	stream := c.runtimeStream()
	if c.server {
		return stream.ActiveListener()
	}
	return stream.Active()
}

func (c config) userSelectors() map[[4]string]int {
	selectors := make(map[[4]string]int, len(c.users))
	for _, u := range c.users {
		if u.Secret != "" {
			selectors[[4]string{u.Secret, u.Flow, u.Reverse, u.ReverseTag}]++
		}
	}
	return selectors
}

func defaults(server bool) config {
	c := config{
		mux:        streammux.Config{Protocol: "none", Connections: 4, Streams: 8},
		profile:    profile{fingerprint: "chrome120"},
		stream:     streamtransport.Profile{Network: "raw", HeaderType: "none", Path: "/", Mode: "stream-one"},
		encryption: "none", decryption: "none",
		server: server, address: "127.0.0.1:8443",
		tlsEnabled: true,
	}
	if server {
		c.serverName = "127.0.0.1"
	} else {
		c.packetEncoding = "native"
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
	if raw, ok := values["hwid"]; ok && stored && !c.server {
		value, ok := formular.StringValue(raw)
		if !ok {
			return c, errors.New("invalid hwid")
		}
		c.hwid = strings.TrimSpace(value)
	}
	for _, field := range []struct {
		id  string
		ptr *string
	}{
		{"address", &c.address}, {"muxProtocol", &c.mux.Protocol},
		{"httpMethod", &c.stream.Method},
		{"rawHttpMethod", &c.rawHTTPMethod},
		{"rawHttpPaths", &c.stream.RawHTTPPaths},
		{"earlyDataHeaderName", &c.stream.EarlyDataHeaderName}, {"grpcMode", &c.stream.GRPCMode},
		{"network", &c.stream.Network}, {"headerType", &c.stream.HeaderType},
		{"quicSecurity", &c.stream.QUICPacket.Security}, {"quicKey", &c.stream.QUICPacket.Key}, {"quicHeaderType", &c.stream.QUICPacket.HeaderType},
		{"mkcpSeed", &c.stream.MKCPSeed}, {"mkcpMasks", &c.stream.MKCPMasks},
		{"host", &c.stream.Host}, {"path", &c.stream.Path}, {"serviceName", &c.stream.ServiceName}, {"xhttpMode", &c.stream.Mode},
		{"downloadSecurity", &c.downloadSecurity},
		{"downloadServerName", &c.downloadServerName},
		{"downloadCertPins", &c.downloadCertPins}, {"downloadVerifyNames", &c.downloadVerifyNames},
		{"downloadTLSConfig", &c.downloadTLSConfig},
		{"downloadTLSFingerprint", &c.downloadTLSFingerprint},
		{"downloadECHConfigList", &c.downloadECHConfigList},
		{"downloadMldsa65Verify", &c.downloadVerifyKey},
		{"mldsa65Verify", &c.verifyKey}, {"mldsa65SeedSecret", &c.seedSecret},
		{"minClientVer", &c.minClientVer}, {"maxClientVer", &c.maxClientVer},
		{"downloadPublicKey", &c.downloadPublicKey},
		{"downloadShortID", &c.downloadShortID},
		{"downloadFingerprint", &c.downloadFingerprint},
		{"downloadALPN", &c.stream.DownloadALPN}, {"downloadAddress", &c.downloadAddress}, {"downloadHost", &c.stream.DownloadHost}, {"downloadPath", &c.stream.DownloadPath},
		{"encryption", &c.encryption}, {"decryption", &c.decryption}, {"decryptionSecret", &c.decryptionSecret},
		{"flow", &c.flow}, {"security", &c.security},
		{"publicKey", &c.publicKey}, {"shortId", &c.shortID},
		{"privateKeySecret", &c.privateKeySecret}, {"realityTarget", &c.target},
		{"fingerprint", &c.fingerprint},
		{"uuidSecret", &c.uuidSecret},
		{"tlsConfig", &c.tlsConfig},
		{"tlsFingerprint", &c.tlsFingerprint}, {"certPins", &c.certPins}, {"verifyNames", &c.verifyNames},
		{"echConfigList", &c.echConfigList}, {"echKeySecret", &c.echKeySecret},
		{"realitySpiderX", &c.realitySpiderX},
		{"serverName", &c.serverName},
		{"alpn", &c.alpn},
	} {
		if raw, ok := values[field.id]; ok {
			value, ok := formular.StringValue(raw)
			if !ok {
				return c, fmt.Errorf("invalid %s", field.id)
			}
			if field.id != "serviceName" && field.id != "mkcpSeed" && field.id != "quicKey" {
				value = strings.TrimSpace(value)
			}
			*field.ptr = value
		}
	}
	// Header values can contain significant non-ASCII whitespace.
	for key, field := range map[string]*string{
		"requestHeaders": &c.stream.Headers, "rawHttpRequestHeaders": &c.rawHTTPRequestHeaders,
		"rawHttpResponseHeaders": &c.stream.RawHTTPResponseHeaders,
	} {
		if raw, ok := values[key]; ok {
			headers, ok := formular.StringValue(raw)
			if !ok {
				return c, fmt.Errorf("invalid %s", key)
			}
			*field = headers
		}
	}
	for key, field := range map[string]*streamtransport.XHTTPLayout{
		"xhttpLayout": &c.stream.XHTTP, "downloadXhttpLayout": &c.stream.DownloadXHTTP,
	} {
		if raw, ok := values[key]; ok {
			value, ok := formular.StringValue(raw)
			if !ok {
				return c, fmt.Errorf("invalid %s", key)
			}
			layout, err := parseXHTTPLayout(value)
			if err != nil {
				return c, fmt.Errorf("%s: %w", key, err)
			}
			*field = layout
			if key == "downloadXhttpLayout" {
				c.stream.IndependentDownloadLayout = strings.TrimSpace(value) != ""
			}
		}
	}
	for key, field := range map[string]*[]string{"serverNames": &c.serverNames, "shortIds": &c.shortIDs} {
		if raw, ok := values[key]; ok {
			list, err := realityList(raw)
			if err != nil {
				return c, fmt.Errorf("%s: %w", key, err)
			}
			*field = list
		}
	}
	for key, field := range map[string]*streamtransport.LimitRange{
		"maxConcurrency": &c.stream.Xmux.Concurrency, "maxConnections": &c.stream.Xmux.Connections,
		"cMaxReuseTimes": &c.stream.Xmux.Reuse, "hMaxRequestTimes": &c.stream.Xmux.Requests,
		"hMaxReusableSecs": &c.stream.Xmux.Lifetime,
	} {
		if raw, ok := values[key]; ok {
			text, ok := formular.StringValue(raw)
			if !ok {
				n, ok := formular.IntValue(raw)
				if !ok {
					return c, fmt.Errorf("invalid %s", key)
				}
				text = strconv.Itoa(n)
			}
			r, err := streamtransport.ParseRange(text)
			if err != nil {
				return c, fmt.Errorf("%s: %w", key, err)
			}
			*field = r
		}
	}
	for key, field := range map[string]*streamtransport.LimitRange{
		"scMaxEachPostBytes": &c.stream.PostBytesRange, "scMinPostsIntervalMs": &c.stream.PostIntervalMSRange,
	} {
		if raw, ok := values[key]; ok {
			r, err := parsePostLimit(raw)
			if err != nil {
				return c, fmt.Errorf("%s: %w", key, err)
			}
			*field = r
		}
	}
	for key, field := range map[string]*int{
		"maxEarlyData":       &c.stream.MaxEarlyData,
		"maxTimeDiff":        &c.maxTimeDiff,
		"muxMaxConnections":  &c.mux.Connections,
		"hKeepAlivePeriod":   &c.stream.Xmux.KeepAlive,
		"muxMaxStreams":      &c.mux.Streams,
		"scMaxBufferedPosts": &c.stream.MaxBufferedPosts,
		"rawHttpStatus":      &c.stream.RawHTTPStatus,
	} {
		if raw, ok := values[key]; ok {
			value, ok := formular.IntValue(raw)
			if !ok {
				return c, fmt.Errorf("invalid %s", key)
			}
			*field = value
		}
	}
	if raw, ok := values["shareLabel"]; ok {
		label, ok := raw.(string)
		if !ok {
			return c, errors.New("invalid share label")
		}
		c.shareLabel = label
	}
	if c.stream.Network == "mkcp" {
		c.stream.Network = "kcp"
	}
	if c.stream.Network == "tcp" {
		c.stream.Network = "raw"
	}
	if c.stream.HeaderType == "" {
		c.stream.HeaderType = "none"
	}
	if c.downloadTLSConfig == nodekit.DefaultTLSConfigName {
		c.downloadTLSConfig = ""
	}
	if c.tlsConfig == nodekit.DefaultTLSConfigName {
		// An explicit default and the empty selector resolve to the same policy.
		c.tlsConfig = ""
	}
	c.alpn = nodekit.NormalizeListText(c.alpn)
	if raw, ok := values["muxPadding"]; ok {
		v, valid := formular.BoolValue(raw)
		if !valid {
			return c, errors.New("invalid muxPadding")
		}
		c.mux.Padding = v
	}
	if raw, ok := values["reverseEnabled"]; ok {
		v, ok := formular.BoolValue(raw)
		if !ok {
			return c, errors.New("invalid reverse bridge setting")
		}
		c.reverseEnabled = v
	} else if stored {
		// Preserve bridge mode on configs from the fixed-target implementation.
		target, _ := values["reverseTarget"].(string)
		c.reverseEnabled = target != ""
	}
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
	if c.server {
		if raw, ok := values["vlessRoute"]; ok {
			v, valid := formular.BoolValue(raw)
			if !valid {
				return c, errors.New("invalid VLESS route mode")
			}
			c.vlessRoute = v
		}
		if raw, ok := values["routes"]; ok {
			value, valid := formular.StringValue(raw)
			if !valid {
				return c, errors.New("invalid VLESS routes")
			}
			routes, err := parseRouteValues(value)
			if err != nil {
				return c, err
			}
			c.routes = routes
		}
	}
	// Older server profiles can still include this outbound-only field.
	if raw, ok := values["packetEncoding"]; ok && !c.server {
		v, ok := formular.StringValue(raw)
		if !ok || (v != "native" && v != "xudp" && v != "packetaddr") {
			return c, errors.New("select native, xudp, or packetaddr packet encoding")
		}
		c.packetEncoding = v
	}
	if raw, ok := values["fallbacks"]; ok {
		rules, err := parseFallbacks(raw, stored)
		if err != nil {
			return c, err
		}
		c.fallbacks = rules
	}
	if raw, ok := values["quicSettings"]; ok {
		if err := c.readQUICSettings(raw, values); err != nil {
			return c, err
		}
	}
	if err := validateExtensions(values); err != nil {
		return c, err
	}
	if raw, ok := values["users"]; ok && c.server {
		users, err := parseUsers(raw, stored)
		if err != nil {
			return c, err
		}
		c.users = users
	}
	if (c.security == "tls" && c.tlsEnabled) || (c.security == "none" && !c.tlsEnabled) {
		c.security = ""
	}
	return c, c.validateProfile()
}

// Reject unsupported profiles at both entry points. In particular, an edit
// must never silently downgrade a requested flow or TLS security mode.
func validateExtensions(values map[string]any) error {
	if _, exists := values["xdriveSettings"]; exists {
		return errXDriveUnsupported
	}
	for _, key := range []string{"mldsa65Seed", "reality", "realitySettings", "privateKey", "wsSettings", "grpcSettings", "httpSettings", "httpupgradeSettings", "xhttpSettings", "kcpSettings", "mkcpSettings", "finalmask"} {
		if _, exists := values[key]; exists {
			return fmt.Errorf("unsupported VLESS %s for the selected TLS mode", key)
		}
	}
	return nil
}

// readQUICSettings accepts the V2Fly transport object in graph profiles.
func (c *config) readQUICSettings(raw any, values map[string]any) error {
	fields, ok := raw.(map[string]any)
	if !ok || c.stream.Network != "quic" {
		return errors.New("quicSettings requires a QUIC transport object")
	}
	for _, name := range []string{"quicSecurity", "quicKey", "quicHeaderType"} {
		if _, ok := values[name]; ok {
			return errors.New("use either quicSettings or the individual QUIC packet fields")
		}
	}
	var packet streamtransport.QUICPacketProfile
	for name, raw := range fields {
		switch name {
		case "security", "key":
			value, ok := raw.(string)
			if !ok {
				return fmt.Errorf("quicSettings.%s requires text", name)
			}
			if name == "security" {
				packet.Security = strings.ToLower(value)
			} else {
				packet.Key = value
			}
		case "header":
			header, ok := raw.(map[string]any)
			if !ok || len(header) > 1 {
				return errors.New("invalid quicSettings.header")
			}
			if len(header) == 1 {
				packet.HeaderType, ok = header["type"].(string)
				if !ok {
					return errors.New("invalid quicSettings.header.type")
				}
			}
		default:
			return errors.New("unsupported quicSettings field")
		}
	}
	c.stream.QUICPacket = packet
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
		flow, ok := row.Values["flow"].(string)
		if _, exists := row.Values["flow"]; exists && !ok {
			return nil, errors.New("unsupported VLESS user flow")
		}
		name, _ := formular.StringValue(row.Values["name"])
		secret, _ := formular.StringValue(row.Values["uuidSecret"])
		role, ok := row.Values["reverseRole"].(string)
		if _, exists := row.Values["reverseRole"]; exists && (!ok || role != "" && role != roleBridge && role != roleAccess) {
			return nil, errors.New("invalid reverse role")
		}
		tag, ok := row.Values["reverseTag"].(string)
		if _, exists := row.Values["reverseTag"]; exists && !ok {
			return nil, errors.New("invalid reverse tag")
		}
		users = append(users, user{row.ID, strings.TrimSpace(name), strings.TrimSpace(secret), flow, role, strings.TrimSpace(tag)})
	}
	return users, nil
}

func parsePostLimit(raw any) (streamtransport.LimitRange, error) {
	// Earlier profiles could store any integer in an inactive POST field.
	// The stream validates its bounds when packet-up uses the field.
	if n, ok := formular.IntValue(raw); ok {
		return streamtransport.LimitRange{Min: n, Max: n}, nil
	}
	text, ok := formular.StringValue(raw)
	if !ok {
		return streamtransport.LimitRange{}, errors.New("enter a number or a range")
	}
	if n, err := strconv.Atoi(text); err == nil {
		return streamtransport.LimitRange{Min: n, Max: n}, nil
	}
	return streamtransport.ParseRange(text)
}

func postLimit(scalar int, r streamtransport.LimitRange) streamtransport.LimitRange {
	if r == (streamtransport.LimitRange{}) {
		return streamtransport.LimitRange{Min: scalar, Max: scalar}
	}
	return r
}

func postLimitValue(r streamtransport.LimitRange) any {
	if r.Min == r.Max {
		return r.Min
	}
	return r.String()
}

func (c config) values() map[string]any {
	v := map[string]any{"address": c.address, "udpEnabled": c.udpEnabled, "tlsEnabled": c.tlsEnabled, "serverName": c.serverName, "alpn": c.alpn}
	v["muxPadding"] = c.mux.Padding
	v["muxProtocol"], v["muxMaxConnections"], v["muxMaxStreams"] = c.mux.Protocol, c.mux.Connections, c.mux.Streams
	v["network"] = c.stream.Network
	v["headerType"] = c.stream.HeaderType
	if p := c.stream.QUICPacket; p != (streamtransport.QUICPacketProfile{}) {
		v["quicSecurity"], v["quicKey"], v["quicHeaderType"] = p.Security, p.Key, p.HeaderType
	}
	if c.stream.MKCPSeed != "" {
		v["mkcpSeed"] = c.stream.MKCPSeed
	}
	if c.stream.MKCPMasks != "" {
		v["mkcpMasks"] = c.stream.MKCPMasks
	}
	v["host"] = c.stream.Host
	v["path"] = c.stream.Path
	v["httpMethod"] = c.stream.Method
	v["requestHeaders"] = c.stream.Headers
	v["rawHttpMethod"] = c.rawHTTPMethod
	v["rawHttpRequestHeaders"] = c.rawHTTPRequestHeaders
	v["rawHttpPaths"] = c.stream.RawHTTPPaths
	v["rawHttpStatus"] = c.stream.RawHTTPStatus
	v["rawHttpResponseHeaders"] = c.stream.RawHTTPResponseHeaders
	v["earlyDataHeaderName"] = c.stream.EarlyDataHeaderName
	v["grpcMode"] = c.stream.GRPCMode
	v["maxEarlyData"] = c.stream.MaxEarlyData
	v["serviceName"] = c.stream.ServiceName
	v["downloadALPN"] = c.stream.DownloadALPN
	v["xhttpMode"] = c.stream.Mode
	v["xhttpLayout"] = xhttpLayoutText(c.stream.XHTTP, false)
	v["downloadXhttpLayout"] = xhttpLayoutText(c.stream.DownloadXHTTP, c.stream.IndependentDownloadLayout)
	v["downloadHost"], v["downloadPath"] = c.stream.DownloadHost, c.stream.DownloadPath
	v["scMaxEachPostBytes"] = postLimitValue(postLimit(c.stream.MaxPostBytes, c.stream.PostBytesRange))
	if !c.server {
		v["packetEncoding"] = c.packetEncoding
		v["downloadCertPins"], v["downloadVerifyNames"] = c.downloadCertPins, c.downloadVerifyNames
		v["downloadSecurity"] = c.downloadSecurity
		v["downloadServerName"] = c.downloadServerName
		v["downloadTLSConfig"] = c.downloadTLSConfig
		v["downloadTLSFingerprint"] = c.downloadTLSFingerprint
		v["downloadECHConfigList"] = c.downloadECHConfigList
		v["downloadPublicKey"] = c.downloadPublicKey
		v["downloadShortID"] = c.downloadShortID
		v["downloadFingerprint"] = c.downloadFingerprint
		v["maxConcurrency"] = c.stream.Xmux.Concurrency.String()
		v["maxConnections"] = c.stream.Xmux.Connections.String()
		v["cMaxReuseTimes"] = c.stream.Xmux.Reuse.String()
		v["hMaxRequestTimes"] = c.stream.Xmux.Requests.String()
		v["hMaxReusableSecs"] = c.stream.Xmux.Lifetime.String()
		v["hKeepAlivePeriod"] = c.stream.Xmux.KeepAlive
		v["downloadAddress"] = c.downloadAddress
		v["scMinPostsIntervalMs"] = postLimitValue(postLimit(c.stream.MinPostIntervalMS, c.stream.PostIntervalMSRange))
	} else {
		v["scMaxBufferedPosts"] = c.stream.MaxBufferedPosts
	}
	if c.server {
		v["vlessRoute"], v["routes"] = c.vlessRoute, formatRouteValues(c.routes)
		v["decryption"] = c.decryption
		v["decryptionSecret"] = c.decryptionSecret
	} else {
		v["encryption"] = c.encryption
	}
	v["security"] = c.security
	v["shortId"] = c.shortID
	if !c.server {
		v["reverseEnabled"] = c.reverseEnabled
		v["shareLabel"] = c.shareLabel
		v["flow"] = c.flow
		v["mldsa65Verify"], v["downloadMldsa65Verify"] = c.verifyKey, c.downloadVerifyKey
		v["publicKey"] = c.publicKey
		v["fingerprint"] = c.fingerprint
		v["tlsConfig"] = c.tlsConfig
		v["tlsFingerprint"], v["certPins"], v["verifyNames"] = c.tlsFingerprint, c.certPins, c.verifyNames
		v["echConfigList"] = c.echConfigList
		v["realitySpiderX"] = c.realitySpiderX
		v["uuidSecret"] = c.uuidSecret
		v["hwid"] = c.hwid
		return v
	}
	if c.serverNames != nil {
		v["serverNames"] = c.serverNames
	}
	if c.shortIDs != nil {
		v["shortIds"] = c.shortIDs
		delete(v, "shortId")
	}
	v["minClientVer"], v["maxClientVer"], v["maxTimeDiff"] = c.minClientVer, c.maxClientVer, c.maxTimeDiff
	v["mldsa65SeedSecret"] = c.seedSecret
	v["privateKeySecret"] = c.privateKeySecret
	v["echKeySecret"] = c.echKeySecret
	v["realityTarget"] = c.target
	rows := make([]any, 0, len(c.users))
	for _, u := range c.users {
		row := map[string]any{"id": u.ID, "name": u.Name, "uuidSecret": u.Secret, "flow": u.Flow, "reverseRole": u.Reverse}
		if u.ReverseTag != "" {
			row["reverseTag"] = u.ReverseTag
		}
		rows = append(rows, row)
	}
	v["users"] = rows
	v["fallbacks"] = fallbackValues(c.fallbacks)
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

// Only the dial address needs the local IPv6 zone. TLS and HTTP use the address alone.
func unscopedHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		return ip.WithZone("").String()
	}
	return host
}

func (c config) tlsServerName() string {
	if c.serverName != "" {
		return c.serverName
	}
	host, _, _ := net.SplitHostPort(c.address)
	return unscopedHost(host)
}

func (c config) validate() error {
	if err := validateAddress(c.address, c.server); err != nil {
		return err
	}
	if c.tlsEnabled && c.security != "reality" {
		if c.server && c.serverName == "" && c.echKeySecret == "" {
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

func nodeSecret(base *nodekit.Base, selector string) (string, bool) {
	store := base.SecretsStorage()
	if selector == "" || store == nil || base.W == nil {
		return "", false
	}
	owner, ok := base.W.NodeSnapshotLocked(base.ID)
	if !ok {
		return "", false
	}
	secret, err := store.GetSecret(selector, owner.Name)
	return secret.Value, err == nil
}

func resolveUUID(base *nodekit.Base, selector string) (uuid.UUID, error) {
	value, ok := nodeSecret(base, selector)
	if !ok {
		return uuid.Nil, errors.New("UUID secret unavailable")
	}
	return normalizeUserID(value)
}

// Xray maps 1–30 UTF-8 bytes to UUIDv5 with the zero namespace.
// Preserve the exact bytes, including case and spaces. Pass only the mapped
// UUID to protocol backends, which can use different string mappings.
func normalizeUserID(value string) (uuid.UUID, error) {
	if id, err := uuid.FromString(value); err == nil && strings.EqualFold(value, id.String()) {
		return id, nil
	}
	if len(value) >= 1 && len(value) <= 30 && utf8.ValidString(value) {
		return uuid.NewV5(uuid.Nil, value), nil
	}
	return uuid.Nil, errors.New("enter a canonical UUID or a custom ID of 1 to 30 UTF-8 bytes")
}

// Disable all rows that match the same key.
func (c config) credentials(base *nodekit.Base) (map[uuid.UUID]account, map[string]string) {
	ids := map[uuid.UUID]account{}
	issues := map[string]string{}
	owner := map[uuid.UUID]string{}
	duplicate := "duplicate UUID"
	if c.vlessRoute {
		duplicate = "duplicate UUID when ignoring the VLESS route bytes"
	}
	// Resolve the default from configured rows, including rows with revoked secrets.
	defaultTag := ""
	for _, u := range c.users {
		if u.Reverse == roleBridge {
			defaultTag = u.ReverseTag
			break
		}
	}
	for _, u := range c.users {
		if u.Secret == "" {
			continue // A saved row can wait for explicit UUID generation.
		}
		id, err := resolveUUID(base, u.Secret)
		if err != nil {
			issues[u.ID] = err.Error()
			continue
		}
		id = accountKey(id, c.vlessRoute)
		if prev, ok := owner[id]; ok {
			issues[prev] = duplicate
			issues[u.ID] = duplicate
			delete(ids, id)
			continue
		}
		owner[id] = u.ID
		tag := u.ReverseTag
		if u.Reverse == roleAccess && tag == "" {
			tag = defaultTag
		}
		ids[id] = account{u.Flow, u.Reverse, tag}
	}
	return ids, issues
}

func (c config) effectiveALPN() string {
	if c.stream.Network == "quic" && c.alpn == "" {
		return "h3"
	}
	if alpn := c.runtimeStream().ALPN(); alpn != "" {
		return alpn
	}
	return c.alpn
}

func (c config) tlsSettings(base *nodekit.Base) (*tls.Config, string, error) {
	cfg, name, err := c.resolveTLSSettings(base)
	if err == nil && cfg != nil && c.echConfigList != "" {
		requireClientECH(cfg)
	}
	return cfg, name, err
}

func (c config) resolveClientTLSPolicy(base *nodekit.Base, peer string) (nodekit.TLSConfigResult, error) {
	result, err := nodekit.ResolveTLSClientConfigForServer(base, c.tlsConfig, peer)
	if err == nil && result.MissingSelected {
		return nodekit.TLSConfigResult{EffectiveName: c.tlsConfig}, fmt.Errorf("selected TLS policy %q is unavailable", c.tlsConfig)
	}
	return result, err
}

func (c config) resolveTLSSettings(base *nodekit.Base) (*tls.Config, string, error) {
	if !c.tlsEnabled || c.security == "reality" {
		return nil, "", nil
	}
	protocols := nodekit.SplitListText(c.effectiveALPN())
	if c.server {
		ca, err := nodekit.ResolveTLSLocalCA(base)
		if err != nil {
			return nil, "", err
		}
		cfg, err := nodekit.LocalTLSServerConfig(ca, 0, c.serverName, protocols)
		if err != nil || c.echKeySecret == "" {
			return cfg, "", err
		}
		keys, err := c.echServerKeys(base)
		if err != nil {
			return nil, "", err
		}
		cfg.MinVersion = tls.VersionTLS13
		cfg.EncryptedClientHelloKeys = keys
		cfg.VerifyConnection = requireECH
		return cfg, "", nil
	}
	peer := c.tlsServerName()
	if c.echConfigList != "" {
		peer = strings.TrimSuffix(peer, ".")
	}
	result, err := c.resolveClientTLSPolicy(base, peer)
	if err != nil {
		return nil, result.EffectiveName, err
	}
	cfg := result.Config
	var requiresTLS13 string
	switch {
	case c.echConfigList != "":
		requiresTLS13 = "ECH"
	case c.stream.Network == "quic":
		requiresTLS13 = "V2Ray QUIC"
	case c.stream.Network == "xhttp" && c.alpn == "h3":
		requiresTLS13 = "HTTP/3"
	case usesVision(c.flow) && c.encryption == "none":
		requiresTLS13 = "Vision"
	}
	if requiresTLS13 != "" {
		if cfg.MinVersion > tls.VersionTLS13 || (cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13) {
			return nil, result.EffectiveName, fmt.Errorf("the TLS policy must permit TLS 1.3 for %s", requiresTLS13)
		}
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	}
	if c.serverName != "" {
		cfg.ServerName = c.serverName
	} else if cfg.ServerName == "" {
		cfg.ServerName = peer
	}
	if len(protocols) > 0 {
		cfg.NextProtos = protocols
	}
	if c.echConfigList != "" {
		if cfg.InsecureSkipVerify {
			return nil, result.EffectiveName, errors.New("ECH requires a TLS policy that verifies the peer certificate")
		}
		cfg.ServerName = peer
		if !isECHDiscovery(c.echConfigList) {
			cfg.EncryptedClientHelloConfigList, err = decodeECHConfigList(c.echConfigList)
			if err != nil {
				return nil, result.EffectiveName, err
			}
		}
	}
	if c.clientHello().Client != "" && (len(cfg.Certificates) != 0 || cfg.GetClientCertificate != nil || len(cfg.EncryptedClientHelloConfigList) != 0 || len(cfg.CipherSuites) != 0 || len(cfg.CurvePreferences) != 0 || cfg.ClientSessionCache != nil) {
		return nil, result.EffectiveName, errors.New("the TLS policy requires the native TLS client")
	}
	if err := c.applyShareTLSIdentity(base, cfg); err != nil {
		return nil, result.EffectiveName, err
	}
	return cfg, result.EffectiveName, nil
}
