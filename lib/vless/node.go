package vless

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
)

const (
	NodeTypeVlessClient  = "almagest/VlessClient"
	NodeTypeVlessServer  = "almagest/VlessServer"
	bootstrapDNSPortName = "Bootstrap DNS"
)

type VlessClientClass struct{ Runtime nodekit.Runtime }

type VlessServerClass struct{ Runtime nodekit.Runtime }

// Classes returns the native VLESS client and server classes.
func Classes(r nodekit.Runtime) []pasta.NodeClass {
	return []pasta.NodeClass{VlessClientClass{r}, VlessServerClass{r}}
}

func (VlessClientClass) ClassName() string { return NodeTypeVlessClient }

func (VlessServerClass) ClassName() string { return NodeTypeVlessServer }

func (VlessClientClass) ShortDescription() string { return "VLESS client" }

func (VlessServerClass) ShortDescription() string { return "VLESS server" }

func (VlessClientClass) LongDescription() string {
	return "Routes TCP and optional UDP traffic through a VLESS server."
}

func (VlessServerClass) LongDescription() string {
	return "Accepts authenticated VLESS requests and routes them through the proxy Network."
}

func (VlessClientClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: links.TypeNetwork, InitialPorts: []pasta.Port{
		links.NetworkPort("left", "Network"), links.NetworkPort("right", "out"),
		links.NetworkPort("left", "Reverse"), dnsnodes.DNSPort("right", bootstrapDNSPortName),
	}}
}

func (VlessServerClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: links.TypeNetwork, InitialPorts: []pasta.Port{links.NetworkPort("right", "listen"), links.NetworkPort("right", "proxy"), links.NetworkPort("right", "fallback")}}
}

func (c VlessClientClass) NewNode(cfg configer.Config, previous ...*pasta.NodeClassState) (pasta.Node, error) {
	conf, err := readConfig(cfg, false)
	if err != nil {
		return nil, err
	}
	// Reconcile the old fixed-target port before the workspace restores links.
	if len(previous) > 0 && previous[0] != nil {
		state := previous[0]
		state.RightPorts = slices.DeleteFunc(state.RightPorts, func(p pasta.Port) bool { return p.Name == "services" })
	}
	return &clientNode{settings: settings{Base: nodekit.Base{Runtime: c.Runtime}, config: conf}}, nil
}

func (c VlessServerClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	conf, err := readConfig(cfg, true)
	if err != nil {
		return nil, err
	}
	return &serverNode{settings: settings{Base: nodekit.Base{Runtime: c.Runtime}, config: conf}}, nil
}

type settings struct {
	nodekit.Base
	pending                                                     *credentialSave
	config                                                      config
	effectiveDownloadTLS, effectiveTLS, formError, runtimeError string
	issues                                                      map[string]string
}

type inputLinkAdded struct{ link uint64 }

func (n *settings) checkInputLink(link uint64) {
	// The provider's link callback runs first and can already have queued
	// a value. Requesting it again can close the handle we just received.
	n.W.SendInboxLocked(pasta.InboxMessage{ReceiverNode: n.ID, Payload: inputLinkAdded{link}})
}

func (n *settings) OnSave(cfg configer.Config) error {
	c := n.config
	if n.pending != nil {
		c = n.pending.next
	}
	return nodekit.SaveConfigMap(cfg, c.values(), defaults(c.server).values())
}

func (n *settings) form(msg any, rebuild func()) error {
	switch m := msg.(type) {
	case formular.ButtonPressMessage:
		if !n.config.server || m.MenuID != pasta.NodeMenuID(n.ID) || m.BlockID != "config" || m.ButtonID != "generateUUID" || len(m.ElementPath) != 1 || m.ElementPath[0].ArrayFieldID != "users" {
			return nil
		}
		n.formError = ""
		if err := n.generate(m.ElementPath[0].ElementID); err != nil {
			n.formError = err.Error()
		}
		n.sendConfig()
	case formular.FormApplyMessage:
		if m.MenuID != pasta.NodeMenuID(n.ID) || m.BlockID != "config" {
			return nil
		}
		if n.pending != nil {
			n.formError = "Wait for the credential save to finish"
			n.sendConfig()
			return nil
		}
		next, err := n.config.withValues(m.Values, false)
		if err == nil && !reflect.DeepEqual(next, n.config) {
			err = n.validateEdit(next)
			if err == nil {
				restart := !n.config.sameRuntime(next) || n.runtimeError != "" || len(n.issues) != 0
				n.config = next
				if restart {
					rebuild()
				}
			}
		}
		n.formError = ""
		if err != nil {
			n.formError = err.Error()
		}
		n.sendConfig()
	case formular.FieldValidateMessage:
		if m.MenuID != pasta.NodeMenuID(n.ID) || m.Field.BlockID != "config" {
			return nil
		}
		var err error
		switch m.Field.FieldID {
		case "uuidSecret":
			selector, _ := formular.StringValue(m.Value)
			err = n.validateSelector(m.Field, selector)
		case "decryptionSecret":
			candidate := n.config
			candidate.decryptionSecret, _ = formular.StringValue(m.Value)
			_, err = candidate.decryptionKeySequence(&n.Base)
		case "echKeySecret":
			candidate := n.config
			candidate.echKeySecret, _ = formular.StringValue(m.Value)
			if candidate.echKeySecret != "" {
				_, err = candidate.echServerKeys(&n.Base)
			}
		case "echConfigList", "downloadECHConfigList":
			value, _ := formular.StringValue(m.Value)
			if value = strings.TrimSpace(value); value != "" {
				candidate := n.config
				if m.Field.FieldID == "downloadECHConfigList" {
					candidate = candidate.downloadProfile()
				}
				err = validateECHSetting(value, candidate.tlsServerName())
			}
		case "privateKeySecret", "mldsa65SeedSecret":
			if n.config.security == "reality" {
				candidate := n.config
				value, _ := formular.StringValue(m.Value)
				if m.Field.FieldID == "privateKeySecret" {
					candidate.privateKeySecret = value
				} else {
					candidate.seedSecret = value
				}
				_, err = candidate.realitySettings(&n.Base)
			}
		case "address":
			addr, _ := formular.StringValue(m.Value)
			err = validateAddress(addr, n.config.server)
		default:
			return nil
		}
		nodekit.SendNodeFieldStatus(n.W, n.ID, m.Field, err)
	}
	return nil
}

func (n *settings) validateSelector(field formular.FieldRef, selector string) error {
	// The panel validates each field after a snapshot. Preserve errors that
	// depend on the whole user table when it validates an unchanged selector.
	if len(field.ElementPath) == 1 {
		if n.config.server && selector == "" {
			return nil
		}
		id := field.ElementPath[0].ElementID
		if reason := n.issues[id]; reason != "" {
			for _, u := range n.config.users {
				if u.ID == id && u.Secret == selector {
					return errors.New(reason)
				}
			}
		}
	}
	_, err := resolveUUID(&n.Base, selector)
	return err
}

func (n *settings) validateEdit(next config) error {
	if err := next.validate(); err != nil {
		return err
	}
	if next.server {
		_, issues := next.credentials(&n.Base)
		for _, u := range next.users {
			if reason, invalid := issues[u.ID]; invalid {
				ref := formular.FieldRef{BlockID: "config", FieldID: "uuidSecret",
					ElementPath: []formular.ElementPathSegment{{ArrayFieldID: "users", ElementID: u.ID}}}
				nodekit.SendNodeFieldStatus(n.W, n.ID, ref, errors.New(reason))
			}
		}
		if len(issues) > 0 {
			return errors.New("check the UUID secret on each user row")
		}
	} else if _, err := resolveUUID(&n.Base, next.uuidSecret); err != nil {
		return err
	}
	if _, err := next.decryptionKeySequence(&n.Base); err != nil {
		return err
	}
	if next.effectiveDownloadAddress() != "" && next.downloadSecurity == "tls" {
		if _, _, err := next.downloadTLSSettings(&n.Base); err != nil {
			return err
		}
	}
	if _, err := next.realitySettings(&n.Base); err != nil {
		return err
	}
	_, _, err := next.tlsSettings(&n.Base)
	return err
}

func (n *settings) changed(msg any) bool {
	switch m := msg.(type) {
	case storage.SecretValueChanged:
		relevant, renamed := false, false
		change := func(sel *string) {
			if *sel == "" || (*sel != m.SecretNamePrev && *sel != m.SecretNameNew) {
				return
			}
			relevant = true
			if *sel == m.SecretNamePrev && m.SecretNameNew != "" && *sel != m.SecretNameNew {
				*sel = m.SecretNameNew
				renamed = true
			}
		}
		update := func(c *config) {
			change(&c.uuidSecret)
			change(&c.privateKeySecret)
			change(&c.seedSecret)
			change(&c.decryptionSecret)
			change(&c.echKeySecret)
			for i := range c.users {
				change(&c.users[i].Secret)
			}
		}
		if p := n.pending; p != nil {
			update(&p.next)
			change(&p.key)
			p.renamed = p.renamed || renamed
		}
		renamed = false
		update(&n.config)
		if renamed {
			n.saveLiveRename()
		}
		return relevant
	case storage.TlsConfigChanged:
		if n.config.server {
			return false
		}
		down, downRelevant := nodekit.HandleTLSConfigChanged(n.config.downloadTLSConfig, n.effectiveDownloadTLS, m)
		next, relevant := nodekit.HandleTLSConfigChanged(n.config.tlsConfig, n.effectiveTLS, m)
		if down != n.config.downloadTLSConfig || next != n.config.tlsConfig {
			n.config.downloadTLSConfig, n.config.tlsConfig = down, next
			n.saveLiveRename()
		}
		downloadTLSActive := n.config.downloadSecurity == "tls" && n.config.effectiveDownloadAddress() != ""
		uploadTLSActive := n.config.security != "reality" && n.config.tlsEnabled
		if (downRelevant && downloadTLSActive) || (relevant && uploadTLSActive) {
			return true
		}
		_, resolverRelevant := nodekit.HandleTLSConfigChanged(nodekit.DefaultTLSConfigName, nodekit.DefaultTLSConfigName, m)
		if resolverRelevant && (uploadTLSActive && n.config.usesHTTPSResolver() ||
			downloadTLSActive && n.config.downloadProfile().usesHTTPSResolver()) {
			return true
		}
		// Policy list changes also update the selector on clients that use
		// another policy or have built-in TLS disabled.
		n.sendConfig()
	case storage.TlsLocalCAChanged:
		return n.config.server && n.config.security != "reality" && n.config.tlsEnabled
	}
	return false
}

func (n *settings) sendConfig() { nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.block()) }

func (n *settings) block() formular.Block {
	c := n.config
	label := "Server address"
	if c.server {
		label = "Listen address"
	}
	msg := n.formError
	if msg == "" {
		msg = n.runtimeError
	}
	address := nodekit.ConfigTextField("address", label, c.address, false, "", false)
	if c.server {
		address.Help = "Use 0.0.0.0, [::], or an empty host to select a bind address from the listen Network hints. Use port 0 to let the Network allocate a port."
	}
	items := []formular.Item{address}
	if msg != "" {
		items = append(items, formular.PlainLabel("configError", msg))
	}
	if c.server {
		tag := formular.TextField("reverseTag", "Reverse tag", "")
		tag.Help = "Give each bridge a unique tag. Set the same tag on its access users. With one bridge, an empty access tag selects that bridge."
		t := formular.ArrayTemplate{Name: "user", Label: "User", Items: []formular.Item{
			formular.TextField("name", "Display name", ""),
			nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", "", false, ""),
			formular.TextField("flow", "VLESS flow", "", formular.AllowedValues("", visionFlow)),
			formular.TextField("reverseRole", "Reverse role", "", formular.AllowedValues("", roleBridge, roleAccess)),
			tag,
			formular.Button("generateUUID", "Generate UUID"),
			formular.Button("exportShare", "Export share link"),
		}}
		f := &formular.Field{Kind: formular.FieldArray, Templates: []formular.ArrayTemplate{t}}
		for _, u := range c.users {
			row := formular.InstantiateArrayTemplate(t, u.ID, map[string]any{
				"name": u.Name, "uuidSecret": u.Secret, "flow": u.Flow, "reverseRole": u.Reverse, "reverseTag": u.ReverseTag,
			})
			if reason := n.issues[u.ID]; reason != "" {
				row.Items[1].Status = formular.StatusError
				row.Items[1].StatusText = reason
			}
			f.Elements = append(f.Elements, row)
		}
		items = append(items, formular.Item{Type: formular.ItemField, ID: "users", Label: "Users", Field: f})
		mode := formular.CheckboxField("vlessRoute", "Xray UUID routing", c.vlessRoute)
		mode.Help = "Use the third UUID group as a route value. Authenticate the other UUID bytes."
		routes := formular.MultilineTextField("routes", "VLESS route values", formatRouteValues(c.routes),
			formular.ReadonlyWhen(formular.FieldEquals("vlessRoute", false)))
		routes.Help = "Enter a decimal value from 0 to 65535 per line. Connect each route port to a destination Network. Unlisted values use proxy."
		items = append(items, mode, routes)
		items = append(items, fallbackField(c.fallbacks))
	} else {
		reverse := formular.CheckboxField("reverseEnabled", "Reverse bridge", c.reverseEnabled)
		reverse.Help = "Connect a TCP or UDP service or PortMapping to the Reverse output. Enable UDP on the portal to forward UDP associations."
		items = append(items,
			reverse,
			formular.TextField("shareLabel", "Share label", c.shareLabel),
			formular.Button("importShare", "Import share link"),
			formular.Button("exportShare", "Export share link"),
			formular.TextField("flow", "VLESS flow", c.flow, formular.AllowedValues("", visionFlow, visionUDP443)),
			nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", c.uuidSecret, n.issues["client"] != "", n.issues["client"]),
		)
	}
	items = append(items, n.streamFields()...)
	muxOff := formular.ReadonlyWhen(formular.FieldEquals("muxProtocol", "none"))
	muxProtocols := []any{"none", streammux.Xray, streammux.Yamux, streammux.Smux, streammux.H2mux}
	if c.server {
		muxProtocols = append(muxProtocols, streammux.SingAuto)
	}
	mux := formular.TextField("muxProtocol", "Mux protocol", c.mux.Protocol, formular.AllowedValues(muxProtocols...))
	mux.Help = "Use empty flow. Sing-box mux supports raw TCP, TLS WebSocket, and TLS gRPC. For mux with VLESS Encryption, use xray and raw TCP with header type none."
	items = append(items,
		mux,
		formular.IntField("muxMaxConnections", "Maximum mux connections", c.mux.Connections, muxOff),
		formular.CheckboxField("muxPadding", "Sing-box mux padding", c.mux.Padding, formular.ReadonlyWhen(formular.AnyStateConditions(
			formular.FieldEquals("muxProtocol", "none"), formular.FieldEquals("muxProtocol", "xray")))),
		formular.IntField("muxMaxStreams", "Maximum streams per mux connection", c.mux.Streams, muxOff),
	)
	udp := formular.CheckboxField("udpEnabled", "Enable UDP", c.udpEnabled)
	udp.Help = "Use WebSocket or raw TCP without an HTTP header for UDP with VLESS Encryption. mKCP and V2Ray QUIC carry UDP in bidirectional streams."
	if c.server {
		udp.Help += " Accept native UDP, XUDP, and packetaddr for forward and reverse access users. Vision users use XUDP. Forward XUDP recovery requires a nonzero global ID, the same user and route, and a new carrier within one minute."
	}
	items = append(items, udp)
	if !c.server {
		encoding := formular.TextField("packetEncoding", "Packet encoding", c.packetEncoding,
			formular.AllowedValues("native", "xudp", "packetaddr"), formular.ReadonlyWhen(formular.AnyStateConditions(
				formular.FieldEquals("udpEnabled", false), formular.FieldEquals("muxProtocol", "h2mux"),
				formular.FieldEquals("muxProtocol", "smux"), formular.FieldEquals("muxProtocol", "yamux"))))
		encoding.Help = "Select native for sing-box V2Ray QUIC. Select native or xudp for mKCP, encrypted WebSocket, or raw REALITY with empty flow. Vision requires xudp."
		items = append(items, encoding)
	}
	toggle := formular.CheckboxField("tlsEnabled", "Built-in TLS", c.tlsEnabled)
	toggle.Help = "Disable for mKCP or when a TLS wrapper or external endpoint provides TLS. Features that need direct TLS access require built-in TLS."
	items = append(items, toggle, formular.TextField("security", "Built-in security", c.security, formular.AllowedValues("", "reality")))
	realityStart := len(items)
	if c.server {
		items = append(items,
			formular.MultilineTextField("serverNames", "REALITY server names", formatRealityList(c.listenerNames())),
			formular.MultilineTextField("shortIds", "REALITY short IDs", formatRealityList(c.listenerIDs())),
			formular.TextField("minClientVer", "Minimum REALITY client version", c.minClientVer),
			formular.TextField("maxClientVer", "Maximum REALITY client version", c.maxClientVer),
			formular.IntField("maxTimeDiff", "Maximum clock difference (ms)", c.maxTimeDiff),
			nodekit.ConfigSecretNameField("mldsa65SeedSecret", "ML-DSA-65 seed secret", c.seedSecret, false, ""),
		)
		items = append(items, formular.TextField("realityTarget", "REALITY handshake target (proxy Network)", c.target), nodekit.ConfigSecretNameField("privateKeySecret", "REALITY private key secret", c.privateKeySecret, false, ""))
	} else {
		items = append(items, formular.TextField("shortId", "REALITY short ID", c.shortID), formular.TextField("mldsa65Verify", "ML-DSA-65 verification key", c.verifyKey))
		var fingerprints []any
		for _, name := range slices.Sorted(maps.Keys(realityFingerprints)) {
			fingerprints = append(fingerprints, name)
		}
		fingerprint := formular.TextField("fingerprint", "REALITY client fingerprint", c.fingerprint, formular.AllowedValues(fingerprints...))
		fingerprint.Help = "Almagest sends REALITY client version 1.8.4 with these fingerprints. The peer's version bounds must include 1.8.4."
		items = append(items, formular.TextField("publicKey", "REALITY public key", c.publicKey), fingerprint)
	}
	for i := realityStart; i < len(items); i++ {
		formular.ReadonlyWhen(formular.FieldNotEquals("security", "reality"))(&items[i])
	}
	start := len(items)
	name := "Server name (SNI)"
	if c.server {
		name = "Certificate name"
		key := nodekit.ConfigSecretNameField("echKeySecret", "ECH key secret", c.echKeySecret, false, "")
		key.Help = "Store the base64 ECH Server Keys from xray tls ech in this secret. A selected secret requires ECH on every connection."
		items = append(items, key)
	} else {
		ech := formular.TextField("echConfigList", "ECH config list", c.echConfigList)
		ech.Help = "Enter a base64 ECHConfigList, bootstrap-dns to use the Bootstrap DNS port, or a udp://, https:// or h2c:// resolver URL. Prefix a discovery setting with name+ to look up a different DNS name."
		items = append(items, n.policySelector(c.tlsConfig),
			formular.TextField("tlsFingerprint", "TLS client fingerprint", c.tlsFingerprint),
			formular.TextField("certPins", "TLS certificate SHA-256 fingerprints", c.certPins),
			formular.TextField("verifyNames", "TLS certificate verification names", c.verifyNames), ech)
	}
	items = append(items, formular.TextField("serverName", name, c.serverName), formular.MultilineTextField("alpn", "ALPN", c.alpn))
	for i := start; i < len(items); i++ {
		condition := formular.FieldEquals("tlsEnabled", false)
		if items[i].ID == "alpn" {
			condition = formular.AllStateConditions(condition, formular.FieldNotEquals("network", "http"), formular.FieldNotEquals("network", "xhttp"))
		}
		if c.server || items[i].ID != "serverName" {
			condition = formular.AnyStateConditions(condition, formular.FieldEquals("security", "reality"))
		}
		formular.ReadonlyWhen(condition)(&items[i])
	}
	return formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: items}
}

func (n *settings) policySelector(name string) formular.Item {
	policy := nodekit.TLSConfigSelectorItem(&n.Base, name, "")
	// Apply submits every field. Preserve a missing selection while the
	// runtime uses the default policy.
	if policy.Status == formular.StatusWarn {
		policy.Value = name
		policy.AllowedValues = append(policy.AllowedValues, name)
	}
	return policy
}

func (n *settings) streamFields() []formular.Item {
	c := n.config
	host := formular.TextField("host", "HTTP host", c.stream.Host)
	noHTTP := formular.AnyStateConditions(formular.FieldEquals("network", "quic"), formular.FieldEquals("network", "kcp"),
		formular.AllStateConditions(formular.FieldEquals("network", "raw"), formular.FieldNotEquals("headerType", "http")))
	formular.ReadonlyWhen(noHTTP)(&host)
	path := formular.TextField("path", "HTTP path and query", c.stream.Path)
	formular.ReadonlyWhen(formular.AnyStateConditions(noHTTP, formular.FieldEquals("network", "grpc")))(&path)
	rawInactive := formular.AnyStateConditions(formular.FieldNotEquals("network", "raw"), formular.FieldNotEquals("headerType", "http"))
	rawOnly := formular.ReadonlyWhen(rawInactive)
	rawPaths := formular.MultilineTextField("rawHttpPaths", "RAW HTTP paths", c.stream.RawHTTPPaths, rawOnly)
	rawPaths.Help = "Enter one path per line to replace the single HTTP path. The client picks one per connection. The listener accepts any listed path."
	rawMethod := formular.TextField("rawHttpMethod", "RAW HTTP method", c.rawHTTPMethod, rawOnly)
	rawMethod.Help = "Leave empty to send GET from the client or accept any method at the listener."
	rawRequestHeaders := formular.MultilineTextField("rawHttpRequestHeaders", "RAW HTTP request headers", c.rawHTTPRequestHeaders, rawOnly)
	rawRequestHeaders.Help = "Enter one name and value per line. The client sends these headers and the listener checks them."
	rawStatus := formular.IntField("rawHttpStatus", "RAW HTTP response status", c.stream.RawHTTPStatus, rawOnly)
	rawStatus.Help = "Enter 100–599. Zero selects 200. The client requires this status and the listener sends it."
	rawHeaders := formular.MultilineTextField("rawHttpResponseHeaders", "RAW HTTP response headers", c.stream.RawHTTPResponseHeaders, rawOnly)
	rawHeaders.Help = "Enter one name and value per line. The listener sends these headers and the client checks them."
	service := formular.TextField("serviceName", "gRPC service name", c.stream.ServiceName)
	if c.server {
		service.Help = "With a plain service name, the listener accepts Tun and TunMulti. For custom methods, enter a path such as /service/One|Many with two distinct names."
	}
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "grpc"))(&service)
	mode := formular.TextField("xhttpMode", "XHTTP mode", c.stream.Mode, formular.AllowedValues("auto", "stream-one", "stream-up", "packet-up"))
	mode.Help = "Cleartext links without ALPN import as HTTP/1.1. Set ALPN to select the version for a local profile. Stream-one uses one streaming POST. Stream-up uses a streaming POST and a separate GET for replies."
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp"))(&mode)
	seed := formular.TextField("mkcpSeed", "mKCP seed", c.stream.MKCPSeed, formular.ReadonlyWhen(formular.FieldNotEquals("network", "kcp")))
	seed.Help = "Set the seed for a single legacy mask. Leave both mKCP fields empty for the unseeded legacy format. Disable Built-in TLS for mKCP."
	masks := formular.MultilineTextField("mkcpMasks", "mKCP UDP masks (JSON)", c.stream.MKCPMasks,
		formular.ReadonlyWhen(formular.FieldNotEquals("network", "kcp")))
	masks.Help = "Paste the UDP array from the peer's FinalMask settings. This array takes precedence over mKCP seed. Keep the peer's order. Legacy headers are dns, dtls, srtp, utp, wechat, and wireguard. Salamander uses a password. Put xdns last. Use TXT records and a delegated domain. The client dials one UDP resolver through the out network. The client uses Address if the mask gives no resolver."
	quicOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "quic"))
	quicSecurity := formular.TextField("quicSecurity", "QUIC packet security", c.stream.QUICPacket.Security,
		formular.AllowedValues("", "none", "aes-128-gcm", "chacha20-poly1305"), quicOnly)
	quicSecurity.Help = "Select the peer's UDP packet cipher. Leave empty to disable packet encryption."
	quicKey := formular.SecretTextField("quicKey", "QUIC packet key", c.stream.QUICPacket.Key, quicOnly)
	quicKey.Help = "Enter the peer's key if QUIC packet security uses a cipher."
	quicHeader := formular.TextField("quicHeaderType", "QUIC packet header", c.stream.QUICPacket.HeaderType,
		formular.AllowedValues("", "none", "srtp", "utp", "wechat-video", "dtls", "wireguard"), quicOnly)
	items := []formular.Item{
		formular.TextField("network", "Stream transport", c.stream.Network, formular.AllowedValues("raw", "ws", "grpc", "httpupgrade", "http", "xhttp", "quic", "kcp")),
		formular.TextField("headerType", "RAW header type", c.stream.HeaderType, formular.AllowedValues("none", "http"), formular.ReadonlyWhen(formular.FieldNotEquals("network", "raw"))),
		quicSecurity, quicKey, quicHeader, seed, masks,
		host, path, rawPaths, rawMethod, rawRequestHeaders, rawStatus, rawHeaders, service, mode,
	}
	wsOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "ws"))
	grpcMode := formular.TextField("grpcMode", "gRPC mode", c.stream.GRPCMode, formular.AllowedValues("", "gun", "multi"), formular.ReadonlyWhen(formular.FieldNotEquals("network", "grpc")))
	if c.server {
		grpcMode.Help = "Select the mode for exported share links and for a listener with one custom method. A listener with two distinct methods selects the mode from the request path."
	}
	items = append(items,
		formular.IntField("maxEarlyData", "Maximum WebSocket early bytes", c.stream.MaxEarlyData, wsOnly),
		formular.TextField("earlyDataHeaderName", "Early data header name", c.stream.EarlyDataHeaderName, wsOnly),
		grpcMode,
		formular.TextField("httpMethod", "HTTP method", c.stream.Method, formular.ReadonlyWhen(formular.FieldNotEquals("network", "http"))))
	if !c.server {
		inactive := formular.AllStateConditions(formular.FieldNotEquals("network", "ws"), formular.FieldNotEquals("network", "http"), formular.FieldNotEquals("network", "httpupgrade"))
		items = append(items, formular.MultilineTextField("requestHeaders", "HTTP request headers", c.stream.Headers, formular.ReadonlyWhen(inactive)))
	}
	splitInactive := formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.FieldEquals("xhttpMode", "stream-one"))
	splitOnly := formular.ReadonlyWhen(splitInactive)
	uploadLayout := formular.MultilineTextField("xhttpLayout", "XHTTP request layout (JSON)", xhttpLayoutText(c.stream.XHTTP, false),
		formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp")))
	uploadLayout.Help = "Use Xray extra keys for headers, uplinkHTTPMethod, sessionIDPlacement, seqPlacement, uplinkDataPlacement, and xPaddingBytes. Header and cookie uploads and GET require packet-up. The default padding range is 100–1000 bytes."
	downloadLayout := formular.MultilineTextField("downloadXhttpLayout", "XHTTP download request layout (JSON)", xhttpLayoutText(c.stream.DownloadXHTTP, c.stream.IndependentDownloadLayout), splitOnly)
	downloadLayout.Help = "Leave empty to use the upload layout. Enter {} for independent Xray defaults, or set the headers, session placement, and padding for the download request."
	packetOnly := formular.ReadonlyWhen(formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.AllStateConditions(formular.FieldNotEquals("xhttpMode", "auto"), formular.FieldNotEquals("xhttpMode", "packet-up"))))
	postSize := formular.TextField("scMaxEachPostBytes", "Maximum bytes per POST", postLimit(c.stream.MaxPostBytes, c.stream.PostBytesRange).String(), packetOnly)
	postSize.Help = "Enter a size or a range, such as 512-1024. Bounds are 1–1000000 bytes. Zero selects the default."
	items = append(items,
		uploadLayout, downloadLayout,
		formular.TextField("downloadALPN", "Download ALPN", c.stream.DownloadALPN, splitOnly, formular.AllowedValues("", "http/1.1", "h2", "h3")),
		formular.TextField("downloadHost", "Download HTTP host", c.stream.DownloadHost, splitOnly),
		formular.TextField("downloadPath", "Download HTTP path", c.stream.DownloadPath, splitOnly),
		postSize)
	if !c.server {
		xhttpOnly := formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp"))
		tlsOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldNotEquals("downloadSecurity", "tls")))
		realityOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldNotEquals("downloadSecurity", "reality")))
		secureOnly := formular.ReadonlyWhen(formular.AnyStateConditions(splitInactive, formular.FieldEquals("downloadSecurity", ""), formular.FieldEquals("downloadSecurity", "none")))
		policy := n.policySelector(c.downloadTLSConfig)
		policy.ID, policy.Label = "downloadTLSConfig", "Download TLS policy"
		tlsOnly(&policy)
		ech := formular.TextField("downloadECHConfigList", "Download ECH config list", c.downloadECHConfigList, tlsOnly)
		ech.Help = "Leave empty to use the upload ECH setting. Enter a base64 ECHConfigList, bootstrap-dns, or a resolver URL for the download TLS endpoint."
		interval := formular.TextField("scMinPostsIntervalMs", "Minimum POST interval (ms)", postLimit(c.stream.MinPostIntervalMS, c.stream.PostIntervalMSRange).String(), packetOnly)
		interval.Help = "Enter a time or a range, such as 5-15. Bounds are 0–60000 ms. A single zero selects the 30 ms default."
		items = append(items,
			formular.TextField("downloadAddress", "Download address", c.downloadAddress, splitOnly),
			formular.TextField("downloadSecurity", "Download security (empty inherits upload)", c.downloadSecurity, splitOnly, formular.AllowedValues("", "none", "tls", "reality")),
			formular.TextField("downloadServerName", "Download server name", c.downloadServerName, secureOnly),
			policy,
			formular.TextField("downloadTLSFingerprint", "Download TLS client fingerprint", c.downloadTLSFingerprint, tlsOnly),
			ech,
			formular.TextField("downloadCertPins", "Download certificate SHA-256 fingerprints", c.downloadCertPins, tlsOnly),
			formular.TextField("downloadVerifyNames", "Download certificate verification names", c.downloadVerifyNames, tlsOnly),
			formular.TextField("downloadPublicKey", "Download REALITY public key", c.downloadPublicKey, realityOnly),
			formular.TextField("downloadMldsa65Verify", "Download ML-DSA-65 verification key", c.downloadVerifyKey, realityOnly),
			formular.TextField("downloadShortID", "Download REALITY short ID", c.downloadShortID, realityOnly),
			formular.TextField("downloadFingerprint", "Download REALITY fingerprint", c.downloadFingerprint, realityOnly),
			interval,
			formular.TextField("maxConcurrency", "Concurrent XHTTP sessions per connection", c.stream.Xmux.Concurrency.String(), xhttpOnly),
			formular.TextField("maxConnections", "XHTTP connection count", c.stream.Xmux.Connections.String(), xhttpOnly),
			formular.TextField("cMaxReuseTimes", "Total sessions per connection", c.stream.Xmux.Reuse.String(), xhttpOnly),
			formular.TextField("hMaxRequestTimes", "HTTP requests per connection", c.stream.Xmux.Requests.String(), xhttpOnly),
			formular.TextField("hMaxReusableSecs", "Connection reuse lifetime (seconds)", c.stream.Xmux.Lifetime.String(), xhttpOnly),
			formular.IntField("hKeepAlivePeriod", "XHTTP keepalive period (seconds)", c.stream.Xmux.KeepAlive, xhttpOnly),
		)
		return append(items, formular.TextField("encryption", "VLESS encryption", c.encryption))
	}
	items = append(items, formular.IntField("scMaxBufferedPosts", "Maximum pending POSTs per session", c.stream.MaxBufferedPosts, packetOnly))
	key := nodekit.ConfigSecretNameField("decryptionSecret", "VLESS decryption key secret", c.decryptionSecret, false, "")
	formular.ReadonlyWhen(formular.FieldEquals("decryption", "none"))(&key)
	return append(items, formular.TextField("decryption", "VLESS decryption", c.decryption), key)
}
