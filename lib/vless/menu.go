package vless

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/streammux"
	"github.com/asciimoth/formular"
)

const (
	transportSecurityField = "transportSecurity"
	showAdvancedField      = "showAdvanced"
	generateHWIDButton     = "generateHWID"
)

func (n *settings) sendConfig() { nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.block()) }

// The single selector represents both settings used by stored profiles and
// older Formular clients.
func (c config) withFormValues(values map[string]any) (config, error) {
	if value, exists := values[transportSecurityField]; exists {
		switch value {
		case "none", "tls", "reality":
			values = maps.Clone(values)
			values["security"], values["tlsEnabled"] = value, value != "none"
		default:
			return c, errors.New("select tls, reality, or none for transport security")
		}
	}
	return c.withValues(values, false)
}

func (n *settings) block() formular.Block {
	c := n.config
	var items, extras []formular.Item
	msg := n.formError
	if msg == "" {
		msg = n.runtimeError
	}
	if msg != "" {
		items = append(items, formular.PlainLabel("configError", msg))
	}
	if c.server {
		address := nodekit.ConfigTextField("address", "Listen address", c.address, false, "", false)
		address.Help = "Use a wildcard or empty host to bind using the listen Network hints. Use port 0 to let the Network select a port."
		items = append(items, address, n.usersField())
		route := formular.CheckboxField("vlessRoute", "Xray UUID routing", c.vlessRoute)
		route.Help = "Use the third UUID group as a route value."
		routes := formular.MultilineTextField("routes", "VLESS route values", formatRouteValues(c.routes),
			formular.ReadonlyWhen(formular.FieldEquals("vlessRoute", false)))
		routes.Help = "Enter a decimal value from 0 to 65535 per line. Connect each route port to a destination Network. Unlisted values use proxy."
		extras = []formular.Item{menuHeading("routingHeading", "Routing"), fallbackField(c.fallbacks), route, routes}
	} else {
		items = append(items,
			formular.Button("importShare", "Import share link"),
			nodekit.ConfigTextField("address", "Server address", c.address, false, "", false),
			nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", c.uuidSecret, n.issues["client"] != "", n.issues["client"]),
		)
		reverse := formular.CheckboxField("reverseEnabled", "Reverse bridge", c.reverseEnabled)
		reverse.Help = "Connect a TCP or UDP service or PortMapping to the Reverse output. Enable UDP on the portal for UDP traffic."
		extras = []formular.Item{menuHeading("routingHeading", "Routing"), reverse,
			menuHeading("sharingHeading", "Sharing"), formular.TextField("shareLabel", "Share label", c.shareLabel),
			formular.Button("exportShare", "Export share link")}
	}
	transport, transportOptions := n.transportFields()
	security, securityOptions := n.securityFields()
	traffic, mux := n.trafficFields()
	items = append(items, menuHeading("transportHeading", "Transport"),
		formular.TextField("network", "Stream transport", c.stream.Network,
			formular.AllowedValues("raw", "ws", "grpc", "httpupgrade", "http", "xhttp", "quic", "kcp")),
		n.transportSecuritySelector())
	items = append(items, c.plaintextWarnings()...)
	items = append(items, transport...)
	items = append(items, security...)
	items = append(items, traffic...)
	items = append(items, formular.CheckboxField(showAdvancedField, "Show advanced options", false))
	advancedStart := len(items)
	items = append(items, menuHeading("vlessHeading", "VLESS protocol"))
	if c.server {
		key := nodekit.ConfigSecretNameField("decryptionSecret", "VLESS decryption key secret", c.decryptionSecret, false, "")
		formular.ReadonlyWhen(formular.FieldEquals("decryption", "none"))(&key)
		items = append(items, formular.TextField("decryption", "VLESS decryption", c.decryption), key)
	} else {
		items = append(items,
			formular.TextField("flow", "VLESS flow", c.flow, formular.AllowedValues("", visionFlow, visionUDP443)),
			formular.TextField("encryption", "VLESS encryption", c.encryption))
		if c.hwid == "" {
			generate := formular.Button(generateHWIDButton, "Generate dedicated HWID")
			generate.Help = "Save a device ID for this node."
			generate.Inactive = n.pending != nil
			if n.pending != nil && n.pending.hwid != "" {
				generate.Label = "Saving dedicated HWID…"
			}
			items = append(items, generate)
		} else {
			items = append(items, formular.ReadonlyTextField("hwid", "Dedicated HWID", c.hwid))
		}
	}
	items = append(items, mux...)
	items = append(items, securityOptions...)
	items = append(items, transportOptions...)
	items = append(items, extras...)

	// Visibility changes the presentation of the draft only. Formular still
	// submits all settings together, including values hidden by these rules.
	showAdvanced := formular.FieldEquals(showAdvancedField, true)
	for i := range items {
		if state := items[i].StateConditions; state != nil && state.Readonly != nil && state.Visible == nil {
			formular.VisibleWhen(formular.NotStateCondition(*state.Readonly))(&items[i])
		}
		if i >= advancedStart {
			visible := showAdvanced
			if state := items[i].StateConditions; state != nil && state.Visible != nil {
				visible = formular.AllStateConditions(showAdvanced, *state.Visible)
			}
			formular.VisibleWhen(visible)(&items[i])
		}
	}
	return formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: items}
}

func menuHeading(id, text string, opts ...formular.ItemOption) formular.Item {
	item := formular.Item{Type: formular.ItemHeader, ID: id, Text: text}
	for _, opt := range opts {
		opt(&item)
	}
	return item
}

func (n *settings) usersField() formular.Item {
	secret := nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", "", false, "")
	generate := formular.Button("generateUUID", "Generate UUID")
	export := formular.Button("exportShare", "Export share link",
		formular.VisibleWhen(formular.FieldNotEmpty("uuidSecret")))
	role := formular.TextField("reverseRole", "Reverse role", "", formular.AllowedValues("", roleBridge, roleAccess))
	role.Help = "Leave empty for regular proxy access. Select bridge to register a service or access to connect to it."
	tag := formular.TextField("reverseTag", "Reverse tag", "", formular.VisibleWhen(formular.FieldNotEmpty("reverseRole")))
	tag.Help = "Use the same tag on the bridge and its access users. With one bridge, an empty access tag selects it."
	template := formular.ArrayTemplate{Name: "user", Label: "User", Items: []formular.Item{
		formular.TextField("name", "Display name", ""),
		secret,
		generate, export,
		formular.TextField("flow", "VLESS flow", "", formular.AllowedValues("", visionFlow)),
		role, tag,
	}}
	// Credential actions reference a saved user row. A blank row can be
	// applied before generating a credential.
	draft := template.Copy()
	for i := range draft.Items {
		switch draft.Items[i].ID {
		case generate.ID, export.ID:
			draft.Items[i].Inactive = true
			draft.Items[i].Help = "Apply to save this user before using this action."
		}
	}

	field := &formular.Field{Kind: formular.FieldArray, Templates: []formular.ArrayTemplate{draft}}
	for _, u := range n.config.users {
		row := formular.InstantiateArrayTemplate(template, u.ID, map[string]any{
			"name": u.Name, "uuidSecret": u.Secret, "flow": u.Flow, "reverseRole": u.Reverse, "reverseTag": u.ReverseTag,
		})
		if reason := n.issues[u.ID]; reason != "" {
			row.Items[1].Status = formular.StatusError
			row.Items[1].StatusText = reason
		}
		field.Elements = append(field.Elements, row)
	}
	return formular.Item{Type: formular.ItemField, ID: "users", Label: "Users", Field: field,
		Help: "Select a UUID secret, or apply an empty row and then select Generate UUID."}
}

func (n *settings) trafficFields() (basic, muxOptions []formular.Item) {
	c := n.config
	basic = []formular.Item{formular.CheckboxField("udpEnabled", "Enable UDP", c.udpEnabled)}
	if !c.server {
		encoding := formular.TextField("packetEncoding", "Packet encoding", c.packetEncoding,
			formular.AllowedValues("native", "xudp", "packetaddr"), formular.ReadonlyWhen(formular.AnyStateConditions(
				formular.FieldEquals("udpEnabled", false), formular.FieldEquals("muxProtocol", "h2mux"),
				formular.FieldEquals("muxProtocol", "smux"), formular.FieldEquals("muxProtocol", "yamux"))))
		encoding.Help = "Match the server. Vision requires xudp."
		basic = append(basic, encoding)
	}
	muxOff := formular.ReadonlyWhen(formular.FieldEquals("muxProtocol", "none"))
	muxProtocols := []any{"none", streammux.Xray, streammux.Yamux, streammux.Smux, streammux.H2mux}
	if c.server {
		muxProtocols = append(muxProtocols, streammux.SingAuto)
	}
	mux := formular.TextField("muxProtocol", "Mux protocol", c.mux.Protocol, formular.AllowedValues(muxProtocols...))
	mux.Help = "Mux requires empty VLESS flow. With VLESS encryption, use Xray mux over raw TCP without an HTTP header."
	return basic, []formular.Item{
		mux,
		formular.IntField("muxMaxConnections", "Maximum mux connections", c.mux.Connections, muxOff),
		formular.IntField("muxMaxStreams", "Maximum streams per mux connection", c.mux.Streams, muxOff),
		formular.CheckboxField("muxPadding", "Sing-box mux padding", c.mux.Padding, formular.ReadonlyWhen(formular.AnyStateConditions(
			formular.FieldEquals("muxProtocol", "none"), formular.FieldEquals("muxProtocol", "xray")))),
	}
}

func (n *settings) transportSecuritySelector() formular.Item {
	c := n.config
	selected := "none"
	if c.tlsEnabled {
		selected = "tls"
	}
	if c.security == "reality" {
		selected = "reality"
	}
	selector := formular.TextField(transportSecurityField, "Transport security", selected, formular.AllowedValues("tls", "reality", "none"))
	selector.Help = "Select none for mKCP or when a separate TLS wrapper handles transport security."
	return selector
}

func (n *settings) securityFields() (basic, advanced []formular.Item) {
	c := n.config
	nonTLS := formular.FieldNotEquals(transportSecurityField, "tls")
	noReality := formular.FieldNotEquals(transportSecurityField, "reality")
	echField := "echConfigList"
	if c.server {
		echField = "echKeySecret"
	}
	// Keep a configured ECH value editable while switching away from TLS.
	// The new security mode and clearing ECH must be applied together.
	echOnly := formular.ReadonlyWhen(formular.AllStateConditions(nonTLS, formular.FieldEmpty(echField)))
	tlsOnly, realityOnly := formular.ReadonlyWhen(nonTLS), formular.ReadonlyWhen(noReality)
	alpnInactive := formular.AnyStateConditions(formular.FieldEquals(transportSecurityField, "reality"),
		formular.AllStateConditions(nonTLS, formular.FieldNotEquals("network", "http"), formular.FieldNotEquals("network", "xhttp")))
	if c.server {
		privateKey := nodekit.ConfigSecretNameField("privateKeySecret", "REALITY private key secret", c.privateKeySecret, false, "")
		realityOnly(&privateKey)
		basic = append(basic,
			formular.TextField("serverName", "Certificate name", c.serverName, tlsOnly),
			formular.TextField("realityTarget", "REALITY handshake target (proxy Network)", c.target, realityOnly),
			privateKey,
			formular.MultilineTextField("serverNames", "REALITY server names", formatRealityList(c.listenerNames()), realityOnly),
			formular.MultilineTextField("shortIds", "REALITY short IDs", formatRealityList(c.listenerIDs()), realityOnly))
		ech := nodekit.ConfigSecretNameField(echField, "ECH key secret", c.echKeySecret, false, "")
		echOnly(&ech)
		seed := nodekit.ConfigSecretNameField("mldsa65SeedSecret", "ML-DSA-65 seed secret", c.seedSecret, false, "")
		realityOnly(&seed)
		ech.Help = "Select a secret containing the ECH server keys to require ECH for all connections."
		advanced = []formular.Item{ech,
			formular.TextField("minClientVer", "Minimum REALITY client version", c.minClientVer, realityOnly),
			formular.TextField("maxClientVer", "Maximum REALITY client version", c.maxClientVer, realityOnly),
			formular.IntField("maxTimeDiff", "Maximum clock difference (ms)", c.maxTimeDiff, realityOnly),
			seed}
	} else {
		var fingerprints []any
		for _, name := range slices.Sorted(maps.Keys(realityFingerprints)) {
			fingerprints = append(fingerprints, name)
		}
		fingerprint := formular.TextField("fingerprint", "REALITY client fingerprint", c.fingerprint, formular.AllowedValues(fingerprints...), realityOnly)
		fingerprint.Help = "The peer's REALITY client version bounds must include 1.8.4."
		policy := n.policySelector(c.tlsConfig)
		policy.Label = "TLS verification policy"
		tlsOnly(&policy)
		basic = append(basic,
			formular.TextField("serverName", "Server name (SNI)", c.serverName,
				formular.ReadonlyWhen(formular.FieldEquals(transportSecurityField, "none"))),
			policy,
			formular.TextField("publicKey", "REALITY public key", c.publicKey, realityOnly),
			formular.TextField("shortId", "REALITY short ID", c.shortID, realityOnly),
			fingerprint)
		ech := formular.TextField(echField, "ECH config list", c.echConfigList, echOnly)
		ech.Help = "Enter a base64 ECHConfigList, bootstrap-dns to use the Bootstrap DNS port, or a udp://, https:// or h2c:// resolver URL. Prefix a discovery setting with name+ to look up a different DNS name."
		advanced = []formular.Item{
			formular.TextField("tlsFingerprint", "TLS client fingerprint", c.tlsFingerprint, tlsOnly),
			formular.TextField("certPins", "TLS certificate SHA-256 fingerprints", c.certPins, tlsOnly),
			formular.TextField("verifyNames", "TLS certificate verification names", c.verifyNames, tlsOnly),
			ech, formular.TextField("mldsa65Verify", "ML-DSA-65 verification key", c.verifyKey, realityOnly)}
	}
	return basic, append([]formular.Item{
		menuHeading("securityHeading", "Transport security options", formular.VisibleWhen(formular.AnyStateConditions(
			formular.FieldNotEquals(transportSecurityField, "none"), formular.FieldEquals("network", "http"),
			formular.FieldEquals("network", "xhttp"), formular.FieldNotEmpty(echField)))),
		formular.MultilineTextField("alpn", "ALPN", c.alpn, formular.ReadonlyWhen(alpnInactive)),
	}, advanced...)
}

func (n *settings) policySelector(name string) formular.Item {
	policy := nodekit.TLSConfigSelectorItem(&n.Base, name, "")
	// Apply submits every field. Keep the missing selection visible until
	// the operator restores that policy or deliberately selects another.
	if policy.Status == formular.StatusWarn {
		policy.Value = name
		policy.AllowedValues = append(policy.AllowedValues, name)
		policy.Status = formular.StatusError
		policy.StatusText = fmt.Sprintf("Selected TLS policy %q is unavailable", name)
	}
	return policy
}
