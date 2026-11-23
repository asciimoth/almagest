package vless

import (
	"errors"
	"maps"
	"reflect"
	"slices"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
)

const (
	NodeTypeVlessClient = "almagest/VlessClient"
	NodeTypeVlessServer = "almagest/VlessServer"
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
	return pasta.NodeClassParams{PrimaryType: links.TypeNetwork, InitialPorts: []pasta.Port{links.NetworkPort("left", "Network"), links.NetworkPort("right", "out"), links.NetworkPort("left", "Reverse")}}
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
	pending                               *credentialSave
	config                                config
	effectiveTLS, formError, runtimeError string
	issues                                map[string]string
}

type networkLinkAdded struct{ link uint64 }

func (n *settings) checkNetworkLink(link uint64) {
	// The provider's link callback runs first and can already have queued
	// a network. Requesting it again can close the handle we just received.
	n.W.SendInboxLocked(pasta.InboxMessage{ReceiverNode: n.ID, Payload: networkLinkAdded{link}})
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
			_, err = candidate.decryptionKey(&n.Base)
		case "privateKeySecret":
			if n.config.security == "reality" {
				candidate := n.config
				candidate.privateKeySecret, _ = formular.StringValue(m.Value)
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
	if _, err := next.decryptionKey(&n.Base); err != nil {
		return err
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
			change(&c.decryptionSecret)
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
		next, relevant := nodekit.HandleTLSConfigChanged(n.config.tlsConfig, n.effectiveTLS, m)
		if next != n.config.tlsConfig {
			n.config.tlsConfig = next
			n.saveLiveRename()
		}
		if relevant && n.config.security != "reality" && n.config.tlsEnabled {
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
	items := []formular.Item{nodekit.ConfigTextField("address", label, c.address, false, "", false)}
	if msg != "" {
		items = append(items, formular.PlainLabel("configError", msg))
	}
	if c.server {
		t := formular.ArrayTemplate{Name: "user", Label: "User", Items: []formular.Item{
			formular.TextField("name", "Display name", ""),
			nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", "", false, ""),
			formular.TextField("flow", "VLESS flow", "", formular.AllowedValues("", visionFlow)),
			formular.TextField("reverseRole", "Reverse role", "", formular.AllowedValues("", roleBridge, roleAccess)),
			formular.Button("generateUUID", "Generate UUID"),
			formular.Button("exportShare", "Export share link"),
		}}
		f := &formular.Field{Kind: formular.FieldArray, Templates: []formular.ArrayTemplate{t}}
		for _, u := range c.users {
			row := formular.InstantiateArrayTemplate(t, u.ID, map[string]any{"name": u.Name, "uuidSecret": u.Secret, "flow": u.Flow, "reverseRole": u.Reverse})
			if reason := n.issues[u.ID]; reason != "" {
				row.Items[1].Status = formular.StatusError
				row.Items[1].StatusText = reason
			}
			f.Elements = append(f.Elements, row)
		}
		items = append(items, formular.Item{Type: formular.ItemField, ID: "users", Label: "Users", Field: f})
		items = append(items, fallbackField(c.fallbacks))
	} else {
		items = append(items,
			formular.CheckboxField("reverseEnabled", "Reverse bridge", c.reverseEnabled),
			formular.TextField("shareLabel", "Share label", c.shareLabel),
			formular.Button("importShare", "Import share link"),
			formular.Button("exportShare", "Export share link"),
			formular.TextField("flow", "VLESS flow", c.flow, formular.AllowedValues("", visionFlow, visionUDP443)),
			nodekit.ConfigSecretNameField("uuidSecret", "UUID secret", c.uuidSecret, n.issues["client"] != "", n.issues["client"]),
		)
	}
	items = append(items, streamFields(c)...)
	muxOff := formular.ReadonlyWhen(formular.FieldEquals("muxProtocol", "none"))
	items = append(items,
		formular.TextField("muxProtocol", "TCP mux protocol", c.mux.Protocol, formular.AllowedValues("none", "xray", "yamux")),
		formular.IntField("muxMaxConnections", "Maximum mux connections", c.mux.Connections, muxOff),
		formular.IntField("muxMaxStreams", "Maximum streams per mux connection", c.mux.Streams, muxOff),
	)
	encoding := formular.TextField("packetEncoding", "Packet encoding", c.packetEncoding, formular.AllowedValues("native", "xudp", "packetaddr"))
	formular.ReadonlyWhen(formular.FieldEquals("udpEnabled", false))(&encoding)
	items = append(items, formular.CheckboxField("udpEnabled", "Enable UDP", c.udpEnabled), encoding)
	toggle := formular.CheckboxField("tlsEnabled", "Built-in TLS", c.tlsEnabled)
	toggle.Help = "Disable only when a TLS wrapper or external endpoint protects the connection. Features that need the TLS connection require built-in TLS."
	items = append(items, toggle, formular.TextField("security", "Built-in security", c.security, formular.AllowedValues("", "reality")))
	realityStart := len(items)
	items = append(items, formular.TextField("shortId", "REALITY short ID", c.shortID))
	if c.server {
		items = append(items, formular.TextField("realityTarget", "REALITY handshake target (proxy Network)", c.target), nodekit.ConfigSecretNameField("privateKeySecret", "REALITY private key secret", c.privateKeySecret, false, ""))
	} else {
		var fingerprints []any
		for _, name := range slices.Sorted(maps.Keys(realityFingerprints)) {
			fingerprints = append(fingerprints, name)
		}
		items = append(items, formular.TextField("publicKey", "REALITY public key", c.publicKey), formular.TextField("fingerprint", "REALITY client fingerprint", c.fingerprint, formular.AllowedValues(fingerprints...)))
	}
	for i := realityStart; i < len(items); i++ {
		formular.ReadonlyWhen(formular.FieldNotEquals("security", "reality"))(&items[i])
	}
	start := len(items)
	name := "Server name (SNI)"
	if c.server {
		name = "Certificate name or REALITY server name"
	} else {
		policy := nodekit.TLSConfigSelectorItem(&n.Base, c.tlsConfig, "")
		// Apply submits every field. Keep the selected name in the form
		// while the runtime temporarily uses the default policy.
		if policy.Status == formular.StatusWarn {
			policy.Value = c.tlsConfig
			policy.AllowedValues = append(policy.AllowedValues, c.tlsConfig)
		}
		items = append(items, policy)
	}
	items = append(items, formular.TextField("serverName", name, c.serverName), formular.MultilineTextField("alpn", "ALPN", c.alpn))
	for i := start; i < len(items); i++ {
		condition := formular.FieldEquals("tlsEnabled", false)
		if items[i].ID != "serverName" {
			condition = formular.AnyStateConditions(condition, formular.FieldEquals("security", "reality"))
		}
		formular.ReadonlyWhen(condition)(&items[i])
	}
	return formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: items}
}

func streamFields(c config) []formular.Item {
	host := formular.TextField("host", "HTTP host", c.stream.Host)
	formular.ReadonlyWhen(formular.FieldEquals("network", "raw"))(&host)
	path := formular.TextField("path", "HTTP path", c.stream.Path)
	formular.ReadonlyWhen(formular.AnyStateConditions(formular.FieldEquals("network", "raw"), formular.FieldEquals("network", "grpc")))(&path)
	service := formular.TextField("serviceName", "gRPC service name", c.stream.ServiceName)
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "grpc"))(&service)
	mode := formular.TextField("xhttpMode", "XHTTP mode", c.stream.Mode, formular.AllowedValues("stream-one", "stream-up", "packet-up"))
	formular.ReadonlyWhen(formular.FieldNotEquals("network", "xhttp"))(&mode)
	items := []formular.Item{
		formular.TextField("network", "Stream transport", c.stream.Network, formular.AllowedValues("raw", "ws", "grpc", "xhttp")),
		host, path, service, mode,
	}
	splitOnly := formular.ReadonlyWhen(formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.FieldEquals("xhttpMode", "stream-one")))
	packetOnly := formular.ReadonlyWhen(formular.AnyStateConditions(formular.FieldNotEquals("network", "xhttp"), formular.FieldNotEquals("xhttpMode", "packet-up")))
	items = append(items, formular.TextField("downloadHost", "Download HTTP host", c.stream.DownloadHost, splitOnly), formular.TextField("downloadPath", "Download HTTP path", c.stream.DownloadPath, splitOnly),
		formular.IntField("scMaxEachPostBytes", "Maximum bytes per POST", c.stream.MaxPostBytes, packetOnly))
	if !c.server {
		items = append(items, formular.TextField("downloadAddress", "Download address", c.downloadAddress, splitOnly), formular.IntField("scMinPostsIntervalMs", "Minimum POST interval (ms)", c.stream.MinPostIntervalMS, packetOnly))
		return append(items, formular.TextField("encryption", "VLESS encryption", c.encryption))
	}
	items = append(items, formular.IntField("scMaxBufferedPosts", "Maximum pending POSTs per session", c.stream.MaxBufferedPosts, packetOnly))
	key := nodekit.ConfigSecretNameField("decryptionSecret", "VLESS decryption key secret", c.decryptionSecret, false, "")
	formular.ReadonlyWhen(formular.FieldEquals("decryption", "none"))(&key)
	return append(items, formular.TextField("decryption", "VLESS decryption", c.decryption), key)
}
