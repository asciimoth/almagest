package vless

import (
	"errors"
	"reflect"
	"slices"
	"strings"

	dnsnodes "github.com/asciimoth/almagest/lib/dns"
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/storage"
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
	pending                                                     *configSave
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
		c = n.pending.candidate(c)
	}
	return nodekit.SaveConfigMap(cfg, c.values(), defaults(c.server).values())
}

func (n *settings) form(msg any, rebuild func()) error {
	switch m := msg.(type) {
	case formular.ButtonPressMessage:
		if m.MenuID != pasta.NodeMenuID(n.ID) || m.BlockID != "config" {
			return nil
		}
		var err error
		switch {
		case n.config.server && m.ButtonID == "generateUUID" && len(m.ElementPath) == 1 && m.ElementPath[0].ArrayFieldID == "users":
			err = n.generate(m.ElementPath[0].ElementID)
		case !n.config.server && m.ButtonID == generateHWIDButton && len(m.ElementPath) == 0:
			err = n.generateHWID()
		default:
			return nil
		}
		n.formError = ""
		if err != nil {
			n.formError = err.Error()
		}
		n.sendConfig()
	case formular.FormApplyMessage:
		if m.MenuID != pasta.NodeMenuID(n.ID) || m.BlockID != "config" {
			return nil
		}
		if n.pending != nil {
			n.formError = "Wait for the configuration save to finish"
			n.sendConfig()
			return nil
		}
		next, err := n.config.withFormValues(m.Values)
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
	if next.hasSeparateDownloadSecurity() {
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
		if p := n.pending; p != nil && p.hwid == "" {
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
