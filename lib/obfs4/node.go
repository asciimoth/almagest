package obfs4

import (
	"errors"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/almagest/lib/obfs4/internal/replayfilter"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

type class struct {
	runtime nodekit.Runtime
	server  bool
}

// Classes returns the TCP dial and listener wrapper classes.
func Classes(runtime nodekit.Runtime) []pasta.NodeClass {
	return []pasta.NodeClass{class{runtime, false}, class{runtime, true}}
}

func (c class) ClassName() string {
	if c.server {
		return "almagest/Obfs4Server"
	}
	return "almagest/Obfs4Client"
}

func (c class) ShortDescription() string {
	if c.server {
		return "obfs4 server"
	}
	return "obfs4 client"
}

func (c class) LongDescription() string {
	if c.server {
		return "Accepts obfs4 connections for TCP services on the attached network."
	}
	return "Wraps TCP dials to an obfs4 endpoint on the attached network."
}

func (c class) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: links.TypeNetwork, InitialPorts: []pasta.Port{links.NetworkPort("left", "Network"), links.NetworkPort("right", "out")}}
}

func (c class) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	return &node{Base: nodekit.Base{Runtime: c.runtime}, server: c.server, config: readConfig(cfg)}, nil
}

type node struct {
	nodekit.Base
	server             bool
	config             config
	transport          transport
	replayFilter       *replayfilter.ReplayFilter // Keep history across reconfiguration and secret repairs.
	configErr          error
	out, in, inputLink uint64
	input              links.NetworkPayload
	network            *network
	outputs            links.NetworkOutputCache
}

func (n *node) OnInit(w *pasta.Workspace, log pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, log, id)
	n.out = nodekit.RestoredLeft(restored, 0)
	n.in = nodekit.RestoredRight(restored, 0)
	old := n.config
	hadInlineIdentity := n.server && n.config.material != (identity{})
	n.config, n.transport, n.configErr = n.configure(n.config)
	if n.config.selectors != old.selectors || n.config.legacySecret != old.legacySecret || (hadInlineIdentity && n.configErr == nil) {
		_ = n.NotifyConfigChanged()
	}
	if err := n.SetPrimary(links.TypeNetwork); err != nil {
		return err
	}
	nodekit.SendNodeMenuSnapshot(n.W, n.ID, false, n.block(n.configErr))
	return n.rebuild()
}

func (n *node) OnReady() error {
	if n.input.Network == nil {
		n.RequestPort(n.in)
	}
	n.sendAll()
	return nil
}

func (n *node) OnStop() {
	n.outputs.CloseAll()
	_ = links.CloseNetwork(n.input.Network)
	n.input = links.NetworkPayload{}
	n.network = nil
	n.inputLink = 0
}

func (n *node) PreLinkAdd(port uint64, linkType, direction string) error {
	if linkType == links.TypeNetwork {
		if port == n.out && direction == "left" {
			return nil
		}
		if port == n.in && direction == "right" {
			if n.PortHasLinks(port) {
				return pasta.ErrLinkDup
			}
			return nil
		}
	}
	return pasta.LinkTypeErr(linkType)
}

func (n *node) OnLinkAdd(link, port uint64, _, _ string) error {
	if port == n.in {
		n.inputLink = link
		std.RequestLocked(n.W, n.ID, link)
	} else if port == n.out && n.network != nil {
		n.outputs.SendLocked(n.W, n.ID, link, n.network)
	}
	return nil
}

func (n *node) OnLinkRemoved(link, port uint64, _, _ string) error {
	if port == n.out {
		n.outputs.Close(link)
	}
	if port == n.in && link == n.inputLink {
		n.inputLink = 0
		_ = links.CloseNetwork(n.input.Network)
		n.input = links.NetworkPayload{}
		return n.rebuild()
	}
	return nil
}

func (n *node) OnEvent(event pasta.Event, linkType string, _ []string, direction string) error {
	if linkType != links.TypeNetwork {
		return nil
	}
	if event.ReceiverPort == n.out && direction == "left" && std.IsRequest(event.Payload) && n.network != nil {
		n.outputs.RefreshLocked(n.W, n.ID, event.Link, n.network)
	}
	if event.ReceiverPort != n.in || direction != "right" || event.Link != n.inputLink {
		return nil
	}
	next, change := links.AcceptNetworkUpdate(n.W, n.ID, event, n.input)
	n.input = next
	if n.server {
		n.outputs.Metadata = next.Metadata
	}
	switch change {
	case links.NetworkReplaced:
		return n.rebuild()
	case links.NetworkUpdated:
		n.sendAll()
	}
	return nil
}

func (n *node) rebuild() error {
	n.outputs.InvalidateAllLocked(n.W, n.ID)
	n.network = nil
	if n.configErr != nil {
		return n.SetLabel("invalid obfs4 config")
	}
	if !links.NetworkIsReady(n.input.Network) {
		return n.SetLabel("waiting for network")
	}
	n.network = &network{upstream: n.input.Network, transport: n.transport}
	n.sendAll()
	return n.SetLabel("ready")
}

func (n *node) sendAll() {
	if n.network != nil {
		n.outputs.SendPortLocked(n.W, n.ID, n.out, n.network)
	}
}

func (n *node) OnSave(cfg configer.Config) error {
	// Preserve legacy config on disk if its migration has not succeeded yet.
	if n.server && n.config.legacySecret == "" {
		for _, part := range n.config.parts() {
			if *part.key == "" && *part.value != "" {
				return errors.New("obfs4 identity must be stored before saving")
			}
		}
	}
	return nodekit.SaveConfigMap(cfg, n.config.values(n.server), config{}.values(n.server))
}

func (n *node) block(err error) formular.Block {
	opts := []formular.FieldOption{formular.AllowedValues(0, 1, 2)}
	if errors.Is(err, errIATMode) {
		opts = append(opts, formular.Status(formular.StatusError), formular.StatusText(err.Error()))
		err = nil
	}
	items := []formular.Item{formular.IntField("iatMode", "IAT mode", n.config.iat, opts...)}
	if n.server {
		cert := ""
		if n.transport.server != nil {
			cert = n.transport.server.certificate
		}
		for _, part := range n.config.parts() {
			items = append(items, nodekit.ConfigSecretNameField(part.field, part.label, *part.key, err != nil, errorText(err)))
		}
		items = append(items, formular.ReadonlyTextField("cert", "Client certificate", cert))
	} else {
		cert := formular.TextField("cert", "Server certificate", n.config.cert)
		if err != nil {
			cert.Status = formular.StatusError
			cert.StatusText = err.Error()
		}
		items = append(items, cert)
	}
	return formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: items}
}

func (n *node) OnFormularMsg(message any) error {
	if field, ok := message.(formular.FieldValidateMessage); ok && n.server && field.MenuID == pasta.NodeMenuID(n.ID) && field.Field.BlockID == "config" {
		key, _ := formular.StringValue(field.Value)
		var err error
		for _, part := range n.config.parts() {
			if part.field != field.Field.FieldID {
				continue
			}
			if key != "" {
				var store nodekit.SecretsStorage
				var name string
				store, name, err = n.secretAccess()
				if err == nil {
					_, err = part.read(store, name, key)
				}
			}
			nodekit.SendNodeFieldStatus(n.W, n.ID, field.Field, err)
			break
		}
		return nil
	}
	msg, ok := message.(formular.FormApplyMessage)
	if !ok || msg.MenuID != pasta.NodeMenuID(n.ID) || msg.BlockID != "config" {
		return nil
	}
	next, err := n.config.withValues(msg.Values, n.server)
	if err == nil && (next != n.config || n.configErr != nil) {
		var t transport
		wanted := next.selectors
		next, t, err = n.configure(next)
		if err == nil || next.selectors != wanted {
			sameServer := t.server != nil && t.server == n.transport.server
			n.config, n.transport, n.configErr = next, t, err
			_ = n.NotifyConfigChanged()
			if !sameServer {
				if rebuildErr := n.rebuild(); rebuildErr != nil {
					return rebuildErr
				}
			}
		}
	}
	if err == nil {
		err = n.configErr
	}
	nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.block(err))
	return nil
}
