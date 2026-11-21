package httpnodes

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

// NodeTypeNetCheck identifies the on-demand network measurement node.
const NodeTypeNetCheck = "almagest/NetCheck"

// NetCheckClass creates on-demand network measurement nodes.
type NetCheckClass struct{ Runtime Runtime }

func (NetCheckClass) ClassName() string { return NodeTypeNetCheck }

func (NetCheckClass) ShortDescription() string { return "Network check" }

func (NetCheckClass) LongDescription() string {
	return "Measures HTTP latency, download speed, and upload speed through the connected network."
}

func (NetCheckClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, InitialPorts: []pasta.Port{NetworkPort("right", "Network")}}
}

func (c NetCheckClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	n := &netCheckNode{
		NodeBase:    NodeBase{Runtime: c.Runtime},
		raw:         "{}",
		timeout:     defaultConnectSeconds,
		savedConfig: map[string]any{},
	}
	if cfg != nil {
		v, err := cfg.Get(configer.Path{"configuration"})
		if err == nil {
			data, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				return nil, err
			}
			n.raw = string(data)
			n.savedConfig = v
		}
		n.timeout = configer.Int(cfg, configer.Path{"connectionTimeoutSeconds"}, defaultConnectSeconds)
	}
	n.savedTimeout = n.timeout
	return n, nil
}

type netCheckNode struct {
	NodeBase
	port, link uint64
	network    links.NetworkPayload
	raw        string
	// Invalid menu drafts must not prevent the workspace from saving.
	savedConfig     any
	savedTimeout    int
	timeout         int
	run             uint64
	cancel          context.CancelFunc
	current, report string
	progress        uint
}

func (n *netCheckNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.port = restoredRight(restored, 0)
	if err := n.SetPrimary(TypeNetwork); err != nil {
		return err
	}
	n.reset()
	return nil
}

func (n *netCheckNode) OnReady() error {
	n.RequestPort(n.port)
	return nil
}

func (n *netCheckNode) OnStop() { n.invalidate() }

func (n *netCheckNode) invalidate() {
	n.run++
	if n.cancel != nil {
		n.cancel()
		n.cancel = nil
	}
}

func (n *netCheckNode) reset() {
	n.invalidate()
	n.current = "Ready"
	if !links.NetworkIsReady(n.network.Network) {
		n.current = "Waiting for network"
	}
	n.progress = 0
	n.report = ""
	n.refresh()
}

func (n *netCheckNode) PreLinkAdd(port uint64, linkType, direction string) error {
	if port != n.port || direction != "right" || linkType != TypeNetwork {
		return pasta.LinkTypeErr(linkType)
	}
	if n.PortHasLinks(port) {
		return pasta.ErrLinkDup
	}
	return nil
}

func (n *netCheckNode) OnLinkAdd(link, _ uint64, _, _ string) error {
	n.link = link
	std.RequestLocked(n.W, n.ID, link)
	return nil
}

func (n *netCheckNode) OnLinkRemoved(link, _ uint64, _, _ string) error {
	if link == n.link {
		n.link = 0
		n.network = links.NetworkPayload{}
		n.reset()
	}
	return nil
}

func (n *netCheckNode) OnEvent(e pasta.Event, typ string, _ []string, dir string) error {
	if e.Link != n.link || e.ReceiverPort != n.port || typ != TypeNetwork || dir != "right" {
		return nil
	}
	next, change := links.AcceptNetworkUpdate(n.W, n.ID, e, n.network)
	n.network = next
	if change == links.NetworkReplaced {
		n.reset()
	}
	return nil
}

func (n *netCheckNode) start() {
	if n.cancel != nil || !links.NetworkIsReady(n.network.Network) {
		return
	}
	cfg, err := parseCheckConfig(n.raw)
	if err == nil {
		err = validateCheckTimeout(n.timeout)
	}
	if err != nil {
		n.current = err.Error()
		n.refresh()
		return
	}
	policy, err := resolveNodeTLSClientConfig(&n.NodeBase, "")
	if err != nil {
		n.current = err.Error()
		n.refresh()
		return
	}
	ctx, cancel := context.WithCancel(n.Context())
	n.cancel = cancel
	n.run++
	id, w, run, network, timeout := n.ID, n.W, n.run, n.network.Network, time.Duration(n.timeout)*time.Second
	n.current = "Starting"
	n.progress = 0
	n.report = ""
	n.refresh()
	err = n.SpawnWorker("network check", func() {
		runNetCheck(ctx, network, policy.config, cfg, timeout, func(update checkUpdate) {
			update.run = run
			w.SendInbox(pasta.InboxMessage{ReceiverNode: id, Payload: update})
		})
	})
	if err != nil {
		n.invalidate()
		n.current = err.Error()
		n.refresh()
	}
}

func (n *netCheckNode) OnInbox(msg pasta.InboxMessage) error {
	update, ok := msg.Payload.(checkUpdate)
	if !ok || update.run != n.run || n.cancel == nil {
		return nil
	}
	n.current = update.current
	n.progress = update.progress
	if update.line != "" {
		if n.report != "" {
			n.report += "\n\n"
		}
		n.report += update.line
	}
	if update.done {
		n.invalidate()
		n.refresh()
	} else {
		sendNodeBlockSnapshot(n.W, n.ID, n.results())
	}
	return nil
}

func validateCheckTimeout(seconds int) error {
	if seconds < 1 || seconds > 120 {
		return errors.New("connection timeout must be 1 to 120 seconds")
	}
	return nil
}

func (n *netCheckNode) refresh() {
	config := formular.MultilineTextField("configuration", "Test configuration (JSON)", n.raw)
	timeout := formular.IntField("connectionTimeoutSeconds", "Connection timeout (seconds)", n.timeout)
	config.Subtype = "json"
	config.Readonly = n.cancel != nil
	timeout.Readonly = n.cancel != nil
	_, configErr := parseCheckConfig(n.raw)
	timeoutErr := validateCheckTimeout(n.timeout)
	if configErr != nil {
		config.Status, config.StatusText = formular.StatusError, configErr.Error()
	}
	if timeoutErr != nil {
		timeout.Status, timeout.StatusText = formular.StatusError, timeoutErr.Error()
	}
	button := formular.Item{Type: formular.ItemButton, ID: "check", Label: "Check", Inactive: n.cancel != nil || configErr != nil || timeoutErr != nil || !links.NetworkIsReady(n.network.Network)}
	sendNodeMenuSnapshot(n.W, n.ID, false, formular.Block{ID: "check", Order: 10, Generation: 1, Items: []formular.Item{config, timeout, button}}, n.results())
	_ = n.SetLabel(n.current)
}

func (n *netCheckNode) results() formular.Block {
	progress := n.progress
	return formular.Block{ID: "result", Order: 20, Generation: 1, Items: []formular.Item{
		formular.ReadonlyTextField("current", "Current test", n.current),
		{Type: formular.ItemProgressbar, ID: "progress", Label: "Total progress", Progress: &progress},
		nodekit.ReadonlyMultilineTextField("report", "Report", n.report),
	}}
}

func (n *netCheckNode) OnFormularMsg(message any) error {
	switch msg := message.(type) {
	case formular.ButtonPressMessage:
		if msg.MenuID == pasta.NodeMenuID(n.ID) && msg.BlockID == "check" && msg.ButtonID == "check" {
			n.start()
		}
	case formular.FieldUpdateMessage:
		if msg.MenuID != pasta.NodeMenuID(n.ID) || msg.Field.BlockID != "check" || len(msg.Field.ElementPath) != 0 || n.cancel != nil {
			return nil
		}
		switch msg.Field.FieldID {
		case "configuration":
			if v, ok := formular.StringValue(msg.Value); ok {
				n.raw = v
				if _, err := parseCheckConfig(v); err == nil {
					if err := json.Unmarshal([]byte(v), &n.savedConfig); err != nil {
						return err
					}
				}
			}
		case "connectionTimeoutSeconds":
			if v, ok := formular.IntValue(msg.Value); ok {
				n.timeout = v
				if validateCheckTimeout(v) == nil {
					n.savedTimeout = v
				}
			}
		default:
			return nil
		}
		n.reset()
	}
	return nil
}

func (n *netCheckNode) OnSave(cfg configer.Config) error {
	return nodekit.SaveConfigMap(cfg, map[string]any{"configuration": n.savedConfig, "connectionTimeoutSeconds": n.savedTimeout}, map[string]any{"configuration": map[string]any{}, "connectionTimeoutSeconds": defaultConnectSeconds})
}
