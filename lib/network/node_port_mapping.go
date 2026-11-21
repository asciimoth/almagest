package networknodes

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

const NodeTypePortMapping = "almagest/PortMapping"

type PortMappingClass struct{ Runtime Runtime }

func (PortMappingClass) ClassName() string { return NodeTypePortMapping }

func (PortMappingClass) ShortDescription() string { return "Port mapping" }

func (PortMappingClass) LongDescription() string {
	return "Forwards TCP connections or UDP packets from an attached network to a local service."
}

func (PortMappingClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, On: true, OnEnabled: true, InitialPorts: []pasta.Port{NetworkPort("right", "Network")}}
}

func (c PortMappingClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	config := defaultPortMappingConfig()
	if cfg != nil {
		values, _ := cfg.Snapshot().(map[string]any)
		for key, value := range values {
			if err := config.set(key, value); err != nil {
				return nil, err
			}
		}
	}
	return &portMappingNode{NodeBase: NodeBase{Runtime: c.Runtime}, config: config}, nil
}

type portMappingNode struct {
	NodeBase
	config     portMappingConfig
	port, link uint64
	payload    NetworkPayload
	local      gonnect.Network
	on         bool
	host       string
	listening  bool
	worker     *mappingWorker
}

// Workspace callbacks cancel the current worker and retain its identity until
// it has closed the listener and joined its sessions. The next worker always
// starts from the latest configuration and network payload.
type mappingWorker struct {
	ctx    context.Context
	cancel context.CancelFunc
}
type mappingStatus struct {
	worker    *mappingWorker
	label     string
	listening bool
}
type mappingStopped struct{ worker *mappingWorker }

func (n *portMappingNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.port = restoredRight(restored, 0)
	if sys := n.System(); sys != nil {
		n.local = sys.LocalNet()
	}
	n.sendMenu(false)
	return n.SetPrimary(TypeNetwork)
}

func (n *portMappingNode) OnReady() error {
	n.RequestPort(n.port)
	return nil
}

func (n *portMappingNode) OnToggle(on bool) error {
	n.on = on
	n.restart()
	return nil
}

func (n *portMappingNode) OnStop() {
	if n.worker != nil {
		n.worker.cancel()
		n.worker = nil
	}
}

func (n *portMappingNode) PreLinkAdd(port uint64, typ, dir string) error {
	if port != n.port || typ != TypeNetwork || dir != "right" {
		return pasta.LinkTypeErr(typ)
	}
	if n.PortHasLinks(port) {
		return pasta.ErrLinkDup
	}
	return nil
}

func (n *portMappingNode) OnLinkAdd(link, port uint64, _, _ string) error {
	if port == n.port {
		n.link = link
		std.RequestLocked(n.W, n.ID, link)
	}
	return nil
}

func (n *portMappingNode) OnLinkRemoved(link, port uint64, _, _ string) error {
	if port == n.port && link == n.link {
		n.link = 0
		n.payload = NetworkPayload{}
		n.restart()
	}
	return nil
}

func (n *portMappingNode) OnEvent(event pasta.Event, typ string, _ []string, dir string) error {
	if event.ReceiverPort != n.port || event.Link != n.link || typ != TypeNetwork || dir != "right" {
		return nil
	}
	next, change := links.AcceptNetworkUpdate(n.W, n.ID, event, n.payload)
	n.payload = next
	previous := ""
	if n.listening {
		previous = n.host
	}
	if change == links.NetworkReplaced || (change == links.NetworkUpdated && next.Metadata.ListenHost(n.config.listenHost, previous) != n.host) {
		n.restart()
	}
	return nil
}

func (n *portMappingNode) restart() {
	n.listening = false
	if n.worker != nil {
		n.worker.cancel()
		_ = n.SetLabel("stopping")
		return
	}
	switch {
	case !n.on:
		_ = n.SetLabel("disabled")
	case n.config.listenPort == 0 || n.config.targetPort == 0:
		_ = n.SetLabel("waiting for ports")
	case n.local == nil:
		_ = n.SetLabel("waiting for local network")
	case !NetworkIsReady(n.payload.Network):
		_ = n.SetLabel("waiting for network")
	default:
		n.start()
	}
}

func (n *portMappingNode) start() {
	ctx, cancel := context.WithCancel(n.Context())
	worker := &mappingWorker{ctx, cancel}
	n.worker = worker
	n.host = n.payload.Metadata.ListenHost(n.config.listenHost, "")
	bind := net.JoinHostPort(n.host, strconv.Itoa(n.config.listenPort))
	target := net.JoinHostPort(n.config.targetHost, strconv.Itoa(n.config.targetPort))
	network, protocol := n.payload.Network, n.config.protocol
	_ = n.SetLabel("starting")
	err := n.SpawnWorker("port mapping", func() {
		defer n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: mappingStopped{worker}})
		status := func(label string, listening bool) {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: mappingStatus{worker, label, listening}})
		}
		ready := func(addr net.Addr) { status(protocol+" "+links.ListenerAddress(bind, addr), true) }
		for ctx.Err() == nil {
			var err error
			if protocol == "udp" {
				err = serveMappingUDP(ctx, network, n.local, bind, target, ready)
			} else {
				err = serveMappingTCP(ctx, network, n.local, bind, target, ready)
			}
			if ctx.Err() != nil {
				return
			}
			n.Logger.Warnf("%s listener %s: %v", protocol, bind, err)
			status("listen failed", false)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	})
	if err != nil {
		cancel()
		n.worker = nil
		_ = n.SetLabel("worker failed")
	}
}

func (n *portMappingNode) OnInbox(msg pasta.InboxMessage) error {
	switch m := msg.Payload.(type) {
	case mappingStatus:
		if m.worker == n.worker && m.worker.ctx.Err() == nil {
			n.listening = m.listening
			if !m.listening && !NetworkIsReady(n.payload.Network) {
				n.RequestPort(n.port)
			}
			if !m.listening && n.payload.Metadata.ListenHost(n.config.listenHost, "") != n.host {
				n.restart()
			} else {
				_ = n.SetLabel(m.label)
			}
		}
	case mappingStopped:
		if m.worker == n.worker {
			n.worker = nil
			if n.Context().Err() == nil {
				n.restart()
			}
		}
	}
	return nil
}

func (n *portMappingNode) OnSave(cfg configer.Config) error {
	return nodekit.SaveConfigMap(cfg, n.config.values(), defaultPortMappingConfig().values())
}
