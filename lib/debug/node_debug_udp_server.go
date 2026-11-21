package debugnodes

import (
	"time"

	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

type UDPPingServerClass struct {
	Runtime Runtime
}

func (UDPPingServerClass) ClassName() string        { return NodeTypeUDPPingServer }
func (UDPPingServerClass) ShortDescription() string { return "DEBUG UDP pong server" }
func (UDPPingServerClass) LongDescription() string {
	return "Answers debug UDP ping messages through an attached Network."
}
func (UDPPingServerClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, InitialPorts: []pasta.Port{
		NetworkPort("right", "Network"),
		{Direction: "left", Name: "Network", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Socket Mode", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Local Host", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Local Port", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Remote Host", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Remote Port", Types: []string{std.TypeString}},
	}}
}
func (c UDPPingServerClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	return &udpPingServerNode{
		NodeBase: NodeBase{Runtime: c.Runtime},
		cfg:      readUDPPingConfig(cfg, true),
	}, nil
}

type udpPingServerNode struct {
	NodeBase

	netp       uint64
	cfgp       udpPingConfigPorts
	cfg        udpPingConfig
	net        NetworkCloser
	metadata   links.NetworkMetadata
	listenHost string
	boundAddr  string
	listening  bool
	generation uint64
	logs       []formular.LogLine

	worker         *udpPingServerWorker
	workerStopping bool
}

func (n *udpPingServerNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.cfg.normalize(true)
	n.restorePorts(restored)
	if err := n.SetPrimary(TypeNetwork); err != nil {
		return err
	}
	_ = n.updateLabel()
	n.sendMenuSnapshot()
	return nil
}

func (n *udpPingServerNode) restorePorts(restored *pasta.NodeInitData) {
	n.netp = restoredRight(restored, 0)
	n.cfgp.network = restoredLeft(restored, 0)
	n.cfgp.socketMode = restoredLeft(restored, 1)
	n.cfgp.localHost = restoredLeft(restored, 2)
	n.cfgp.localPort = restoredLeft(restored, 3)
	n.cfgp.remoteHost = restoredLeft(restored, 4)
	n.cfgp.remotePort = restoredLeft(restored, 5)
}

func (n *udpPingServerNode) OnReady() error {
	n.requestConfig()
	n.restartWorker()
	return nil
}

func (n *udpPingServerNode) OnStop() {
	n.stopWorker()
}

func (n *udpPingServerNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	if port == n.netp {
		if portDirection != "right" || linkType != TypeNetwork {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}
		return nil
	}
	if n.isConfigPort(port) {
		if portDirection != "left" || linkType != std.TypeString {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}
		return nil
	}
	return pasta.LinkTypeErr(linkType)
}

func (n *udpPingServerNode) OnLinkAdd(link, port uint64, _, _ string) error {
	if port == n.netp || n.isConfigPort(port) {
		std.RequestLocked(n.W, n.ID, link)
	}
	if n.isConfigPort(port) {
		n.sendConfigBlock()
	}
	return nil
}

func (n *udpPingServerNode) OnLinkRemoved(_ uint64, port uint64, _, _ string) error {
	if port == n.netp {
		n.net = nil
		n.metadata = links.NetworkMetadata{}
		n.listenHost = ""
		n.restartWorker()
		return nil
	}
	if n.isConfigPort(port) {
		n.sendConfigBlock()
	}
	return nil
}

func (n *udpPingServerNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.netp && receiverPortDirection == "right" && linkType == TypeNetwork {
		next, change := links.AcceptNetworkUpdate(n.W, n.ID, event, links.NetworkPayload{Network: n.net, Metadata: n.metadata})
		if change == links.NetworkUnchanged {
			return nil
		}
		n.net, n.metadata = next.Network, next.Metadata
		if change == links.NetworkReplaced || n.effectiveConfig().localHost != n.listenHost {
			n.restartWorker()
		}
		return nil
	}
	if receiverPortDirection == "left" && linkType == std.TypeString {
		if value, ok := std.StringFromPayload(event.Payload); ok && n.applyConfigString(event.ReceiverPort, value) {
			n.afterConfigChanged()
		}
	}
	return nil
}

func (n *udpPingServerNode) OnInbox(message pasta.InboxMessage) error {
	switch payload := message.Payload.(type) {
	case udpPingLog:
		n.appendLog(payload.level, payload.text)
		n.sendLogsBlock()
	case udpPingServerListening:
		if payload.generation == n.generation {
			n.listening = true
			n.boundAddr = payload.addr
			_ = n.updateLabel()
		}
	case udpPingServerStopped:
		if payload.worker == n.worker {
			n.worker = nil
			n.workerStopping = false
			n.restartWorker()
		}
	}
	return nil
}

func (n *udpPingServerNode) OnFormularMsg(message any) error {
	msg, ok := message.(formular.FormApplyMessage)
	if !ok || msg.MenuID != pasta.NodeMenuID(n.ID) || msg.BlockID != "config" {
		return nil
	}
	if n.configReadonly() {
		n.sendConfigBlock()
		return nil
	}
	changed := applyUDPPingForm(&n.cfg, msg.Values, true)
	if changed {
		n.afterConfigChanged()
		return nil
	}
	n.sendConfigBlock()
	return nil
}

func (n *udpPingServerNode) OnSave(cfg configer.Config) error {
	return saveUDPPingConfig(cfg, n.cfg, true)
}

func (n *udpPingServerNode) afterConfigChanged() {
	n.cfg.normalize(true)
	_ = n.updateLabel()
	n.sendConfigBlock()
	n.restartWorker()
}

func (n *udpPingServerNode) effectiveConfig() udpPingConfig {
	cfg := n.cfg
	if cfg.localHost == "" {
		switch {
		case cfg.socketMode == udpSocketDial:
			cfg.localHost = hostForUDPNetwork(cfg.network)
		case cfg.network == "udp6":
			cfg.localHost = "::"
		default:
			cfg.localHost = "0.0.0.0"
		}
	}
	if cfg.socketMode == udpSocketListen {
		previous := ""
		if n.listening {
			previous = n.listenHost
		}
		cfg.localHost = n.metadata.UDPListenHost(cfg.network, cfg.localHost, previous)
	}
	return cfg
}

func (n *udpPingServerNode) restartWorker() {
	n.generation++
	n.listening = false
	cfg := n.effectiveConfig()
	n.listenHost = cfg.localHost
	_ = n.updateLabel()
	if n.worker != nil {
		if !n.workerStopping {
			n.workerStopping = true
			n.worker.Stop()
		}
		return
	}
	if n.net == nil {
		n.log(formular.LogWarn, "waiting for network")
		return
	}
	n.startWorker(cfg, n.net)
}

func (n *udpPingServerNode) startWorker(cfg udpPingConfig, netw NetworkCloser) {
	ctx := n.Context()
	generation := n.generation
	worker, err := n.NewRestartableWorker("udp ping server", func(stop <-chan struct{}) {
		runUDPPingServerWorker(ctx, n.Logger, n.W, n.ID, generation, stop, cfg, netw)
		if ctx.Err() == nil {
			nodekit.SleepOrStopped(stop, time.Second)
		}
	})
	if err != nil {
		return
	}
	n.worker = worker
	go func() {
		<-worker.Done()
		if ctx.Err() == nil {
			n.W.SendInbox(pasta.InboxMessage{ReceiverNode: n.ID, Payload: udpPingServerStopped{worker}})
		}
	}()
}

func (n *udpPingServerNode) stopWorker() {
	n.generation++
	n.listening = false
	if n.worker != nil && !n.workerStopping {
		n.worker.Stop()
	}
	n.worker = nil
	n.workerStopping = false
}
