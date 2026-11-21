package httpnodes

import (
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

const (
	NodeTypeHTTPServer = "almagest/HttpServer"

	DefaultHTTPServerHost     = "0.0.0.0"
	DefaultHTTPServerPort     = 8080
	DefaultHTTPServerResponse = "Debug http server response"
)

type HTTPServerClass struct {
	Runtime Runtime
}

func (HTTPServerClass) ClassName() string        { return NodeTypeHTTPServer }
func (HTTPServerClass) ShortDescription() string { return "Debug HTTP server" }
func (HTTPServerClass) LongDescription() string {
	return "Serves debug HTTP responses through an attached Network."
}
func (HTTPServerClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, InitialPorts: []pasta.Port{
		NetworkPort("right", "Network"),
		{Direction: "left", Name: "Response", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Host", Types: []string{std.TypeString}},
		{Direction: "left", Name: "Port", Types: []string{std.TypeString}},
	}}
}
func (c HTTPServerClass) NewNode(cfg configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	return &httpServerNode{
		NodeBase: NodeBase{Runtime: c.Runtime},
		host:     configer.String(cfg, configer.Path{"host"}, DefaultHTTPServerHost),
		port:     configer.Int(cfg, configer.Path{"port"}, DefaultHTTPServerPort),
		response: configer.String(cfg, configer.Path{"response"}, ""),
	}, nil
}

type httpServerNode struct {
	NodeBase

	netp  uint64
	in    uint64
	hostp uint64
	portp uint64

	host       string
	port       int
	response   string
	network    NetworkCloser
	metadata   links.NetworkMetadata
	listenHost string
	boundAddr  string
	listening  bool
	generation uint64

	worker         *httpServerWorker
	workerStopping bool
	logs           []formular.LogLine
}

func (n *httpServerNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)

	if n.host == "" {
		n.host = DefaultHTTPServerHost
	}
	if n.port == 0 {
		n.port = DefaultHTTPServerPort
	}

	n.netp = restoredRight(restored, 0)
	n.in = restoredLeft(restored, 0)
	n.hostp = restoredLeft(restored, 1)
	n.portp = restoredLeft(restored, 2)

	if err := n.SetPrimary(TypeNetwork); err != nil {
		n.Logger.Errf("failed to set node primary type: %v", err)
		return err
	}

	_ = n.updateLabel()
	n.sendMenuSnapshot()
	return nil
}

func (n *httpServerNode) OnReady() error {
	n.requestNetwork()
	n.requestResponse()
	n.requestHost()
	n.requestListenPort()
	n.restartWorker()
	return nil
}

func (n *httpServerNode) OnStop() {
	n.stopWorker()
}

func (n *httpServerNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	switch port {
	case n.netp:
		if portDirection != "right" || linkType != TypeNetwork {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}

	case n.in:
		if portDirection != "left" || linkType != std.TypeString {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}

	case n.hostp, n.portp:
		if portDirection != "left" || linkType != std.TypeString {
			return pasta.LinkTypeErr(linkType)
		}
		if n.PortHasLinks(port) {
			return pasta.ErrLinkDup
		}

	default:
		return pasta.LinkTypeErr(linkType)
	}

	return nil
}

func (n *httpServerNode) OnLinkAdd(link, port uint64, _, _ string) error {
	switch port {
	case n.netp:
		std.RequestLocked(n.W, n.ID, link)

	case n.in, n.hostp, n.portp:
		n.sendListenBlock()
		std.RequestLocked(n.W, n.ID, link)
	}

	return nil
}

func (n *httpServerNode) OnLinkRemoved(_ uint64, port uint64, _, _ string) error {
	switch port {
	case n.netp:
		n.network = nil
		n.metadata = links.NetworkMetadata{}
		n.listenHost = ""
		n.restartWorker()

	case n.in, n.hostp, n.portp:
		n.sendListenBlock()
	}

	return nil
}

func (n *httpServerNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.netp && receiverPortDirection == "right" && linkType == TypeNetwork {
		next, change := links.AcceptNetworkUpdate(n.W, n.ID, event, links.NetworkPayload{Network: n.network, Metadata: n.metadata})
		if change == links.NetworkUnchanged {
			return nil
		}
		n.network, n.metadata = next.Network, next.Metadata
		previous := ""
		if n.listening {
			previous = n.listenHost
		}
		if change == links.NetworkReplaced || n.metadata.ListenHost(n.host, previous) != n.listenHost {
			n.restartWorker()
		}
		return nil
	}

	if receiverPortDirection == "left" && linkType == std.TypeString {
		switch event.ReceiverPort {
		case n.in:
			if value, ok := std.StringFromPayload(event.Payload); ok {
				if n.setResponseNoRefresh(value) {
					n.restartWorker()
				}
				n.sendListenBlock()
			}

		case n.hostp:
			if value, ok := std.StringFromPayload(event.Payload); ok {
				n.setHost(value)
			}

		case n.portp:
			if value, ok := std.StringFromPayload(event.Payload); ok {
				n.setPortString(value)
			}
		}
	}

	return nil
}

func (n *httpServerNode) OnInbox(message pasta.InboxMessage) error {
	switch payload := message.Payload.(type) {
	case httpServerLog:
		n.appendLog(payload.level, payload.text)
		n.sendLogsBlock()
	case httpServerListenStatus:
		if payload.generation == n.generation {
			n.listening = payload.listening
			n.boundAddr = payload.addr
			_ = n.updateLabel()
			if !n.listening && n.metadata.ListenHost(n.host, "") != n.listenHost {
				n.restartWorker()
			}
		}
	case httpServerStart:
		if payload.previous != nil && payload.previous == n.worker {
			n.worker = nil
			n.workerStopping = false
			n.startCurrentWorker()
		}
	}
	return nil
}

func (n *httpServerNode) OnFormularMsg(message any) error {
	msg, ok := message.(formular.FormApplyMessage)
	if !ok || msg.MenuID != pasta.NodeMenuID(n.ID) || msg.BlockID != "listen" {
		return nil
	}

	changed := false

	if value, ok := std.StringFromPayload(msg.Values["host"]); ok && !n.PortHasLinks(n.hostp) {
		changed = n.setHostNoRefresh(value) || changed
	}

	if value, ok := std.IntFromPayload(msg.Values["port"]); ok && !n.PortHasLinks(n.portp) {
		changed = n.setPortNoRefresh(value) || changed
	}

	if value, ok := std.StringFromPayload(msg.Values["response"]); ok && !n.PortHasLinks(n.in) {
		changed = n.setResponseNoRefresh(value) || changed
	}

	if changed {
		_ = n.updateLabel()
		n.sendListenBlock()
		n.restartWorker()
	} else {
		n.sendListenBlock()
	}

	return nil
}
