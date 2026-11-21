package debugnodes

import (
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/pasta/pasta"
	"github.com/asciimoth/pasta/pasta/std"
)

type DebugLogNetworkClass struct{}

func (DebugLogNetworkClass) ClassName() string        { return NodeTypeDebugLogNetwork }
func (DebugLogNetworkClass) ShortDescription() string { return "DEBUG network logger" }
func (DebugLogNetworkClass) LongDescription() string {
	return "Logs network operations and passes them through."
}
func (DebugLogNetworkClass) DefaultNodeParams() pasta.NodeClassParams {
	return pasta.NodeClassParams{PrimaryType: TypeNetwork, InitialPorts: []pasta.Port{
		NetworkPort("left", "Network"),
		NetworkPort("right", "Network"),
	}}
}
func (DebugLogNetworkClass) NewNode(_ configer.Config, _ ...*pasta.NodeClassState) (pasta.Node, error) {
	return &debugLogNetworkNode{}, nil
}

type debugLogNetworkNode struct {
	NodeBase

	out    uint64
	in     uint64
	inLink uint64

	network links.NetworkPayload
	outputs NetworkOutputCache
}

func (n *debugLogNetworkNode) OnInit(w *pasta.Workspace, logger pasta.Logger, id uint64, _ string, restored *pasta.NodeInitData, _, _, _, _ bool) error {
	n.InitBaseNode(w, logger, id)
	n.out = restoredLeft(restored, 0)
	n.in = restoredRight(restored, 0)
	if err := n.SetPrimary(TypeNetwork); err != nil {
		return err
	}
	_ = n.SetLabel("network log")
	return nil
}

func (n *debugLogNetworkNode) OnStop() {
	n.outputs.CloseAll()
	_ = links.CloseNetwork(n.network.Network)
	n.network = links.NetworkPayload{}
	n.outputs.Metadata = links.NetworkMetadata{}
	n.inLink = 0
}

func (n *debugLogNetworkNode) OnReady() error {
	n.requestInput()
	n.sendAll()
	return nil
}

func (n *debugLogNetworkNode) PreLinkAdd(port uint64, linkType, portDirection string) error {
	switch port {
	case n.out:
		if portDirection != "left" || linkType != TypeNetwork {
			return pasta.LinkTypeErr(linkType)
		}
	case n.in:
		if portDirection != "right" || linkType != TypeNetwork {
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

func (n *debugLogNetworkNode) OnLinkAdd(link, port uint64, linkType, portDirection string) error {
	if port == n.out && portDirection == "left" && linkType == TypeNetwork {
		n.sendNetworkToLink(link)
		return nil
	}
	if port == n.in && portDirection == "right" && linkType == TypeNetwork {
		n.inLink = link
		std.RequestLocked(n.W, n.ID, link)
	}
	return nil
}

func (n *debugLogNetworkNode) OnLinkRemoved(link, port uint64, linkType, portDirection string) error {
	if port == n.out && portDirection == "left" && linkType == TypeNetwork {
		n.outputs.Close(link)
		return nil
	}
	if port == n.in && portDirection == "right" && linkType == TypeNetwork && link == n.inLink {
		_ = links.CloseNetwork(n.network.Network)
		n.inLink = 0
		n.network = links.NetworkPayload{}
		n.outputs.Metadata = links.NetworkMetadata{}
		n.outputs.InvalidateAllLocked(n.W, n.ID)
	}
	return nil
}

func (n *debugLogNetworkNode) OnEvent(event pasta.Event, linkType string, _ []string, receiverPortDirection string) error {
	if event.ReceiverPort == n.out && receiverPortDirection == "left" && linkType == TypeNetwork && std.IsRequest(event.Payload) {
		n.refreshNetworkToLink(event.Link)
		return nil
	}
	if event.ReceiverPort != n.in || receiverPortDirection != "right" || linkType != TypeNetwork || event.Link != n.inLink {
		return nil
	}
	if !n.outputs.AcceptInputLocked(n.W, n.ID, event, &n.network) {
		return nil
	}
	n.sendAll()
	return nil
}

func (n *debugLogNetworkNode) requestInput() {
	n.RequestPort(n.in)
}

func (n *debugLogNetworkNode) sendAll() {
	n.outputs.SendWrappedPortLocked(n.W, n.ID, n.out, n.network.Network, n.wrapNetwork)
}

func (n *debugLogNetworkNode) sendNetworkToLink(link uint64) {
	n.outputs.SendWrappedLocked(n.W, n.ID, link, n.network.Network, n.wrapNetwork)
}

func (n *debugLogNetworkNode) refreshNetworkToLink(link uint64) {
	n.outputs.RefreshWrappedLocked(n.W, n.ID, link, n.network.Network, n.wrapNetwork)
}

func (n *debugLogNetworkNode) wrapNetwork(output NetworkCloser) NetworkCloser {
	return &debugLogNetwork{NetworkCloser: output, logger: n.Logger}
}
