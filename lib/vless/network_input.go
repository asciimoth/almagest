package vless

import (
	"github.com/asciimoth/almagest/lib/links"
	"github.com/asciimoth/gonnect"
	"github.com/asciimoth/pasta/pasta"
)

type networkInput struct {
	link    uint64
	payload links.NetworkPayload
	guard   *inputNetwork
}

type inputNetwork struct {
	*gonnect.DetachedNetwork
	source links.NetworkCloser
}

func (n *inputNetwork) IsUp() (bool, error) {
	return links.NetworkIsReady(n.source) && links.NetworkIsReady(n.DetachedNetwork), nil
}

func (n *networkInput) network() links.NetworkCloser {
	if n.guard != nil {
		return n.guard
	}
	return n.payload.Network
}

func (n *networkInput) ready() bool {
	return n.link != 0 && links.NetworkIsReady(n.network())
}

func (n *networkInput) update(w *pasta.Workspace, node uint64, event pasta.Event) links.NetworkChange {
	if n.link == 0 || event.Link != n.link {
		return links.NetworkUnchanged
	}
	next, change := links.AcceptNetworkUpdate(w, node, event, n.payload)
	if change == links.NetworkReplaced {
		_ = links.CloseNetwork(n.guard)
		n.guard = nil
		// Some providers only close their payload. Track the sockets and
		// in-flight operations here when the payload does not track them.
		if _, detached := next.Network.(*gonnect.DetachedNetwork); next.Network != nil && !detached {
			n.guard = &inputNetwork{gonnect.DetachNetwork(next.Network, nil, nil), next.Network}
		}
	}
	n.payload = next
	return change
}

func (n *networkInput) close() {
	_ = links.CloseNetwork(n.guard)
	_ = links.CloseNetwork(n.payload.Network)
	*n = networkInput{}
}
