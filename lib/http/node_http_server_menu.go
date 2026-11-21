package httpnodes

import (
	"net"
	"strconv"

	"github.com/asciimoth/formular"
)

func (n *httpServerNode) requestNetwork() {
	n.RequestPort(n.netp)
}

func (n *httpServerNode) requestResponse() {
	n.RequestPort(n.in)
}

func (n *httpServerNode) requestHost() {
	n.RequestPort(n.hostp)
}

func (n *httpServerNode) requestListenPort() {
	n.RequestPort(n.portp)
}

func (n *httpServerNode) updateLabel() error {
	if n.listening && n.boundAddr != "" {
		return n.SetLabel(n.boundAddr)
	}
	return n.SetLabel(net.JoinHostPort(n.metadata.ListenHost(n.host, n.listenHost), strconv.Itoa(n.port)))
}

func (n *httpServerNode) sendMenuSnapshot() {
	sendNodeMenuSnapshot(n.W, n.ID, false, n.listenBlock(), n.logsBlock())
}

func (n *httpServerNode) sendListenBlock() {
	sendNodeBlockSnapshot(n.W, n.ID, n.listenBlock())
}

func (n *httpServerNode) sendLogsBlock() {
	sendNodeBlockSnapshot(n.W, n.ID, n.logsBlock())
}

func (n *httpServerNode) listenBlock() formular.Block {
	return formular.Block{ID: "listen", Order: 10, Generation: 1, Form: true, Items: []formular.Item{
		{
			Type:  formular.ItemField,
			ID:    "host",
			Label: "Host",
			Field: &formular.Field{
				Kind:     formular.FieldText,
				Value:    n.host,
				Readonly: n.PortHasLinks(n.hostp),
			},
		},
		{
			Type:  formular.ItemField,
			ID:    "port",
			Label: "Port",
			Field: &formular.Field{
				Kind:     formular.FieldInt,
				Value:    n.port,
				Readonly: n.PortHasLinks(n.portp),
			},
		},
		{
			Type:  formular.ItemField,
			ID:    "response",
			Label: "Response",
			Field: &formular.Field{
				Kind:        formular.FieldText,
				Value:       n.response,
				Placeholder: DefaultHTTPServerResponse,
				Readonly:    n.PortHasLinks(n.in),
				Multiline:   true,
			},
		},
	}}
}

func (n *httpServerNode) logsBlock() formular.Block {
	return logsBlock("logs", "Worker", 20, n.logs)
}

func (n *httpServerNode) appendLog(level, text string) {
	appendCappedLog(&n.logs, 40, level, text)
}
