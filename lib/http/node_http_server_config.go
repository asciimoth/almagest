package httpnodes

import (
	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
)

func (n *httpServerNode) OnSave(cfg configer.Config) error {
	return nodekit.SaveConfigMap(cfg, map[string]any{
		"host":     n.host,
		"port":     n.port,
		"response": n.response,
	}, map[string]any{
		"host":     DefaultHTTPServerHost,
		"port":     DefaultHTTPServerPort,
		"response": "",
	})
}

func (n *httpServerNode) setHost(value string) {
	if n.setHostNoRefresh(value) {
		_ = n.updateLabel()
		n.sendListenBlock()
		n.restartWorker()
		return
	}
	n.sendListenBlock()
}

func (n *httpServerNode) setHostNoRefresh(value string) bool {
	if value == "" {
		value = DefaultHTTPServerHost
	}
	if n.host == value {
		return false
	}
	n.host = value
	n.listenHost = ""
	return true
}

func (n *httpServerNode) setPortString(value string) {
	port := parsePort(value, DefaultHTTPServerPort)
	if n.setPortNoRefresh(port) {
		_ = n.updateLabel()
		n.sendListenBlock()
		n.restartWorker()
		return
	}

	n.sendListenBlock()
}

func (n *httpServerNode) setPortNoRefresh(port int) bool {
	if port <= 0 {
		port = DefaultHTTPServerPort
	}
	if n.port == port {
		return false
	}
	n.port = port
	return true
}

func (n *httpServerNode) setResponseNoRefresh(value string) bool {
	if n.response == value {
		return false
	}
	n.response = value
	return true
}
