package networknodes

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
)

type portMappingConfig struct {
	protocol, listenHost, targetHost string
	listenPort, targetPort           int
}

func defaultPortMappingConfig() portMappingConfig {
	return portMappingConfig{protocol: "tcp", listenHost: "0.0.0.0", targetHost: "127.0.0.1"}
}

func (c portMappingConfig) values() map[string]any {
	return map[string]any{"protocol": c.protocol, "listenHost": c.listenHost, "listenPort": c.listenPort, "targetHost": c.targetHost, "targetPort": c.targetPort}
}

func (c *portMappingConfig) set(key string, value any) error {
	switch key {
	case "protocol":
		protocol, ok := formular.StringValue(value)
		if !ok || (protocol != "tcp" && protocol != "udp") {
			return fmt.Errorf("protocol must be tcp or udp")
		}
		c.protocol = protocol
	case "listenHost", "targetHost":
		host, ok := formular.StringValue(value)
		if !ok {
			return fmt.Errorf("%s must be a host name or an IP address", key)
		}
		host = strings.TrimSpace(host)
		if key == "listenHost" {
			c.listenHost = cmp.Or(host, "0.0.0.0")
		} else {
			c.targetHost = cmp.Or(host, "127.0.0.1")
		}
	case "listenPort", "targetPort":
		port, ok := formular.IntValue(value)
		if !ok || port < 0 || port > 65535 {
			return fmt.Errorf("%s must be between 0 and 65535", key)
		}
		if key == "listenPort" {
			c.listenPort = port
		} else {
			c.targetPort = port
		}
	}
	return nil
}

func (n *portMappingNode) sendMenu(force bool) {
	c := n.config
	sendNodeMenuSnapshot(n.W, n.ID, force, formular.Block{ID: "config", Order: 10, Generation: 1, Form: true, Items: []formular.Item{
		formular.RadioField("protocol", "Protocol", c.protocol, []formular.Choice{{Value: "tcp", Label: "TCP"}, {Value: "udp", Label: "UDP"}}, formular.Validation),
		formular.TextField("listenHost", "Listen host", c.listenHost, formular.Validation),
		formular.IntField("listenPort", "Listen port", c.listenPort, formular.Validation),
		formular.TextField("targetHost", "Target host", c.targetHost, formular.Validation),
		formular.IntField("targetPort", "Target port", c.targetPort, formular.Validation),
	}})
}

func (n *portMappingNode) OnFormularMsg(message any) error {
	if msg, ok := message.(formular.FieldValidateMessage); ok && msg.MenuID == pasta.NodeMenuID(n.ID) && msg.Field.BlockID == "config" {
		draft := n.config
		sendNodeFieldStatus(n.W, n.ID, msg.Field, draft.set(msg.Field.FieldID, msg.Value))
		return nil
	}
	msg, ok := message.(formular.FormApplyMessage)
	if !ok || msg.MenuID != pasta.NodeMenuID(n.ID) || msg.BlockID != "config" {
		return nil
	}
	next := n.config
	for key, value := range msg.Values {
		if err := next.set(key, value); err != nil {
			n.sendMenu(true)
			sendNodeFieldStatus(n.W, n.ID, formular.FieldRef{BlockID: msg.BlockID, FieldID: key}, err)
			return nil
		}
	}
	if next != n.config {
		n.config = next
		n.restart()
	}
	n.sendMenu(true)
	return nil
}
