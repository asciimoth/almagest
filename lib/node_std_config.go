package almagest

import (
	"bytes"
	"encoding/json"

	"github.com/asciimoth/almagest/lib/nodekit"
	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/configer/hujson"
	"github.com/asciimoth/pasta/pasta"
)

// withStdConfigDefaults adapts Pasta standard classes whose save methods
// export configuration. Their save methods can run before workspace init.
func withStdConfigDefaults(class pasta.NodeClass) pasta.NodeClass {
	factory, ok := class.(pasta.NodeClassFactory)
	if !ok {
		return class
	}
	node, err := factory.NewNode(nil)
	if err != nil || node == nil {
		return class
	}
	defaults, err := stdConfigValues(node)
	if err != nil || len(defaults) == 0 {
		return class
	}
	return &stdConfigClass{NodeClass: class, factory: factory, defaults: defaults}
}

type stdConfigClass struct {
	pasta.NodeClass
	factory  pasta.NodeClassFactory
	defaults map[string]any
}

func (c *stdConfigClass) NewNode(cfg configer.Config, previous ...*pasta.NodeClassState) (pasta.Node, error) {
	node, err := c.factory.NewNode(cfg, previous...)
	if err != nil || node == nil {
		return node, err
	}
	return stdConfigNode{Node: node, class: c}, nil
}

// Keep the wrapper comparable so Pasta can detect repeated node instances.
type stdConfigNode struct {
	pasta.Node
	class *stdConfigClass
}

func (n stdConfigNode) OnSave(cfg configer.Config) error {
	values, err := stdConfigValues(n.Node)
	if err != nil {
		return err
	}
	return nodekit.SaveConfigMap(cfg, values, n.class.defaults)
}

func stdConfigValues(node pasta.Node) (map[string]any, error) {
	cfg, err := hujson.Parse([]byte("{}"))
	if err != nil {
		return nil, err
	}
	if err := node.OnSave(cfg); err != nil {
		return nil, err
	}
	// Preserve integer values above the exact range of float64.
	decoder := json.NewDecoder(bytes.NewReader(cfg.Pack()))
	decoder.UseNumber()
	var values map[string]any
	err = decoder.Decode(&values)
	return values, err
}
