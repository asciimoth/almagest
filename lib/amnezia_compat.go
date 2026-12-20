package almagest

import "github.com/asciimoth/configer/configer"

func canonicalNodeClass(class string) string {
	switch class {
	case "almagest/Amnesia":
		return "almagest/Amnezia"
	case "almagest/AmnesiaCtrl":
		return "almagest/AmneziaCtrl"
	default:
		return class
	}
}

// restoreClassConfig normalizes persisted class IDs in the snapshot Pasta
// uses to restore the graph. Node config views still use the original document.
type restoreClassConfig struct {
	configer.Config
}

func (c restoreClassConfig) Snapshot() any {
	snapshot := c.Config.Snapshot()
	nodes, _ := snapshot.(map[string]any)
	for _, raw := range nodes {
		node, _ := raw.(map[string]any)
		if class, ok := node[configNodeClassKey].(string); ok {
			node[configNodeClassKey] = canonicalNodeClass(class)
		}
	}
	return snapshot
}

func restoreConfigWithCanonicalClasses(nodes configer.Config) configer.Config {
	if nodes == nil {
		return nil
	}
	cfg := restoreClassConfig{nodes}
	if comments, ok := nodes.(configer.Commenter); ok {
		return struct {
			restoreClassConfig
			configer.Commenter
		}{cfg, comments}
	}
	return cfg
}
