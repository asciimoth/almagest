package almagest

import (
	"encoding/json"
	"strings"
)

const clipboardTorDriverClass = "almagest/TorDriver"

// sanitizeNodeSecretClipboard removes node-scoped secret selectors and the
// VLESS client device ID from copied nodes.
func sanitizeNodeSecretClipboard(data string) string {
	return rewriteNodeClipboard(data, true)
}

func normalizeAmneziaClipboard(data string) string {
	return rewriteNodeClipboard(data, false)
}

func rewriteNodeClipboard(data string, sanitizeSecrets bool) string {
	if data == "" {
		return data
	}
	var payload map[string]any
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.UseNumber() // Node IDs and numeric config values can exceed 53 bits.
	if err := decoder.Decode(&payload); err != nil || strings.TrimSpace(data[decoder.InputOffset():]) != "" {
		return data
	}
	nodes, ok := payload["nodes"].([]any)
	if !ok {
		return data
	}
	changed := false
	for _, rawNode := range nodes {
		node, ok := rawNode.(map[string]any)
		if !ok {
			continue
		}
		if !sanitizeSecrets {
			if class, ok := node["class"].(string); ok {
				if canonical := canonicalNodeClass(class); canonical != class {
					node["class"] = canonical
					changed = true
				}
			}
			continue
		}
		config, ok := node["config"].(map[string]any)
		if !ok {
			continue
		}
		switch node["class"] {
		case "almagest/VlessServer":
			for _, key := range []string{"privateKeySecret", "mldsa65SeedSecret", "decryptionSecret"} {
				if _, present := config[key]; present {
					delete(config, key)
					changed = true
				}
			}
			changed = sanitizeClipboardSelectors(config, "users", "uuidSecret") || changed
		case "almagest/VlessClient":
			for _, key := range []string{"uuidSecret", "hwid"} {
				if _, present := config[key]; present {
					delete(config, key)
					changed = true
				}
			}
		case clipboardTorDriverClass:
			configuration, _ := config["configuration"].(map[string]any)
			changed = sanitizeClipboardSelectors(configuration, "services", "keySecret") || changed
			changed = sanitizeClipboardSelectors(configuration, "clientAuthorizations", "privateKeySecret") || changed
		}
	}
	if !changed {
		return data
	}
	sanitized, err := json.Marshal(payload)
	if err != nil {
		return data
	}
	return string(sanitized)
}

func sanitizeClipboardSelectors(configuration map[string]any, list, selector string) bool {
	values, ok := configuration[list].([]any)
	if !ok {
		return false
	}
	changed := false
	for _, rawValue := range values {
		value, ok := rawValue.(map[string]any)
		if !ok {
			continue
		}
		if _, exists := value[selector]; exists {
			delete(value, selector)
			changed = true
		}
	}
	return changed
}
