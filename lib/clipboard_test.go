package almagest

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVlessClipboardPreservesIDs(t *testing.T) {
	const input = `{"nodes":[{"class":"almagest/VlessClient","id":9007199254740993,"config":{"uuidSecret":"private-selector"}},{"class":"almagest/Amnesia","config":{"connectionSecret":"other-selector"}}]}`
	out := sanitizeNodeSecretClipboard(sanitizeAmnesiaClipboard(input))
	if strings.Contains(out, "private-selector") || !strings.Contains(out, `"id":9007199254740993`) {
		t.Fatalf("unexpected clipboard data %s", out)
	}
}

func TestVlessClipboardRemovesSigningSeedSelector(t *testing.T) {
	const input = `{"nodes":[{"class":"almagest/VlessServer","config":{"mldsa65SeedSecret":"signer","shortIds":["ab"]}}]}`
	out := sanitizeNodeSecretClipboard(input)
	if strings.Contains(out, "mldsa65SeedSecret") || !strings.Contains(out, `"shortIds":["ab"]`) {
		t.Fatalf("unexpected clipboard data %s", out)
	}
}

func TestSanitizeTorDriverClipboardRemovesNodeScopedSelectors(t *testing.T) {
	input := `{
		"version": 1,
		"nodes": [{
			"class": "almagest/TorDriver",
			"config": {"configuration": {
				"enabled": true,
				"services": [
					{"name": "one", "keySecret": "service-secret", "ports": [80]},
					{"name": "two", "ports": [443]}
				],
				"clientAuthorizations": [
					{"address": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion", "privateKeySecret": "client-secret"}
				]
			}}
		}, {
			"class": "example/Other",
			"config": {"configuration": {"services": [{"keySecret": "keep"}]}}
		}]
	}`

	var payload map[string]any
	if err := json.Unmarshal([]byte(sanitizeNodeSecretClipboard(input)), &payload); err != nil {
		t.Fatal(err)
	}
	nodes := payload["nodes"].([]any)
	torConfig := nodes[0].(map[string]any)["config"].(map[string]any)["configuration"].(map[string]any)
	services := torConfig["services"].([]any)
	if _, ok := services[0].(map[string]any)["keySecret"]; ok {
		t.Fatal("onion service selector remained in clipboard")
	}
	if got := services[0].(map[string]any)["name"]; got != "one" {
		t.Fatalf("service name = %#v, want one", got)
	}
	authorizations := torConfig["clientAuthorizations"].([]any)
	if _, ok := authorizations[0].(map[string]any)["privateKeySecret"]; ok {
		t.Fatal("client authorization selector remained in clipboard")
	}
	other := nodes[1].(map[string]any)["config"].(map[string]any)["configuration"].(map[string]any)
	if got := other["services"].([]any)[0].(map[string]any)["keySecret"]; got != "keep" {
		t.Fatalf("unrelated selector = %#v, want keep", got)
	}
}

func TestSanitizeTorDriverClipboardKeepsUnchangedAndMalformedData(t *testing.T) {
	for _, input := range []string{
		"",
		"not json",
		`{"version":1,"nodes":[{"class":"almagest/TorDriver","config":{"configuration":{"services":[{"name":"one"}]}}}]}`,
		`{"version":1,"nodes":[{"class":"example/Other","config":{"configuration":{"services":[{"keySecret":"keep"}]}}}]}`,
	} {
		if got := sanitizeNodeSecretClipboard(input); got != input {
			t.Fatalf("sanitizeNodeSecretClipboard(%q) = %q, want unchanged", input, got)
		}
	}
}
