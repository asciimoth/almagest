#!/usr/bin/env bash
set -euo pipefail

source /e2e/lib/common.sh

start_daemon

jq -e '
	.snapshots | length >= 2
	and .[0].example == "001-hello-network"
	and .[0].name == "Hello Network"
	and (.[0].comment | length > 0)
	and (.[0] | has("uuid") | not)
	and (.[0] | has("timestamp") | not)
	and .[1].example == "002-mock-network"
	and .[1].name == "Mock Network"
	and (.[1].comment | length > 0)
	and (.[1] | has("uuid") | not)
	and (.[1] | has("timestamp") | not)
	and all(.[];
		(.example | length > 0)
		and (.name | length > 0)
		and (.comment | length > 0)
		and (has("uuid") | not)
		and (has("timestamp") | not)
	)
' <(cli snapshots list) >/dev/null || fail "example listing metadata is invalid"

wait_graph_node "Before Example" || fail "initial graph is missing"
cli snapshots load 001-hello-network >"$E2E_RUNTIME/loaded.json"
jq -e '
	.snapshot.example == "001-hello-network"
	and .snapshot.name == "Hello Network"
	and (.snapshot | has("uuid") | not)
	and (.snapshot | has("timestamp") | not)
' "$E2E_RUNTIME/loaded.json" >/dev/null || fail "example load response is invalid"

wait_graph_node "Outside Network Gateway" || fail "example gateway was not loaded"
wait_graph_node "Http Client" || fail "example HTTP client was not loaded"
if node_id_by_name "Before Example" >/dev/null 2>&1; then
	fail "old graph survived example loading"
fi
grep -F 'Outside Network Gateway' "$E2E_CONFIG_DIR/alm.hujson" >/dev/null \
	|| fail "loaded example config was not persisted"

cli snapshots load 002-mock-network >"$E2E_RUNTIME/loaded-mock.json"
jq -e '
	.snapshot.example == "002-mock-network"
	and .snapshot.name == "Mock Network"
' "$E2E_RUNTIME/loaded-mock.json" >/dev/null || fail "mock network example load response is invalid"

wait_graph_node "Mock Network" || fail "mock network was not loaded"
wait_graph_node "Http Client" || fail "mock network HTTP client was not loaded"
wait_graph_node "Http Server" || fail "mock network HTTP server was not loaded"
wait_graph_node "Response" || fail "mock network response was not loaded"
wait_graph_node "Out Network" || fail "comparison host network was not loaded"
grep -F 'Mock Network' "$E2E_CONFIG_DIR/alm.hujson" >/dev/null \
	|| fail "loaded mock network example config was not persisted"

cli snapshots load 042-yggdrasil-public-peer >/dev/null
server="$(node_id_by_name "HTTP Server")"
wait_node_label "$server" "[202:b29a:28f5:f219:a87a:6e8f:2b59:6597]:8080" \
	|| fail "HTTP server did not select the Yggdrasil address advertised by VTun"

yggdrasil_http_response() {
	local menu
	menu="$(cli graph menu --name "HTTP Client")" || return 1
	if jq -e '.blocks[] | select(.id == "result") | .items[] |
		select(.id == "response" and .value == "Response through the Yggdrasil public peer")' \
		<<<"$menu" >/dev/null; then
		return 0
	fi
	cli graph click-menu-button --name "HTTP Client" --block request --button send >/dev/null || return 1
	return 1
}

retry 90 "HTTP response through the Yggdrasil example" yggdrasil_http_response \
	|| fail "HTTP client could not reach the selected VTun listen address"

log "case passed"
