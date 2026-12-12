#!/usr/bin/env bash
set -euo pipefail

# shellcheck disable=SC1091 # The shared helpers live in the E2E image.
source /e2e/lib/common.sh

wait_label() {
	local name="$1" label="$2"
	wait_node_label "$(node_id_by_name "$name")" "$label" \
		|| fail "$name did not report $label"
}

result_is() {
	local node="$1" status="$2" response="$3" error="$4"
	cli graph menu --name "$node" | jq -e \
		--arg status "Status: $status" --arg response "$response" --arg error "$error" '
		.blocks[] | select(.id == "result")
		| .items | map({key: .id, value: (.value // .text // "")}) | from_entries
		| .status == $status and .response == $response and .error == $error
	' >/dev/null
}

# Send once and poll only the result so retries cannot hide a failed first request.
assert_request() {
	local node="$1" block="$2" status="$3" response="$4" error="${5:-}"
	wait_label "$node" ready
	cli graph click-menu-button --name "$node" --block "$block" --button send >/dev/null
	retry "$ALMAGEST_E2E_TIMEOUT" "$node result" result_is "$node" "$status" "$response" "$error" \
		|| fail "$node did not return the expected $status result"
}

assert_nested_path() {
	local address="$1"
	wait_label "Outer Server" "127.0.0.1:2443"
	wait_label "Outer Client" "127.0.0.1:2443"
	wait_label "Inner Server" "$address"
	wait_label "Inner Client" "$address"
	wait_log_contains "almagest/HttpServer" "listening on 127.0.0.1:8080" \
		|| fail "HTTP server did not start"
	wait_label "UDP Server" "udp4/listen 127.0.0.1:19091"
	assert_request "HTTP Client" request "200 OK" "nested VLESS response"
	assert_request "UDP Client" config ok "pong:nested-vless"
}

start_daemon
assert_nested_path "127.0.0.1:3443"

# Losing the outer carrier must withdraw the inner network from both clients.
link="$(link_id_by_port_names "Outer Client" out Carrier Network)"
cli graph delete-link --id "$link" >/dev/null
wait_label "Outer Client" "waiting for out"
wait_label "Inner Client" "waiting for out"
assert_request "HTTP Client" request fail "" "network is not ready"
assert_request "UDP Client" config fail "" "network is not ready"

# Replace the inner transport while disconnected. Reattaching the outer
# carrier must build the inner client from the latest settings.
profile='{"config":{"address":"127.0.0.1:3444","network":"grpc","host":"inner.test","serviceName":"NestedRelay"}}'
cli graph apply-menu --name "Inner Server" --json "$profile" >/dev/null
wait_label "Inner Server" "127.0.0.1:3444"
cli graph apply-menu --name "Inner Client" --json "$profile" >/dev/null
wait_label "Inner Client" "waiting for out"
add_link_by_port_name "$(node_id_by_name "Outer Client")" right out \
	"$(node_id_by_name Carrier)" left Network >/dev/null
assert_nested_path "127.0.0.1:3444"

stop_daemon
start_daemon
assert_nested_path "127.0.0.1:3444"

log "case passed"
