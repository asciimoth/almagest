#!/usr/bin/env bash
set -euo pipefail

source /e2e/lib/common.sh

# common.sh owns this process ID. This assignment also makes the shared
# contract visible when shellcheck checks the case without following imports.
daemon_pid=""

# shellcheck disable=SC1091 # The case image supplies this helper.
source /e2e/lib/private_tor.sh
target_pid=""

cleanup() {
	local status="$?"
	trap - EXIT INT TERM
	stop_static_http_target "$target_pid"
	stop_daemon
	stop_private_tor_network
	if ((status != 0)); then
		show_chutney_logs
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start_private_tor_network /e2e/cases/tor_driver_private/network.py

target_body="TorDriver private Tor response"
target_log=/tmp/e2e-tor-private-target.log
target_pid="$(start_static_http_target 127.0.0.1 18092 "$target_body" "$target_log")"

find_sandbox_tor_pid() {
	local executable pid uid
	pid="$(ps -C tor -o pid=,uid= | awk '$2 != 1000 { print $1; exit }')"
	if [[ -n "$pid" ]]; then
		printf '%s\n' "$pid"
		return 0
	fi
	for executable in /proc/[0-9]*/exe; do
		[[ "$(readlink "$executable" 2>/dev/null || true)" == /usr/bin/tor ]] || continue
		pid="${executable#/proc/}"
		pid="${pid%/exe}"
		uid="$(awk '/^Uid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null || true)"
		if [[ -n "$uid" && "$uid" != 1000 ]]; then
			printf '%s\n' "$pid"
			return 0
		fi
	done
	return 1
}

sandbox_tor_running() {
	find_sandbox_tor_pid >/dev/null
}

sandbox_tor_replaced() {
	local previous="$1"
	local current
	current="$(find_sandbox_tor_pid)" || return 1
	[[ "$current" != "$previous" ]] && ! kill -0 "$previous" 2>/dev/null
}

request_through_tor() {
	curl --fail --silent --show-error \
		--connect-timeout 3 --max-time 10 \
		--noproxy '' --socks5-hostname 127.0.0.1:1081 \
		http://127.0.0.1:18092/private-tor \
		--output /tmp/e2e-tor-private-body.txt \
		&& [[ "$(cat /tmp/e2e-tor-private-body.txt)" == "$target_body" ]]
}

run_sandbox_mode() {
	local ALMAGEST_E2E_SANDBOX_MODE="$1"
	local tor_node out_node tor_pid real_uid effective_uid saved_uid fs_uid outbound_link
	python3 - "$ALMAGEST_E2E_SANDBOX_MODE" protected_alm.hujson <<'PY'
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[2])
text = path.read_text(encoding="utf-8")
text, count = re.subn(r'("Mode"\s*:\s*")(?:off|auto|strict)(")', rf'\g<1>{sys.argv[1]}\2', text, count=1)
if count != 1:
    raise SystemExit("sandbox Mode field is missing or duplicated")
path.write_text(text, encoding="utf-8")
PY

	log "qualifying TorDriver with sandbox=$ALMAGEST_E2E_SANDBOX_MODE"
	start_daemon
	trap cleanup EXIT
	[[ "$(id -u)" == 0 ]] || fail "case container is not running as root"
	[[ "$(awk '/^Uid:/ { print $2 }' "/proc/$daemon_pid/status")" == 0 ]] \
		|| fail "almagestd is not running as root"
	wait_node_class_available "almagest/TorDriver" \
		|| fail "Tor node class is unavailable"
	tor_node="$(node_id_by_name "Tor")"
	out_node="$(node_id_by_name "Tor outbound")"
	wait_node_label "$tor_node" "waiting for Network" \
		|| fail "TorDriver did not wait for its initial outbound Network"
	wait_log_contains "almagest/LocalProxy" "socks listening on 127.0.0.1:1081" \
		|| fail "Tor SOCKS proxy did not start"
	retry "$ALMAGEST_E2E_TIMEOUT" "sandboxed Tor process" sandbox_tor_running \
		|| fail "Tor sandbox did not start Tor"
	tor_pid="$(find_sandbox_tor_pid)"
	# Leave Tor without an outbound route long enough for real proxy failures.
	# A late input must replace that offline runtime and publish its Networks.
	sleep 3
	[[ "$(node_label "$tor_node")" == "waiting for Network" ]] \
		|| fail "TorDriver changed state while its initial outbound Network was absent"
	add_link_by_port_name "$tor_node" right out "$out_node" left Network >/dev/null
	wait_node_label "$tor_node" up \
		|| fail "TorDriver did not recover after its initial outbound Network was attached"
	retry "$ALMAGEST_E2E_TIMEOUT" "clean Tor restart after offline bootstrap" \
		sandbox_tor_replaced "$tor_pid" \
		|| fail "initial outbound attachment did not replace the offline Tor process"
	tor_pid="$(find_sandbox_tor_pid)"

	read -r real_uid effective_uid saved_uid fs_uid < <(awk '/^Uid:/ { print $2, $3, $4, $5 }' "/proc/$tor_pid/status")
	if [[ "$ALMAGEST_E2E_SANDBOX_MODE" != off ]]; then
		[[ "$real_uid" != 0 && "$real_uid" == "$effective_uid" \
			&& "$real_uid" == "$saved_uid" && "$real_uid" == "$fs_uid" ]] \
			|| fail "Tor child did not drop all root UIDs: $(grep '^Uid:' "/proc/$tor_pid/status")"
		[[ "$(awk '/^CapEff:/ { print $2 }' "/proc/$tor_pid/status")" == 0000000000000000 ]] \
			|| fail "Tor child retained effective capabilities"
		[[ "$(awk '/^CapAmb:/ { print $2 }' "/proc/$tor_pid/status")" == 0000000000000000 ]] \
			|| fail "Tor child retained ambient capabilities"
	fi
	cli admin hello --client-name tor-driver-private >/tmp/tor-driver-private-hello.json
	if [[ "$ALMAGEST_E2E_SANDBOX_MODE" == off ]]; then
		jq -e '
			.execution_mode == "isolation"
			and .subprogram_sandbox.mode == "off"
			and .subprogram_sandbox.templates.tor.profile == "direct-v1"
			and (.subprogram_sandbox.templates.tor.strict_satisfied | not)
			and (.subprogram_sandbox.templates.tor.full_boundary | not)
		' /tmp/tor-driver-private-hello.json >/dev/null
	else
		jq -e --arg mode "$ALMAGEST_E2E_SANDBOX_MODE" '
			.execution_mode == "isolation"
			and .subprogram_sandbox.mode == $mode
			and .subprogram_sandbox.templates.tor.strict_satisfied
			and .subprogram_sandbox.templates.tor.full_boundary
			and .subprogram_sandbox.templates.tor.effective_identity == "65534:65534"
		' /tmp/tor-driver-private-hello.json >/dev/null
	fi

	retry "$ALMAGEST_E2E_TIMEOUT" "HTTP request through private Tor" request_through_tor \
		|| fail "private Tor request did not succeed"
	outbound_link="$(link_id_by_port_names "Tor" out "Tor outbound" Network)"
	cli graph delete-link --id "$outbound_link" >/dev/null
	wait_node_label "$tor_node" "waiting for Network" \
		|| fail "TorDriver did not notice outbound removal"
	if request_through_tor; then
		fail "Tor request succeeded without an outbound Network"
	fi
	kill -0 "$tor_pid" 2>/dev/null || fail "Tor process stopped after outbound removal"

	add_link_by_port_name "$tor_node" right out "$out_node" left Network >/dev/null
	wait_node_label "$tor_node" up || fail "TorDriver did not recover its outbound Network"
	retry "$ALMAGEST_E2E_TIMEOUT" "HTTP request after Tor outbound reattach" request_through_tor \
		|| fail "private Tor request did not recover"
	[[ "$(find_sandbox_tor_pid)" == "$tor_pid" ]] \
		|| fail "outbound reattach restarted Tor"
	# Keep the saved graph disconnected so the next sandbox-mode daemon also
	# exercises an initially missing outbound Network.
	outbound_link="$(link_id_by_port_names "Tor" out "Tor outbound" Network)"
	cli graph delete-link --id "$outbound_link" >/dev/null
	wait_node_label "$tor_node" "waiting for Network" \
		|| fail "TorDriver did not withdraw before the next sandbox-mode run"
	stop_daemon
	trap cleanup EXIT
	log "sandbox=$ALMAGEST_E2E_SANDBOX_MODE passed"
}

for sandbox_mode in off auto strict; do
	run_sandbox_mode "$sandbox_mode"
done
log "case passed"
