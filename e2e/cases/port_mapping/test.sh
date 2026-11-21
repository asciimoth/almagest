#!/usr/bin/env bash
set -euo pipefail

source /e2e/lib/common.sh

http_pid=""
udp_pid=""
cleanup() {
	stop_daemon
	stop_static_http_target "$http_pid"
	stop_static_http_target "$udp_pid"
}
trap cleanup EXIT

http_pid="$(start_static_http_target 127.0.0.1 18142 mapped "$E2E_RUNTIME/http.log")"
python3 -u - "$E2E_RUNTIME/udp.ready" <<'PY' 2>"$E2E_RUNTIME/udp.stderr" &
import pathlib
import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind(("127.0.0.1", 18142))
    pathlib.Path(sys.argv[1]).touch()
    while True:
        data, peer = server.recvfrom(65535)
        server.sendto(b"reply:" + data, peer)
PY
udp_pid="$!"
wait_static_http_target_ready "$udp_pid" "$E2E_RUNTIME/udp.ready" "$E2E_RUNTIME/udp.stderr"

probe_http() {
	[[ "$(curl -fsS --max-time 4 http://127.0.0.1:18141/mapped)" == mapped ]]
}

probe_udp() {
	python3 - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
    for peer, token in ((a, b"first"), (b, b"second")):
        peer.settimeout(4)
        peer.connect(("127.0.0.1", 18141))
        peer.send(token)
    assert b.recv(1024) == b"reply:second"
    assert a.recv(1024) == b"reply:first"
PY
}

start_daemon
trap cleanup EXIT
node="$(node_id_by_name Mapping)"
carrier="$(node_id_by_name Carrier)"
wait_node_label "$node" "tcp 127.0.0.1:18141"
probe_http
grep -F 'GET /mapped' "$E2E_RUNTIME/http.log" >/dev/null

link="$(link_id_by_port_names Mapping Network Carrier Network)"
cli graph delete-link --id "$link" >/dev/null
wait_node_label "$node" "waiting for network"
if probe_http; then fail "TCP listener remained after unlink"; fi
add_link_by_port_name "$node" right Network "$carrier" left Network >/dev/null
wait_node_label "$node" "tcp 127.0.0.1:18141"
probe_http

echo '{"config":{"protocol":"udp"}}' | cli graph apply-menu --node "$node" >/dev/null
wait_node_label "$node" "udp 127.0.0.1:18141"
if probe_http; then fail "TCP listener remained after switching to UDP"; fi
probe_udp
cli engine set-node-on --id "$node" --on false >/dev/null
wait_node_label "$node" "disabled"
if probe_udp; then fail "UDP listener remained while disabled"; fi

stop_daemon
start_daemon
trap cleanup EXIT
node="$(node_id_by_name Mapping)"
wait_node_label "$node" "disabled"
cli engine set-node-on --id "$node" --on true >/dev/null
wait_node_label "$node" "udp 127.0.0.1:18141"
probe_udp
log "case passed"
