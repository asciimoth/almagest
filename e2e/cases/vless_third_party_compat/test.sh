#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /e2e/lib/common.sh
target_pid=''
xray_pid=''
frontend_pid=''
cleanup() {
 if [[ -n "$xray_pid" ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" 2>/dev/null || true; fi
 if [[ -n "$frontend_pid" ]]; then kill "$frontend_pid" 2>/dev/null || true; wait "$frontend_pid" 2>/dev/null || true; fi
 stop_static_http_target "$target_pid"
 stop_daemon
}
trap cleanup EXIT
target_pid="$(start_static_http_target 127.0.0.1 18091 'Xray target' "$E2E_RUNTIME/target.log")"
socat OPENSSL-LISTEN:12030,bind=127.0.0.1,reuseaddr,fork,cert=server.pem,key=server.key,verify=0 TCP:127.0.0.1:12020 >"$E2E_RUNTIME/frontend.log" 2>&1 &
frontend_pid=$!
xray run -config xray.json >"$E2E_RUNTIME/xray.log" 2>&1 &
xray_pid=$!
start_daemon
get_target() {
 curl --fail --silent --show-error --max-time 4 --noproxy '' --socks5-hostname "127.0.0.1:$1" "$2"
}
for mode in builtin external bare; do
 case "$mode" in builtin) base=12000;; external) base=12010;; bare) base=12020;; esac
 wait_node_label "$(node_id_by_name "Server $mode")" "127.0.0.1:$base" || fail "server $mode did not bind"
 wait_node_label "$(node_id_by_name "Client $mode")" "127.0.0.1:$((base+1))" || fail "client $mode unavailable"
 wait_log_contains almagest/LocalProxy "socks listening on 127.0.0.1:$((base+2))" || fail "SOCKS $mode did not bind"
 [[ "$(get_target "$((base+3))" http://target.almagest.test:18090/)" == 'Almagest target' ]] || fail "Xray client $mode"
 [[ "$(get_target "$((base+2))" http://target.xray.test:18091/)" == 'Xray target' ]] || fail "Xray server $mode"
done
[[ "$(get_target 12033 http://target.almagest.test:18090/)" == 'Almagest target' ]] || fail 'external TLS endpoint'
if get_target 12004 http://target.almagest.test:18090/; then fail 'untrusted server certificate accepted'; fi
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray certificate verification failure' \
 grep -Fq 'certificate signed by unknown authority' "$E2E_RUNTIME/xray.log" || fail 'missing certificate rejection from Xray'
log 'case passed'
