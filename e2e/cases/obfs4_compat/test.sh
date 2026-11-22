#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /e2e/lib/common.sh

export ALMAGEST_E2E_TMP_FILE_STORAGE=0
if [[ "$ALMAGEST_E2E_DAEMON_MODE" == direct ]]; then
 export ALMAGEST_E2E_FILE_STORAGE="$E2E_RUNTIME/storage"
fi

state="$E2E_RUNTIME/pt"
mkdir -p "$state/client" "$state/server"
# Both independent processes use the pluggable transport managed protocol.
jq '.Secrets | {"node-id": .["obfs4-lab-node-id"].Value,
 "private-key": .["obfs4-lab-private-key"].Value, "drbg-seed": .["obfs4-lab-drbg-seed"].Value, "iat-mode":1}' \
 "$E2E_CASE_SOURCE/protected_alm.hujson" >"$state/server/obfs4_state.json"
mkdir -p "$state/gost"
cp "$state/server/obfs4_state.json" "$state/gost/"
export TOR_PT_MANAGED_TRANSPORT_VER=1
TOR_PT_STATE_LOCATION="$state/server" TOR_PT_SERVER_TRANSPORTS=obfs4 \
 TOR_PT_SERVER_BINDADDR=obfs4-127.0.0.1:18092 TOR_PT_ORPORT=127.0.0.1:18093 \
 obfs4proxy >"$state/server.log" &
server_pid=$!
TOR_PT_STATE_LOCATION="$state/client" TOR_PT_CLIENT_TRANSPORTS=obfs4 \
 obfs4proxy >"$state/client.log" &
client_pid=$!
gost -L "http+obfs4://127.0.0.1:18095?state-dir=$state/gost" >"$state/gost-server.log" 2>&1 &
gost_server=$!
cert="$(jq -r '.nodes["Client transport"].cert' "$E2E_CASE_SOURCE/alm.hujson")"
encoded_cert="$(jq -rn --arg cert "$cert" '$cert | @uri')"
gost -L tcp://127.0.0.1:18096/127.0.0.1:18094 \
 -F "forward+obfs4://127.0.0.1:18094?cert=$encoded_cert&iat-mode=1" >"$state/gost-client.log" 2>&1 &
gost_client=$!
target_pid=''
cleanup() {
 kill "$client_pid" "$server_pid" "$gost_client" "$gost_server" 2>/dev/null || true
 stop_static_http_target "$target_pid"
 stop_daemon
}
trap cleanup EXIT
target_pid="$(start_static_http_target 127.0.0.1 18093 'Reference server passed' "$state/target.log")"
retry "$ALMAGEST_E2E_TIMEOUT" 'reference server startup' grep -q '^SMETHOD obfs4 ' "$state/server.log"
retry "$ALMAGEST_E2E_TIMEOUT" 'reference client startup' grep -q '^CMETHOD obfs4 ' "$state/client.log"
start_daemon
trap cleanup EXIT
for port in 12081 12082; do
 wait_log_contains almagest/LocalProxy "socks listening on 127.0.0.1:$port"
done
wait_log_contains almagest/SocksServer 'socks listening on 127.0.0.1:1080'
wait_log_contains almagest/HttpServer 'listening on 127.0.0.1:18094'
wait_log_contains almagest/HttpServer 'listening on 127.0.0.1:8080'

get() { curl --fail --silent --show-error --noproxy '' --max-time 10 "$@"; }
[[ "$(get --socks5-hostname 127.0.0.1:12081 http://127.0.0.1:8080/)" == 'SOCKS over obfs4' ]] || fail 'mock SOCKS over obfs4 failed'
[[ "$(get --socks5-hostname 127.0.0.1:12082 http://127.0.0.1:18092/)" == 'Reference server passed' ]] || fail 'Almagest client to obfs4proxy failed'
proxy="$(awk '$1 == "CMETHOD" && $2 == "obfs4" {print $4}' "$state/client.log")"
# obfs4proxy concatenates the SOCKS username and password into its transport options.
[[ "$(get --socks5-hostname "$proxy" --proxy-user "cert=$cert;iat-mode=:1" http://127.0.0.1:18094/)" == 'Reference client passed' ]] || fail 'obfs4proxy to Almagest server failed'
[[ "$(get --proxy '' http://127.0.0.1:18096/)" == 'Reference client passed' ]] || fail 'GOST client to Almagest server failed'
[[ "$(get --preproxy socks5h://127.0.0.1:12082 --proxy http://127.0.0.1:18095 http://127.0.0.1:18093/)" == 'Reference server passed' ]] || fail 'Almagest client to GOST server failed'
# Generate a mutable bridge identity and exercise daemon secret notifications.
server_field() {
 cli graph menu --name 'Server transport' | jq -er --arg key "$1" '
  .blocks[] | select(.id == "config") | .items[] | select(.id == $key) | .value'
}
check_generated() {
 cli secrets list | jq -e --arg key "$1" --arg pattern "$2" '
  .secrets[] | select(.key == $key) | .nodes == ["Server transport"] and (.value | test($pattern))' >/dev/null
}
node_id="$(server_field nodeIDSecret)"
seed="$(server_field drbgSeedSecret)"
[[ "$node_id" == obfs4-lab-node-id && "$(server_field privateKeySecret)" == obfs4-lab-private-key ]] || fail 'server replaced a supplied secret'
check_generated "$seed" '^[[:xdigit:]]{48}$' || fail 'missing seed was not generated for this server'
stop_daemon
start_daemon
trap cleanup EXIT
[[ "$(server_field drbgSeedSecret)" == "$seed" && "$(server_field cert)" == "$cert" ]] || fail 'generated seed or certificate changed after restart'
echo '{"config":{"drbgSeedSecret":""}}' | cli graph apply-menu --name 'Server transport' >/dev/null
new_seed="$(server_field drbgSeedSecret)"
[[ "$new_seed" != "$seed" && "$(server_field cert)" == "$cert" ]] || fail 'seed rotation changed bridge identity or reused the old seed'
echo '{"config":{"privateKeySecret":""}}' | cli graph apply-menu --name 'Server transport' >/dev/null
key="$(server_field privateKeySecret)"
rotated_cert="$(server_field cert)"
[[ "$rotated_cert" != "$cert" && "$(server_field nodeIDSecret)" == "$node_id" && "$(server_field drbgSeedSecret)" == "$new_seed" ]] || fail 'private key rotation changed other secrets or retained the old certificate'
check_generated "$key" '^[[:xdigit:]]{64}$' || fail 'invalid generated private key or access list'
cli secrets rename --key "$key" --new-key renamed-obfs4 >/dev/null
[[ "$(server_field privateKeySecret)" == renamed-obfs4 && "$(server_field cert)" == "$rotated_cert" ]] || fail 'secret rename changed bridge identity'
jq -n --arg cert "$rotated_cert" '{config:{cert:$cert}}' | cli graph apply-menu --name 'Client transport' >/dev/null
mock_http() { [[ "$(get --socks5-hostname 127.0.0.1:12081 http://127.0.0.1:8080/)" == 'SOCKS over obfs4' ]]; }
retry "$ALMAGEST_E2E_TIMEOUT" 'traffic after identity rotation' mock_http || fail 'rotated bridge failed'
cli secrets delete --key renamed-obfs4 >/dev/null
wait_node_label "$(node_id_by_name 'Server transport')" 'invalid obfs4 config' || fail 'server continued to use a deleted identity'
log 'case passed'
