#!/usr/bin/env bash
# shellcheck disable=SC1091 # Helpers use their paths inside the case image.
set -euo pipefail

source /e2e/lib/common.sh
source /e2e/lib/private_tor.sh

peer_pid=""
obfs_pid=""
tls_pid=""
target_pid=""
cleanup() {
	local status=$?
	trap - EXIT INT TERM
	if ((status != 0)); then
		show_chutney_logs
		tail -n 60 /tmp/webtunnel-peer.log "$E2E_DAEMON_LOG" 2>/dev/null || true
	fi
	stop_daemon
	if [[ -n "$peer_pid" ]]; then kill "$peer_pid" || true; fi
	if [[ -n "$obfs_pid" ]]; then kill "$obfs_pid" || true; fi
	if [[ -n "$tls_pid" ]]; then kill "$tls_pid" || true; fi
	stop_static_http_target "$target_pid"
	stop_private_tor_network
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start_private_tor_network "$E2E_CASE_SOURCE/network.py"
run_chutney start --launch-phase 2
bridge_dir=$(dirname "$(grep -l '^BridgeRelay 1' "$CHUTNEY_DATA_DIR"/nodes/*/torrc)")
fingerprint=$(awk '{print $2}' "$bridge_dir/fingerprint")
[[ "$fingerprint" =~ ^[[:xdigit:]]{40}$ ]] || fail "missing private bridge fingerprint"
orport=$(awk '$1 == "OrPort" || $1 == "ORPort" {print $2; exit}' "$bridge_dir/torrc")
if [[ "$orport" != *:* ]]; then orport="127.0.0.1:$orport"; fi
sed -i "s/%BRIDGE_FINGERPRINT%/$fingerprint/" alm.hujson

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=bridge.invalid \
	-addext subjectAltName=DNS:bridge.invalid \
	-keyout /tmp/webtunnel-key.pem -out /tmp/webtunnel-ca.pem 2>/dev/null
socat OPENSSL-LISTEN:18443,bind=127.0.0.1,reuseaddr,fork,verify=0,cert=/tmp/webtunnel-ca.pem,key=/tmp/webtunnel-key.pem \
	TCP:127.0.0.1:18444 &
tls_pid=$!
mkdir -m 700 /tmp/webtunnel-peer-state
TOR_PT_MANAGED_TRANSPORT_VER=1 TOR_PT_STATE_LOCATION=/tmp/webtunnel-peer-state \
	TOR_PT_SERVER_TRANSPORTS=webtunnel TOR_PT_SERVER_BINDADDR=webtunnel-127.0.0.1:18444 \
	TOR_PT_SERVER_TRANSPORT_OPTIONS='webtunnel:url=https://bridge.invalid/private' \
	TOR_PT_ORPORT="$orport" webtunnel-server >/tmp/webtunnel-peer.log 2>&1 &
peer_pid=$!
retry 10 "WebTunnel server registration" grep -q '^SMETHOD webtunnel ' /tmp/webtunnel-peer.log

request() {
	local response
	response=$(curl -fsS --connect-timeout 3 --max-time 10 --noproxy '' --socks5-hostname 127.0.0.1:1081 \
		"http://127.0.0.1:18092/$1") && [[ "$response" == "$body" ]]
}

body="Private Tor exit response"
target_pid="$(start_static_http_target 127.0.0.1 18092 "$body" /tmp/webtunnel-target.log)"
# The binary exists in the image in both runs. Only the approved policy may
# make it available to TorDriver.
cp alm.hujson /tmp/webtunnel-graph.hujson
cp protected_alm.hujson /tmp/webtunnel-approved.hujson
sed -i '/"Descendants":/d; s/"Programs": \["tor", "webtunnel"\]/"Programs": ["tor"]/' protected_alm.hujson
denied_by_policy() {
	cli graph menu --name Tor | jq -e '
		.blocks[] | select(.id == "status") | .items[] | select(.id == "error") |
		(.value // .text // "") | contains("sandbox policy denied")
	' >/dev/null
}
start_daemon
trap cleanup EXIT
retry 30 "denied WebTunnel program" denied_by_policy || fail "missing program permission did not reach TorDriver"

# Use the same bridge ORPort with a reference obfs4 server. The running
# client sandbox still permits only Tor, so this exercises the native dialer.
state="$E2E_RUNTIME/obfs4-server"
mkdir -m 700 "$state"
TOR_PT_MANAGED_TRANSPORT_VER=1 TOR_PT_STATE_LOCATION="$state" \
	TOR_PT_SERVER_TRANSPORTS=obfs4 TOR_PT_SERVER_BINDADDR=obfs4-127.0.0.1:0 \
	TOR_PT_SERVER_TRANSPORT_OPTIONS='obfs4:iat-mode=1' TOR_PT_ORPORT="$orport" \
	lyrebird >"$state/registration.log" 2>&1 &
obfs_pid=$!
retry 10 "obfs4 server registration" grep -q '^SMETHOD obfs4 ' "$state/registration.log"
read -r endpoint certificate < <(awk '$1 == "SMETHOD" && $2 == "obfs4" {
	split($4, args, ","); for (i in args) if (args[i] ~ /cert=/) {
		sub(/^.*cert=/, "", args[i]); print $3, args[i]
	}
}' "$state/registration.log")
jq -n --arg addr "$endpoint" --arg fp "$fingerprint" --arg cert "$certificate" '
	{Bridges:{useBridges:true,enableObfs4:true,bridges:[{id:"bridge-1",template:"obfs4",
		values:{address:$addr,fingerprint:$fp,obfs4Certificate:$cert,iat:"enabled"}}]}}
' | cli graph apply-menu --name Tor >/dev/null
tor_node=$(node_id_by_name Tor)
wait_node_label "$tor_node" up || fail "Tor did not bootstrap through obfs4"
retry "$ALMAGEST_E2E_TIMEOUT" "HTTP through obfs4" request obfs4
# Stop the gateway and all of its streams while Tor and the exit target run.
kill -KILL "$obfs_pid"
wait "$obfs_pid" 2>/dev/null || true
obfs_pid=""
if request obfs4; then fail "HTTP succeeded after stopping the only obfs4 bridge"; fi

stop_daemon
trap cleanup EXIT
cp /tmp/webtunnel-graph.hujson alm.hujson
cp /tmp/webtunnel-approved.hujson protected_alm.hujson
start_daemon
trap cleanup EXIT
tor_node=$(node_id_by_name Tor)
wait_node_label "$tor_node" up || fail "Tor did not bootstrap through WebTunnel"

# The strict sandbox mounts the approved executable under its program ID.
pt_pid=$(pgrep -x webtunnel)
tor_pid=$(ps -o ppid= -p "$pt_pid" | tr -d ' ')
[[ "$(cat "/proc/$tor_pid/comm")" == tor ]] || fail "WebTunnel process is not a Tor child"
[[ "/proc/$pt_pid/exe" -ef /usr/local/bin/lyrebird ]] || fail "unexpected WebTunnel executable"

retry "$ALMAGEST_E2E_TIMEOUT" "HTTP through WebTunnel" request webtunnel
# Each sandbox has its own network namespace. Detaching out must cut the live
# bridge connection even while the TLS endpoint and HTTP target are healthy.
link=$(link_id_by_port_names Tor out "Tor outbound" Network)
cli graph delete-link --id "$link" >/dev/null
wait_node_label "$tor_node" "waiting for Network"
if request webtunnel; then fail "WebTunnel bypassed the detached outbound Network"; fi
add_link_by_port_name "$tor_node" right out "$(node_id_by_name 'Tor outbound')" left Network >/dev/null
wait_node_label "$tor_node" up
retry "$ALMAGEST_E2E_TIMEOUT" "HTTP after outbound reattachment" request webtunnel
