#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /e2e/lib/common.sh
wait_socks_listener() {
 retry "$ALMAGEST_E2E_TIMEOUT" "SOCKS listener on $1" nc -z 127.0.0.1 "$1" || fail "SOCKS listener unavailable on $1"
}
split_forwarders=()
matrix_pids=()
mkcp_peer_pids=()
target_pid=''
xray_pid=''
reverse_pid=''
encryption_pid=''
frontend_pid=''
sing_pid=''
tls_target_pid=''
udp_capture_pid=''
mkcp_worker_pid=''
stop_udp_capture() {
 if [[ -n "$udp_capture_pid" ]]; then
   kill "$udp_capture_pid" 2>/dev/null || true
   wait "$udp_capture_pid" 2>/dev/null || true
   udp_capture_pid=''
 fi
}
stop_matrix_peers() {
 local pid
 for pid in "${matrix_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
 for pid in "${matrix_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
 matrix_pids=()
}
stop_mkcp_peers() {
 local pid
 for pid in "${mkcp_peer_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
 for pid in "${mkcp_peer_pids[@]}"; do wait "$pid" 2>/dev/null || true; done
 mkcp_peer_pids=()
}
cleanup() {
 stop_matrix_peers
 stop_mkcp_peers
 stop_udp_capture
 if [[ -n "$mkcp_worker_pid" ]]; then kill "$mkcp_worker_pid" 2>/dev/null || true; wait "$mkcp_worker_pid" 2>/dev/null || true; fi
 if [[ -n "$reverse_pid" ]]; then kill "$reverse_pid" 2>/dev/null || true; wait "$reverse_pid" 2>/dev/null || true; fi
 for pid in "${split_forwarders[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
 if [[ -n "$tls_target_pid" ]]; then kill "$tls_target_pid" 2>/dev/null || true; wait "$tls_target_pid" 2>/dev/null || true; fi
 if [[ -n "$sing_pid" ]]; then kill "$sing_pid" 2>/dev/null || true; wait "$sing_pid" 2>/dev/null || true; fi
 if [[ -n "$encryption_pid" ]]; then kill "$encryption_pid" 2>/dev/null || true; wait "$encryption_pid" 2>/dev/null || true; fi
 if [[ -n "$xray_pid" ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" 2>/dev/null || true; fi
 if [[ -n "$frontend_pid" ]]; then kill "$frontend_pid" 2>/dev/null || true; wait "$frontend_pid" 2>/dev/null || true; fi
 stop_static_http_target "$target_pid"
 stop_daemon
}
trap cleanup EXIT
target_pid="$(start_static_http_target 127.0.0.1 18091 'Xray target' "$E2E_RUNTIME/target.log")"
socat OPENSSL-LISTEN:12030,bind=127.0.0.1,reuseaddr,fork,cert=server.pem,key=server.key,verify=0 TCP:127.0.0.1:12020 >"$E2E_RUNTIME/frontend.log" 2>&1 &
frontend_pid=$!
(
 cd tls-target
 exec openssl s_server -accept 127.0.0.1:18094 -cert ../server.pem -key ../server.key -WWW -quiet
) >"$E2E_RUNTIME/tls-target.log" 2>&1 &
tls_target_pid=$!
python3 signed_target.py >"$E2E_RUNTIME/signed-target.log" 2>&1 &
split_forwarders+=("$!")
retry "$ALMAGEST_E2E_TIMEOUT" "signed REALITY handshake target" nc -z 127.0.0.1 18096 || fail "signed target did not bind"
xray run -config xray.json >"$E2E_RUNTIME/xray.log" 2>&1 &
xray_pid=$!
xray-encryption run -config encryption.json >"$E2E_RUNTIME/encryption.log" 2>&1 &
encryption_pid=$!
sing-box run -c sing.json >"$E2E_RUNTIME/sing.log" 2>&1 &
sing_pid=$!
XRAY_CONE_DISABLED=false xray-routing run -config xray-routing.json >"$E2E_RUNTIME/xray-routing.log" 2>&1 &
split_forwarders+=("$!")
sing-box-routing run -c sing-routing.json >"$E2E_RUNTIME/sing-routing.log" 2>&1 &
split_forwarders+=("$!")
v2ray run -c v2fly-packetaddr.json >"$E2E_RUNTIME/v2fly-packetaddr.log" 2>&1 &
split_forwarders+=("$!")
python3 xhttp_transfer.py serve 20190 >"$E2E_RUNTIME/xhttp-target.log" 2>&1 &
split_forwarders+=("$!")
python3 xhttp_transfer.py proxy 20224 20220 >"$E2E_RUNTIME/xhttp-proxy.log" 2>&1 &
split_forwarders+=("$!")
python3 xhttp_transfer.py packet-proxy 20204 20201 >"$E2E_RUNTIME/xhttp-ranges.log" 2>&1 &
split_forwarders+=("$!")
mihomo -d "$PWD/mihomo" -f "$PWD/mihomo-layout.json" >"$E2E_RUNTIME/mihomo-layout.log" 2>&1 &
split_forwarders+=("$!")
for port in 20254 20255 20274 20275 20277; do
 python3 xhttp_transfer.py layout-proxy "$port" >"$E2E_RUNTIME/xhttp-layout-$port.log" 2>&1 &
 split_forwarders+=("$!")
 retry "$ALMAGEST_E2E_TIMEOUT" "XHTTP layout inspector $port" nc -z 127.0.0.1 "$port" || fail "XHTTP layout inspector $port"
done
retry "$ALMAGEST_E2E_TIMEOUT" 'XHTTP echo target' nc -z 127.0.0.1 20190 || fail 'XHTTP echo target did not bind'
retry "$ALMAGEST_E2E_TIMEOUT" 'XHTTP TLS proxy' nc -z 127.0.0.1 20224 || fail 'XHTTP TLS proxy did not bind'
for relay in '20004 19940' '20006 19940' '20010 20011'; do
 read -r port target <<< "$relay"
 socat -r "$E2E_RUNTIME/routing-$port.request" -R "$E2E_RUNTIME/routing-$port.response" \
   "TCP-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork" "TCP:127.0.0.1:$target" 2>"$E2E_RUNTIME/routing-$port.log" &
 split_forwarders+=("$!")
done
openssl s_server -accept 127.0.0.1:18095 -alpn h2 -cert server.pem -key server.key -www -quiet >"$E2E_RUNTIME/h2-target.log" 2>&1 &
split_forwarders+=("$!")
for base in 12500 12510 12520 12530 12540; do
 for offset in 5 6; do
   port=$((base+offset))
   socat -d -d "TCP-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork" "TCP:127.0.0.1:$((port-5))" 2>"$E2E_RUNTIME/download-$port.log" &
   split_forwarders+=("$!")
 done
done
# Inspect the cleartext handshake before the concurrent transfer checks.
while read -r _ base _ inspection; do
 [[ $inspection == capture ]] || continue
 for offset in 1 4; do
   port=$((base+offset))
   target=$base
   if ((offset == 1)); then target=$((base+5)); fi
   socat -v "TCP-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork" "TCP:127.0.0.1:$target" 2>"$E2E_RUNTIME/handshake-$port.log" &
   split_forwarders+=("$!")
 done
done < stream-cases
gost -L 'udp://127.0.0.1:19306/127.0.0.1:19304' -F 'socks5://127.0.0.1:19305' >"$E2E_RUNTIME/quic-forward.log" 2>&1 &
split_forwarders+=("$!")
retry "$ALMAGEST_E2E_TIMEOUT" 'QUIC UDP forwarder' sh -c 'ss -Huln "sport = :19306" | grep -q 19306' || fail "GOST failed to bind"
log 'checking additional VLESS combinations between pinned upstream peers'
python3 signed_target.py 20658 server.pem h2 >"$E2E_RUNTIME/matrix-reality-target.log" 2>&1 &
matrix_pids+=("$!")
retry "$ALMAGEST_E2E_TIMEOUT" 'matrix REALITY target' nc -z 127.0.0.1 20658
# Use the TLS connection for both directions of the ECH relay.
for role in server client; do
 XRAY_BUF_SPLICE=false XRAY_CONE_DISABLED=false xray-routing run -config "matrix-xray-$role.json" >"$E2E_RUNTIME/matrix-xray-$role.log" 2>&1 &
 matrix_pids+=("$!")
 xray-xhttp-mux run -config "matrix-xhttp-mux-$role.json" >"$E2E_RUNTIME/matrix-xhttp-mux-$role.log" 2>&1 &
 matrix_pids+=("$!")
 sing-box-routing run -c "matrix-sing-$role.json" >"$E2E_RUNTIME/matrix-sing-$role.log" 2>&1 &
 matrix_pids+=("$!")
done
# Keep the encrypted reverse command log specific to its reference portal.
XRAY_BUF_SPLICE=false xray-routing run -config matrix-reverse-reference.json >"$E2E_RUNTIME/matrix-reverse-reference.log" 2>&1 &
matrix_pids+=("$!")
v2ray run -c matrix-v2fly-client.json >"$E2E_RUNTIME/matrix-v2fly-client.log" 2>&1 &
matrix_pids+=("$!")
SSL_CERT_FILE="$PWD/ca.pem" mihomo -d "$PWD/matrix-mihomo" -f "$PWD/matrix-mihomo-client.json" >"$E2E_RUNTIME/matrix-mihomo-client.log" 2>&1 &
matrix_pids+=("$!")
for user in 0 1; do
 pid="$(start_static_http_target 127.0.0.1 "$((20645+user))" "bridge-$user" "$E2E_RUNTIME/matrix-bridge-$user.log")"
 matrix_pids+=("$pid")
done
python3 peer_matrix_probe.py reference
# All TLS peers in this case use the built-in fixture CA or a local pin.
mkdir -p fixture-ca-dir
SSL_CERT_FILE="$PWD/system-ca.pem" SSL_CERT_DIR="$PWD/fixture-ca-dir" start_daemon
get_target() {
 local port=$1
 shift
 curl --fail --silent --show-error --max-time 4 --noproxy '' --socks5-hostname "127.0.0.1:$port" "$@"
}
check_long_transfer() {
 curl --fail --silent --show-error --max-time 15 --noproxy '' --socks5-hostname "127.0.0.1:$1" \
   --connect-to vless.test:18094:127.0.0.1:18094 --cacert ca.pem https://vless.test:18094/large.bin -o "$E2E_RUNTIME/received"
 cmp tls-target/large.bin "$E2E_RUNTIME/received" || fail "long TLS transfer on $1"
}
expect_rejection() {
 local status
 if get_target "$1" "$2"; then fail "incorrect profile accepted on $1"; else status=$?; fi
 # A peer can close the stream or reject the SOCKS request. A missing
 # listener or an HTTP error from a reachable target is a fixture failure.
 case "$status" in
   52|55|56|97) ;;
   *) fail "unexpected curl status $status on rejection fixture $1" ;;
 esac
}
reverse_get() {
 local body
 body="$(get_target "$1" "$2")" || return 1
 [[ "$body" == "$3" ]]
}
vless_share() {
 local method=$1 node=$2 uri=${3:-} security=${4:-} endpoint=${5:-} row=${6:-}
 cli raw --surface secrets --method "vless_$method" --payload \
   "$(jq -nc --argjson node "$node" --arg uri "$uri" --arg security "$security" \
     --arg endpoint "$endpoint" --arg row "$row" '{node:$node,uri:$uri,security:$security,endpoint:$endpoint,row:$row}')"
}
log 'checking V2Fly QUIC packet ciphers and headers'
for role in server client wrong-key wrong-header; do
 v2ray run -c "v2fly-quic-$role.json" >"$E2E_RUNTIME/v2fly-quic-$role.log" 2>&1 &
 matrix_pids+=("$!")
done
while read -r port; do
 wait_socks_listener "$port"
done < <(jq -r '.routes[] | .reference' quic-packets.json)
python3 quic_packets.py reference
while read -r port; do
 wait_socks_listener "$port"
done < <(jq -r '.routes[] | .client, .listener' quic-packets.json)
while IFS='|' read -r name port; do
 wait_node_label "$(node_id_by_name "Server QUIC packets $name")" "127.0.0.1:$port"
done < <(jq -r '.routes | to_entries[] | "\(.key)|\(.value.server)"' quic-packets.json)
for port in {20955..20959}; do wait_socks_listener "$port"; done
python3 quic_packets.py graph
quic_packets_client="$(node_id_by_name 'Client QUIC packets combined')"
quic_packets_uri="$(vless_share export "$quic_packets_client" '' '' | jq -r '.')"
[[ "$quic_packets_uri" == *'quicSecurity=aes-128-gcm'* && "$quic_packets_uri" == *'headerType=srtp'* ]] || fail 'QUIC packet settings export'
vless_share import "$(node_id_by_name 'Client QUIC packets reimported')" "$quic_packets_uri" >/dev/null
python3 quic_packets.py reimported
log 'V2Fly QUIC packet compatibility checks passed'
log 'checking Xray route values in VLESS UUIDs'
for entry in 'UUID routes|20400' 'UUID routes Vision|20401' 'UUID exact|20402'; do
 IFS='|' read -r name port <<< "$entry"
 wait_node_label "$(node_id_by_name "$name")" "127.0.0.1:$port"
done
for port in {20410..20418}; do
 wait_socks_listener "$port"
done
for port in 20410 20412; do
 reverse_get "$port" http://127.0.0.1:18090/ 'UUID route 1' || fail "UUID route 1 on $port"
 reverse_get "$((port+1))" http://127.0.0.1:18090/ 'UUID route 14514' || fail "UUID route 14514 on $((port+1))"
done
expect_rejection 20414 http://127.0.0.1:18090/
expect_rejection 20415 http://127.0.0.1:18090/
reverse_get 20416 http://127.0.0.1:18090/ 'Almagest target' || fail 'exact UUID rejected'
reverse_get 20418 http://127.0.0.1:18090/ 'Almagest target' || fail 'unlisted UUID route did not use proxy'
route_import="$(node_id_by_name 'Import uuid-route')"
route_uri="$(jq -r '."uuid-route"' routing-links.json)"
vless_share import "$route_import" "$route_uri" >/dev/null
retry "$ALMAGEST_E2E_TIMEOUT" 'imported UUID route on Xray' reverse_get 20417 http://127.0.0.1:18091/ 'Xray target'
route_export="$(vless_share export "$route_import" '' none | jq -r '.')"
[[ ${route_export%%@*} == "${route_uri%%@*}" ]] || fail 'UUID route changed during share export'
vless_share import "$route_import" "${route_uri/-38b2-/-38b3-}" >/dev/null
wait_socks_listener 20417
expect_rejection 20417 http://127.0.0.1:18091/
grep -Fq 'taking detour [UUID route denied]' "$E2E_RUNTIME/xray-routing.log" || fail 'changed UUID did not reach the Xray blackhole rule'
log 'checking Almagest substitutions for the additional VLESS matrix'
for entry in 'ws 20503' 'grpc 20513' 'xhttp 20525' 'reality 20533'; do
 read -r carrier port <<< "$entry"
 wait_node_label "$(node_id_by_name "Matrix mux $carrier inbound")" "127.0.0.1:$port"
done
wait_node_label "$(node_id_by_name 'Matrix sing mux inbound')" '127.0.0.1:20541'
wait_node_label "$(node_id_by_name 'Matrix mixed Xray mux inbound')" '127.0.0.1:20832'
wait_node_label "$(node_id_by_name 'Matrix packetaddr inbound')" '127.0.0.1:20566'
wait_node_label "$(node_id_by_name 'Matrix external ECH inbound')" '127.0.0.1:20652'
wait_node_label "$(node_id_by_name 'Matrix encrypted UDP inbound')" '127.0.0.1:20661'
wait_node_label "$(node_id_by_name 'Matrix QUIC UDP inbound')" '127.0.0.1:20667'
wait_node_label "$(node_id_by_name 'Matrix REALITY UDP inbound')" '127.0.0.1:20672'
matrix_ech_inbound="$(node_id_by_name 'Matrix native ECH inbound')"
wait_node_label "$matrix_ech_inbound" 'ECH key secret unavailable'
cli secrets set --key matrix-ech --value "$(cat matrix-ech-keys)" >/dev/null
cli secrets set-nodes --key matrix-ech --node 'Matrix native ECH inbound' >/dev/null
wait_node_label "$matrix_ech_inbound" '127.0.0.1:20676'
python3 peer_matrix_probe.py almagest
matrix_share_node="$(node_id_by_name 'Matrix share client')"
ech_link="$(jq -r '."ech-native"' matrix-links.json)"
vless_share preview "$matrix_share_node" "$(jq -r '."ech-control"' matrix-links.json)" >/dev/null
vless_share preview "$matrix_share_node" "$ech_link" >/dev/null
vless_share import "$matrix_share_node" "$ech_link" >/dev/null
wait_node_label "$matrix_share_node" '127.0.0.1:20677'
wait_socks_listener 20680
ech_client_export="$(vless_share export "$matrix_share_node" | jq -r '.')"
ech_listener_export="$(vless_share export "$matrix_ech_inbound" '' '' vless.test:20676 matrix | jq -r '.')"
python3 - "$ech_link" "$ech_client_export" "$ech_listener_export" <<'PY'
from sys import argv
from urllib.parse import parse_qs, urlsplit

original, client, listener = (urlsplit(uri) for uri in argv[1:])
assert all(url.username == original.username for url in (client, listener))
assert client.netloc == original.netloc and listener.hostname == "vless.test" and listener.port == 20676
settings = parse_qs(original.query)
for url in (client, listener):
    fields = parse_qs(url.query)
    assert all(fields[key] == settings[key] for key in ("ech", "sni", "security", "type"))
PY
python3 peer_matrix_probe.py ech-client
cli secrets delete --key matrix-ech >/dev/null
wait_node_label "$matrix_ech_inbound" 'ECH key secret unavailable'
python3 peer_matrix_probe.py ech-key-removed
for entry in 'ech-no-keys 20651' 'ech-wrong-inner 20678'; do
 read -r field port <<< "$entry"
 vless_share import "$matrix_share_node" "$(jq -r --arg field "$field" '.[$field]' matrix-links.json)" >/dev/null
 wait_node_label "$matrix_share_node" "127.0.0.1:$port"
 python3 peer_matrix_probe.py "$field"
done
cli secrets set --key matrix-ech --value "$(cat matrix-ech-keys)" >/dev/null
cli secrets set-nodes --key matrix-ech --node 'Matrix native ECH inbound' >/dev/null
wait_node_label "$matrix_ech_inbound" '127.0.0.1:20676'
python3 peer_matrix_probe.py ech-key-restored
ech_resolver_log="$E2E_RUNTIME/matrix-ech-dns.log"
python3 ech_dns.py >"$ech_resolver_log" 2>&1 &
matrix_pids+=("$!")
retry "$ALMAGEST_E2E_TIMEOUT" 'ECH resolver' sh -c 'ss -Huln "sport = :20683" | grep -q 20683' \
 || fail "ECH resolver did not bind"
python3 peer_matrix_probe.py ech-dns-reference
grep -Fxq 'HTTPS query over UDP' "$ech_resolver_log" || fail 'Xray did not query the UDP resolver'
ech_doh_link="$(jq -r '."ech-doh"' matrix-links.json)"
vless_share import "$matrix_share_node" "$ech_doh_link" >/dev/null
wait_node_label "$matrix_share_node" '127.0.0.1:20676'
wait_socks_listener 20680
python3 peer_matrix_probe.py ech-doh-client
grep -Fxq 'HTTPS query over DoH' "$ech_resolver_log" || fail 'Almagest did not query the DoH resolver'
ech_dns_link="$(jq -r '."ech-dns"' matrix-links.json)"
vless_share import "$matrix_share_node" "$ech_dns_link" >/dev/null
ech_dns_export="$(vless_share export "$matrix_share_node" | jq -r '.')"
python3 - "$ech_dns_link" "$ech_dns_export" <<'PY'
from sys import argv
from urllib.parse import parse_qs, urlsplit

original, exported = (parse_qs(urlsplit(uri).query) for uri in argv[1:])
assert exported["ech"] == original["ech"]
PY
vless_share import "$matrix_share_node" "$ech_dns_export" >/dev/null
wait_node_label "$matrix_share_node" '127.0.0.1:20676'
wait_socks_listener 20680
udp_queries="$(grep -Fxc 'HTTPS query over UDP' "$ech_resolver_log")"
python3 peer_matrix_probe.py ech-dns-client
[[ $(grep -Fxc 'HTTPS query over UDP' "$ech_resolver_log") -gt $udp_queries ]] || fail 'Almagest did not query the UDP resolver after reimport'
log 'checking ECH discovery through a separate Bootstrap DNS link'
wait_node_label "$(node_id_by_name 'Matrix ECH carrier mapping')" 'tcp 127.0.0.1:20685'
wait_node_label "$(node_id_by_name 'Matrix ECH bootstrap client')" '127.0.0.1:20685'
wait_socks_listener 20686
udp_queries="$(grep -Fxc 'HTTPS query over UDP' "$ech_resolver_log")"
python3 peer_matrix_probe.py ech-bootstrap
[[ $(grep -Fxc 'HTTPS query over UDP' "$ech_resolver_log") -gt $udp_queries ]] || fail 'Bootstrap DNS did not query the UDP resolver'
original_ech_record="$(<matrix-ech-dns-record)"
cli secrets set --key matrix-ech --value "$(cat matrix-ech-dns-keys)" >/dev/null
cp matrix-ech-dns-rotated matrix-ech-dns-next
mv matrix-ech-dns-next matrix-ech-dns-record
# The first successful connection cached the original record for one second.
sleep 1.1
wait_node_label "$matrix_ech_inbound" '127.0.0.1:20676'
python3 peer_matrix_probe.py ech-dns-client
# The rotated record works with Almagest. Xray still uses the original key.
python3 peer_matrix_probe.py ech-bootstrap-rejected
for record in '' invalid; do
 printf '%s' "$record" >matrix-ech-dns-next
 mv matrix-ech-dns-next matrix-ech-dns-record
 sleep 1.1
 python3 peer_matrix_probe.py ech-dns-rejected
 python3 peer_matrix_probe.py ech-bootstrap-rejected
done
printf '%s' "$original_ech_record" >matrix-ech-dns-next
mv matrix-ech-dns-next matrix-ech-dns-record
python3 peer_matrix_probe.py ech-bootstrap
cli secrets set --key matrix-ech --value "$(cat matrix-ech-keys)" >/dev/null
wait_node_label "$matrix_ech_inbound" '127.0.0.1:20676'
link="$(jq -r '.guna' matrix-links.json)"
vless_share preview "$matrix_share_node" "$(jq -r '."guna-control"' matrix-links.json)" >/dev/null
for action in preview import; do
 if result="$(vless_share "$action" "$matrix_share_node" "$link" 2>&1)"; then
   fail "Almagest accepted the required mode=guna link field during $action"
 fi
 [[ $result == *'mode: unsupported for this profile'* ]] || fail "unexpected guna $action result"
done
stop_matrix_peers
log 'checking the Xray mKCP seed profile in both peer roles'
XRAY_CONE_DISABLED=false xray-routing run -config xray-mkcp.json >"$E2E_RUNTIME/xray-mkcp.log" 2>&1 &
split_forwarders+=("$!")
mkcp_client="$(node_id_by_name 'Client mKCP')"
mkcp_server="$(node_id_by_name 'Server mKCP')"
wait_node_label "$mkcp_client" '127.0.0.1:20353'
wait_node_label "$mkcp_server" '127.0.0.1:20350'
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray mKCP listener' sh -c 'ss -Huln "sport = :20351" | grep -q 20351' || fail 'Xray mKCP listener unavailable'
for port in 20354 20355 20356 20357; do
 wait_socks_listener "$port"
done
mkcp_uri="$(vless_share export "$mkcp_client" "" none | jq -r '.')"
[[ $mkcp_uri == *'type=kcp'* && $mkcp_uri == *'fm='* ]] || fail 'mKCP FinalMask export'
vless_share import "$mkcp_client" "$mkcp_uri" >/dev/null
mkcp_link="$(link_id_by_port_names 'Client mKCP' out 'Transport' Network)"
mkcp_listen="$(link_id_by_port_names 'Server mKCP' listen 'Transport' Network)"
mkcp_replacement="$(node_id_by_name 'Replacement mKCP route')"
replace_mkcp_route() {
 cli graph delete-link --id "$2" >/dev/null
 wait_node_label "$1" "waiting for $3"
 add_link_by_port_name "$1" right "$3" "$mkcp_replacement" left Network >/dev/null
 wait_node_label "$1" "$4"
}
# Keep the live streams in Python while this shell applies the graph changes.
coproc MKCP_TEST { exec python3 -u mkcp_transfer.py; }
mkcp_worker_pid=$MKCP_TEST_PID
read -r -u "${MKCP_TEST[0]}" mkcp_status || fail 'mKCP transfer failed before route replacement'
[[ $mkcp_status == replace ]] || fail 'mKCP transfer did not reach route replacement'
replace_mkcp_route "$mkcp_client" "$mkcp_link" out '127.0.0.1:20353'
replace_mkcp_route "$mkcp_server" "$mkcp_listen" listen '127.0.0.1:20350'
printf 'replaced\n' >&"${MKCP_TEST[1]}"
wait "$mkcp_worker_pid" || fail 'mKCP transfer or cleanup failed'
mkcp_worker_pid=''
log 'checking Xray legacy mKCP packet masks in both peer roles'
while read -r port; do
 wait_socks_listener "$port"
done < <(jq -r '(.socks[], .reject[] | .[]), .reimportSocks' mkcp-masks.json)
python3 mkcp_transfer.py masks
mkcp_stack_client="$(node_id_by_name 'Client mKCP masks stack')"
mkcp_stack_uri="$(vless_share export "$mkcp_stack_client" '' none | jq -r '.')"
python3 - "$mkcp_stack_uri" <<'PYTHON'
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

query = parse_qs(urlsplit(sys.argv[1]).query)
assert query["type"] == ["kcp"]
stack = json.loads(query["fm"][0])["udp"]
expected = json.loads(Path("mkcp-masks.json").read_text())["stack"]
assert stack == expected
PYTHON
mkcp_import_client="$(node_id_by_name 'Client mKCP masks reimport')"
vless_share import "$mkcp_import_client" "$mkcp_stack_uri" >/dev/null
python3 mkcp_transfer.py reimported
log 'checking ordered VLESS encryption keys in both peer roles'
wait_node_label "$(node_id_by_name 'Server encryption sequence')" '127.0.0.1:20330' || fail 'encryption sequence listener unavailable'
wait_node_label "$(node_id_by_name 'Client encryption sequence valid')" '127.0.0.1:20334' || fail 'encryption sequence client unavailable'
for variant in missing incorrect reordered; do
 wait_node_label "$(node_id_by_name "Client encryption sequence $variant")" '127.0.0.1:20334' || fail "encryption sequence client $variant unavailable"
done
for port in 20332 20333 20341 20342 20343 20344 20345 20346; do
 wait_socks_listener "$port"
done
python3 encryption_sequence.py
log 'checking RAW TCP with an HTTP header in both peer roles'
python3 raw_http_relay.py >"$E2E_RUNTIME/raw-http-relay.log" 2>&1 &
split_forwarders+=("$!")
retry "$ALMAGEST_E2E_TIMEOUT" 'RAW HTTP relay' nc -z 127.0.0.1 20324 || fail 'RAW HTTP relay did not bind'
wait_node_label "$(node_id_by_name 'Server RAW HTTP')" '127.0.0.1:20320' || fail 'RAW HTTP listener unavailable'
wait_socks_listener 20323
both_raw_paths() {
 reverse_get 20323 http://127.0.0.1:18090/ 'Almagest target' &&
   grep -Fxq 'exchanged /raw-header and 202' "$E2E_RUNTIME/raw-http-relay.log" &&
   grep -Fxq 'exchanged /raw-alt and 202' "$E2E_RUNTIME/raw-http-relay.log"
}
retry "$ALMAGEST_E2E_TIMEOUT" 'both Xray RAW HTTP request paths' both_raw_paths || fail 'fragmented Xray RAW HTTP request'
wait_socks_listener 20326
expect_rejection 20326 http://127.0.0.1:18090/
grep -Fxq 'rejected /outside' "$E2E_RUNTIME/raw-http-relay.log" || fail 'RAW HTTP listener route check'
wait_socks_listener 20329
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray RAW HTTP 202 response' reverse_get 20329 http://127.0.0.1:18091/ 'Xray target'
raw_responses="$(grep -Fxc 'exchanged /raw-peer and 202' "$E2E_RUNTIME/raw-http-relay.log")" || fail 'RAW HTTP response bytes'
raw_status_node="$(node_id_by_name 'Client RAW HTTP configured status')"
cli graph apply-menu --node "$raw_status_node" --json '{"config":{"rawHttpStatus":200}}' >/dev/null
expect_rejection 20329 http://127.0.0.1:18091/
[[ "$(grep -Fxc 'exchanged /raw-peer and 202' "$E2E_RUNTIME/raw-http-relay.log")" -gt "$raw_responses" ]] || fail 'RAW HTTP status rejection did not receive the peer response'
raw_http_node="$(node_id_by_name 'Import raw-header')"
raw_http_link="$(jq -r '."raw-header"' routing-links.json)"
preview="$(vless_share preview "$raw_http_node" "$raw_http_link" | jq -r '.')"
[[ $preview == *'headerType: http'* && $preview == *'host: route.test'* && $preview == *'path: /raw-header'* ]] || fail 'RAW HTTP preview'
vless_share import "$raw_http_node" "$raw_http_link" >/dev/null
wait_socks_listener 20325
retry "$ALMAGEST_E2E_TIMEOUT" 'imported RAW HTTP profile' reverse_get 20325 http://127.0.0.1:18091/ 'Xray target' || fail 'RAW HTTP through Xray path fallback'
raw_http_export="$(vless_share export "$raw_http_node" | jq -r '.')"
[[ $raw_http_export == *'headerType=http'* && $raw_http_export == *'host=route.test'* && $raw_http_export == *'path=%2Fraw-header'* ]] || fail 'RAW HTTP export'
vless_share import "$raw_http_node" "${raw_http_export/path=%2Fraw-header/path=%2Fwrong}" >/dev/null
expect_rejection 20325 http://127.0.0.1:18091/
grep -Fq 'realPath = /wrong' "$E2E_RUNTIME/xray-routing.log" || fail 'wrong RAW HTTP path did not reach Xray fallback'
vless_share import "$raw_http_node" "$raw_http_export" >/dev/null
retry "$ALMAGEST_E2E_TIMEOUT" 'reimported RAW HTTP profile' reverse_get 20325 http://127.0.0.1:18091/ 'Xray target' || fail 'reimported RAW HTTP profile'
wait_node_label "$(node_id_by_name 'Server httpupgrade')" 127.0.0.1:19940 || fail 'HTTPUpgrade listener unavailable'
for port in 20003 20005; do
 wait_socks_listener "$port"
 reverse_get "$port" http://127.0.0.1:18090/ 'Almagest target' || fail "HTTPUpgrade client on $port"
done
python3 - "$E2E_RUNTIME" <<'PY'
import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

base = Path(sys.argv[1])
link = json.loads(Path('routing-links.json').read_text())['upgrade']
identity = UUID(urlsplit(link).username).bytes
# Version, UUID, empty add-ons, TCP command, port, IPv4 type and address.
vless_request = b'\x00' + identity + b'\x00\x01' + (18090).to_bytes(2, 'big') + b'\x01\x7f\x00\x00\x01'
for port, keyed in ((20004, True), (20006, False)):
    request, body = (base / f'routing-{port}.request').read_bytes().split(b'\r\n\r\n', 1)
    assert request.startswith(b'GET /transport HTTP/1.1\r\n'), request
    assert body.startswith(vless_request + b'GET / HTTP/1.1\r\n'), f'wrong first request on {port}'
    response, body = (base / f'routing-{port}.response').read_bytes().split(b'\r\n\r\n', 1)
    assert response.startswith(b'HTTP/1.1 101 Switching Protocols\r\n'), response
    assert b'\r\nConnection: Upgrade' in response and b'\r\nUpgrade: websocket' in response, response
    assert body.startswith(b'\x00\x00HTTP/1.') and body.endswith(b'Almagest target'), (port, body.hex())
    if keyed:
        key = re.search(rb'\r\nSec-WebSocket-Key: ([A-Za-z0-9+/=]+)', request, re.I)[1]
        accept = base64.b64encode(hashlib.sha1(key + b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
        assert b'\r\nSec-WebSocket-Accept: ' + accept in response, response
    else:
        assert b'\r\nsec-websocket-key:' not in request.lower() and b'\r\nsec-websocket-accept:' not in response.lower()
PY
for entry in 'upgrade 20012' 'empty 20022' 'escaped 20032' 'reality 20042' 'vision 20052'; do
 read -r profile port <<< "$entry"
 id="$(node_id_by_name "Import $profile")"
 link="$(jq -r --arg profile "$profile" '.[$profile]' routing-links.json)"
 preview="$(vless_share preview "$id" "$link" | jq -r '.')"
 user=${link#*://}
 [[ $preview == *'Transport:'* && $preview != *"${user%%@*}"* ]] || fail "preview for $profile"
 vless_share import "$id" "$link" >/dev/null
 wait_socks_listener "$port"
 retry "$ALMAGEST_E2E_TIMEOUT" "imported $profile" reverse_get "$port" http://127.0.0.1:18091/ 'Xray target' || fail "imported $profile"
 security=''
 if [[ $profile == upgrade ]]; then security=none; fi
 export_link="$(vless_share export "$id" '' "$security" | jq -r '.')"
 if [[ $profile == reality ]]; then
   [[ $preview == *'spx: /fallback?q=%2F'* && $export_link == *'spx=%2Ffallback%3Fq%3D%252F'* ]] || fail 'REALITY fallback path round trip'
 fi
 vless_share import "$id" "$export_link" >/dev/null
 retry "$ALMAGEST_E2E_TIMEOUT" "reimported $profile" reverse_get "$port" http://127.0.0.1:18091/ 'Xray target' || fail "reimported $profile"
 if [[ $profile == vision ]]; then
   [[ $preview == *'fp: chrome'* && $export_link == *'fp=chrome'* ]] || fail 'Vision link lost the default TLS fingerprint'
   check_long_transfer "$port"
 fi
 if [[ $profile == empty || $profile == escaped ]]; then
   wait_socks_listener "$((port+1))"
   reverse_get "$((port+1))" http://127.0.0.1:18090/ 'Almagest target' || fail "Xray gRPC client with $profile service"
 fi
done
for entry in '20112 graph' '20116 /graph/rpc/Pipe|Batch'; do
 read -r base service <<< "$entry"
 for offset in 1 2 3; do wait_socks_listener "$((base+offset))"; done
 wait_node_label "$(node_id_by_name "Server dual-mode gRPC $service")" "127.0.0.1:$base"
 python3 -c 'import sys; from mux_streams import exchange_streams; exchange_streams(int(sys.argv[1]), second_socks_port=int(sys.argv[2]))' \
   "$((base+1))" "$((base+2))"
 expect_rejection "$((base+3))" http://127.0.0.1:18091/
done
wait_node_label "$(node_id_by_name 'Server reality-grpc')" 127.0.0.1:20100 || fail 'gRPC REALITY listener unavailable'
wait_socks_listener 20111
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray client with REALITY minimum version 1.8.5' reverse_get 20111 http://127.0.0.1:18091/ 'Xray target'
for entry in 'reality-grpc 20102' 'reality-grpc-key 20107' 'reality-grpc-route 20108' 'reality-grpc-version 20109' 'reality-grpc-key-share 20110'; do
 read -r profile port <<< "$entry"
 id="$(node_id_by_name "Import $profile")"
 link="$(jq -r --arg profile "$profile" '.[$profile]' routing-links.json)"
 if [[ $profile == reality-grpc ]]; then
   preview="$(vless_share preview "$id" "$link" | jq -r '.')"
   user=${link#*://}
   [[ $preview == *'Transport: grpc'* && $preview == *'security: reality'* && $preview == *'fp: hellochrome_133'* && $preview != *"${user%%@*}"* ]] || fail 'gRPC REALITY share preview'
 fi
 vless_share import "$id" "$link" >/dev/null
 wait_socks_listener "$port"
 if [[ $profile == reality-grpc ]]; then
   retry "$ALMAGEST_E2E_TIMEOUT" 'Xray gRPC REALITY server with exact version 1.8.4' reverse_get "$port" http://127.0.0.1:18091/ 'Xray target'
   export_link="$(vless_share export "$id" | jq -r '.')"
   [[ $export_link == *'fp=hellochrome_133&'* && $export_link == *'authority=127.0.0.1%3A20101&'* ]] || fail 'gRPC REALITY fingerprint and authority round trip'
   vless_share import "$id" "$export_link" >/dev/null
   retry "$ALMAGEST_E2E_TIMEOUT" 'reimported gRPC REALITY link' reverse_get "$port" http://127.0.0.1:18091/ 'Xray target'
   check_long_transfer "$port"
 else
   expect_rejection "$port" http://127.0.0.1:18091/
 fi
done
wait_socks_listener 20103
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray gRPC REALITY client' reverse_get 20103 http://target.almagest.test:18090/ 'Almagest target'
check_long_transfer 20103
for port in 20104 20106; do
 wait_socks_listener "$port"
 expect_rejection "$port" http://target.almagest.test:18090/
done
xhttp_transfers=0
check_xhttp_transfer() {
 local port=$1 label=$2
 shift 2
 if ! python3 xhttp_transfer.py 20190 "$port"; then
   tail -n 20 "$E2E_RUNTIME/xray-routing.log" "$E2E_RUNTIME/xhttp-proxy.log" "$E2E_RUNTIME/xhttp-target.log" "$@"
   fail "$label"
 fi
 ((xhttp_transfers+=2))
}
xhttp_targets_closed() {
 local closed
 closed="$(grep -cFx 'partial transfer closed' "$E2E_RUNTIME/xhttp-target.log" || true)"
 [[ $closed -eq $xhttp_transfers ]]
}
for entry in '20200 packet-up cleartext' '20210 packet-up tls' '20220 packet-up proxy' \
 '20230 stream-up cleartext' '20240 stream-up tls' '21000 stream-one cleartext' '21010 stream-one tls' \
 '21020 stream-up cleartext default-keepalive' '21030 stream-up tls default-keepalive'; do
 read -r base mode security variant <<< "$entry"
 label="XHTTP HTTP/1.1 $mode $security${variant:+ $variant}"
 wait_node_label "$(node_id_by_name "Server $label")" "127.0.0.1:$base" || fail "$label listener"
 wait_socks_listener "$((base+3))"
 if [[ $security != proxy ]]; then
   if [[ $mode == packet-up ]]; then
     profile="xhttp1-$security"
     id="$(node_id_by_name "Import $profile")"
     link="$(jq -r --arg profile "$profile" '.[$profile]' routing-links.json)"
     vless_share import "$id" "$link" >/dev/null
   fi
   wait_socks_listener "$((base+2))"
   check_xhttp_transfer "$((base+2))" "Almagest $label client"
   if [[ $base == 20200 ]]; then
     python3 xhttp_transfer.py verify-packet-ranges "$E2E_RUNTIME/xhttp-ranges.log" 2
   fi
   if [[ $mode == packet-up ]]; then
     export_security=''
     if [[ $security == cleartext ]]; then export_security=none; fi
     export_link="$(vless_share export "$id" '' "$export_security" | jq -r '.')"
     [[ $export_link == *'alpn=http%2F1.1&'* ]] || fail "XHTTP HTTP/1.1 ALPN missing from $security export"
     if [[ $base == 20200 ]]; then
       python3 xhttp_transfer.py verify-packet-links "$link" "$export_link"
     fi
     vless_share import "$id" "$export_link" >/dev/null
     check_xhttp_transfer "$((base+2))" "Almagest $label reimport"
     if [[ $base == 20200 ]]; then
       python3 xhttp_transfer.py verify-packet-ranges "$E2E_RUNTIME/xhttp-ranges.log" 4
     fi
   fi
 fi
 check_xhttp_transfer "$((base+3))" "Xray $label client"
done
for port in 21045 21046; do
 wait_socks_listener "$port"
 check_xhttp_transfer "$port" "Xray stream-one client against stream-up listener on $port"
done
python3 xhttp_transfer.py upload-before-download 20190 20200 20201
for entry in 'header 20250' 'cookie 20270'; do
 read -r placement base <<< "$entry"
 label="xhttp-$placement-layout"
 wait_node_label "$(node_id_by_name "Server $label")" "127.0.0.1:$base" || fail "XHTTP layout listener $label"
 id="$(node_id_by_name "Import $label")"
 link="$(jq -r --arg key "$label" '.[$key]' routing-links.json)"
 vless_share import "$id" "$link" >/dev/null
 wait_socks_listener "$((base+2))"
 check_xhttp_transfer "$((base+2))" "Almagest client with $label" "$E2E_RUNTIME/xhttp-layout-$((base+4)).log"
 wait_socks_listener "$((base+3))"
 check_xhttp_transfer "$((base+3))" "Xray client with $label" "$E2E_RUNTIME/xhttp-layout-$((base+5)).log"
 for port in "$((base+4))" "$((base+5))"; do
   python3 xhttp_transfer.py verify-layout "$E2E_RUNTIME/xhttp-layout-$port.log"
 done
done
wait_socks_listener 20276
check_xhttp_transfer 20276 'Mihomo client with cookie layout' "$E2E_RUNTIME/mihomo-layout.log" "$E2E_RUNTIME/xhttp-layout-20277.log"
python3 xhttp_transfer.py verify-layout "$E2E_RUNTIME/xhttp-layout-20277.log"
python3 xhttp_transfer.py reject-layout 20250
retry "$ALMAGEST_E2E_TIMEOUT" 'XHTTP targets closed after cancellation' xhttp_targets_closed || fail 'XHTTP transfers left targets open'
grep -Eq 'GET /packet/[0-9a-f-]+ http/1\.1 -> HTTP/1\.1 200 chunked$' "$E2E_RUNTIME/xhttp-proxy.log" || fail 'proxy chunked HTTP/1.1 download'
grep -Eq 'POST /packet/[0-9a-f-]+/2 http/1\.1 -> HTTP/1\.1 200' "$E2E_RUNTIME/xhttp-proxy.log" || fail 'proxy numbered HTTP/1.1 uploads'
grep -aFq 'GET /escape%2Fpart?z=%2f&a=plus+sign HTTP/1.1' "$E2E_RUNTIME/routing-20010.request" || fail 'escaped upgrade request target'
id="$(node_id_by_name 'Import escaped')"
link="$(jq -r '.escaped' routing-links.json)"
for field in pcs vcn; do
 bad_link="$(python3 - "$link" "$field" <<'PY'
import sys
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

link = urlsplit(sys.argv[1])
query = dict(parse_qsl(link.query, keep_blank_values=True))
field = sys.argv[2]
query[field] = '00' * 32 if field == 'pcs' else 'wrong.test'
print(urlunsplit(link._replace(query=urlencode(query))))
PY
)"
 vless_share import "$id" "$bad_link" >/dev/null
 expect_rejection 20032 http://127.0.0.1:18091/
 vless_share import "$id" "$link" >/dev/null
 retry "$ALMAGEST_E2E_TIMEOUT" "restored $field" reverse_get 20032 http://127.0.0.1:18091/ 'Xray target' || fail "restored $field"
done
signed_server="$(node_id_by_name 'Signed REALITY')"
wait_node_label "$signed_server" '127.0.0.1:19200' || fail 'signed REALITY listener unavailable'
wait_socks_listener 19220
wait_socks_listener 19221
retry "$ALMAGEST_E2E_TIMEOUT" 'initial REALITY short ID' reverse_get 19220 http://target.almagest.test:18090/ 'Almagest target'
expect_rejection 19221 http://target.almagest.test:18090/
cli graph apply-menu --node "$signed_server" --json '{"config":{"shortIds":"9a1104\nab"}}' >/dev/null
for i in {0..7}; do
 for role in client server; do
   if [[ $role == client ]]; then port=$((19210+i)); url=http://target.xray.test:18091/; body='Xray target'
   else port=$((19220+i)); url=http://target.almagest.test:18090/; body='Almagest target'; fi
   wait_socks_listener "$port"
   if ((i < 4 || i == 7)); then
     retry "$ALMAGEST_E2E_TIMEOUT" "signed REALITY $role on $port" reverse_get "$port" "$url" "$body" || fail "signed REALITY $role on $port"
     if ((i == 7)); then check_long_transfer "$port"; fi
   else
     expect_rejection "$port" "$url"
   fi
 done
done
cli graph apply-menu --node "$signed_server" --json '{"config":{"shortIds":"ab"}}' >/dev/null
retry "$ALMAGEST_E2E_TIMEOUT" 'rotated REALITY listener' reverse_get 19221 http://target.almagest.test:18090/ 'Almagest target'
expect_rejection 19220 http://target.almagest.test:18090/
for attempt in 1 2; do
 xray-encryption run -config reverse.json >"$E2E_RUNTIME/reverse-$attempt.log" 2>&1 &
 reverse_pid=$!
 for base in 14200 14210; do
   retry "$ALMAGEST_E2E_TIMEOUT" 'reverse service through Xray portal' reverse_get "$((base+2))" http://target.almagest.test:18090/ 'Reverse service'
   retry "$ALMAGEST_E2E_TIMEOUT" 'PortMapping through Xray portal' reverse_get "$((base+2))" http://mapped.test:18090/ 'Xray target'
   retry "$ALMAGEST_E2E_TIMEOUT" 'reverse service through Xray bridge' reverse_get "$((base+3))" http://target.xray.test:18091/ 'Xray target'
   # These targets are live on the host and the portal's proxy Network,
   # respectively. Neither is bound on the requested reverse route.
   expect_rejection "$((base+2))" http://127.0.0.1:18091/
   expect_rejection "$((base+3))" http://127.0.0.1:18090/
 done
 kill "$reverse_pid"
 wait "$reverse_pid" || true
 reverse_pid=''
done
wait_node_label "$(node_id_by_name "Mixed HTTP versions")" "127.0.0.1:14740" || fail "mixed HTTP server did not bind"
wait_node_label "$(node_id_by_name "Mixed HTTP client")" "127.0.0.1:14740" || fail "mixed HTTP client unavailable"
for port in 14742 14743; do
 wait_socks_listener "$port"
 [[ "$(get_target "$port" http://target.almagest.test:18090/)" == 'Almagest target' ]] || fail "mixed HTTP/2 and HTTP/3 XHTTP on $port"
done
ipv6_target_pid="$(start_static_http_target ::1 18097 'Peer IPv6 target' "$E2E_RUNTIME/ipv6-target.log")"
split_forwarders+=("$ipv6_target_pid")
wait_node_label "$(node_id_by_name 'IPv6 HTTP target')" '[::1]:18097'
mapfile -t stream_cases < stream-cases
for stream_case in "${stream_cases[@]}"; do
 read -r mode base peer inspection <<< "$stream_case"
 wait_node_label "$(node_id_by_name "Server $mode")" "127.0.0.1:$base" || fail "server $mode did not bind"
 wait_node_label "$(node_id_by_name "Client $mode")" "127.0.0.1:$((base+1))" || fail "client $mode unavailable"
 wait_socks_listener "$((base+2))"
 peer_target=http://target.xray.test:18091/
 graph_target=http://target.almagest.test:18090/
 if [[ $peer == sing-box ]]; then
   # Use an IPv4 destination in both roles for the 26-byte VLESS header.
   peer_target=http://127.0.0.1:18091/
   graph_target=http://127.0.0.1:18090/
 fi
 if [[ $mode == encrypted-*-wrong-* || $mode == *-wrong-path ]]; then
   expect_rejection "$((base+2))" "$peer_target"
   expect_rejection "$((base+3))" "$graph_target"
   continue
 fi
 headers=()
 if [[ $mode == *packet-up* || $mode == h3-* || $mode == grpc-multi ]]; then
   # Cross QUIC packet boundaries and exercise multiple POSTs in packet-up mode.
   headers=(-H "X-Test-Data: $(head -c 24576 tls-target/large.bin | base64 -w0)")
 fi
 [[ "$(get_target "$((base+3))" "${headers[@]}" "$graph_target")" == 'Almagest target' ]] || fail "$peer client $mode"
 [[ "$(get_target "$((base+2))" "${headers[@]}" "$peer_target")" == 'Xray target' ]] || fail "$peer server $mode"
 case "$mode" in
   bare|vision|ws-path|grpc-multi|h3-stream-one)
     reverse_get "$((base+3))" 'http://[::1]:18097/' 'Almagest IPv6 target' || fail "$peer client $mode IPv6 destination"
     reverse_get "$((base+2))" 'http://[::1]:18097/' 'Peer IPv6 target' || fail "$peer server $mode IPv6 destination"
     ;;
 esac
 if [[ $inspection == capture ]]; then
   for offset in 1 4; do
     port=$((base+offset))
     capture="$E2E_RUNTIME/handshake-$port.log"
     sender=client
     if ((offset == 4)); then sender=peer; fi
     grep -aiFq "X-Graph: $sender" "$capture" || fail "custom header on $port"
     grep -aiFq 'Host: route.test' "$capture" || fail "host on $port"
     case "$mode" in
       ws-limit) grep -aiEq 'X-Early: [a-zA-Z0-9_-]{35}[^a-zA-Z0-9_-]' "$capture" || fail "26 early bytes on $port" ;;
       ws-over) grep -aiEq 'Sec-WebSocket-Protocol: [a-zA-Z0-9_-]{34}[^a-zA-Z0-9_-]' "$capture" || fail "25 early bytes on $port" ;;
       ws-path) grep -aEq 'GET /transport[a-zA-Z0-9_-]{16} HTTP/1.1' "$capture" || fail "12 early bytes on $port" ;;
       ws-zero|httpupgrade) grep -aFq 'GET /transport HTTP/1.1' "$capture" || fail "GET on $port" ;;
       http1) grep -aFq 'POST /transport HTTP/1.1' "$capture" || fail "POST on $port" ;;
     esac
   done
 fi
 if [[ $mode == stream-up* || $mode == auto || $mode == packet-up* ]]; then
   for port in "$((base+5))" "$((base+6))"; do
     grep -Fq 'starting data transfer loop' "$E2E_RUNTIME/download-$port.log" || fail "unused download endpoint on $port"
   done
 fi
 if ((base >= 12300)); then
   # Concurrent connections exercise HTTP carriers and encryption ticket reuse.
   for port in "$((base+2))" "$((base+3))"; do
     if ((port == base+2)); then url=$peer_target; body='Xray target'; else url=$graph_target; body='Almagest target'; fi
     get_target "$port" "$url" >"$E2E_RUNTIME/parallel-body" &
     request=$!
     [[ "$(get_target "$port" "$url")" == "$body" ]] || fail "concurrent request on $port"
     wait "$request"
     [[ "$(cat "$E2E_RUNTIME/parallel-body")" == "$body" ]] || fail "concurrent response on $port"
   done
 fi
 if [[ $mode == *vision || $mode == reality* ]]; then
   for socks in "$((base+2))" "$((base+3))"; do
     check_long_transfer "$socks"
   done
 fi
done
while read -r port verification address name; do
 wait_node_label "$(node_id_by_name "$name")" "$address" || fail "client $name unavailable"
 wait_socks_listener "$port"
 if [[ $verification == valid || $verification == signed ]]; then
   [[ "$(get_target "$port" http://target.xray.test:18091/)" == 'Xray target' ]] || fail "mixed XHTTP security on $port"
 else
   expect_rejection "$port" http://target.xray.test:18091/
 fi
done < mixed-cases
while read -r name port verification; do
 wait_socks_listener "$port"
 if [[ $verification == wrong-key ]]; then
   expect_rejection "$port" http://target.xray.test:18091/
 else
   [[ "$(get_target "$port" http://target.xray.test:18091/)" == 'Xray target' ]] || fail "first HTTP response for $name"
   check_long_transfer "$port"
 fi
done < fingerprint-cases
for fault in flow publicKey shortId; do
 case "$fault" in flow) port=12200;; publicKey) port=12202;; shortId) port=12204;; esac
 wait_node_label "$(node_id_by_name "Invalid $fault")" "127.0.0.1:12061" || fail "invalid $fault client unavailable"
 wait_socks_listener "$port"
 expect_rejection "$port" http://target.xray.test:18091/
 expect_rejection "$((port+1))" http://target.almagest.test:18090/
done
[[ "$(get_target 12033 http://target.almagest.test:18090/)" == 'Almagest target' ]] || fail 'external TLS endpoint'
if get_target 12004 http://target.almagest.test:18090/; then fail 'untrusted server certificate accepted'; fi
retry "$ALMAGEST_E2E_TIMEOUT" 'Xray certificate verification failure' \
 grep -Fq 'certificate signed by unknown authority' "$E2E_RUNTIME/xray.log" || fail 'missing certificate rejection from Xray'
# Start a new isolation session for the late UDP and mux fixtures. Earlier
# transfers can exhaust the broker's operation limit.
stop_daemon
SSL_CERT_FILE="$PWD/system-ca.pem" SSL_CERT_DIR="$PWD/fixture-ca-dir" start_daemon
wait_log_contains almagest/UDPPingServer 'udp server listening on 127.0.0.1:18100' || fail 'missing graph UDP target'
wait_log_contains almagest/UDPPingServer 'udp server listening on 127.0.0.1:18101' || fail 'missing peer UDP target'
start_udp_capture() {
 local capture=$1
 socat -r "$capture" TCP-LISTEN:20301,bind=127.0.0.1,reuseaddr TCP:127.0.0.1:20300 \
   2>"${capture%.request}.log" &
 udp_capture_pid=$!
 retry "$ALMAGEST_E2E_TIMEOUT" "UDP command capture" \
   sh -c 'ss -Hltn "sport = :20301" | grep -q LISTEN' || fail 'UDP command capture did not bind'
}
log 'checking native UDP, XUDP, and packetaddr on one VLESS listener'
wait_node_label "$(node_id_by_name 'Server UDP encoding selection')" '127.0.0.1:20300' || fail 'UDP selection listener unavailable'
for port in 53 443; do
 wait_log_contains almagest/UDPPingServer "udp server listening on 127.0.0.1:$port" || fail "missing graph UDP target on $port"
done
for probe in '20302 53 2' '20303 443 2' '20304 18100 3'; do
 read -r port target command <<< "$probe"
 capture="$E2E_RUNTIME/udp-selection-$target.request"
 start_udp_capture "$capture"
 python3 - "$port" "$target" "$command" "$capture" <<'PYTHON'
import socket
import sys
from pathlib import Path

port, target, command = map(int, sys.argv[1:4])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    for data in (f"target {target}".encode(), b"second datagram"):
        sock.sendto(data, ("127.0.0.1", port))
        assert sock.recv(256) == b"pong:" + data, (target, data)

request = Path(sys.argv[4]).read_bytes()
assert len(request) >= 19 and request[0] == 0 and request[17:19] == bytes([0, command]), (target, request[17:19])
if command == 2:
    assert int.from_bytes(request[19:21], "big") == target, target
else:
    assert len(request) >= 28 and request[23] == 1 and request[25] == 2, "expected an XUDP New frame"
    assert int.from_bytes(request[26:28], "big") == target, target
PYTHON
 stop_udp_capture
done
for probe in 'sing-box 20305' 'v2fly 20306'; do
 read -r peer port <<< "$probe"
 wait_socks_listener "$port"
 for family in 4 6; do
   capture="$E2E_RUNTIME/udp-selection-$peer-$family.request"
   start_udp_capture "$capture"
   python3 xudp_association.py "$port" graph skip443 --family "$family"
   python3 - "$capture" <<'PYTHON'
import sys
from pathlib import Path

path = Path(sys.argv[1])
request = path.read_bytes()
endpoint = b"sp.packet-addr.v2fly.arpa"
# Empty add-ons, UDP command, port zero, and the reserved domain.
header = bytes([0, 2, 0, 0, 2, len(endpoint)]) + endpoint
assert request[:1] == b"\x00" and request[17:].startswith(header), f"expected packetaddr in {path.name}"
PYTHON
   stop_udp_capture
 done
done
log 'checking Xray XUDP association recovery across carriers'
wait_node_label "$(node_id_by_name 'Server XUDP recovery')" '127.0.0.1:20310' || fail 'XUDP recovery listener unavailable'
wait_node_label "$(node_id_by_name 'Client XUDP recovery')" '127.0.0.1:20315' || fail 'XUDP recovery client unavailable'
wait_socks_listener 20317
python3 xudp_recovery.py
mapfile -t packet_cases < packet-cases
for packet_case in "${packet_cases[@]}"; do
 read -r mode base <<< "$packet_case"
 wait_node_label "$(node_id_by_name "Server $mode")" "127.0.0.1:$base" || fail "server $mode did not bind"
 wait_node_label "$(node_id_by_name "Client $mode")" "127.0.0.1:$((base+1))" || fail "client $mode unavailable"
 python3 - "$base" "$((base+2))" "$mode" <<'PYTHON'
import socket
import sys

# The VLESS listener must leave its UDP port available.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.bind(("127.0.0.1", int(sys.argv[1])))

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    for data in (sys.argv[3].encode(), b"second datagram"):
        sock.sendto(data, ("127.0.0.1", int(sys.argv[2])))
        assert sock.recv(256) == b"pong:" + data
PYTHON
 cli graph click-menu-button --name "Ping $mode" --block config --button send >/dev/null
 wait_node_label "$(node_id_by_name "Ping $mode")" ok || fail "Almagest $mode client"
 if [[ $mode == packetaddr* ]]; then
   wait_socks_listener "$((base+3))"
   wait_socks_listener "$((base+4))"
   for family in 4 6; do
     python3 xudp_association.py "$((base+3))" peer skip443 --family "$family"
     python3 xudp_association.py "$((base+4))" graph skip443 --family "$family"
   done
 elif [[ $mode == xudp* ]]; then
   wait_socks_listener "$((base+4))"
   python3 xudp_association.py "$((base+4))" graph skip443
   wait_socks_listener "$((base+3))"
   python3 xudp_association.py "$((base+3))" peer skip443
 fi
done
base=12400
for profile in vision-xudp reality-xudp reality-vision-xudp vision-udp443-xudp reality-vision-udp443-xudp; do
 log "checking $profile with Xray 26.3.27"
 wait_node_label "$(node_id_by_name "Server $profile")" "127.0.0.1:$base" || fail "server $profile did not bind"
 wait_node_label "$(node_id_by_name "Client $profile")" "127.0.0.1:$((base+1))" || fail "client $profile unavailable"
 wait_socks_listener "$((base+2))"
 policy=allow443
 if [[ $profile == *vision* && $profile != *udp443* ]]; then policy=block443; fi
 python3 xudp_association.py "$((base+2))" peer "$policy"
 python3 xudp_association.py "$((base+3))" graph "$policy"
 base=$((base+10))
done
# A missing VLESS listener would also make the SOCKS request fail.
wait_node_label "$(node_id_by_name 'Server mux-smux-reject-unpadded')" '127.0.0.1:14090' || fail 'padding-required listener unavailable'
wait_node_label "$(node_id_by_name 'Client mux-smux-reject-unpadded')" '127.0.0.1:14091' || fail 'unpadded client unavailable'
retry "$ALMAGEST_E2E_TIMEOUT" 'sing-box padding-required listener' nc -z 127.0.0.1 14091
for port in 14092 14093; do
 wait_socks_listener "$port"
 expect_rejection "$port" http://127.0.0.1:18091/
done
for base in 14000 14010 14020 14030 14040 14050 14060 14070 14080; do
 log "checking TCP mux fixture on $base"
 for port in "$((base+2))" "$((base+3))"; do
   wait_socks_listener "$port"
   carrier=$base
   if ((port == base+2)); then carrier=$((base+1)); fi
   python3 mux_streams.py "$port" "$carrier"
 done
done

for base in 14110 14120 14130; do
 log "checking shared TCP and UDP mux on $base with sing-box 1.14.4"
 for direction in 0 1; do
   port=$((base+2+direction))
   wait_socks_listener "$port"
   python3 mux_packets.py "$port" "$((base+4+direction))" "$((base+1-direction))"
 done
done

log 'checking sing-box V2Ray QUIC in both roles'
quic_mapping="$(node_id_by_name 'QUIC route mapping')"
quic_client="$(node_id_by_name 'Client quic')"
wait_node_label "$(node_id_by_name 'Server quic')" '127.0.0.1:19304'
wait_node_label "$quic_client" '127.0.0.1:19300'
wait_node_label "$quic_mapping" 'udp 127.0.0.1:19300'
wait_socks_listener 19302
wait_socks_listener 19303
python3 mux_streams.py 19302 19301 udp
wait_socks_listener 19305
python3 mux_streams.py 19303 19306 udp || {
 tail -n 20 "$E2E_RUNTIME/quic-forward.log" "$E2E_RUNTIME/sing.log" >&2
 fail 'sing-box could not exchange streams with the graph QUIC server'
}
link="$(link_id_by_port_names 'Client quic' out 'QUIC route' Network)"
cli graph delete-link --id "$link" >/dev/null
wait_node_label "$quic_client" 'waiting for out'
cli engine set-node-on --id "$quic_mapping" --on false >/dev/null
wait_node_label "$quic_mapping" 'disabled'
add_link_by_port_name "$quic_client" right out "$(node_id_by_name 'Replacement QUIC route')" left Network >/dev/null
retry "$ALMAGEST_E2E_TIMEOUT" 'QUIC on replacement route' reverse_get 19302 http://127.0.0.1:18091/ 'Xray target'
cli graph apply-menu --node "$quic_client" --json '{"config":{"serverName":"wrong.test"}}' >/dev/null
wait_node_label "$quic_client" '127.0.0.1:19300'
wait_socks_listener 19302
expect_rejection 19302 http://127.0.0.1:18091/
cli graph apply-menu --node "$quic_client" --json '{"config":{"serverName":"vless.test"}}' >/dev/null
retry "$ALMAGEST_E2E_TIMEOUT" 'QUIC with restored certificate name' reverse_get 19302 http://127.0.0.1:18091/ 'Xray target'

wait_node_label "$(node_id_by_name 'Server fallback')" '127.0.0.1:14100' || fail 'fallback listener unavailable'
wait_socks_listener 14103
python3 fallback_probe.py

# Use a fresh broker session for these independent fixtures. The earlier
# matrix can fill the broker's session limits for network operations.
stop_daemon
SSL_CERT_FILE="$PWD/system-ca.pem" SSL_CERT_DIR="$PWD/fixture-ca-dir" start_daemon
log 'checking the Xray Salamander and xdns reference pairs'
XRAY_CONE_DISABLED=false xray-routing run -config xray-mkcp-additional.json >"$E2E_RUNTIME/xray-mkcp-additional.log" 2>&1 &
mkcp_peer_pids+=("$!")
for port in 21228 21229; do
 backend=$((21221 - (port - 21228)))
 dnsmasq --keep-in-foreground --no-resolv --no-hosts --listen-address=127.0.0.1 --bind-interfaces \
   --port="$port" --server="/xdns.carrier.test/127.0.0.1#$backend" --cache-size=0 \
   --log-queries --log-facility=- >"$E2E_RUNTIME/xdns-resolver-$port.log" 2>&1 &
 mkcp_peer_pids+=("$!")
 retry "$ALMAGEST_E2E_TIMEOUT" "xdns resolver on $port" nc -z 127.0.0.1 "$port" || fail "xdns resolver unavailable on $port"
done
for port in 21202 21222; do
 wait_socks_listener "$port"
done
python3 mkcp_transfer.py reference
log 'checking Xray Salamander and xdns in both peer roles'
wait_node_label "$(node_id_by_name 'Server mKCP masks xdns')" '127.0.0.1:21220'
dig +time=2 +tries=1 +noall +comments @127.0.0.1 -p 21229 xdns.carrier.test NS |
 grep -q 'status: NOERROR' || fail 'xdns resolver could not query the delegated zone'
for port in 21203 21204 21205 21206 21207 21223 21224 21225; do
 wait_socks_listener "$port"
done
python3 mkcp_transfer.py additional
for mask in salamander xdns; do
 client="$(node_id_by_name "Client mKCP masks $mask")"
 uri="$(vless_share export "$client" '' none | jq -r '.')"
 endpoint="$(python3 - "$mask" "$uri" <<'PYTHON'
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

label, uri = sys.argv[1:]
fixture = json.loads(Path("mkcp-additional-masks.json").read_text())
parsed = urlsplit(uri)
assert json.loads(parse_qs(parsed.query)["fm"][0])["udp"] == fixture[label]["udp"]
print(parsed.netloc.rsplit("@", 1)[1])
PYTHON
)"
 imported="$(node_id_by_name "Client mKCP masks $mask reimport")"
 vless_share import "$imported" "$uri" >/dev/null
 wait_node_label "$imported" "$endpoint"
done
python3 mkcp_transfer.py reimport
for port in 21228 21229; do
 grep -aEq 'reply .*\.xdns\.carrier\.test is ' "$E2E_RUNTIME/xdns-resolver-$port.log" ||
   fail "xdns resolver on $port did not return a reply"
done
stop_mkcp_peers
log 'checking mux and UDP on additional carriers with pinned upstream peers'
for role in server client; do
 XRAY_BUF_SPLICE=false XRAY_CONE_DISABLED=true xray-routing run -config "matrix-carriers-xray-$role.json" >"$E2E_RUNTIME/matrix-carriers-xray-$role.log" 2>&1 &
 matrix_pids+=("$!")
 sing-box-routing run -c "matrix-carriers-sing-$role.json" >"$E2E_RUNTIME/matrix-carriers-sing-$role.log" 2>&1 &
 matrix_pids+=("$!")
done
for port in 21300 21312; do
 retry "$ALMAGEST_E2E_TIMEOUT" "sing-box mux carrier on $port" nc -z 127.0.0.1 "$port" || fail "sing-box mux carrier unavailable on $port"
done
python3 peer_matrix_probe.py carrier-reference
log 'checking mux and UDP on additional carriers in both Almagest roles'
stop_daemon
cp carrier-config/{alm,protected_alm}.hujson .
SSL_CERT_FILE="$PWD/system-ca.pem" SSL_CERT_DIR="$PWD/fixture-ca-dir" start_daemon
for entry in 'sing mux ws 21301' 'sing mux grpc 21313' 'encrypted RAW mux 21325' 'kcp UDP 21331' 'ws UDP 21341'; do
 name="${entry% *}"
 port="${entry##* }"
 wait_node_label "$(node_id_by_name "Matrix $name inbound")" "127.0.0.1:$port"
done
wait_node_label "$(node_id_by_name 'Matrix IPv6 bare inbound')" '[::1]:21361'
wait_node_label "$(node_id_by_name 'Matrix IPv6 ws inbound')" '[::1]:21371'
python3 peer_matrix_probe.py carrier-almagest
log 'checking share-link round trips for IPv6 peers'
for entry in 'bare 21360 none' 'ws 21370'; do
 read -r mode port security <<< "$entry"
 client="$(node_id_by_name "Matrix IPv6 $mode outbound")"
 cli graph apply-menu --node "$client" --json '{"config":{"udpEnabled":false}}' >/dev/null
 uri="$(vless_share export "$client" '' "$security" | jq -r '.')"
 [[ $uri == *"@[::1]:$port?"* ]] || fail "IPv6 authority in $mode share link"
 imported="$(node_id_by_name "Matrix IPv6 $mode reimported")"
 vless_share import "$imported" "$uri" >/dev/null
 wait_node_label "$imported" "[::1]:$port"
done
python3 peer_matrix_probe.py carrier-ipv6-reimport
stop_matrix_peers
log 'case passed'
