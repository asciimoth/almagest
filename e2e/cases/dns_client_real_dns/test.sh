#!/usr/bin/env bash
set -euo pipefail

source /e2e/lib/common.sh

server_pids=()

cleanup() {
	for pid in "${server_pids[@]}"; do
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	done
	stop_daemon
}

start_dnsmasq() {
	local conf="$E2E_RUNTIME/dnsmasq.conf"
	cat >"$conf" <<'EOF'
port=5353
listen-address=127.0.0.1
bind-interfaces
no-resolv
no-hosts
address=/regular.e2e.test/198.51.100.10
address=/dot.e2e.test/198.51.100.20
EOF
	dnsmasq --no-daemon --conf-file="$conf" >"$E2E_RUNTIME/dnsmasq.log" 2>&1 &
	server_pids+=("$!")
	retry "$ALMAGEST_E2E_TIMEOUT" "dnsmasq TCP listener" nc -z 127.0.0.1 5353 ||
		fail "dnsmasq did not listen on 127.0.0.1:5353"
}

start_dot_server() {
	local ca_key="$E2E_RUNTIME/dot-ca.key"
	local ca_crt="$E2E_RUNTIME/dot-ca.crt"
	local srv_key="$E2E_RUNTIME/dot.key"
	local srv_csr="$E2E_RUNTIME/dot.csr"
	local srv_crt="$E2E_RUNTIME/dot.crt"
	local ext="$E2E_RUNTIME/dot.ext"

	openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
		-keyout "$ca_key" -out "$ca_crt" \
		-subj "/CN=Almagest E2E DNS CA" >/dev/null 2>&1
	openssl req -newkey rsa:2048 -nodes \
		-keyout "$srv_key" -out "$srv_csr" \
		-subj "/CN=dot-upstream.e2e.test" >/dev/null 2>&1
	cat >"$ext" <<'EOF'
subjectAltName=DNS:dot-upstream.e2e.test
extendedKeyUsage=serverAuth
EOF
	openssl x509 -req -in "$srv_csr" -CA "$ca_crt" -CAkey "$ca_key" \
		-CAcreateserial -out "$srv_crt" -days 1 -sha256 -extfile "$ext" >/dev/null 2>&1

	local trusted_dir="$E2E_ISOLATION_ROOT/protected-inputs"
	mkdir -p "$trusted_dir"
	install -o 0 -g 0 -m 0600 "$ca_crt" "$trusted_dir/dot-ca.crt"
	chmod 0700 "$trusted_dir"
	jq -n --arg socket "$E2E_ADMIN_SOCK" --arg ca "$trusted_dir/dot-ca.crt" '{
		Admin: {Web: 0, Unix: $socket},
		TLS: {
			Certificates: {"dot-ca": {File: $ca}},
			Policies: {"dot-test": {trust_anchors: [{cert: "dot-ca", scope: {any: true}}]}},
		},
	}' >"$E2E_CONFIG_DIR/protected_alm.hujson"

	socat \
		OPENSSL-LISTEN:5853,bind=127.0.0.1,reuseaddr,fork,cert="$srv_crt",key="$srv_key",verify=0 \
		TCP:127.0.0.1:5353 \
		>"$E2E_RUNTIME/dot-socat.log" 2>&1 &
	server_pids+=("$!")
	retry "$ALMAGEST_E2E_TIMEOUT" "DoT TLS listener" nc -z 127.0.0.1 5853 ||
		fail "DoT wrapper did not listen on 127.0.0.1:5853"
}

dns_client_status() {
	local node="$1"
	cli graph menu --name "$node" | jq -er '
		.blocks[]
		| select(.id == "result")
		| .items[]
		| select(.id == "status")
		| .text
	'
}

dns_client_field() {
	local node="$1"
	local field="$2"
	cli graph menu --name "$node" | jq -er --arg field "$field" '
		.blocks[]
		| select(.id == "result")
		| .items[]
		| select(.id == $field)
		| (.value // "")
	'
}

wait_dns_response() {
	local node="$1"
	local ip="$2"
	retry "$ALMAGEST_E2E_TIMEOUT" "$node DNS response $ip" \
		dns_response_ready "$node" "$ip"
}

dns_response_ready() {
	local node="$1"
	local ip="$2"
	local status
	local err
	local resp
	status="$(dns_client_status "$node")" || return 1
	err="$(dns_client_field "$node" error)" || return 1
	resp="$(dns_client_field "$node" response)" || return 1
	[[ "$status" == "Status: NOERROR" && -z "$err" && "$resp" == *"$ip"* ]]
}

start_doh_servers() {
	cat >"$E2E_RUNTIME/dnsdist.conf" <<EOF
setLocal("127.0.0.1:5301")
newServer({address="127.0.0.1:5353", checkName="dot.e2e.test."})
addDOHLocal("127.0.0.1:8443", "$E2E_RUNTIME/dot.crt", "$E2E_RUNTIME/dot.key", "/custom")
EOF
	dnsdist --supervised --disable-syslog -C "$E2E_RUNTIME/dnsdist.conf" >"$E2E_RUNTIME/dnsdist.log" 2>&1 &
	server_pids+=("$!")
	cat >"$E2E_RUNTIME/unbound.conf" <<EOF
server:
  username: ""
  chroot: ""
  pidfile: ""
  interface: 127.0.0.1@8444
  https-port: 8444
  tls-service-key: "$E2E_RUNTIME/dot.key"
  tls-service-pem: "$E2E_RUNTIME/dot.crt"
  local-zone: "e2e.test." static
  local-data: "dot.e2e.test. 60 IN A 198.51.100.30"
EOF
	unbound -d -p -c "$E2E_RUNTIME/unbound.conf" >"$E2E_RUNTIME/unbound.log" 2>&1 &
	server_pids+=("$!")
	local port
	for port in 8443 8444; do
		retry "$ALMAGEST_E2E_TIMEOUT" "DoH listener $port" nc -z 127.0.0.1 "$port" ||
			fail "DoH server did not listen on port $port"
	done
}

set_servers() {
	jq -nc --arg servers "$1" '{config:{servers:$servers}}' |
		cli graph apply-menu --name "DNS DoT Client" >/dev/null
}

query() {
	cli graph click-menu-button --name "DoT Query" --block request --button send >/dev/null
}

query_failed() {
	[[ "$(dns_client_status "DoT Query")" == "Status: fail" ]]
}

check_link_required() {
	local consumer="$1" port="$2" peer="$3" peer_port="$4"
	local link
	link="$(link_id_by_port_names "$consumer" "$port" "$peer" "$peer_port")"
	cli graph delete-link --id "$link" >/dev/null
	query
	retry "$ALMAGEST_E2E_TIMEOUT" "query failure without $port" query_failed
	add_link_by_port_name "$(node_id_by_name "$consumer")" right "$port" "$(node_id_by_name "$peer")" left "$peer_port" >/dev/null
	query
	wait_dns_response "DoT Query" "198.51.100.20"
}

trap cleanup EXIT

start_dnsmasq
start_dot_server
start_doh_servers
start_daemon
trap cleanup EXIT

wait_node_class_available "almagest/DnsClient" ||
	fail "DnsClient class is unavailable"

for node in "OutNetwork" "Bootstrap DNS" "DNS UDP Client" "DNS DoT Client" "UDP Query" "DoT Query"; do
	wait_graph_node "$node" || fail "$node node missing"
done

udp_transport="$(node_id_by_name "DNS UDP Client")"
dot_transport="$(node_id_by_name "DNS DoT Client")"
wait_node_label "$udp_transport" "1 DNS server"
wait_node_label "$dot_transport" "1 DNS server"

cli graph click-menu-button --name "UDP Query" --block request --button send >/dev/null
wait_dns_response "UDP Query" "198.51.100.10" ||
	fail "UDP DNS query did not return dnsmasq answer"

query
wait_dns_response "DoT Query" "198.51.100.20" ||
	fail "DoT DNS query did not return dnsmasq answer"

unbound_url="https://dot-upstream.e2e.test:8444/dns-query"
dnsdist_url="https://dot-upstream.e2e.test:8443/custom"
udp_url="udp://127.0.0.1:5353"
set_servers "$unbound_url $udp_url"
query
wait_dns_response "DoT Query" "198.51.100.30"
set_servers "$unbound_url/missing $udp_url"
query
wait_dns_response "DoT Query" "198.51.100.20"
set_servers "$unbound_url"
query
wait_dns_response "DoT Query" "198.51.100.30"
set_servers "$dnsdist_url"
query
wait_dns_response "DoT Query" "198.51.100.20"

# Make accidental system resolution succeed, even with Bootstrap DNS detached.
echo "127.0.0.1 dot-upstream.e2e.test" >>/etc/hosts

check_link_required "DNS DoT Client" Network OutNetwork Network
check_link_required "DNS DoT Client" "Bootstrap DNS" "Bootstrap DNS" DNS
check_link_required "DoT Query" DNS "DNS DoT Client" DNS

# Restart with neither input. Attach the bootstrap first, then an isolated
# Network with no listener. Only the final OutNetwork link can reach dnsdist.
cli graph delete-link --id "$(link_id_by_port_names "DNS DoT Client" Network OutNetwork Network)" >/dev/null
cli graph delete-link --id "$(link_id_by_port_names "DNS DoT Client" "Bootstrap DNS" "Bootstrap DNS" DNS)" >/dev/null
stop_daemon
start_daemon
trap cleanup EXIT
client_id="$(node_id_by_name "DNS DoT Client")"
wait_node_label "$client_id" "waiting for network"
query
retry "$ALMAGEST_E2E_TIMEOUT" "cold start with no inputs" query_failed
add_link_by_port_name "$client_id" right "Bootstrap DNS" "$(node_id_by_name "Bootstrap DNS")" left DNS >/dev/null
query
retry "$ALMAGEST_E2E_TIMEOUT" "bootstrap alone cannot reach upstream" query_failed
add_link_by_port_name "$client_id" right Network "$(node_id_by_name "Isolated Network")" left Network >/dev/null
wait_node_label "$client_id" "1 DNS server"
query
retry "$ALMAGEST_E2E_TIMEOUT" "isolated Network cannot reach host listener" query_failed
cli graph delete-link --id "$(link_id_by_port_names "DNS DoT Client" Network "Isolated Network" Network)" >/dev/null
add_link_by_port_name "$client_id" right Network "$(node_id_by_name OutNetwork)" left Network >/dev/null
query
wait_dns_response "DoT Query" "198.51.100.20"

stop_daemon
start_daemon
trap cleanup EXIT
cli graph menu --name "DNS DoT Client" | jq -e --arg url "$dnsdist_url" '
	[.blocks[] | select(.id == "config") | .items[] | select(.id == "servers")
	 | .elements[].items[] | select(.id == "url") | .value] == [$url]
' >/dev/null || fail "daemon did not restore the custom DoH endpoint"
query
wait_dns_response "DoT Query" "198.51.100.20"

log "case passed"
