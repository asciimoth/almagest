#!/usr/bin/env bash

export ALMAGEST_E2E_TIMEOUT=120
export CHUTNEY_DATA_DIR=/tmp/chutney
export CHUTNEY_DISABLE_IPV6=1
export CHUTNEY_DNS_CONF=/dev/null
export CHUTNEY_PATH=/opt/chutney
export CHUTNEY_START_TIME=300
export CHUTNEY_TOR=/usr/bin/tor
export CHUTNEY_TOR_GENCERT=/usr/bin/tor-gencert
export CHUTNEY_TOR_SANDBOX=0
export PATH="/opt/chutney-venv/bin:$PATH"

chutney=/opt/chutney/chutney
network_started=0

run_chutney() {
	setpriv --reuid 1000 --regid 1000 --clear-groups -- \
		env \
		CHUTNEY_DATA_DIR="$CHUTNEY_DATA_DIR" \
		CHUTNEY_DISABLE_IPV6="$CHUTNEY_DISABLE_IPV6" \
		CHUTNEY_DNS_CONF="$CHUTNEY_DNS_CONF" \
		CHUTNEY_PATH="$CHUTNEY_PATH" \
		CHUTNEY_START_TIME="$CHUTNEY_START_TIME" \
		CHUTNEY_TOR="$CHUTNEY_TOR" \
		CHUTNEY_TOR_GENCERT="$CHUTNEY_TOR_GENCERT" \
		CHUTNEY_TOR_SANDBOX="$CHUTNEY_TOR_SANDBOX" \
		"$chutney" "$@"
}

show_chutney_logs() {
	find -L "$CHUTNEY_DATA_DIR/nodes" -name notice.log -type f \
		-print -exec tail -n 80 {} \; 2>/dev/null || true
}

start_private_tor_network() {
	local client_torrc torrc private_torrc
	rm -rf "$CHUTNEY_DATA_DIR"
	install -d -o 1000 -g 1000 -m 700 "$CHUTNEY_DATA_DIR"
	run_chutney init --net-from-script-path "$1"
	run_chutney configure
	network_started=1
	run_chutney start --launch-phase 1
	if ! run_chutney wait_for_bootstrap --launch-phase 1; then
		show_chutney_logs
		fail "private Tor relays did not bootstrap"
	fi

	client_torrc=""
	for torrc in "$CHUTNEY_DATA_DIR"/nodes/*/torrc; do
		if grep -q '^SocksPort 127\.0\.0\.1:' "$torrc"; then
			client_torrc="$torrc"
			break
		fi
	done
	[[ -n "$client_torrc" ]] || fail "Chutney did not generate a client template"

	private_torrc=/tmp/almagest-private-torrc
	awk '
		$1 == "TestingTorNetwork" ||
		$1 == "AddressDisableIPv6" ||
		$1 == "UseMicrodescriptors" ||
		$1 == "DirAuthority" ||
		$1 == "AlternateDirAuthority" ||
		$1 == "AlternateBridgeAuthority"
	' "$client_torrc" >"$private_torrc"
	chmod 0644 "$private_torrc"
	python3 /e2e/lib/private_tor_policy.py "$private_torrc" protected_alm.hujson
}

stop_private_tor_network() {
	if ((network_started)); then
		run_chutney stop >/dev/null 2>&1 || true
	fi
}
