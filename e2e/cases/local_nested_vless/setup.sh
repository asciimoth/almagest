#!/usr/bin/env bash
set -euo pipefail

command -v jq >/dev/null
sed -i \
	-e "s/%OUTER_UUID%/$(cat /proc/sys/kernel/random/uuid)/" \
	-e "s/%INNER_UUID%/$(cat /proc/sys/kernel/random/uuid)/" \
	protected_alm.hujson
