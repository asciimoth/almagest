#!/usr/bin/env bash
set -euo pipefail

command -v almagest-cli >/dev/null
command -v curl >/dev/null
command -v jq >/dev/null

sed -i "s/%VLESS_UUID%/$(cat /proc/sys/kernel/random/uuid)/" protected_alm.hujson

