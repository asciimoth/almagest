#!/usr/bin/env bash
set -euo pipefail

exec "$(dirname -- "${BASH_SOURCE[0]}")/../tor_driver_private/docker-run.sh" "$@"
