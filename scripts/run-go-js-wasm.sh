#!/usr/bin/env bash

set -euo pipefail

wasm_go_root="$(go env GOROOT)"
wasm_runner="${wasm_go_root}/lib/wasm/wasm_exec_node.js"

if [[ ! -r "${wasm_runner}" ]]; then
	printf 'Cannot read WASM test runner: %s\n' "${wasm_runner}" >&2
	exit 1
fi

if ! wasm_node="$(type -P node)"; then
	printf 'Cannot find node in PATH\n' >&2
	exit 1
fi

# Node passes its environment to Go WASM. Omit PATH to stay within the
# startup limit, and use the same V8 stack size as go_js_wasm_exec.
exec env -i TMPDIR="${TMPDIR:-/tmp}" "${wasm_node}" --stack-size=8192 "${wasm_runner}" "$@"
