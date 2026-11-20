#!/usr/bin/env bash
# Exercise both recipes against disposable artifacts and a local Docker stub.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p scripts dev/winvm bin/almagestd/static
cp "$root/scripts/cleanup.sh" scripts/
cp "$root/scripts/run-recipe.sh" scripts/
cp "$root/justfile" .
export WINVM_CACHE_DIR="$work/cache"
current=$(printf '%064d' 1)
package=$(printf '%064d' 2)
obsolete=$(printf '%064d' 3)
export current package
cat >dev/winvm/common.sh <<'STUB'
winvm_cache_dir=$WINVM_CACHE_DIR
winvm_host_lock_path() { echo "$WINVM_CACHE_DIR/host.lock"; }
reject_live_qemu_orphan() { :; }
base_key() {
	if [[ $1 == standard ]]; then echo "$current"; else echo "$package"; fi
}
cached_image_valid() { [[ -f $1/valid ]]; }
STUB
mkdir -p "$WINVM_CACHE_DIR/images/"{"$current","$package","$obsolete"} artifacts/winvm/run-recent
mkdir -p artifacts/test-cycles/active
exec {run_fd}>artifacts/test-cycles/active/run.lock
flock "$run_fd"
for key in "$current" "$obsolete" "$package"; do
	variant=standard
	[[ $key != "$package" ]] || variant='package-clean'
	printf '{"imageVariant":"%s"}\n' "$variant" >"$WINVM_CACHE_DIR/images/$key/manifest.json"
	touch "$WINVM_CACHE_DIR/images/$key/valid"
done
touch -d yesterday "$WINVM_CACHE_DIR/images/$current/manifest.json"
mkdir -p dist build/packaging build/webdemo
touch dist/checksums.txt build/packaging/signing-inputs.sha256
docker() {
	case "$1 ${2:-}" in
		'info ') ;;
		'image ls') printf '%s\n' almagest-e2e:local-special almagest-e2e:local \
			almagest-package-test-deb-amd64:local almagest-rootless-isolation-probe:local \
			almagest-capability-runtime:run1 unrelated:local ;;
		'image rm') echo "${*:3}" >>removed ;;
		'image prune') echo "${*:3}" >>pruned ;;
		*) return 1 ;;
	esac
}
export -f docker
# Only the presence of the validator is required by the fixture.
qemu-img() { :; }
export -f qemu-img
if just cleanup 0; then exit 1; fi
just cleanup
[[ -d $WINVM_CACHE_DIR/images/$current && -d $WINVM_CACHE_DIR/images/$package ]]
[[ ! -e $WINVM_CACHE_DIR/images/$obsolete && ! -e artifacts/winvm/run-recent ]]
[[ $(<removed) == "--no-prune almagest-capability-runtime:run1" && ! -e pruned && -d bin/almagestd/static ]]
[[ -f artifacts/test-cycles/active/run.lock ]]
[[ -f dist/checksums.txt && -f build/packaging/signing-inputs.sha256 && ! -e build/webdemo ]]
exec {run_fd}>&-
mkdir -p "$WINVM_CACHE_DIR/images/$obsolete"
cp "$WINVM_CACHE_DIR/images/$current/manifest.json" "$WINVM_CACHE_DIR/images/$obsolete/manifest.json"
just cleanup-all
[[ ! -e artifacts/test-cycles/active && ! -e $WINVM_CACHE_DIR/images/$current ]]
[[ -d $WINVM_CACHE_DIR/images/$obsolete ]]
grep -Fxq almagest-e2e:local-special removed
[[ ! -e bin/almagestd/static ]]
[[ -f pruned && ! -e dist && ! -e build ]]
grep -Fxq almagest-package-test-deb-amd64:local removed
if grep -Fq unrelated removed; then exit 1; fi
