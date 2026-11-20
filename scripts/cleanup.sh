#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
all=0
case "$#/${1:-}" in
	0/) ;;
	1/--all) all=1 ;;
	*) echo 'usage: cleanup.sh [--all]' >&2; exit 2 ;;
esac

remove_path() {
	local path=$1
	[[ -e $path || -L $path ]] || return 0
	printf 'Removing %s\n' "$path"
	rm -rf -- "$path"
}

remove_run() {
	local path=$1 lock_fd
	if [[ -f $path/run.lock ]]; then
		exec {lock_fd}>"$path/run.lock"
		if ! flock -n "$lock_fd"; then
			printf 'Keeping active run %s\n' "$path"
			exec {lock_fd}>&-
			return 0
		fi
	fi
	remove_path "$path"
	[[ -z ${lock_fd:-} ]] || exec {lock_fd}>&-
}

cd -- "$repo_root"

# shellcheck disable=SC1091 source=dev/winvm/common.sh
source "$repo_root/dev/winvm/common.sh"
winvm_cleanup_allowed=1
exec {winvm_host_fd}>"$(winvm_host_lock_path)"
if ! flock -n "$winvm_host_fd" || ! (reject_live_qemu_orphan); then
	winvm_cleanup_allowed=0
	printf 'Keeping WinVM artifacts and cache because a VM job is active\n'
fi

# These paths contain only generated data and can always be rebuilt.
for path in \
	build dist coverage e2e/coverage \
	panel/public panel/vendor \
	app/src-tauri/gen app/frontend; do
	remove_path "$repo_root/$path"
done

# Keep incremental build caches and the generated panel used by the E2E image hash.
if ((all)); then
	for path in panel/node_modules bin/almagestd/static app/src-tauri/target; do
		remove_path "$repo_root/$path"
	done
fi

# Remove Python bytecode without changing source directories.
while IFS= read -r -d '' path; do
	remove_path "$path"
done < <(find "$repo_root" -type d -name __pycache__ -prune -print0)
remove_path "$repo_root/.ruff_cache"

if [[ -d $repo_root/artifacts ]]; then
	while IFS= read -r -d '' path; do
		name=${path##*/}
		if [[ $name == winvm ]]; then
			if ((winvm_cleanup_allowed)); then
				while IFS= read -r -d '' run; do
					remove_run "$run"
				done < <(find "$path" -mindepth 1 -maxdepth 1 -print0)
			fi
		elif [[ $name == test-cycles || $name == e2e || $name == test-resources ]]; then
			while IFS= read -r -d '' run; do
				remove_run "$run"
			done < <(find "$path" -mindepth 1 -maxdepth 1 -print0)
		else
			remove_path "$path"
		fi
	done < <(find "$repo_root/artifacts" -mindepth 1 -maxdepth 1 -print0)
	rmdir -- "$repo_root/artifacts"/{winvm,test-cycles,e2e,test-resources} "$repo_root/artifacts" 2>/dev/null || true
fi

# Keep downloaded inputs, SSH keys, and base images retained by this mode.
# shellcheck disable=SC2154 # common.sh sets winvm_cache_dir.
if ((winvm_cleanup_allowed)) && [[ $winvm_cache_dir == /* && -d $winvm_cache_dir ]]; then
	mkdir -p -- "$winvm_cache_dir/locks"
	declare -A newest_image=()
	declare -A newest_time=()
	declare -A referenced_image=()

	while IFS= read -r -d '' manifest; do
		key=$(jq -r '.baseImageKey // empty' "$manifest" 2>/dev/null || true)
		[[ $key =~ ^[0-9a-f]{64}$ ]] && referenced_image[$key]=1
	done < <(find "$repo_root/artifacts/winvm" -mindepth 2 -maxdepth 2 \
		-type f -name image-manifest.json -print0 2>/dev/null || true)

	check_images=1
	declare -A current_keys=()
	if ((!all)) && [[ -d $winvm_cache_dir/images ]]; then
		for variant in standard package-clean; do
			# Run the harness key calculation with errexit even inside this conditional.
			if key=$(bash -euo pipefail -O inherit_errexit -c 'source dev/winvm/common.sh; base_key "$1"' _ "$variant") &&
				command -v qemu-img >/dev/null && command -v ssh-keygen >/dev/null && command -v jq >/dev/null; then
				current_keys[$key]=1
			else
				echo 'Keeping WinVM images because their reuse checks are unavailable' >&2
				check_images=0
				break
			fi
		done
	fi

	if ((all)); then
		while IFS= read -r -d '' image_dir; do
			manifest=$image_dir/manifest.json
			[[ -f $manifest ]] || continue
			variant=$(jq -r '.imageVariant // empty' "$manifest" 2>/dev/null || true)
			[[ -n $variant ]] || continue
			modified=$(stat -c %Y -- "$manifest")
			if [[ -z ${newest_time[$variant]:-} || $modified -gt ${newest_time[$variant]} ]]; then
				newest_time[$variant]=$modified
				newest_image[$variant]=$image_dir
			fi
		done < <(find "$winvm_cache_dir/images" -mindepth 1 -maxdepth 1 -type d -print0 2>/dev/null || true)
	fi

	while IFS= read -r -d '' image_dir; do
		key=${image_dir##*/}
		((check_images)) || continue
		[[ -z ${referenced_image[$key]:-} ]] || continue
		if ((all)); then
			# Preserve the former cleanup 0 retention rules.
			variant=$(jq -r '.imageVariant // empty' "$image_dir/manifest.json" 2>/dev/null || true)
			[[ -n $variant && ${newest_image[$variant]:-} != "$image_dir" ]] || continue
		elif [[ -n ${current_keys[$key]:-} ]] && cached_image_valid "$image_dir" "$key"; then
			continue
		fi
		lock=$winvm_cache_dir/locks/image-$key.lock
		exec {lock_fd}>"$lock"
		if flock -n "$lock_fd"; then
			remove_path "$image_dir"
		else
			printf 'Keeping active WinVM image %s\n' "$image_dir"
		fi
		exec {lock_fd}>&-
	done < <(find "$winvm_cache_dir/images" -mindepth 1 -maxdepth 1 -type d -print0 2>/dev/null || true)

	while IFS= read -r -d '' path; do
		unset key lock_fd
		name=${path##*/}
		case $name in
			build-*) key=${name#build-}; key=${key%%.*} ;;
			.publish-*) key=${name#.publish-}; key=${key%-*} ;;
		esac
		if [[ ${key:-} =~ ^[0-9a-f]{64}$ ]]; then
			exec {lock_fd}>"$winvm_cache_dir/locks/image-$key.lock"
			if ! flock -n "$lock_fd"; then
				printf 'Keeping active WinVM build %s\n' "$path"
				exec {lock_fd}>&-
				unset lock_fd
				continue
			fi
		fi
		remove_path "$path"
		[[ -z ${lock_fd:-} ]] || exec {lock_fd}>&-
	done < <(find "$winvm_cache_dir" -mindepth 1 -maxdepth 1 \
		\( -name 'build-*' -o -name '.publish-*' \) -print0)
fi

# Remove only images created by this repository. A running container makes
# docker image rm fail, which keeps its image. Do not prune global Docker data.
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
	mapfile -t docker_images < <(
		docker image ls --format '{{.Repository}}:{{.Tag}}' | awk '
			/^almagest-e2e:/ ||
			/^almagest-package-test-/ ||
			/^almagest-capability-(runtime|experiment):/ ||
			/^almagest-rootless-isolation-probe:/ { print }
		'
	)
	source_input_hash=""
	image=${E2E_IMAGE:-almagest-e2e:local}
	for tag in "${docker_images[@]}"; do
		if ((!all)) && [[ $tag == almagest-e2e:* ]]; then
			# shellcheck disable=SC1091 source=e2e/lib/image_cache.sh
			source "$repo_root/e2e/lib/image_cache.sh"
			if [[ -z $source_input_hash ]]; then
				source_input_hash=$(hash_image_inputs)
			fi
			case_name=${tag#"$image"-}
			[[ $tag != "$image" ]] || case_name=""
			for coverage in 0 1; do
				set_case_image_args "$case_name" "$coverage" "$image"
				# shellcheck disable=SC2154 # set_case_image_args sets the tag.
				if [[ $tag == "$case_image" ]] && image_matches_inputs "$tag" "$(case_image_hash "$source_input_hash")"; then
					continue 2
				fi
			done
		fi
		docker image rm "$tag" || true
	done
	docker image prune --force --filter label=io.almagest.e2e.input-sha256 >/dev/null || true
fi

echo 'Cleanup complete.'
