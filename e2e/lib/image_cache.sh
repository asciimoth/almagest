#!/usr/bin/env bash
# Shared by the test runner and cleanup. Run from the repository root.
image_input_label="io.almagest.e2e.input-sha256"

hash_image_inputs() {
	local path
	{
		find .dockerignore go.work bin certcat lib e2e \
			-path e2e/coverage -prune -o \
			\( -type f -o -type l \) -print0 \
			| sort -z \
			| while IFS= read -r -d '' path; do
				printf '%s\0' "$path" "$(stat -c '%f' "$path")"
				if [[ -L "$path" ]]; then
					printf '%s\0' "$(readlink "$path")"
				else
					sha256sum --zero "$path"
				fi
			done
	} | sha256sum | cut -d ' ' -f 1
}

image_matches_inputs() {
	local image_name="$1"
	local input_hash="$2"
	local image_hash

	image_hash="$(docker image inspect \
		--format "{{ index .Config.Labels \"$image_input_label\" }}" \
		"$image_name" 2>/dev/null || true)"
	[[ "$image_hash" == "$input_hash" ]]
}

set_case_image_args() {
	local case_name=$1 coverage_enabled=$2 image=$3 build_arg
	local -a build_args=()
	if [[ $coverage_enabled == 1 ]]; then
		build_args=(
			--build-arg E2E_COVERAGE=1
			--build-arg "E2E_COVERPKG=${E2E_COVERPKG:-github.com/asciimoth/almagest/bin/...,github.com/asciimoth/almagest/lib/...,github.com/asciimoth/almagest/certcat/...}"
		)
	fi
	# shellcheck disable=SC2034 # The caller uses the tag and build arguments.
	case_image="$image"
	case_build_args=("${build_args[@]}")
	if [[ -f "e2e/cases/$case_name/docker-build-args" ]]; then
		# shellcheck disable=SC2034
		case_image="$image-$case_name"
		while IFS= read -r build_arg; do
			[[ -z "$build_arg" || "$build_arg" == \#* ]] && continue
			case_build_args+=(--build-arg "$build_arg")
		done <"e2e/cases/$case_name/docker-build-args"
	fi
}

case_image_hash() {
	{
		printf '%s\0' "$1"
		printf '%s\0' "${case_build_args[@]}"
	} | sha256sum | cut -d ' ' -f 1
}
