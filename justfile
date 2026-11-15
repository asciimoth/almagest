set shell := ["./scripts/run-recipe.sh", "bash", "-euo", "pipefail", "-c"]
set dotenv-load := true


check *selectors: tidy typos fmt lint actionlint shellcheck vet build-wasm vulncheck
  @just locales-check
  @just test-total {{quote(selectors)}}
  @if [[ -z {{quote(selectors)}} ]]; then just fuzz; fi

typos:
  typos

test-go: certcat-ensure-generated build-web test-wasm
  bash ./scripts/with-test-tmp.sh ./scripts/test-go-coverage.sh
  bash ./scripts/with-test-tmp.sh ./scripts/test-gonnect-regressions.sh
  bash ./scripts/with-test-tmp.sh ./scripts/test-gonnect-netstack-regressions.sh

test-wasm: build-wasm
  GOOS=js GOARCH=wasm CGO_ENABLED=0 go -C lib test -exec=../scripts/run-go-js-wasm.sh -run '^TestWASMNodeClasses$' .

# Run until stopped or an optional timeout expires; keep failure logs under artifacts/test-cycles/.
test-cycles:
  @python3 ./scripts/test-cycles.py

test-cycles-harness:
  bash ./scripts/with-test-tmp.sh python3 -m unittest discover -s scripts/tests -p 'test_*.py'

certcat-test: certcat-ensure-generated
  bash ./scripts/with-test-tmp.sh ./scripts/test-go-coverage.sh certcat

test-js: build-web
  cd panel && node --test tests/*.mjs


test-e2e:
  bash ./scripts/with-test-tmp.sh ./scripts/test-e2e-fail-fast.sh

[private]
test-e2e-docker: repair-go-work build-web
  bash ./scripts/with-test-tmp.sh ./scripts/test-e2e-platform.sh

test-e2e-all:
  bash ./scripts/with-test-tmp.sh ./scripts/test-e2e-fail-fast.sh test-e2e-docker-all test-winvm-enabled

# Run the complete direct-mode qualification gate and its retained allocation
# benchmark. Optional platform suites must run; a skip is not qualification.
qualify-direct:
  RUN_WINVM_TESTS=1 E2E_INCLUDE_PRIVILEGED=1 just check
  go -C lib test ./tun -run '^$' -bench '^BenchmarkAutoTunSplitterRouter$' -benchmem -benchtime=500ms -count=3

# Run the production Linux isolation profile and its backend compatibility
# cases through the normal E2E harness.
linux-isolation-profiles:
  just test-total e2e:linux_isolation_profile e2e:linux_adaptive_isolation e2e:sysnet_dns_debian_resolvconf e2e:sysnet_dns_openresolv e2e:sysnet_dns_systemd_resolved e2e:tun_splitter_process_routing

# Check Windows role restrictions in both identities in the disposable VM.
windows-isolation-profiles:
  just test-total winvm:m25::windows-role-profiles-caller winvm:m25::windows-role-profiles-service

[private]
test-e2e-docker-all: repair-go-work build-web
  E2E_INCLUDE_PRIVILEGED=1 bash ./scripts/with-test-tmp.sh ./scripts/test-e2e-platform.sh

test-e2e-light:
  E2E_EXCLUDE_HEAVY=1 just test-e2e

test: test-go test-js app-test

# Run all Go fuzz targets with one shared time budget.
fuzz: repair-go-work certcat-ensure-generated build-web
  bash ./scripts/with-test-tmp.sh ./scripts/test-fuzz.py

test-total *selectors:
  @if [[ -n {{quote(selectors)}} ]]; then \
    bash ./scripts/with-test-tmp.sh python3 ./scripts/test-selected.py {{quote(selectors)}}; \
  else \
    bash ./scripts/with-test-tmp.sh just test-total-all; \
  fi

[private]
test-total-all: test-cycles-harness test-winvm-harness
  ./scripts/test-e2e-fail-fast.sh test test-e2e-docker test-winvm-enabled test-packaging-enabled test-windows-packaging-enabled
  ./scripts/coverage-report.sh

test-total-light:
  bash ./scripts/with-test-tmp.sh ./scripts/test-e2e-fail-fast.sh test test-e2e-light
  ./scripts/coverage-report.sh

coverage: test-total

vet: certcat-vet vet-wasm
	go -C lib vet ./...
	go -C bin vet ./...

vet-wasm:
	GOOS=js GOARCH=wasm CGO_ENABLED=0 go -C lib vet .

certcat-vet: certcat-ensure-generated
	go -C certcat vet ./...

locales-check:
	go -C bin run ./cmd/locales-check

vulncheck: certcat-vulncheck
	cd lib && govulncheck ./...
	cd bin && govulncheck ./...

certcat-vulncheck: certcat-ensure-generated
	cd certcat && govulncheck ./...

tidy: repair-go-work
	go -C lib mod tidy
	go -C bin mod tidy
	go -C certcat mod tidy
	go work sync

repair-go-work:
	@if [ ! -f go.work ]; then go work init; fi
	go work use ./lib ./bin ./certcat
	go work edit -go=1.26.11

certcat-tidy:
	go -C certcat mod tidy

lint: lint-core app-lint

lint-core: test-winvm-harness certcat-lint lint-windows lint-windows-packaging lint-winvm lint-secrets markdownlint lint-wasm
  cd lib && golangci-lint run ./...
  cd bin && golangci-lint run ./...

lint-wasm:
  cd lib && GOOS=js GOARCH=wasm CGO_ENABLED=0 golangci-lint run .

markdownlint:
  git ls-files -z -- '*.md' ':!locales/lorem/docs/pages/guides/markdown-features.md' | xargs -0 -r markdownlint

lint-secrets:
  ripsecrets

actionlint:
  actionlint

lint-windows: build-web
  ./scripts/lint-windows.sh

# Validate tracked WiX and PowerShell package sources on every normal lint run.
lint-windows-packaging:
  python3 ./scripts/lint-windows-packaging.py
  pwsh -NoLogo -NoProfile -NonInteractive -Command '& { Import-Module $env:PSSCRIPTANALYZER_PATH; $paths = @("./packaging/windows") + @(Get-ChildItem ./dev/winvm/package*.ps1 | ForEach-Object FullName); $issues = @($paths | ForEach-Object { Invoke-ScriptAnalyzer -Path $_ -Severity Warning,Error }); $issues | Format-Table -AutoSize; if ($issues.Count) { exit 1 } }'

# start_daemon accepts optional flags, so calls without flags are valid.
shellcheck:
  @if [[ "${RUN_WINVM_TESTS:-0}" == "1" ]]; then \
    git ls-files -z '*.sh' | while IFS= read -r -d '' file; do [[ -f "$file" ]] && printf '%s\0' "$file"; done | xargs -0 -r shellcheck --exclude=SC2119; \
  else \
    git ls-files -z '*.sh' ':!dev/winvm/**' ':!scripts/lint-windows.sh' ':!scripts/test-e2e-platform.sh' ':!scripts/test-windows.sh' ':!scripts/test-windows-flow.sh' | while IFS= read -r -d '' file; do [[ -f "$file" ]] && printf '%s\0' "$file"; done | xargs -0 -r shellcheck --exclude=SC2119; \
  fi

certcat-lint: certcat-ensure-generated
  cd certcat && golangci-lint run ./...

fmt: certcat-fmt markdown-fmt app-fmt
  cd lib && golangci-lint fmt ./...
  cd bin && golangci-lint fmt ./...
  git ls-files -z -- 'lib/*.go' 'lib/**/*.go' 'bin/*.go' 'bin/**/*.go' | while IFS= read -r -d '' file; do [[ -f "$file" ]] && printf '%s\0' "$file"; done | xargs -0 -r gofmt -w

markdown-fmt:
  git ls-files -z -- '*.md' ':!locales/lorem/docs/pages/guides/markdown-features.md' | xargs -0 -r mdformat --wrap 80

certcat-fmt: certcat-ensure-generated
  cd certcat && golangci-lint fmt ./...
  git ls-files -z -- 'certcat/*.go' 'certcat/**/*.go' | while IFS= read -r -d '' file; do [[ -f "$file" ]] && printf '%s\0' "$file"; done | xargs -0 -r gofmt -w

certcat-fetch:
	@if [ -f certcat/data/machine.json ]; then \
	  printf 'certcat/data/machine.json already exists; skipping fetch\n'; \
	else \
	  just certcat-fetch-force; \
	fi

certcat-fetch-force:
	@for n in 1 2 3; do \
	  out="$(go -C certcat run ./cmd/certcat-fetch -out data/machine.json 2>&1)" && { printf '%s\n' "$out"; exit 0; }; \
	  if [ "$n" = 3 ]; then printf '%s\n' "$out"; exit 1; fi; \
	  printf 'certcat fetch attempt %s failed; retrying\n' "$n" >&2; \
	  sleep "$((n * 2))"; \
	done

certcat-generate: certcat-fetch
	go -C certcat run ./cmd/certcat-generate -manual data/manual.json -machine data/machine.json -out catalog_gen.go

certcat-ensure-generated:
	@just certcat-fetch
	go -C certcat run ./cmd/certcat-generate -manual data/manual.json -machine data/machine.json -out catalog_gen.go

certcat-clean:
	rm -f ./certcat/data/machine.json ./certcat/catalog_gen.go

clean: certcat-clean
	rm -f ./almagestd ./cli ./almagest-subprogram-launcher

# Remove rebuildable outputs and stale test resources. DAYS controls the age
# limit for retained artifacts and obsolete WinVM files; use 0 to remove all
# inactive retained files. The default keeps the last seven days of evidence.
cleanup days='7': clean
  ./scripts/cleanup.sh {{quote(days)}}

build-web:
  cd panel && npm ci && npm run build

# Build and run the desktop client with debug settings and hot reload. Pass
# Use relogin to check the login reminder without a daemon or API connection.
# Use daemon or daemon-sudo to also run a development daemon for the app.
app-debug mode='': build-web
  ./scripts/run-app-debug.sh {{quote(mode)}}

app-test: build-web
  cargo test --manifest-path app/src-tauri/Cargo.toml --locked

app-lint: build-web
  cargo clippy --manifest-path app/src-tauri/Cargo.toml --locked --all-targets --all-features -- -D warnings

app-fmt:
  cargo fmt --manifest-path app/src-tauri/Cargo.toml --all -- --check

# Compile the library package and its selected dependencies for browser WASM.
build-wasm:
  GOOS=js GOARCH=wasm CGO_ENABLED=0 go -C lib build .

# Refresh the tracked metadata used by static documentation node previews.
# Normal web demo builds consume this cache and do not build the daemon.
update-webdemo-node-classes cache='webdemo/node-classes.json':
  mkdir -p build "$(dirname {{quote(cache)}})"
  go build -C bin -trimpath -o ../build/almagestd-webdemo-cache ./almagestd
  ./build/almagestd-webdemo-cache --dump-webdemo-node-classes > {{quote(cache)}}.tmp
  mv {{quote(cache)}}.tmp {{quote(cache)}}

# Build the panel, browser backend, and Go Wasm runtime as one static tree.
build-webdemo output='build/webdemo':
  cd panel && npm ci && npm run build:webdemo -- ../{{quote(output)}}

# Render an almagestd graph description to a PNG with ephemeral Chromium.
render-graph-image *args:
  npm --prefix panel run compile
  node panel/scripts/render-graph-image.mjs {{args}}

# Capture landing-page images with the existing panel and headless Chromium.
render-webdemo-images *args:
  npm --prefix panel run compile
  node panel/scripts/render-webdemo-images.mjs {{args}}

# Build and serve the web demo. Set base_path=almagest to test a subpath.
serve-webdemo base_path='' output='build/webdemo' port='8000' host='0.0.0.0':
  just build-webdemo {{quote(output)}}
  python3 ./scripts/serve-webdemo.py --directory {{quote(output)}} --base-path {{quote(base_path)}} --port {{quote(port)}} --host {{quote(host)}}

build-windows:
  ./scripts/build-windows.sh amd64 arm64

# Build all release artifacts without requesting a hardware key. By default,
# prepare them for an explicit signing step. Pass false for unsigned local checks.
package sign='true': build-web
  @case {{quote(sign)}} in true|false) ;; *) printf 'sign must be true or false\n' >&2; exit 2 ;; esac
  rm -f build/packaging/signing-inputs.sha256
  ./packaging/build-native.sh
  ./packaging/build-app.sh
  goreleaser release --snapshot --clean --skip=sign
  ./scripts/prune-package-output.sh dist
  install -m 0644 packaging/keys/ascii-moth.asc dist/ascii-moth.asc
  ./scripts/package-windows.sh
  @case {{quote(sign)}} in \
    true) ./scripts/package-signing.sh prepare dist ;; \
    false) printf 'Unsigned package artifacts are ready in dist/.\n' ;; \
  esac

# Validate, lint, package, sign, and publish a versioned GitHub Release.
[positional-arguments]
release *args:
  ./scripts/release.sh "$@"

# Explicitly approve hardware-backed signing after just package completes.
sign-package:
  ./scripts/package-signing.sh sign dist

# Evaluate and build every package for the current system that the flake
# exposes. Do not create result links or run the built programs.
test-packaging-nix:
  @system="$(nix eval --impure --raw --expr builtins.currentSystem)"; \
  mapfile -t package_names < <(nix eval --raw ".#packages.$system" \
    --apply 'packages: builtins.concatStringsSep "\n" (builtins.attrNames packages)'); \
  if ((${#package_names[@]} == 0)); then \
    printf 'The flake exposes no packages for %s.\n' "$system" >&2; \
    exit 1; \
  fi; \
  installables=(); \
  for package_name in "${package_names[@]}"; do \
    installables+=(".#packages.$system.$package_name"); \
  done; \
  nix build --no-link "${installables[@]}"

# Build all flake packages, then install each native package format in a clean
# container and exercise the installed daemon, CLI, runtime data, and config.
test-packaging sign='false': test-packaging-nix (test-packaging-native sign)

[private]
test-packaging-native sign='false': (package 'false')
  ./packaging/tests/run.sh
  @case {{quote(sign)}} in \
    true) ./scripts/package-signing.sh prepare dist ;; \
    false) ;; \
    *) printf 'sign must be true or false\n' >&2; exit 2 ;; \
  esac

[private]
test-packaging-enabled: test-packaging-nix
  @if [[ "${RUN_PKG_TESTS:-0}" == "1" ]]; then \
    just test-packaging-native; \
  else \
    printf 'Skipping native package tests; set RUN_PKG_TESTS=1 to enable them.\n'; \
  fi

# Build an unsigned Windows Server 2022 amd64 MSI in the locked WinVM.
package-windows version='':
  ./scripts/package-windows.sh {{quote(version)}}

# Run reproducibility, lifecycle, and installed-package integration gates.
test-windows-packaging version='':
  @package_version="$(./scripts/package-windows.sh --print-version {{quote(version)}})"; \
  just winvm-package-repro "$package_version"; \
  just winvm-package-lifecycle "$package_version"; \
  just winvm-package-integration "$package_version"

[private]
test-windows-packaging-enabled:
  @if [[ "${RUN_WINDOWS_PKG_TESTS:-0}" == "1" ]]; then \
    just test-windows-packaging; \
  else \
    printf 'Skipping Windows package tests; set RUN_WINDOWS_PKG_TESTS=1 to enable them.\n'; \
  fi

# Build the complete Linux/amd64 isolated service payload. Packaging must
# install this set atomically in one root-owned directory.
build-isolation-linux output='build/isolation-linux': build-web
  mkdir -p {{quote(output)}}
  mkdir -p {{quote(output)}}/share/almagest/examples
  cp -a examples/. {{quote(output)}}/share/almagest/examples/
  CGO_ENABLED=0 go build -C bin -trimpath -o ../{{quote(output)}}/almagestd ./almagestd
  CGO_ENABLED=0 go build -C bin -trimpath -o ../{{quote(output)}}/almagest-network-role ./cmd/almagest-network-role
  CGO_ENABLED=0 go build -C bin -trimpath -o ../{{quote(output)}}/almagest-config-writer-role ./cmd/almagest-config-writer-role
  CGO_ENABLED=0 go build -C bin -trimpath -o ../{{quote(output)}}/almagest-command-role ./cmd/almagest-command-role
  CGO_ENABLED=0 go build -C bin -trimpath -o ../{{quote(output)}}/almagest-isolation-storage ./cmd/almagest-isolation-storage
  gcc ${ALMAGEST_GLIBC_STATIC_LDFLAG:-} -static-pie -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fno-strict-overflow -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack -o {{quote(output)}}/almagest-linux-role-launcher bin/native/linux-role/launcher.c $(pkg-config --cflags --libs libseccomp)
  gcc ${ALMAGEST_GLIBC_STATIC_LDFLAG:-} -static-pie -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fno-strict-overflow -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack -o {{quote(output)}}/almagest-subprogram-launcher bin/native/subprogram/launcher.c $(pkg-config --cflags --libs libseccomp)

build-windows-arch arch:
  ./scripts/build-windows.sh {{arch}}

test-winvm-harness:
  @if [[ "${RUN_WINVM_TESTS:-0}" == "1" ]]; then \
    bash ./scripts/with-test-tmp.sh python3 -m unittest discover -s dev/winvm/tests -p 'test_*.py'; \
  else \
    printf 'Skipping Windows VM harness tests; set RUN_WINVM_TESTS=1 to enable them.\n'; \
  fi

lint-winvm:
  @if [[ "${RUN_WINVM_TESTS:-0}" == "1" ]]; then \
    shellcheck dev/winvm/*.sh scripts/lint-windows.sh scripts/test-e2e-platform.sh scripts/test-windows.sh scripts/test-windows-flow.sh; \
    ruff check --select E4,E9,F dev/winvm; \
    pwsh -NoLogo -NoProfile -NonInteractive -Command '& { Import-Module $env:PSSCRIPTANALYZER_PATH; $issues = @(Invoke-ScriptAnalyzer -Path ./dev/winvm -Recurse -Severity Warning,Error); $issues | Format-Table -AutoSize; if ($issues.Count) { exit 1 } }'; \
  else \
    printf 'Skipping Windows VM lint; set RUN_WINVM_TESTS=1 to enable it.\n'; \
  fi

winvm-doctor:
  ./dev/winvm/doctor.sh

winvm-image:
  ./dev/winvm/build-image.sh

# Build the clean image used to prove that the MSI installs its dependencies.
winvm-package-image:
  ./dev/winvm/build-image.sh package-clean

winvm-smoke:
  ./dev/winvm/run.sh smoke

# Build and harvest one unsigned MSI with the locked WinVM toolchain.
winvm-package version:
  ALMAGEST_PACKAGE_VERSION={{quote(version)}} ./dev/winvm/run.sh package

# Build twice from the same source and require byte-for-byte MSI equality.
winvm-package-repro version:
  ./dev/winvm/repro-package.sh {{quote(version)}}

# Build and install the MSI in a clean image, then run the package smoke gate.
winvm-package-smoke version:
  ALMAGEST_PACKAGE_VERSION={{quote(version)}} ./dev/winvm/run.sh package-smoke

# Qualify MSI repair, upgrade, reboot, recovery, uninstall, and reinstall.
winvm-package-lifecycle version:
  ALMAGEST_PACKAGE_VERSION={{quote(version)}} ./dev/winvm/run.sh package-lifecycle

# Test every stable API surface and native networking through the installed MSI.
winvm-package-integration version:
  ALMAGEST_PACKAGE_VERSION={{quote(version)}} ./dev/winvm/run.sh package-integration

winvm-test:
  ./dev/winvm/run.sh test
  ./dev/winvm/flow-run.sh

# Run the standard-user native Windows build and test gate. On a non-Windows
# host, use the locked disposable VM.
test-windows-vm:
  ./scripts/test-windows.sh ordinary

# Run serialized elevated backend and daemon integration tests. On a
# non-Windows host, use the locked disposable VM.
test-windows-e2e:
  ./scripts/test-windows.sh privileged

# Validate a retained isolated-flow evidence directory.
test-windows-flow evidence='':
  ./scripts/test-windows-flow.sh {{quote(evidence)}}

# Run the fixed 30-minute resource and recovery qualification gate.
# ALMAGEST_WINDOWS_SOAK_DURATION shortens a diagnostic run only.
test-windows-resource:
  ./dev/winvm/run.sh resource

# Validate captures made by an isolated two-link Windows run.
winvm-validate-flow observations tunnel underlay output:
  python3 ./dev/winvm/tools/flow-pcap.py --observations {{quote(observations)}} --tunnel {{quote(tunnel)}} --underlay {{quote(underlay)}} --output {{quote(output)}}

[private]
test-winvm-enabled:
  @if [[ "${RUN_WINVM_TESTS:-0}" == "1" ]]; then \
    just winvm-test; \
  else \
    printf 'Skipping native Windows VM tests; set RUN_WINVM_TESTS=1 to enable them.\n'; \
  fi

qualify-windows entry evidence:
  go run ./bin/cmd/windows-qualify -entry {{quote(entry)}} -evidence {{quote(evidence)}}

winvm-shell run:
  ./dev/winvm/run.sh --shell {{quote(run)}}

# Run an elevated daemon in a visible Windows VM. Windows production isolation
# is not available yet, so this recipe stays in explicit direct mode. Pass
# --experimental to enable experimental nodes. Set WINVM_WEB_PORT to override
# the host port. Stop the VM with Ctrl+C or by closing its QEMU window.
daemon-winvm *flags:
  @options={{quote(flags)}}; \
  for option in $options; do \
    case "$option" in --no-isolation|--experimental) ;; *) printf 'unsupported daemon-winvm flag: %s\n' "$option" >&2; exit 2;; esac; \
  done; \
  WINVM_WEB_PORT="${WINVM_WEB_PORT:-8091}" WINVM_DAEMON_OPTIONS="--discover-system-programs $options" WINVM_OPEN_BROWSER="${WINVM_OPEN_BROWSER:-0}" ./dev/winvm/run.sh manual

build: certcat-generate build-web build-wasm
	go build -o ./almagestd ./bin/almagestd/
	gcc ${ALMAGEST_GLIBC_STATIC_LDFLAG:-} -static-pie -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fno-strict-overflow -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack -o ./almagest-subprogram-launcher bin/native/subprogram/launcher.c $(pkg-config --cflags --libs libseccomp)

# Build and install selected native Linux parts without Nix, containers, or a
# package builder. Use daemon (which includes the CLI), app, or both. Existing
# configuration files are preserved.
install *parts:
  @parts={{quote(parts)}}; ./packaging/install-source.sh $parts

# Run the daemon directly with local development config. Pass --experimental
# to enable experimental nodes. Use -l or --lvl to set the log level.
daemon *flags: build
  ./scripts/run-daemon.sh {{quote(flags)}}

# Run the daemon as root in isolated mode with local config. The runner stages
# role-owned state and copies mutable config back after the daemon stops. Use
# -l or --lvl to set the log level.
daemon-sudo *flags: build-isolation-linux
  ./scripts/run-daemon.sh --sudo {{quote(flags)}}

capture-default-tun-flake:
  ./scripts/capture-default-tun-flake.sh

cli *args:
  go build -o ./cli ./bin/almagest-cli
  ./cli {{args}}

cli-sudo *args:
  go build -o ./cli ./bin/almagest-cli
  sudo ./cli {{args}}
