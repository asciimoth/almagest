# syntax=docker/dockerfile:1@sha256:ecfaec9ed6d810b56388c508f4121597bfbba70d41a6dfeee4d8cad5f295fc32

FROM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build

WORKDIR /src

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
	--mount=type=cache,target=/var/lib/apt,sharing=locked \
	apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
		gcc \
		libseccomp-dev \
		pkg-config

RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	go install github.com/asciimoth/killswitch/cmd/killswitch@v0.1.5 \
	&& go install github.com/asciimoth/killswitch/cmd/killswitch-cli@v0.1.5 \
	&& go install -tags=e2e github.com/asciimoth/wgo/tests/amnesia/cmd/amnesia_e2e_tool@v0.8.0 \
	&& mv /go/bin/amnesia_e2e_tool /usr/local/bin/amnesia-e2e-tool

ARG GOST_COMMIT=91e12c44284163559e40cc142329409222cdd95e
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	curl -fsSL --retry 5 --retry-all-errors \
		"https://codeload.github.com/ginuerzh/gost/tar.gz/$GOST_COMMIT" \
		-o /tmp/gost.tar.gz \
	&& tar -xzf /tmp/gost.tar.gz -C /tmp \
	&& go build -C "/tmp/gost-$GOST_COMMIT" -o /go/bin/gost ./cmd/gost

ARG AMNEZIAWG_GO_COMMIT=b5928efb6ca19f0153958460c3d141f04abc5c2e
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	curl -fsSL --retry 5 --retry-all-errors \
		"https://codeload.github.com/amnezia-vpn/amneziawg-go/tar.gz/$AMNEZIAWG_GO_COMMIT" \
		-o /tmp/amneziawg-go.tar.gz \
	&& tar -xzf /tmp/amneziawg-go.tar.gz -C /tmp \
	&& go build -C "/tmp/amneziawg-go-$AMNEZIAWG_GO_COMMIT" -o /usr/local/bin/amneziawg-go . \
	&& printf '%s\n' "$AMNEZIAWG_GO_COMMIT" >/usr/local/share/amneziawg-go.commit

# Same reference revision as asciimoth/ygg tests/compat.
ARG YGGDRASIL_GO_COMMIT=be5daeba7ad6b9eb3a30a3fa84e58d3962322dbd
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    curl -fsSL --retry 5 --retry-all-errors \
        "https://codeload.github.com/yggdrasil-network/yggdrasil-go/tar.gz/$YGGDRASIL_GO_COMMIT" \
        -o /tmp/yggdrasil-go.tar.gz \
    && tar -xzf /tmp/yggdrasil-go.tar.gz -C /tmp \
    && go build -C "/tmp/yggdrasil-go-$YGGDRASIL_GO_COMMIT" -o /usr/local/bin/yggdrasil ./cmd/yggdrasil \
    && go build -C "/tmp/yggdrasil-go-$YGGDRASIL_GO_COMMIT" -o /usr/local/bin/yggdrasilctl ./cmd/yggdrasilctl

COPY go.work ./
COPY bin/go.mod bin/go.sum bin/
COPY certcat/go.mod certcat/
COPY lib/go.mod lib/go.sum lib/
RUN --mount=type=cache,target=/go/pkg/mod \
	go mod download

COPY bin bin
COPY certcat certcat
COPY lib lib
COPY e2e/helpers e2e/helpers

ARG E2E_COVERAGE=0
ARG E2E_COVERPKG=github.com/asciimoth/almagest/bin/...,github.com/asciimoth/almagest/lib/...,github.com/asciimoth/almagest/certcat/...
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	set -eu; \
	mkdir -p /out; \
	go build -C bin -o /out/almagest-cli ./almagest-cli; \
	CGO_ENABLED=0 go build -C bin -o /out/tor-e2e-helper ./cmd/tor-e2e-helper; \
	GOWORK=off GO111MODULE=off CGO_ENABLED=0 go build -C e2e/helpers/command-recorder \
		-o /out/almagest-e2e-command-recorder .; \
	if [ "$E2E_COVERAGE" = "1" ]; then \
		CGO_ENABLED=0 go build -C bin -tags=almagest_e2e -cover -covermode=atomic -coverpkg="$E2E_COVERPKG" -o /out/almagestd ./almagestd; \
		CGO_ENABLED=0 go build -C bin -tags=almagest_e2e -cover -covermode=atomic -coverpkg="$E2E_COVERPKG" -o /out/almagest-network-role ./cmd/almagest-network-role; \
		CGO_ENABLED=0 go build -C bin -cover -covermode=atomic -coverpkg="$E2E_COVERPKG" -o /out/almagest-config-writer-role ./cmd/almagest-config-writer-role; \
		CGO_ENABLED=0 go build -C bin -cover -covermode=atomic -coverpkg="$E2E_COVERPKG" -o /out/almagest-command-role ./cmd/almagest-command-role; \
	else \
		CGO_ENABLED=0 go build -C bin -tags=almagest_e2e -o /out/almagestd ./almagestd; \
		CGO_ENABLED=0 go build -C bin -tags=almagest_e2e -o /out/almagest-network-role ./cmd/almagest-network-role; \
		CGO_ENABLED=0 go build -C bin -o /out/almagest-config-writer-role ./cmd/almagest-config-writer-role; \
		CGO_ENABLED=0 go build -C bin -o /out/almagest-command-role ./cmd/almagest-command-role; \
	fi; \
	gcc -static-pie -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fno-strict-overflow -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack \
		-o /out/almagest-linux-role-launcher \
		bin/native/linux-role/launcher.c $(pkg-config --cflags --libs libseccomp); \
	gcc -static-pie -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection -fno-strict-overflow -Wformat=2 -Wall -Wextra -Werror -Wl,-z,relro,-z,now,-z,noexecstack \
		-o /out/almagest-subprogram-launcher \
		bin/native/subprogram/launcher.c $(pkg-config --cflags --libs libseccomp); \
	gcc -static -O2 -D_FORTIFY_SOURCE=3 -Wall -Wextra -Werror \
		-o /out/almagest-sandbox-e2e-helper \
		e2e/helpers/isolation-fixed-command.c

ARG E2E_LINUX_PROFILE=0
# Build focused native-profile assets only for the case-specific image. The
# linux_isolation_profile case runs them inside its own bounded cgroup.
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	mkdir -p /qualification \
	&& if [ "$E2E_LINUX_PROFILE" = "1" ]; then \
		CGO_ENABLED=0 go build -C bin -trimpath -o /qualification/probe ./cmd/linux-profile-probe; \
		CGO_ENABLED=0 go build -C bin -trimpath -ldflags '-X main.probeMode=tsync-failure' -o /qualification/tsync-probe ./cmd/linux-profile-probe; \
		CGO_ENABLED=0 go build -C bin -trimpath -ldflags '-X main.probeMode=x32' -o /qualification/x32-probe ./cmd/linux-profile-probe; \
		CGO_ENABLED=0 go test -C bin -c -o /qualification/profile.test ./internal/isolation/linuxprofile; \
		gcc -static -O2 -Wall -Wextra -Werror -o /qualification/command e2e/helpers/isolation-fixed-command.c; \
		cp /out/almagest-linux-role-launcher /qualification/launcher; \
	fi

# Portable sandbox contracts and lifecycle tests run in the existing E2E image.
ARG E2E_SUBPROGRAM=0
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    if [ "$E2E_SUBPROGRAM" = "1" ]; then \
        CGO_ENABLED=0 go test -C lib -c -o /qualification/sandbox.test ./nodekit; \
        CGO_ENABLED=0 go test -C bin -c -o /qualification/subprogram-policy.test ./internal/subprogram/policy; \
        CGO_ENABLED=0 go test -C bin -c -o /qualification/subprogram-manager.test ./internal/subprogram/manager; \
        CGO_ENABLED=0 go test -C bin -c -o /qualification/subprogram-direct.test ./internal/subprogram/direct; \
        CGO_ENABLED=0 go test -C bin -c -o /qualification/subprogram-service.test ./internal/subprogram/service; \
    fi

# Build the reference WebTunnel peers only for the managed transport case.
ARG E2E_WEBTUNNEL=0
RUN --mount=type=cache,target=/go/pkg/mod \
	--mount=type=cache,target=/root/.cache/go-build \
	if [ "$E2E_WEBTUNNEL" = "1" ]; then \
		export CGO_ENABLED=0 GOBIN=/out GOWORK=off; \
		go install gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/cmd/lyrebird@v0.0.0-20261104192811-59ac7e400c38 \
		&& go install gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel/main/server@v0.0.7 \
		&& mv /out/server /out/webtunnel-server; \
	fi

ARG E2E_VLESS_COMPAT=0
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    if [ "$E2E_VLESS_COMPAT" = "1" ]; then \
        CGO_ENABLED=0 GOBIN=/out GOWORK=off GOTOOLCHAIN=go1.27.4 \
            go install github.com/xtls/xray-core/main@35805f93770ca801d3c47dc931a158626124f5ac \
        && mv /out/main /out/xray-xhttp-mux; \
    fi

FROM headscale/headscale:v0.29.3@sha256:0e7f1c6e4ce6c2a2a001103ecd3fa645a045adf30ac8a5234fe037b43000cd72 AS headscale

FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171

RUN rm -f /etc/apt/apt.conf.d/docker-clean \
	&& printf 'Binary::apt::APT::Keep-Downloaded-Packages "true";\n' >/etc/apt/apt.conf.d/keep-cache
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
	--mount=type=cache,target=/var/lib/apt,sharing=locked \
	apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
		bash \
		ca-certificates \
		curl \
		dnsmasq \
		dnsutils \
		iproute2 \
		iputils-ping \
		jq \
		microsocks \
		netcat-openbsd \
		nftables \
		openssl \
		procps \
		python3 \
		socat \
		util-linux \
		wireguard-tools \
		wget

# Keep the common runtime packages independent of case-specific build arguments.
# Variant images can then reuse the expensive package installation above.
ARG E2E_SYSTEM_FLAVOR=direct
ARG E2E_SOCKS_COMPAT=0
ARG E2E_OBFS4_COMPAT=0
ARG E2E_SHADOWSOCKS_COMPAT=0
ARG E2E_DOH_COMPAT=0
ARG E2E_PACKET_ANALYZER=0
ARG E2E_TOR_PRIVATE=0
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
	--mount=type=cache,target=/var/lib/apt,sharing=locked \
	if [ "$E2E_SYSTEM_FLAVOR" != "direct" ] \
		|| [ "$E2E_OBFS4_COMPAT" = "1" ] \
		|| [ "$E2E_SOCKS_COMPAT" = "1" ] \
		|| [ "$E2E_SHADOWSOCKS_COMPAT" = "1" ] \
		|| [ "$E2E_DOH_COMPAT" = "1" ] \
		|| [ "$E2E_PACKET_ANALYZER" = "1" ] \
		|| [ "$E2E_TOR_PRIVATE" = "1" ]; then \
		apt-get update; \
	fi \
	&& if [ "$E2E_OBFS4_COMPAT" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends obfs4proxy; \
	fi \
	&& if [ "$E2E_SOCKS_COMPAT" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tor; \
	fi \
	&& if [ "$E2E_SHADOWSOCKS_COMPAT" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends shadowsocks-libev; \
	fi \
	&& if [ "$E2E_DOH_COMPAT" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dnsdist unbound; \
	fi \
	&& if [ "$E2E_PACKET_ANALYZER" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump tshark; \
	fi \
	&& if [ "$E2E_TOR_PRIVATE" = "1" ]; then \
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
			git python3-cryptography python3-networkx python3-paramiko python3-rpyc python3-tomli-w python3-typeguard python3-typing-extensions python3-venv tor; \
	fi \
	&& case "$E2E_SYSTEM_FLAVOR" in \
		direct) ;; \
		debian-resolvconf) \
			DEBIAN_FRONTEND=noninteractive apt-get install -y --download-only --no-install-recommends resolvconf; \
			dpkg --unpack /var/cache/apt/archives/resolvconf_*.deb; \
			sed -i 's@^[[:space:]]*ln -nsf .* /etc/resolv.conf@        true # Docker e2e keeps /etc/resolv.conf as a writable file@' /var/lib/dpkg/info/resolvconf.postinst; \
			dpkg --configure resolvconf; \
			;; \
		openresolv) \
			DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openresolv; \
			;; \
		systemd-resolved) \
			DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dbus systemd systemd-resolved; \
			;; \
		*) printf 'unknown E2E_SYSTEM_FLAVOR=%s\n' "$E2E_SYSTEM_FLAVOR" >&2; exit 2 ;; \
	esac \
	&& chmod 0755 /

# The Amnesia gateway needs just the pinned Xray server.
ARG E2E_VLESS_COMPAT=0
ARG E2E_XRAY=0
RUN if [ "$E2E_VLESS_COMPAT" = "1" ] || [ "$E2E_XRAY" = "1" ]; then \
        case "$(dpkg --print-architecture)" in \
            amd64) enc_sha=23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae; sing_sha=f59b1253ae0143997cb46915af30d14a33431dcbd7e39edacfcde8d73050faaf; asset=64; sha=82d4be3a5ed8bd2621df9c9913c3a2761b86a42ae8485da836f7447ff2ec3d4d ;; \
            arm64) enc_sha=4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c; sing_sha=90e8b40320971db689b789ab95f54e9762bc24250f29ba59012049ab7867f456; asset=arm64-v8a; sha=1595f446b3d3a2bfe4a737e3cdb4c189c8c4e271322a7a2a0f5ea735b9511e80 ;; \
            *) exit 1 ;; \
        esac \
        && curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v25.3.6/Xray-linux-$asset.zip" -o /tmp/xray.zip \
        && echo "$sha  /tmp/xray.zip" | sha256sum -c - \
        && python3 -c 'import zipfile; zipfile.ZipFile("/tmp/xray.zip").extract("xray", "/usr/local/bin")' \
        && chmod 0755 /usr/local/bin/xray && rm /tmp/xray.zip \
        && if [ "$E2E_VLESS_COMPAT" != "1" ]; then exit 0; fi \
        && curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-linux-$asset.zip" -o /tmp/xray.zip \
        && echo "$enc_sha  /tmp/xray.zip" | sha256sum -c - \
        && python3 -c 'import zipfile; zipfile.ZipFile("/tmp/xray.zip").extract("xray", "/tmp")' \
        && install -m 0755 /tmp/xray /usr/local/bin/xray-encryption && rm /tmp/xray /tmp/xray.zip \
        && sing_dir="sing-box-1.12.0-linux-$(dpkg --print-architecture)" \
        && curl -fsSL --retry 3 "https://github.com/SagerNet/sing-box/releases/download/v1.12.0/$sing_dir.tar.gz" -o /tmp/sing.tar.gz \
        && echo "$sing_sha  /tmp/sing.tar.gz" | sha256sum -c - \
        && tar -xzf /tmp/sing.tar.gz -C /usr/local/bin --strip-components=1 "$sing_dir/sing-box" && rm /tmp/sing.tar.gz; \
    fi

RUN if [ "$E2E_VLESS_COMPAT" = "1" ]; then \
        arch=$(dpkg --print-architecture) \
        && case "$arch" in \
            amd64) asset=64; xray_sha=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82; sing_sha=699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968 ;; \
            arm64) asset=arm64-v8a; xray_sha=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be; sing_sha=436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26 ;; \
            *) exit 1 ;; \
        esac \
        && curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-$asset.zip" -o /tmp/xray.zip \
        && echo "$xray_sha  /tmp/xray.zip" | sha256sum -c - \
        && python3 -c 'import zipfile; zipfile.ZipFile("/tmp/xray.zip").extract("xray", "/tmp")' \
        && install -m 0755 /tmp/xray /usr/local/bin/xray-routing && rm /tmp/xray /tmp/xray.zip \
        && sing_dir="sing-box-1.14.4-linux-$arch" \
        && curl -fsSL --retry 3 "https://github.com/SagerNet/sing-box/releases/download/v1.14.4/$sing_dir.tar.gz" -o /tmp/sing.tar.gz \
        && echo "$sing_sha  /tmp/sing.tar.gz" | sha256sum -c - \
        && tar -xzf /tmp/sing.tar.gz -C /tmp --strip-components=1 "$sing_dir/sing-box" \
        && install -m 0755 /tmp/sing-box /usr/local/bin/sing-box-routing && rm /tmp/sing-box /tmp/sing.tar.gz; \
    fi

RUN if [ "$E2E_VLESS_COMPAT" = "1" ]; then \
        case "$(dpkg --print-architecture)" in \
            amd64) asset=amd64-compatible; sha=2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06 ;; \
            arm64) asset=arm64; sha=daaf78a6240a282cdfd75bcbf98fe321f6bd52765cc29e79f344191198f0b50f ;; \
            *) exit 1 ;; \
        esac \
        && curl -fsSL --retry 3 "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-$asset-v1.19.34.gz" -o /tmp/mihomo.gz \
        && echo "$sha  /tmp/mihomo.gz" | sha256sum -c - \
        && gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo \
        && chmod 0755 /usr/local/bin/mihomo && rm /tmp/mihomo.gz; \
    fi

RUN if [ "$E2E_VLESS_COMPAT" = "1" ]; then \
        case "$(dpkg --print-architecture)" in \
            amd64) asset=64; sha=6bbb8aee65a57d0b12599b4b7c842b3ad0daca4436e661d94015c447cb31b4fa ;; \
            arm64) asset=arm64-v8a; sha=2bda03a3d6b93122cb418504dc1c9ada10f99ae6be58a1fcc4a5ca1a01e12a30 ;; \
            *) exit 1 ;; \
        esac \
        && curl -fsSL --retry 3 "https://github.com/v2fly/v2ray-core/releases/download/v5.53.0/v2ray-linux-$asset.zip" -o /tmp/v2ray.zip \
        && echo "$sha  /tmp/v2ray.zip" | sha256sum -c - \
        && python3 -c 'import zipfile; zipfile.ZipFile("/tmp/v2ray.zip").extract("v2ray", "/usr/local/bin")' \
        && chmod 0755 /usr/local/bin/v2ray && rm /tmp/v2ray.zip; \
    fi

ARG CHUTNEY_COMMIT=6cc158868d722e652975cb4efd5b278d95ff2fbb
RUN if [ "$E2E_TOR_PRIVATE" = "1" ]; then \
		git init /opt/chutney \
		&& git -C /opt/chutney remote add origin https://gitlab.torproject.org/tpo/core/chutney.git \
		&& git -C /opt/chutney fetch --depth 1 origin "$CHUTNEY_COMMIT" \
		&& git -C /opt/chutney checkout --detach FETCH_HEAD \
		&& rm -rf /opt/chutney/.git \
		&& python3 -m venv --system-site-packages /opt/chutney-venv \
		&& /opt/chutney-venv/bin/pip install --no-cache-dir \
			typeguard==4.4.4 typing_extensions==4.15.0 \
		&& useradd --create-home --uid 1000 tor-test; \
	fi

COPY --from=build \
	/go/bin/killswitch \
	/go/bin/killswitch-cli \
	/go/bin/gost \
	/usr/local/bin/amneziawg-go \
	/usr/local/bin/yggdrasil \
	/usr/local/bin/yggdrasilctl \
	/usr/local/bin/amnesia-e2e-tool \
	/usr/local/bin/
COPY --from=build /usr/local/share/amneziawg-go.commit /usr/local/share/amneziawg-go.commit
COPY --from=headscale /ko-app/headscale /usr/local/bin/headscale
COPY --from=build /out/ /usr/local/bin/
COPY --from=build /qualification /qualification
COPY --link e2e /e2e
# Example databases contain published test identities and must be readable by the daemon.
COPY --link --chmod=u=rwX,go=rX examples /usr/share/almagest/examples

WORKDIR /e2e
ENTRYPOINT ["/e2e/run-case.sh"]
