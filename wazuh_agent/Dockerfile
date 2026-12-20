# Wazuh agent for Home Assistant.
#
# Debian (not Alpine) on purpose: Wazuh publishes its agent as a glibc .deb
# (amd64 and arm64) and does not support musl. The Home Assistant Debian base
# image brings bashio, so the app plugs into the Supervisor like any other app.
# Its s6-overlay is not used: the app shares the host's process namespace to reach
# Home Assistant OS, and s6 can only run as PID 1 (see wazuh-ha-entrypoint).
#
# Pinned by digest (multi-arch index: linux/amd64 + linux/arm64). Dependabot
# keeps the digest current; do not replace it with a floating tag.

# ---------------------------------------------------------------------------------------------
# Build stages for the status page. Nothing from them reaches the final image except one static
# binary and the built web files: no Node, no Go toolchain, no packages to patch at runtime.
# Both builder images are pinned by digest; Dependabot keeps them current.
# ---------------------------------------------------------------------------------------------
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS ui-web
WORKDIR /web
COPY ui/web/package.json ui/web/package-lock.json ./
# --ignore-scripts: no dependency may run code during installation.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY ui/web ./
RUN npm run build

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS ui-server
WORKDIR /src
COPY ui/server ./
# Standard library only (no third-party modules); static, stripped, reproducible.
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/wazuh-ha-ui .

# ---------------------------------------------------------------------------------------------
# The app image.
# ---------------------------------------------------------------------------------------------
FROM ghcr.io/home-assistant/base-debian:trixie@sha256:a7e1db1748f4b3c2d5c01d680f5f85ab32bfd3a0d320d1a9647e6a74e049ed9e

# The agent version. Wazuh requires the MANAGER to be the same version or
# newer than the agent, so check your manager before bumping this. The
# scheduled "Wazuh version watch" workflow opens a PR when a newer stable
# agent is published; the version is only ever set here. Wazuh 5 publishes its
# packages in their own repository (production/5.x, below); the 4.x one stops at 4.14.11.
ARG WAZUH_VERSION=5.0.0
ARG WAZUH_PKG_REVISION=1

# Fingerprint of the Wazuh package signing key (primary key of
# https://packages.wazuh.com/key/GPG-KEY-WAZUH). The build fails if the key
# served by packages.wazuh.com ever differs from this one.
ARG WAZUH_GPG_FINGERPRINT=0DCFCA5547B19D2A6099506096B3EE5F29111145

ARG BUILD_VERSION=unknown
ARG BUILD_DATE=unknown
ARG BUILD_REVISION=unknown
ARG TARGETARCH

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN set -eux; \
    # Fixed IDs for the account the agent daemons drop to. The agent's state lives on the app's
    # persistent /data volume and survives image updates, so these numbers must not depend on
    # what the package installer happens to pick: a different ID after a rebuild would leave the
    # persisted files unreadable. (The package re-uses the account if it already exists.)
    groupadd --system --gid 1450 wazuh; \
    useradd --system --uid 1450 --gid wazuh --home-dir /var/ossec \
        --shell /sbin/nologin --no-create-home wazuh; \
    # The status page runs as its own unprivileged account, with no access to the agent's files.
    groupadd --system --gid 1451 wazuhui; \
    useradd --system --uid 1451 --gid wazuhui --no-create-home --shell /sbin/nologin wazuhui; \
    apt-get update; \
    apt-get install -y --no-install-recommends busybox-static ca-certificates curl gnupg; \
    # Keep the Debian package manager, OpenSSL and the runtime libraries on the security-fixed release. \
    apt-get install -y --no-install-recommends --only-upgrade \
        apt libapt-pkg7.0 libbrotli1 libc-bin libc6 libgssapi-krb5-2 libk5crypto3 libkrb5-3 \
        libkrb5support0 libnghttp2-14 libssl3t64 libzstd1 login.defs openssl openssl-provider-legacy zlib1g; \
    # HTTPS only, even across redirects.
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh.key; \
    fingerprint="$(gpg --show-keys --with-colons /tmp/wazuh.key | awk -F: '/^fpr:/ {print $10; exit}')"; \
    if [ "${fingerprint}" != "${WAZUH_GPG_FINGERPRINT}" ]; then \
        echo "Wazuh signing key fingerprint mismatch: got ${fingerprint}, expected ${WAZUH_GPG_FINGERPRINT}" >&2; \
        exit 1; \
    fi; \
    gpg --dearmor < /tmp/wazuh.key > /usr/share/keyrings/wazuh.gpg; \
    chmod 644 /usr/share/keyrings/wazuh.gpg; \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-${WAZUH_PKG_REVISION}"; \
    apt-mark manual curl ca-certificates jq procps busybox-static; \
    apt-get purge -y --auto-remove gnupg; \
    rm -rf /var/lib/apt/lists/* /tmp/wazuh.key /root/.gnupg; \
    # The agent was installed by the package at /var/ossec. Keep that pristine copy aside: at
    # start-up it is copied to /data/ossec (the app's persistent volume) and /var/ossec becomes a
    # symlink to it. A symlink rather than a bind mount because the daemons chroot() into
    # /var/ossec and an app container has no CAP_SYS_ADMIN to mount anything.
    mv /var/ossec /var/ossec.dist; \
    ln -s /data/ossec /var/ossec; \
    # The base image's tempio (a Go templating tool) is not used: the configuration is rendered
    # with jq. Removing it keeps the image to what the agent needs, and drops a binary that was
    # built with an older Go toolchain than the vulnerability scans accept.
    rm -f /usr/bin/tempio

COPY rootfs /
COPY --from=ui-server /out/wazuh-ha-ui /usr/local/bin/wazuh-ha-ui
COPY --from=ui-web /web/dist /usr/share/wazuh-ha-ui

RUN chmod 0755 \
    /usr/local/bin/wazuh-ha-entrypoint \
    /usr/local/bin/wazuh-ha-init \
    /usr/local/bin/wazuh-ha-host \
    /usr/local/bin/wazuh-ha-render \
    /usr/local/bin/wazuh-ha-healthcheck \
    /usr/local/bin/wazuh-ha-ui \
    /usr/local/lib/wazuh-ha/hostns-start \
    /usr/local/lib/wazuh-ha/wazuh-control-shim; \
    # Wazuh 5 reloads the agent by running bin/wazuh-control itself, which would start daemons the app does not
    # supervise (and, on Home Assistant OS, outside the host's file system). The shim asks the app to restart
    # the agent instead, and hands every other command to Wazuh's own script.
    mv /var/ossec.dist/bin/wazuh-control /var/ossec.dist/bin/wazuh-control.wazuh; \
    install -o root -g root -m 0755 \
        /usr/local/lib/wazuh-ha/wazuh-control-shim \
        /var/ossec.dist/bin/wazuh-control

# The app's own supervisor is the entrypoint (the base image's is s6-overlay's /init). The agent is given
# time to stop its daemons cleanly on shutdown (they flush their databases on SIGTERM); the Supervisor's
# own stop timeout is set to match.
ENTRYPOINT ["/usr/local/bin/wazuh-ha-entrypoint"]

# Docker's init (tini) is not PID 1 when the app shares the host's process namespace. As a subreaper it
# still collects the orphans the agent's daemons leave behind, instead of leaving them to the host.
ENV TINI_SUBREAPER=1

HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 \
    CMD ["/usr/local/bin/wazuh-ha-healthcheck"]

LABEL \
    io.hass.type="app" \
    io.hass.name="Wazuh Agent" \
    io.hass.description="Wazuh security agent for Home Assistant OS" \
    io.hass.version="${BUILD_VERSION}" \
    io.hass.arch="${TARGETARCH}" \
    org.opencontainers.image.title="Wazuh Agent for Home Assistant" \
    org.opencontainers.image.description="Wazuh ${WAZUH_VERSION} agent packaged as a Home Assistant app" \
    org.opencontainers.image.source="https://github.com/brianbaggs35/ha-wazuh-agent" \
    org.opencontainers.image.licenses="MIT AND GPL-2.0-only" \
    org.opencontainers.image.version="${BUILD_VERSION}" \
    org.opencontainers.image.created="${BUILD_DATE}" \
    org.opencontainers.image.revision="${BUILD_REVISION}" \
    com.wazuh.agent.version="${WAZUH_VERSION}"
