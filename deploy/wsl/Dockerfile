# syntax=docker/dockerfile:1
# SISRC control plane + Sandbox Supervisor + egress gateway, with the
# ARTEX-Pro bundled offensive toolchain (ZAP MCP, ffuf, sqlmap, wafw00f,
# playwright-cli and a small path wordlist).
FROM docker:29.10.1-cli AS docker-cli-runtime

FROM ghcr.io/zaproxy/zaproxy:2.17.0 AS zap-runtime
RUN zap.sh -cmd -silent -addoninstall mcp \
    && zap.sh -cmd -silent -addonlist | grep -Eiq "mcp" \
    && mkdir -p /out/zap \
    && cp -a /zap/. /out/zap/

FROM python:3.12-slim-bookworm AS wafw00f-runtime
RUN python3 -m venv /opt/wafw00f \
    && /opt/wafw00f/bin/pip install --no-cache-dir "wafw00f==2.4.2" \
    && mkdir -p /out/opt/wafw00f \
    && cp -a /opt/wafw00f/. /out/opt/wafw00f/

FROM debian:bookworm-slim AS tools-runtime
ARG TARGETARCH=amd64
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends curl ca-certificates python3 git unzip; \
    case "$TARGETARCH" in \
      amd64) ffuf_url="https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz" ;; \
      arm64) ffuf_url="https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_arm64.tar.gz" ;; \
      *) echo "unsupported arch: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out/usr/local/bin /out/opt/ffuf/wordlists /out/opt/sqlmap; \
    curl --retry 3 -fsSL "$ffuf_url" -o /tmp/ffuf.tgz; \
    tar -xzf /tmp/ffuf.tgz -C /tmp ffuf; \
    install -m 0755 /tmp/ffuf /out/usr/local/bin/ffuf; \
    printf 'admin\nlogin\napi\nupload\nbackup\nconfig\n' > /out/opt/ffuf/wordlists/web-common.txt; \
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /tmp/sqlmap; \
    cp -a /tmp/sqlmap/. /out/opt/sqlmap/; \
    printf '%s\n' '#!/bin/sh' 'exec python3 /opt/sqlmap/sqlmap.py "$@"' > /out/usr/local/bin/sqlmap; \
    chmod 0755 /out/usr/local/bin/sqlmap; \
    rm -rf /var/lib/apt/lists/*

FROM node:22-bookworm-slim AS playwright-runtime
RUN npm install -g playwright-cli@latest && mkdir -p /out/usr/local \
    && cp -a /usr/local/lib/node_modules /out/usr/local/lib/node_modules \
    && cp -a /usr/local/bin/playwright-cli /out/usr/local/bin/playwright-cli

FROM debian:bookworm-slim
ARG TARGETARCH=amd64
ARG ENABLE_ZAP=1
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl openssl netcat-openbsd docker.io tzdata \
      python3 python3-pip git jq unzip; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 65532 -r sisrc || true; \
    useradd -u 65532 -g 65532 -r -s /usr/sbin/nologin sisrc || true; \
    mkdir -p /app /app/data /run/sisrc/sandbox /opt /tmp; \
    chmod 1777 /tmp; \
    chown -R 65532:65532 /app/data /run/sisrc/sandbox
COPY --from=docker-cli-runtime /usr/local/bin/docker /usr/bin/docker
COPY --from=tools-runtime /out/usr/local/bin/ /usr/local/bin/
COPY --from=tools-runtime /out/opt/ /opt/
COPY --from=wafw00f-runtime /out/opt/wafw00f /opt/wafw00f
COPY --from=playwright-runtime /out/usr/local/bin/playwright-cli /usr/local/bin/playwright-cli
COPY --from=playwright-runtime /out/usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=zap-runtime /out/zap /opt/zap
ENV PATH="/opt/wafw00f/bin:/opt/zap:${PATH}"
COPY dist/${TARGETARCH}/sisrc /app/sisrc
COPY dist/${TARGETARCH}/sisrc-sandbox /app/sisrc-sandbox
RUN chmod 0755 /app/sisrc /app/sisrc-sandbox
USER 65532:65532
WORKDIR /app
EXPOSE 8787 8788 8791 8792 8793
ENTRYPOINT ["/app/sisrc"]
