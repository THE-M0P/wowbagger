# ============================================================================
# wowbagger-protocol — protocol testing layer.
#
# Thin variant on top of wowbagger-base: grpcurl, websocat, mosquitto,
# redis-tools, swaks, ldap-utils, protobuf compiler.
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-protocol .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/the-m0p/wowbagger-base
FROM ${BASE_IMAGE}

USER root
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ldap-utils \
        swaks \
        protobuf-compiler \
        mosquitto-clients \
        redis-tools && \
    rm -rf /var/lib/apt/lists/*

ARG GO_GRPCURL_VERSION=v1.9.4
ENV DEBIAN_FRONTEND=noninteractive
# GOBIN=/usr/local/bin: a plain `go install` as root lands in /root/go/bin,
# which the pentester user (the image's runtime user) cannot read.
RUN --mount=type=cache,target=/root/go/pkg/mod \
    go telemetry off && \
    GOBIN=/usr/local/bin go install -v github.com/fullstorydev/grpcurl/cmd/grpcurl@${GO_GRPCURL_VERSION}

ARG WEBSOCAT_VERSION=v1.14.2
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) WEBSOCAT_ARCH="x86_64-unknown-linux-musl" ;; \
        aarch64|arm64) WEBSOCAT_ARCH="aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/vi/websocat/releases/download/${WEBSOCAT_VERSION}/websocat.${WEBSOCAT_ARCH}" \
        -o /usr/local/bin/websocat; \
    chmod 0755 /usr/local/bin/websocat

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "protocol" > /etc/wowbagger-variant

USER pentester
WORKDIR /workspace
