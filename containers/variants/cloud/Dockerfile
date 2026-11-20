# ============================================================================
# wowbagger-cloud — cloud security layer.
#
# Thin variant on top of wowbagger-base: AWS CLI v2, kubectl, Pacu, ScoutSuite,
# and cloud_enum (cloud_enum itself is already in the base venv for generalists;
# this variant adds the dedicated tooling around it).
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-cloud .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/THE-M0P/wowbagger-base
FROM ${BASE_IMAGE}

USER root

ARG PIPX_PACU_VERSION=1.7.0
ARG PIPX_SCOUTSUITE_VERSION=5.14.0
RUN --mount=type=cache,target=/tmp/pipx-cache \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install pacu==${PIPX_PACU_VERSION} && \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install scoutsuite==${PIPX_SCOUTSUITE_VERSION}

ARG KUBECTL_VERSION=v1.37.2
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) K8S_ARCH="amd64" ;; \
        aarch64|arm64) K8S_ARCH="arm64" ;; \
        *) echo "Unsupported: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${K8S_ARCH}/kubectl" -o /tmp/kubectl; \
    install -m 0755 /tmp/kubectl /usr/local/bin/kubectl; \
    rm /tmp/kubectl

RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) AWS_ARCH="x86_64" ;; \
        aarch64|arm64) AWS_ARCH="aarch64" ;; \
        *) echo "Unsupported: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}.zip" -o /tmp/awscliv2.zip; \
    unzip -q /tmp/awscliv2.zip -d /tmp/awscli-install/; \
    /tmp/awscli-install/aws/install; \
    rm -rf /tmp/awscliv2.zip /tmp/awscli-install/

USER pentester
WORKDIR /workspace
