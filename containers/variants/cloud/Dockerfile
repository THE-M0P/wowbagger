# ============================================================================
# wowbagger-cloud — cloud security layer.
#
# Thin variant on top of wowbagger-base: AWS CLI v2, kubectl, Pacu, ScoutSuite,
# and cloud_enum (cloud_enum itself is already in the base venv for generalists;
# this variant adds the dedicated tooling around it).
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-cloud .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/the-m0p/wowbagger-base
FROM ${BASE_IMAGE}

USER root

ARG PIPX_PACU_VERSION=1.7.0
ARG PIPX_SCOUTSUITE_VERSION=5.14.0
# PIPX_HOME=/opt/pipx: pipx as root would put the venvs under /root/.local,
# unreadable by the pentester runtime user — the wrappers would exec a
# python they cannot reach. /opt/pipx keeps venvs + wrappers world-readable.
RUN --mount=type=cache,target=/tmp/pipx-cache \
    PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/opt/pipx/bin PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install pacu==${PIPX_PACU_VERSION} && \
    PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/opt/pipx/bin PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install scoutsuite==${PIPX_SCOUTSUITE_VERSION} && \
    install -m 0755 /opt/pipx/bin/pacu /usr/local/bin/ && \
    install -m 0755 /opt/pipx/bin/scout /usr/local/bin/scoutsuite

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

# AWS ships a versioned URL per release (awscli-exe-linux-<arch>-<version>.zip);
# use it so the download is deterministic. The floating
# awscli-exe-linux-<arch>.zip URL silently tracks "latest", so it broke the sha256
# pin the moment AWS shipped a newer CLI. The sha256 is still verified as a
# belt-and-suspenders check; bump AWSCLI_VERSION + both hashes together to update.
ARG AWSCLI_VERSION=2.43.2
ARG AWSCLI_SHA256_X86_64=2202f3325020120d15bb607616addab35844abc415ed948a325aa8d6b634b705
ARG AWSCLI_SHA256_AARCH64=52e04e8ca1543c04096cbea59e5cad719b7f3fbefe78745ada59eab35cee1a04
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) AWS_ARCH="x86_64"; AWS_SHA="${AWSCLI_SHA256_X86_64}" ;; \
        aarch64|arm64) AWS_ARCH="aarch64"; AWS_SHA="${AWSCLI_SHA256_AARCH64}" ;; \
        *) echo "Unsupported: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}-${AWSCLI_VERSION}.zip" -o /tmp/awscliv2.zip; \
    echo "${AWS_SHA}  /tmp/awscliv2.zip" | sha256sum -c -; \
    unzip -q /tmp/awscliv2.zip -d /tmp/awscli-install/; \
    /tmp/awscli-install/aws/install; \
    aws --version | grep -q "${AWSCLI_VERSION}"; \
    rm -rf /tmp/awscliv2.zip /tmp/awscli-install/

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "cloud" > /etc/wowbagger-variant

USER pentester
WORKDIR /workspace
