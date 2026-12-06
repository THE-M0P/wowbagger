# ============================================================================
# wowbagger-static — static analysis / secrets scanning layer.
#
# Thin variant on top of wowbagger-base: semgrep, bandit, trivy, trufflehog,
# gitleaks, govulncheck, ast-grep + tree-sitter CLI and parsers.
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-static .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/the-m0p/wowbagger-base
FROM ${BASE_IMAGE}

USER root

ARG PIPX_SEMGREP_VERSION=1.186.0
ARG PIPX_BANDIT_VERSION=1.9.4
ARG PIPX_PIP_AUDIT_VERSION=2.10.1
# PIPX_HOME=/opt/pipx: pipx as root would put the venvs under /root/.local,
# unreadable by the pentester runtime user — the wrappers would exec a
# python they cannot reach. /opt/pipx keeps venvs + wrappers world-readable.
RUN --mount=type=cache,target=/tmp/pipx-cache \
    PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/opt/pipx/bin PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install semgrep==${PIPX_SEMGREP_VERSION} && \
    PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/opt/pipx/bin PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install bandit==${PIPX_BANDIT_VERSION} && \
    PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/opt/pipx/bin PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install pip-audit==${PIPX_PIP_AUDIT_VERSION} && \
    install -m 0755 /opt/pipx/bin/semgrep /opt/pipx/bin/bandit \
        /opt/pipx/bin/pip-audit /usr/local/bin/

ENV SEMGREP_ENABLE_VERSION_CHECK=0
ENV SEMGREP_SEND_METRICS=off

ARG NPM_AST_GREP_VERSION=0.51.3
ARG NPM_TREE_SITTER_CLI_VERSION=0.27.2
ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN --mount=type=cache,target=/home/pentester/.npm \
    npm install -g @ast-grep/cli@${NPM_AST_GREP_VERSION} && \
    npm install -g tree-sitter-cli@${NPM_TREE_SITTER_CLI_VERSION} && \
    npm cache clean --force && \
    # ast-grep ships two identical binaries (`ast-grep` and `sg`); dedupe (~52MB)
    ln -sf ast-grep /home/pentester/.npm-global/lib/node_modules/@ast-grep/cli/sg && \
    # installed as root; hand ownership to pentester (same EPERM class as the
    # browser variant)
    chown -R pentester:pentester /home/pentester/.npm-global

ARG GO_GOVULNCHECK_VERSION=v1.10.0
# GOBIN=/usr/local/bin: a plain `go install` as root lands in /root/go/bin,
# which the pentester runtime user cannot read.
RUN --mount=type=cache,target=/root/go/pkg/mod \
    go telemetry off && \
    GOBIN=/usr/local/bin go install -v golang.org/x/vuln/cmd/govulncheck@${GO_GOVULNCHECK_VERSION}

# Pinned like the base: GitHub-API-latest would otherwise change on every
# upstream release.
ARG GITLEAKS_VERSION=v8.30.1
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) GITLEAKS_ARCH="x64" ;; \
        aarch64|arm64) GITLEAKS_ARCH="arm64" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION#v}_linux_${GITLEAKS_ARCH}.tar.gz" -o /tmp/gitleaks.tgz; \
    tar -xzf /tmp/gitleaks.tgz -C /tmp; \
    install -m 0755 /tmp/gitleaks /usr/local/bin/gitleaks; \
    rm -f /tmp/gitleaks /tmp/gitleaks.tgz

ARG TRIVY_VERSION=v0.76.2
ARG TRIVY_SHA256_X86=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_AARCH64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
RUN set -eux; \
    case "$(uname -m)" in \
        x86_64) TRIVY_ARCH="64bit"; TRIVY_SHA="${TRIVY_SHA256_X86}" ;; \
        aarch64|arm64) TRIVY_ARCH="ARM64"; TRIVY_SHA="${TRIVY_SHA256_AARCH64}" ;; \
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION#v}/trivy_${TRIVY_VERSION#v}_Linux-${TRIVY_ARCH}.tar.gz" -o /tmp/trivy.tgz; \
    echo "${TRIVY_SHA}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    rm -f /tmp/trivy /tmp/trivy.tgz; \
    trivy --version

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "static" > /etc/wowbagger-variant

USER pentester

# Pinned parser releases (not HEAD) so upstream pushes don't change the image.
ARG TS_JAVA_VERSION=v0.23.5
ARG TS_JAVASCRIPT_VERSION=v0.25.0
ARG TS_PYTHON_VERSION=v0.25.0
ARG TS_GO_VERSION=v0.25.0
ARG TS_BASH_VERSION=v0.25.1
ARG TS_JSON_VERSION=v0.24.8
ARG TS_YAML_VERSION=v0.7.2
ARG TS_TYPESCRIPT_VERSION=v0.23.2
RUN set -eux; \
    TS_PARSER_DIR="/home/pentester/.tree-sitter/parsers"; \
    mkdir -p "${TS_PARSER_DIR}"; \
    git clone --depth 1 --branch ${TS_JAVA_VERSION} https://github.com/tree-sitter/tree-sitter-java.git "${TS_PARSER_DIR}/tree-sitter-java"; \
    git clone --depth 1 --branch ${TS_JAVASCRIPT_VERSION} https://github.com/tree-sitter/tree-sitter-javascript.git "${TS_PARSER_DIR}/tree-sitter-javascript"; \
    git clone --depth 1 --branch ${TS_PYTHON_VERSION} https://github.com/tree-sitter/tree-sitter-python.git "${TS_PARSER_DIR}/tree-sitter-python"; \
    git clone --depth 1 --branch ${TS_GO_VERSION} https://github.com/tree-sitter/tree-sitter-go.git "${TS_PARSER_DIR}/tree-sitter-go"; \
    git clone --depth 1 --branch ${TS_BASH_VERSION} https://github.com/tree-sitter/tree-sitter-bash.git "${TS_PARSER_DIR}/tree-sitter-bash"; \
    git clone --depth 1 --branch ${TS_JSON_VERSION} https://github.com/tree-sitter/tree-sitter-json.git "${TS_PARSER_DIR}/tree-sitter-json"; \
    git clone --depth 1 --branch ${TS_YAML_VERSION} https://github.com/tree-sitter-grammars/tree-sitter-yaml.git "${TS_PARSER_DIR}/tree-sitter-yaml"; \
    git clone --depth 1 --branch ${TS_TYPESCRIPT_VERSION} https://github.com/tree-sitter/tree-sitter-typescript.git "${TS_PARSER_DIR}/tree-sitter-typescript"; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/typescript" "${TS_PARSER_DIR}/tree-sitter-typescript-typescript"; \
    fi; \
    if [ -d "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" ]; then \
        ln -sfn "${TS_PARSER_DIR}/tree-sitter-typescript/tsx" "${TS_PARSER_DIR}/tree-sitter-typescript-tsx"; \
    fi; \
    tree-sitter init-config >/dev/null 2>&1 || true; \
    TS_CONFIG="/home/pentester/.config/tree-sitter/config.json"; \
    mkdir -p "$(dirname "${TS_CONFIG}")"; \
    [ -f "${TS_CONFIG}" ] || printf '{}\n' > "${TS_CONFIG}"; \
    TMP_CFG="$(mktemp)"; \
    jq --arg p "${TS_PARSER_DIR}" '.["parser-directories"] = ((.["parser-directories"] // []) + [$p] | unique)' "${TS_CONFIG}" > "${TMP_CFG}"; \
    mv "${TMP_CFG}" "${TS_CONFIG}"

WORKDIR /workspace
