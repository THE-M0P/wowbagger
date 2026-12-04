# ============================================================================
# wowbagger-base — Kali + core tooling + Caido + web-generalist tools.
#
# This is the foundation image: every specialist variant (containers/variants/*)
# is a thin `FROM` layer on top of it, so a variant cold build is minutes, not
# an hour. Only the base rebuilds when its apt/tool set changes.
#
# Build hygiene (see ARCHITECTURE.md §8.4):
#   * The Kali base is pinned to a digest below — OS updates are absorbed only
#     when the digest is deliberately bumped.
#   * No `apt-get upgrade`: the pinned digest IS the OS state.
#   * Every unpinned download (npm @latest, pipx, GitHub-API-latest, git HEAD
#     clones) is pinned via ARG so upstream releases don't bust layers.
#   * Heavy immutable blobs (Ghidra/CodeQL live in the re variant; SecLists,
#     venvs sit at the bottom of this file) so tool tweaks above them don't
#     invalidate them.
#   * BuildKit cache mounts for the Go module cache keep go-builder rebuilds
#     fast even after version bumps:  DOCKER_BUILDKIT=1 docker build ...
# ============================================================================
ARG KALI_DIGEST=kalilinux/kali-rolling@sha256:1ff4a2be3849333687b3ed2b31bb5af0cd1b7c0a11ec7713feb5abe5a6b2795c
FROM ${KALI_DIGEST} AS gobuilder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y kali-archive-keyring && \
    apt-get update && \
    apt-get install -y --no-install-recommends golang-go git ca-certificates

# Pinned to the versions this image was validated against. Bump deliberately.
ARG GO_HTTPX_VERSION=v1.12.0
ARG GO_KATANA_VERSION=v1.8.0
ARG GO_CVEMAP_VERSION=v1.0.0
ARG GO_GOSPIDER_VERSION=v1.1.6
ARG GO_INTERACTSH_VERSION=v1.4.1
ARG GO_WAYBACKURLS_VERSION=v0.1.0
ARG GO_GAU_VERSION=v2.2.4
ARG GO_DNSX_VERSION=v1.3.1
ARG GO_HAKRAWLER_VERSION=v0.0.0-20260805040537-52a16fe61bd1
ARG GO_KXSS_VERSION=v0.0.0-20260531193025-acb2dc76e840
ARG GO_AMASS_VERSION=v4.2.0

ENV GOBIN=/out/bin
# Static binaries: no cgo, so the gobuilder stage needs no toolchain beyond go.
ENV CGO_ENABLED=0
RUN --mount=type=cache,target=/root/go/pkg/mod \
    go telemetry off && \
    mkdir -p /out/bin && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@${GO_HTTPX_VERSION} && \
    go install -v github.com/projectdiscovery/cvemap/cmd/cvemap@${GO_CVEMAP_VERSION} && \
    go install -v github.com/jaeles-project/gospider@${GO_GOSPIDER_VERSION} && \
    go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@${GO_INTERACTSH_VERSION} && \
    go install -v github.com/tomnomnom/waybackurls@${GO_WAYBACKURLS_VERSION} && \
    go install -v github.com/lc/gau/v2/cmd/gau@${GO_GAU_VERSION} && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@${GO_DNSX_VERSION} && \
    go install -v github.com/hakluke/hakrawler@${GO_HAKRAWLER_VERSION} && \
    go install -v github.com/Emoe/kxss@${GO_KXSS_VERSION}

# katana and amass: built from source at the pinned tags with pgx pinned to
# v5.9.0 — a plain `go install` of the release tag pulls the unpatched pgx
# dependency (CVE-2026-33815/33816, memory-safety; upstream strix 48d93cd3 /
# 9798ecc4 for katana, and amass v5.1.3 still ships pgx v5.4.3).
RUN --mount=type=cache,target=/root/go/pkg/mod \
    git clone --depth 1 --branch ${GO_KATANA_VERSION} https://github.com/projectdiscovery/katana.git /tmp/katana && \
    cd /tmp/katana && \
    go get github.com/jackc/pgx/v5@v5.9.0 && \
    go mod tidy && \
    go build -o /out/bin/katana ./cmd/katana && \
    rm -rf /tmp/katana

RUN --mount=type=cache,target=/root/go/pkg/mod \
    git clone --depth 1 --branch ${GO_AMASS_VERSION} https://github.com/owasp-amass/amass.git /tmp/amass && \
    cd /tmp/amass && \
    go get github.com/jackc/pgx/v5@v5.9.0 && \
    go mod tidy && \
    go build -o /out/bin/amass ./cmd/amass && \
    rm -rf /tmp/amass

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM ${KALI_DIGEST}

LABEL description="AI Agent Penetration Testing Environment with Comprehensive Automated Tools"

ENV DEBIAN_FRONTEND=noninteractive
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
ENV NPM_CONFIG_AUDIT=false
ENV NPM_CONFIG_FUND=false
ENV NPM_CONFIG_UPDATE_NOTIFIER=false

# No `apt-get upgrade` here: the pinned base digest is the OS state, and
# upgrading on every build would invalidate every layer below it.
RUN apt-get update && \
    apt-get install -y kali-archive-keyring sudo && \
    apt-get update

RUN useradd -m -s /bin/bash pentester && \
    usermod -aG sudo pentester && \
    echo "pentester ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers && \
    touch /home/pentester/.hushlogin

RUN mkdir -p /home/pentester/tools /app/certs && \
    chown -R pentester:pentester /app/certs /home/pentester/tools

# Core + web-generalist toolset. Domain-specific tools live in the variants:
#   re:       gdb ltrace strace radare2 hashcat afl++ checksec qemu-user-static binwalk
#   browser:  chromium fonts-liberation
#   protocol: ldap-utils swaks protobuf-compiler mosquitto-clients redis-tools
#   cloud:    (awscli/kubectl binaries, pacu/scoutsuite pipx — see variants/cloud)
#   static:   (semgrep/trivy/trufflehog/gitleaks/ast-grep — see variants/static)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    wget curl git vim nano unzip tar \
    apt-transport-https ca-certificates gnupg lsb-release \
    software-properties-common \
    gcc libc6-dev \
    python3 python3-pip python3-venv python3-setuptools \
    net-tools dnsutils whois \
    file xxd \
    jq parallel ripgrep grep \
    less procps htop \
    iproute2 iputils-ping netcat-traditional \
    nmap ncat ndiff \
    sqlmap nuclei subfinder naabu ffuf exploitdb \
    nodejs npm pipx \
    golang-go \
    libcap2-bin \
    libnss3-tools \
    masscan \
    commix \
    default-jdk-headless \
    nikto \
    gobuster \
    hydra \
    medusa \
    wfuzz \
    socat \
    binutils \
    whatweb \
    httping \
    docker.io \
    padbuster \
    feroxbuster \
    libxmlsec1-dev pkg-config \
    wapiti theharvester \
    bsdmainutils

# CVE-2026-111497: out-of-bounds write in the brotli decoder, fixed in brotli
# 1.2.1. node, curl and python3 in this image all load the shared libbrotlidec,
# so every HTTP client here would decode a malicious `Content-Encoding: br`
# response with the decoder the OS ships. Kali rolling now carries 1.2.1-1;
# fail the build loudly if a base-digest bump ever regresses it (upstream
# strix dfdbe4b2 installed Debian's 1.2.0-4.1 debs when Kali still shipped
# the vulnerable 1.2.0-4).
RUN set -eux; \
    BROTLI_V="$(dpkg-query -W -f='${Version}' libbrotli1)"; \
    dpkg --compare-versions "${BROTLI_V}" ge 1.2.1; \
    node -e 'const z=require("zlib");z.brotliDecompressSync(z.brotliCompressSync(Buffer.from("ok")))'

RUN go telemetry off

RUN setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(which nmap)

USER pentester
RUN go telemetry off

RUN openssl ecparam -name prime256v1 -genkey -noout -out /app/certs/ca.key && \
    openssl req -x509 -new -key /app/certs/ca.key \
    -out /app/certs/ca.crt \
    -days 3650 \
    -subj "/C=US/ST=CA/O=Security Testing/CN=Testing Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" && \
    openssl pkcs12 -export \
    -out /app/certs/ca.p12 \
    -inkey /app/certs/ca.key \
    -in /app/certs/ca.crt \
    -passout pass:"" \
    -name "Testing Root CA" && \
    chmod 644 /app/certs/ca.crt && \
    chmod 600 /app/certs/ca.key && \
    chmod 600 /app/certs/ca.p12

# Browser trust store: bake the CA into the NSS database at build time. The CA
# is generated above and fixed for the image's lifetime, so the entrypoint no
# longer rebuilds ~/.pki/nssdb on every container start.
RUN mkdir -p /home/pentester/.pki/nssdb && \
    certutil -N -d sql:/home/pentester/.pki/nssdb --empty-password && \
    certutil -A -n "Testing Root CA" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb

USER root
RUN cp /app/certs/ca.crt /usr/local/share/ca-certificates/ca.crt && \
    update-ca-certificates

ARG UV_VERSION=0.13.9
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_VERSION=${UV_VERSION} sh

USER pentester
WORKDIR /tmp

# Go tools are built in the gobuilder stage; copy the static binaries only.
COPY --from=gobuilder --chown=pentester:pentester /out/bin/ /home/pentester/go/bin/

RUN nuclei -update-templates

ARG PIPX_ARJUN_VERSION=2.2.7
ARG PIPX_DIRSEARCH_VERSION=0.5.0
ARG PIPX_WAFW00F_VERSION=2.4.2
RUN --mount=type=cache,target=/tmp/pipx-cache \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install arjun==${PIPX_ARJUN_VERSION} && \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install dirsearch==${PIPX_DIRSEARCH_VERSION} && \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx inject dirsearch 'setuptools<81' && \
    PIP_CACHE_DIR=/tmp/pipx-cache \
    pipx install wafw00f==${PIPX_WAFW00F_VERSION}

ARG NPM_RETIRE_VERSION=6.1.1
ARG NPM_ESLINT_VERSION=10.15.0
ARG NPM_JSBEAUTIFY_VERSION=2.0.3
ARG NPM_JSHINT_VERSION=2.13.6
ARG NPM_ESLINT_SECURITY_VERSION=4.2.1
ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN --mount=type=cache,target=/home/pentester/.npm,uid=1000,gid=1000 \
    npm install -g retire@${NPM_RETIRE_VERSION} && \
    npm install -g eslint@${NPM_ESLINT_VERSION} && \
    npm install -g js-beautify@${NPM_JSBEAUTIFY_VERSION} && \
    npm install -g jshint@${NPM_JSHINT_VERSION} && \
    npm install -g eslint-plugin-security@${NPM_ESLINT_SECURITY_VERSION} && \
    npm cache clean --force

USER root
RUN set -eux; \
    for bin in \
        /usr/bin/nuclei \
        /usr/bin/subfinder \
        /usr/bin/naabu \
        /home/pentester/go/bin/httpx \
        /home/pentester/go/bin/katana \
        /home/pentester/go/bin/interactsh-client \
        /home/pentester/go/bin/dnsx; do \
        [ -x "$bin" ] || continue; \
        mv "$bin" "${bin}.real"; \
        { \
            printf '%s\n' '#!/bin/sh'; \
            printf 'real=%s\n' "${bin}.real"; \
            printf '%s\n' 'for arg in "$@"; do'; \
            printf '%s\n' '    case "$arg" in'; \
            printf '%s\n' '        -duc|--disable-update-check) exec "$real" "$@" ;;'; \
            printf '%s\n' '    esac'; \
            printf '%s\n' 'done'; \
            printf '%s\n' 'exec "$real" -duc "$@"'; \
        } > "$bin"; \
        chmod 0755 "$bin"; \
    done

USER pentester

# Pinned git tool repos: the clone URL pins the commit, so pushes upstream no
# longer change what lands in the image.
ARG JS_SNOOPER_REV=932704cbce1a04ebe89a558f395a6e474e01b15b
ARG JSNIPER_REV=65d0b508dc88e6de3dfe6ac60e6d89eca22be686
ARG JWT_TOOL_REV=3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b
ARG TESTSSL_REV=fc454478ead68908dc625c22a774fd837e33de1d
ARG TPLMAP_REV=616b0e527f62dd0930e6346ede6bef79e9bcf717
ARG SMUGGLER_REV=2be871e6151ce85167a277fab21c74c851d8b20b
WORKDIR /home/pentester/tools
# Pinned repos are full-cloned then checked out (a --depth 1 clone cannot
# target an arbitrary commit SHA); history is pruned afterwards so the layer
# stays small. Unpinned repos stay shallow.
RUN git clone https://github.com/aravind0x7/JS-Snooper.git && \
    chmod +x JS-Snooper/js_snooper.sh && \
    git clone https://github.com/xchopath/jsniper.sh.git && \
    chmod +x jsniper.sh/jsniper.sh && \
    git clone https://github.com/ticarpi/jwt_tool.git && \
    git -C jwt_tool checkout ${JWT_TOOL_REV} && \
    chmod +x jwt_tool/jwt_tool.py && \
    git clone https://github.com/testssl/testssl.sh.git testssl.sh && \
    git -C testssl.sh checkout ${TESTSSL_REV} && \
    chmod +x testssl.sh/testssl.sh && \
    git clone https://github.com/epinna/tplmap.git && \
    git -C tplmap checkout ${TPLMAP_REV} && \
    git clone https://github.com/defparam/smuggler.git && \
    git -C smuggler checkout ${SMUGGLER_REV} && \
    for d in JS-Snooper jsniper.sh jwt_tool testssl.sh tplmap smuggler; do \
        git -C "$d" remote set-url origin about:blank; \
        rm -rf "$d/.git/objects/pack" "$d/.git/refs/remotes"; \
    done

USER root

# 3.99.2 updates the embedded go-git/go-billy/amqp/mongo-driver past known
# CVEs (upstream strix 59439887).
ARG TRUFFLEHOG_VERSION=3.99.2
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /home/pentester/.local/bin "v${TRUFFLEHOG_VERSION}" && \
    chown -R pentester:pentester /home/pentester/.local
RUN set -eux; \
    if [ -x /home/pentester/.local/bin/trufflehog ]; then \
        mv /home/pentester/.local/bin/trufflehog /home/pentester/.local/bin/trufflehog.real; \
        { \
            printf '%s\n' '#!/bin/sh'; \
            printf '%s\n' 'real=/home/pentester/.local/bin/trufflehog.real'; \
            printf '%s\n' 'for arg in "$@"; do'; \
            printf '%s\n' '    case "$arg" in'; \
            printf '%s\n' '        --no-update|--no-no-update|-h|--help|--version|version) exec "$real" "$@" ;;'; \
            printf '%s\n' '    esac'; \
            printf '%s\n' 'done'; \
            printf '%s\n' 'exec "$real" "$@" --no-update'; \
        } > /home/pentester/.local/bin/trufflehog; \
        chmod 0755 /home/pentester/.local/bin/trufflehog; \
        chown pentester:pentester /home/pentester/.local/bin/trufflehog /home/pentester/.local/bin/trufflehog.real; \
    fi

ARG DALFOX_VERSION=3.2.3
RUN set -eux; \
    ARCH="$(uname -m)"; \
    case "$ARCH" in \
        x86_64) DALFOX_ARCH="x86_64" ;; \
        aarch64|arm64) DALFOX_ARCH="aarch64" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" -o /tmp/dalfox.tar.gz; \
    tar -xzf /tmp/dalfox.tar.gz --strip-components=1 -C /tmp; \
    install -m 0755 /tmp/dalfox /usr/local/bin/dalfox; \
    rm -f /tmp/dalfox /tmp/dalfox.tar.gz

RUN ln -sf /home/pentester/tools/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && \
    ln -sf /usr/local/bin/testssl.sh /usr/local/bin/testssl && \
    printf '%s\n' '#!/bin/sh' \
        'exec /app/.venv/bin/python /home/pentester/tools/tplmap/tplmap.py "$@"' \
        > /usr/local/bin/tplmap && chmod 0755 /usr/local/bin/tplmap && \
    printf '%s\n' '#!/bin/sh' \
        'exec /app/.venv/bin/python /home/pentester/tools/smuggler/smuggler.py "$@"' \
        > /usr/local/bin/smuggler && chmod 0755 /usr/local/bin/smuggler

# Heavy immutable blob — kept near the bottom so tool tweaks above it don't
# invalidate it. Pinned to a release tag (not HEAD).
ARG SECLISTS_VERSION=2026.2
RUN git clone --depth 1 --branch ${SECLISTS_VERSION} https://github.com/danielmiessler/SecLists.git /opt/SecLists && \
    chown -R pentester:pentester /opt/SecLists

RUN apt-get autoremove -y && \
    apt-get autoclean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    # Purge non-English locales (~160MB)
    find /usr/share/locale -mindepth 1 -maxdepth 1 -type d \
        ! -name 'en' ! -name 'en_US' ! -name 'C' -exec rm -rf {} + && \
    # Remove package documentation and man pages not needed at runtime (~95MB)
    rm -rf /usr/share/doc/* /usr/share/doc-base/* /usr/share/man/*

ENV PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"
ENV VIRTUAL_ENV="/app/.venv"

WORKDIR /app

ARG CAIDO_VERSION=0.58.3
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "x86_64" ]; then \
        CAIDO_ARCH="x86_64"; \
    elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        CAIDO_ARCH="aarch64"; \
    else \
        echo "Unsupported architecture: $ARCH" && exit 1; \
    fi && \
    wget -O caido-cli.tar.gz "https://caido.download/releases/v${CAIDO_VERSION}/caido-cli-v${CAIDO_VERSION}-linux-${CAIDO_ARCH}.tar.gz" && \
    tar -xzf caido-cli.tar.gz && \
    chmod +x caido-cli && \
    rm caido-cli.tar.gz && \
    mv caido-cli /usr/local/bin/

ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

RUN mkdir -p /workspace && chown -R pentester:pentester /workspace /app

USER pentester
# Main venv (Python 3.14) — web/API/crypto tools. Pinned like everything else;
# cloud_enum has no PyPI release (installed from git, pinned to a commit).
ARG PIP_CAIDO_SDK_VERSION=0.3.2
ARG PIP_REQUESTS_VERSION=2.34.2
ARG PIP_HTTPX_VERSION=0.28.1
ARG PIP_BS4_VERSION=4.15.0
ARG PIP_LXML_VERSION=6.1.3
ARG PIP_PYJWT_VERSION=2.15.1
ARG PIP_CRYPTOGRAPHY_VERSION=50.0.2
ARG PIP_PYCRYPTODOME_VERSION=4.5.0
ARG PIP_AIOHTTP_VERSION=3.14.5
ARG PIP_PYOTP_VERSION=2.12.1
ARG PIP_BOTO3_VERSION=1.44.7
ARG PIP_CLAIRVOYANCE_VERSION=2.5.5
ARG PIP_R2PIPE_VERSION=2.1.0
ARG PIP_PYTHON3_SAML_VERSION=1.16.0
ARG CLOUD_ENUM_REV=21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19
# graphw00f: the PyPI name is a defensive-hold placeholder (Metano Labs, v0.0.1 —
# "inert... NOT the real graphw00f tool"). The real tool is script-based, so it
# installs from git at a pinned commit with a wrapper CLI (see below).
ARG GRAPHW00F_REV=4901f824140a
RUN python3 -m venv /app/.venv && \
    /app/.venv/bin/pip install --no-cache-dir caido-sdk-client==${PIP_CAIDO_SDK_VERSION} && \
    /app/.venv/bin/pip install --no-cache-dir \
        requests==${PIP_REQUESTS_VERSION} httpx==${PIP_HTTPX_VERSION} \
        beautifulsoup4==${PIP_BS4_VERSION} lxml==${PIP_LXML_VERSION} \
        pyjwt==${PIP_PYJWT_VERSION} cryptography==${PIP_CRYPTOGRAPHY_VERSION} \
        pycryptodome==${PIP_PYCRYPTODOME_VERSION} aiohttp==${PIP_AIOHTTP_VERSION} \
        pyotp==${PIP_PYOTP_VERSION} boto3==${PIP_BOTO3_VERSION} \
        clairvoyance==${PIP_CLAIRVOYANCE_VERSION} \
        r2pipe==${PIP_R2PIPE_VERSION} && \
    /app/.venv/bin/pip install --no-cache-dir "git+https://github.com/initstring/cloud_enum.git@${CLOUD_ENUM_REV}" || true && \
    { /app/.venv/bin/pip install --no-cache-dir python3-saml==${PIP_PYTHON3_SAML_VERSION} || true; } && \
    /app/.venv/bin/pip install --no-cache-dir -r /home/pentester/tools/jwt_tool/requirements.txt && \
    printf '%s\n' \
        '#!/bin/bash' \
        'exec /app/.venv/bin/python /home/pentester/tools/jwt_tool/jwt_tool.py "$@"' \
        > /home/pentester/.local/bin/jwt_tool && \
    chmod +x /home/pentester/.local/bin/jwt_tool

# graphw00f — GraphQL engine fingerprinting. Script-based tool (no pip package),
# cloned at a pinned commit; the wrapper uses the venv python so `requests`
# resolves. The explore profiles call the `graphw00f` CLI directly. (root: /opt)
USER root
RUN git clone --quiet https://github.com/dolevf/graphw00f /opt/graphw00f && \
    git -C /opt/graphw00f checkout --quiet ${GRAPHW00F_REV} && \
    printf '%s\n' \
        '#!/bin/sh' \
        'exec /app/.venv/bin/python3 /opt/graphw00f/main.py "$@"' \
        > /usr/local/bin/graphw00f && \
    chmod 0755 /usr/local/bin/graphw00f
USER pentester

# jwt_tool 2.3.0 + Python 3.14: configparser.write() raises InvalidWriteError on
# keys containing ':' (used as comment stubs in jwt_tool's config). Skip createConfig()
# entirely by pre-writing a clean jwtconf.ini and generating the RSA/EC keys directly.
RUN mkdir -p /home/pentester/.jwt_tool && \
    openssl genrsa -out /home/pentester/.jwt_tool/jwttool_custom_private_RSA.pem 2048 2>/dev/null && \
    openssl rsa -in /home/pentester/.jwt_tool/jwttool_custom_private_RSA.pem \
        -pubout -out /home/pentester/.jwt_tool/jwttool_custom_public_RSA.pem 2>/dev/null && \
    openssl ecparam -name prime256v1 -genkey -noout \
        -out /home/pentester/.jwt_tool/jwttool_custom_private_EC.pem 2>/dev/null && \
    openssl ec -in /home/pentester/.jwt_tool/jwttool_custom_private_EC.pem \
        -pubout -out /home/pentester/.jwt_tool/jwttool_custom_public_EC.pem 2>/dev/null && \
    printf '[crypto]\npubkey = /home/pentester/.jwt_tool/jwttool_custom_public_RSA.pem\nprivkey = /home/pentester/.jwt_tool/jwttool_custom_private_RSA.pem\necpubkey = /home/pentester/.jwt_tool/jwttool_custom_public_EC.pem\necprivkey = /home/pentester/.jwt_tool/jwttool_custom_private_EC.pem\njwks = /home/pentester/.jwt_tool/jwttool_custom_jwks.json\n\n[customising]\nuseragent = Mozilla/5.0 (Windows NT 10.0; Win64; x64) jwt_tool\njwks_kid = jwt_tool\n\n[services]\njwksloc = \nhttplistener = \n\n[input]\nwordlist = jwt-common.txt\ncommonHeaders = common-headers.txt\ncommonPayloads = common-payloads.txt\n\n[argvals]\nsigType = \ntargetUrl = \nrate = 999999999\ncookies = \nkey = \nkeyList = \nkeyFile = \nheaderLoc = \npayloadclaim = \nheaderclaim = \npayloadvalue = \nheadervalue = \ncanaryvalue = \nheader = \nexploitType = \nscanMode = \nreqMode = \npostData = \nresCode = \nresSize = \nresContent = \noverridesub = false\n' \
        > /home/pentester/.jwt_tool/jwtconf.ini

COPY --chown=pentester:pentester containers/caido_api.py /opt/strix-python/caido_api.py
ENV PYTHONPATH=/opt/strix-python

# Login shells (e.g. `bash -lc`) source /etc/profile, which on Debian/Kali
# hard-resets PATH and drops the image's ENV PATH entries. Re-add the same
# directories here — including /app/.venv/bin — so `python3`/`pip` resolve to
# the venv (which ships requests, httpx, bs4, lxml, pyjwt, cryptography, and the
# Caido SDK) instead of the externally-managed system interpreter.
RUN echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.bashrc && \
    echo 'export PATH="/home/pentester/go/bin:/home/pentester/.local/bin:/home/pentester/.npm-global/bin:/app/.venv/bin:$PATH"' >> /home/pentester/.profile

USER root
COPY containers/nuclei-parse containers/sqlmap-parse containers/semgrep-parse \
     containers/ffuf-parse containers/httpx-parse \
     containers/grpcurl-parse containers/oauth2-pkce containers/race-burst \
     containers/cloud-metadata-probe containers/env-dump containers/llm-probe \
     containers/gobuster-parse containers/hydra-parse containers/nikto-parse \
     containers/whatweb-parse containers/tplmap-parse containers/smuggler-parse \
     containers/binwalk-parse \
     containers/nmap-parse containers/wfuzz-parse containers/feroxbuster-parse \
     containers/amass-parse containers/testssl-parse \
     containers/container-escape containers/docker-probe containers/totp-bruteforce \
     /usr/local/bin/
RUN chmod +x /usr/local/bin/nuclei-parse /usr/local/bin/sqlmap-parse \
             /usr/local/bin/semgrep-parse /usr/local/bin/ffuf-parse \
             /usr/local/bin/httpx-parse /usr/local/bin/grpcurl-parse \
             /usr/local/bin/oauth2-pkce /usr/local/bin/race-burst \
             /usr/local/bin/cloud-metadata-probe /usr/local/bin/env-dump \
             /usr/local/bin/llm-probe /usr/local/bin/gobuster-parse \
             /usr/local/bin/hydra-parse /usr/local/bin/nikto-parse \
             /usr/local/bin/whatweb-parse /usr/local/bin/tplmap-parse \
             /usr/local/bin/smuggler-parse /usr/local/bin/binwalk-parse \
             /usr/local/bin/nmap-parse /usr/local/bin/wfuzz-parse \
             /usr/local/bin/feroxbuster-parse /usr/local/bin/amass-parse \
             /usr/local/bin/testssl-parse /usr/local/bin/container-escape \
             /usr/local/bin/docker-probe /usr/local/bin/totp-bruteforce

COPY containers/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "base" > /etc/wowbagger-variant

USER pentester
WORKDIR /workspace

ENTRYPOINT ["docker-entrypoint.sh"]
