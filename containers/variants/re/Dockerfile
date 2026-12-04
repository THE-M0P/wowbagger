# ============================================================================
# wowbagger-re — reverse engineering / binary exploitation layer.
#
# Thin variant on top of wowbagger-base: Ghidra, CodeQL, radare2, debuggers,
# qemu-user-static, AFL++, binwalk, and the Python 3.13 pwntools+angr venv
# (those two have no Python 3.14 wheels).
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-re .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/the-m0p/wowbagger-base
FROM ${BASE_IMAGE}

USER root

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gdb ltrace strace \
        radare2 \
        hashcat \
        afl++ \
        checksec \
        qemu-user-static \
        binwalk \
        python3.13 python3.13-venv && \
    rm -rf /var/lib/apt/lists/*

RUN setcap cap_sys_ptrace+eip $(which strace) && setcap cap_sys_ptrace+eip $(which ltrace)

ARG GHIDRA_VERSION=11.2.1
ARG GHIDRA_DATE=20241105
RUN set -eux; \
    curl -fsSL \
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
        -o /tmp/ghidra.zip; \
    unzip -q /tmp/ghidra.zip -d /opt/; \
    mv "/opt/ghidra_${GHIDRA_VERSION}_PUBLIC" /opt/ghidra; \
    rm /tmp/ghidra.zip; \
    ln -sf /opt/ghidra/support/analyzeHeadless /usr/local/bin/ghidra-headless; \
    chown -R pentester:pentester /opt/ghidra

ARG CODEQL_VERSION=2.19.4
RUN set -eux; \
    curl -fsSL \
        "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" \
        -o /tmp/codeql.zip; \
    unzip -q /tmp/codeql.zip -d /opt/; \
    ln -sf /opt/codeql/codeql /usr/local/bin/codeql; \
    rm /tmp/codeql.zip; \
    chown -R pentester:pentester /opt/codeql

# Binary exploitation venv (Python 3.13) — pwntools and angr have no Python
# 3.14 wheels; bitstring<4.0 pins pyvex to the API it expects (ConstBitStream
# removed in v4)
ARG PIP_PWNTOLS_VERSION=4.15.1
ARG PIP_ANGR_VERSION=10.0.7
RUN python3.13 -m venv /app/.venv313 && \
    /app/.venv313/bin/pip install --no-cache-dir pwntools==${PIP_PWNTOLS_VERSION} && \
    /app/.venv313/bin/pip install --no-cache-dir angr==${PIP_ANGR_VERSION} "bitstring<4.0"

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "re" > /etc/wowbagger-variant

USER pentester
WORKDIR /workspace
