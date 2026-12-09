# ============================================================================
# wowbagger-re — reverse engineering / binary exploitation layer.
#
# Thin variant on top of wowbagger-base: Ghidra, CodeQL, radare2, debuggers,
# qemu-user-static, AFL++, binwalk, and the Python 3.13 pwntools+angr venv
# (those two have no Python 3.14 wheels). Plus the firmware/APK extraction
# kit: apktool + jadx (APK), sasquatch + mtd-utils/u-boot tools + the
# firmware filesystem helpers (jefferson, ubi-reader, vmlinux-to-elf). Plus
# runtime emulation: cross-libc sysroots (arm64/armhf/mips) so qemu-user-static
# runs DYNAMICALLY linked firmware binaries, and gdb-multiarch to debug them.
#
# Layer order matters (docker builds are sequential): expensive + immutable
# layers sit at the bottom, volatile ones on top. New tooling is appended as
# small separate layers so a version bump rebuilds only that layer.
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

# --- firmware / APK extraction kit (appended top layers, volatile-last) ---

# Flash-image readers: MTD/NAND images and U-Boot image + env parsing.
# liblzo2-dev + python3.13-dev: headers for minilzo, which vmlinux-to-elf
# compiles at install time against the 3.13 venv.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        mtd-utils u-boot-tools liblzo2-dev python3.13-dev make && \
    rm -rf /var/lib/apt/lists/*

# Firmware filesystem helpers in the existing venv (separate layer so the
# pwntools/angr install above stays cache-hit): jefferson reads JFFS2,
# ubi-reader reads UBIFS, vmlinux-to-elf recovers symbols from stripped
# kernel binaries for Ghidra.
ARG PIP_JEFFERSON_VERSION=0.4.8
ARG PIP_VMLINUX_TO_ELF_VERSION=1.4.0
ARG PIP_UBI_READER_VERSION=0.8.16
RUN set -eux; \
    /app/.venv313/bin/pip install --no-cache-dir \
        jefferson==${PIP_JEFFERSON_VERSION} \
        vmlinux-to-elf==${PIP_VMLINUX_TO_ELF_VERSION} \
        ubi-reader==${PIP_UBI_READER_VERSION}; \
    # The base image only puts /app/.venv/bin on PATH — symlink the firmware
    # tools' console scripts into /usr/local/bin so the agent can call them.
    for script in jefferson vmlinux-to-elf kallsyms-finder vmlinuz-decompressor \
                  ubireader_extract_files ubireader_extract_images \
                  ubireader_list_files ubireader_utils_info \
                  ubireader_display_blocks ubireader_display_info; do \
        if [ -x "/app/.venv313/bin/${script}" ]; then \
            ln -sf "/app/.venv313/bin/${script}" "/usr/local/bin/${script}"; \
        fi; \
    done

# APK toolchain: apktool (resources + smali) and jadx (DEX → Java). Versioned
# download URLs + sha256 pins per the repo invariant — a floating "latest"
# URL breaks the pin the moment upstream ships.
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
ARG APKTOOL_VERSION=3.0.3
ARG APKTOOL_SHA256=dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423
RUN set -eux; \
    curl -fsSL \
        "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
        -o /tmp/jadx.zip; \
    echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
    unzip -q /tmp/jadx.zip -d /opt/jadx; \
    rm /tmp/jadx.zip; \
    printf '#!/bin/sh\nexec /opt/jadx/bin/jadx "$@"\n' > /usr/local/bin/jadx; \
    chmod +x /usr/local/bin/jadx; \
    curl -fsSL \
        "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
        -o /opt/apktool.jar; \
    echo "${APKTOOL_SHA256}  /opt/apktool.jar" | sha256sum -c -; \
    printf '#!/bin/sh\nexec java -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool; \
    chmod +x /usr/local/bin/apktool; \
    jadx --version; apktool --version

# sasquatch — extracts vendor-patched squashfs (non-standard LZMA/xz/rle) that
# stock unsquashfs rejects. Built from a pinned commit of M-Tarantino's
# Sasquatch-Universal-Builder (compiles devttys0/sasquatch against squashfs
# 4.3 sources with fixes for modern GCC; devttys0/sasquatch itself is frozen
# at bd864a1b, 2021-03-25). The builder prints the install command on Linux
# rather than running it, so we copy the binary ourselves.
ARG SQUASH_BUILDER_SHA=0670c33baea224950ae849705f1611ff947c9d9e
RUN set -eux; \
    git clone https://github.com/M-Tarantino/Sasquatch-Universal-Builder.git /tmp/sqb; \
    cd /tmp/sqb && git checkout ${SQUASH_BUILDER_SHA}; \
    python3 SASQUATCH_UNIVERSAL_BUILDER.py; \
    cp /tmp/sqb/sasquatch_rc1_build/sasquatch_binary /usr/local/bin/sasquatch; \
    chmod 755 /usr/local/bin/sasquatch; \
    sasquatch --help > /dev/null 2>&1 || sasquatch 2>&1 | head -3; \
    rm -rf /tmp/sqb /var/lib/apt/lists/*

# Runtime emulation completion: multiarch sysroots so qemu-user-static can
# run DYNAMICALLY linked arm/arm64 binaries — the foundation for binary-re's
# exploit ladder (pwntools/angr/ROPgadget driving a real runtime), and for
# audit-binary reproducing exploits instead of just crashes. gdb-multiarch
# debugs qemu-user processes (qemu -g <port> + target remote). ROPgadget is
# symlinked from the exploitation venv (the base only puts /app/.venv on
# PATH). Verified in-image: qemu-aarch64 -L /usr/aarch64-linux-gnu
# /usr/aarch64-linux-gnu/lib/libc.so.6 prints its version.
# MIPS cross-libc is NOT in the Kali archive — MIPS artifacts need a
# sysroot fetched separately (noted in the binary-re profile).
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libc6-arm64-cross libc6-armhf-cross gdb-multiarch && \
    rm -rf /var/lib/apt/lists/* && \
    ln -sf /app/.venv313/bin/ROPgadget /usr/local/bin/ROPgadget

# MIPS sysroots: Kali's archive ships no mips cross-libc (Debian dropped the
# packages from sid — MIPS is being phased out — but they remain in the
# trixie pool under cross-toolchain-base-mipsen). Fetch the pinned .debs
# (_all = pure sysroot data; no dependency resolution) and extract with
# dpkg -x. Verified in-image: qemu-mipsel/mips -L <sysroot> libc.so.6 prints
# its version. mipsn32el skipped — the n32 ABI is not a firmware target.
# Sysroot paths: /usr/mips-linux-gnu, /usr/mipsel-linux-gnu,
# /usr/mips64el-linux-gnuabi64.
ARG MIPS_CROSS_VERSION=2.40-5cross1
ARG MIPS_CROSS_MIPS_SHA256=08c21369c28d46e4fb6a560c2e5f0d91556690d90432992dbe3d611a688efd80
ARG MIPS_CROSS_MIPSEL_SHA256=6f2973ab4b79a106283920e70de0dca3ba293fb21731603455d6138d632707e5
ARG MIPS_CROSS_MIPS64EL_SHA256=2d18f4f67845b963065411d10b88d3e49c34b6cf506da7973e26dac805b95bff
RUN set -eux; \
    base="https://deb.debian.org/debian/pool/main/c/cross-toolchain-base-mipsen"; \
    for entry in "mips ${MIPS_CROSS_MIPS_SHA256}" \
                 "mipsel ${MIPS_CROSS_MIPSEL_SHA256}" \
                 "mips64el ${MIPS_CROSS_MIPS64EL_SHA256}"; do \
        set -- $entry; arch=$1; sha=$2; \
        curl -fsSL "${base}/libc6-${arch}-cross_${MIPS_CROSS_VERSION}_all.deb" \
            -o "/tmp/libc6-${arch}-cross.deb"; \
        echo "${sha}  /tmp/libc6-${arch}-cross.deb" | sha256sum -c -; \
        dpkg -x "/tmp/libc6-${arch}-cross.deb" /; \
        rm "/tmp/libc6-${arch}-cross.deb"; \
    done

# Variant marker — the smoke test reads this to scope its required tool list.
# Kept last so it is the only layer rebuilt by any of the layers above.
RUN echo "re" > /etc/wowbagger-variant

USER pentester
WORKDIR /workspace
