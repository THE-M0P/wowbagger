# ============================================================================
# wowbagger-browser — browser automation layer.
#
# Thin variant on top of wowbagger-base: Chromium + agent-browser (pinned) plus
# the profile.d env plumbing agent-browser needs in login shells.
#
#   docker build -t ghcr.io/THE-M0P/wowbagger-browser .   (repo root context)
# ============================================================================
ARG BASE_IMAGE=ghcr.io/the-m0p/wowbagger-base
FROM ${BASE_IMAGE}

USER root
RUN apt-get update && \
    apt-get install -y --no-install-recommends chromium fonts-liberation && \
    rm -rf /var/lib/apt/lists/*

ARG NPM_AGENT_BROWSER_VERSION=0.38.1
ENV NPM_CONFIG_PREFIX=/home/pentester/.npm-global
RUN mkdir -p /home/pentester/.npm-global

RUN --mount=type=cache,target=/home/pentester/.npm \
    npm install -g agent-browser@${NPM_AGENT_BROWSER_VERSION} && \
    npm cache clean --force && \
    # installed as root; pentester must own it (doctor chmods the platform
    # binary at build time and would hit EPERM otherwise)
    chown -R pentester:pentester /home/pentester/.npm-global

ENV AGENT_BROWSER_EXECUTABLE_PATH=/usr/bin/chromium
ENV AGENT_BROWSER_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
ENV AGENT_BROWSER_ARGS="--disable-blink-features=AutomationControlled,--no-first-run,--no-default-browser-check,--lang=en-US"
ENV AGENT_BROWSER_SCREENSHOT_DIR=/workspace/.agent-browser-screenshots
ENV AGENT_BROWSER_IDLE_TIMEOUT_MS=180000
ENV AGENT_BROWSER_CA_CERT=/app/certs/ca.crt
RUN set -eux; \
    { \
        for var in AGENT_BROWSER_EXECUTABLE_PATH AGENT_BROWSER_USER_AGENT \
                   AGENT_BROWSER_ARGS AGENT_BROWSER_SCREENSHOT_DIR \
                   AGENT_BROWSER_IDLE_TIMEOUT_MS AGENT_BROWSER_CA_CERT; do \
            eval "value=\${$var}"; \
            printf 'export %s="${%s:-%s}"\n' "$var" "$var" "$value"; \
        done; \
    } > /tmp/agent-browser.sh; \
    install -m 0644 /tmp/agent-browser.sh /etc/profile.d/agent-browser.sh; \
    rm /tmp/agent-browser.sh; \
    env -i bash -lc 'test "${AGENT_BROWSER_IDLE_TIMEOUT_MS}" = "180000"'

# Variant marker — the smoke test reads this to scope its required tool list.
RUN echo "browser" > /etc/wowbagger-variant

USER pentester
RUN /home/pentester/.npm-global/bin/agent-browser doctor --offline --quick

WORKDIR /workspace
