# How wowbagger works

wowbagger is an **automated, multi-specialist security testing pipeline**. You point it at a
target (a source tree + running app, or a live URL), and it runs an LLM agent inside a
Kali-based Docker sandbox that explores the attack surface, writes structured findings,
audits its own claims, and consolidates everything into a `master-report.md` when done.

The whole system is four cooperating pieces:

```
┌─────────────────────────────────────────────────────────────────────────┐
│  evals/          the `engage` CLI — the outer loop                      │
│                   run / orchestrate / smoke / watch                     │
└──────────────┬──────────────────────────────────────────────────────────┘
               │ spawns `strix` subprocesses, stages workspaces,
               │ collects artifacts between rounds
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  runtime/      a fork of OpenAI's Strix agent (strix-agent 1.5.3)       │
│                   LLM agent loop, tools, skills, sandbox session        │
└──────────────┬──────────────────────────────────────────────────────────┘
               │ creates + drives a Docker container
               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  containers/   the sandbox image (ghcr.io/THE-M0P/wowbagger)            │
│                   Kali + ~60 pentest tools + Caido proxy + parsers      │
└─────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────┐
│  specialists/  Markdown profile packs — the *only* thing the agent sees │
│                   as its persona. Swap profiles, change behavior.       │
└─────────────────────────────────────────────────────────────────────────┘
```

Nothing in the agent's behavior is hardcoded in Python. The agent's "personality" — what to
test, in what order, what counts as a finding — is a Markdown file (a *specialist profile*)
that `engage` feeds to Strix as its root prompt.

---

## 1. The `engage` CLI (evals/)

`evals/` is a small Python package (`wowbagger-evals`, entry points `engage` and
`wowbagger-eval`) that implements the outer loop. It is deliberately thin: it stages
files, spawns `strix` as a subprocess, and moves artifacts around. All the agentic work
happens inside Strix.

### 1.1 Configuration

Every path and setting resolves with the priority **CLI flag > env var > config file >
auto-detect > default** (`evals/src/wowbagger_evals/config.py`). The config file is
`~/.config/wowbagger-evals/config.toml` (copy `evals/config.example.toml` to start).
Notable keys: `strix` (binary path), `specialist_pack` / `target_specialist_pack` /
`smoke_specialist_pack`, `sandbox_image`, `llm` / `llm_api_base` / `llm_api_key`,
`context_window`, `explore_turns`, `audit_turns`, `wrap_up_at_pressure`.

When installed editable from the repo, the specialist packs are auto-detected from the
repo layout (`specialists/bug-bounty`, `specialists/multi-specialist`,
`specialists/bug-bounty-target`).

### 1.2 `engage run` — the explore→audit chain

`run_chain()` (`evals/src/wowbagger_evals/engage.py`) is the core loop. Two modes:

- **whitebox** — `--codebase <dir>` + `--target <url>`: the agent gets the source tree
  mounted *and* HTTP access to the live app.
- **target** — `--target <url>` only: black-box (HackerOne program, CTF box, lab VM).

For each round `N` (up to `--rounds`):

1. **Explore.** A run dir `run-NNN-explore/` is created. `stage_engagement()` copies the
   engagement's `master-report.md` (or the pack's template), a fresh `run-additions.md`
   template, and `app-model.md` into `run-NNN-explore/workspace/engagement/` (chmod
   777/666 so the container's `pentester` user can write). The pack's
   `profiles/engagement-explore.md` is written out as a standalone profile file.
   `strix` is then spawned:

   ```
   strix -n --target <url> [--target <codebase>] --target <staged-engagement> \
          --instruction-file <instructions.md> --scan-mode standard --max-turns N
   ```

   with the profile injected via `STRIX_COMPACT_ROOT_PROMPT_FILE` and all LLM/sandbox
   settings passed as env vars (`STRIX_IMAGE`, `STRIX_LLM`, `LLM_API_BASE/KEY`,
   `STRIX_CONTEXT_WINDOW_TOKENS`, `STRIX_CONTEXT_WRAP_UP_PRESSURE`,
   `STRIX_INJECT_HEADERS`, `STRIX_BLOCK_HOSTS`, …). stdout/stderr stream to
   `strix.stdout.log` / `strix.stderr.log` so `tail -f` works mid-run.

   The explorer's deliverable is `run-additions.md`: `[pending-audit]` findings,
   anomalies, and open leads.

2. **Dry-run detection.** `_is_dry_run()` checks whether the explore produced any real
   `[pending-audit]` entries (ignoring unfilled template placeholders). If not, a streak
   counter increments; after `--stop-on-dry-runs` (default 2) consecutive dry runs the
   chain declares itself *saturated* and stops. This is the primary termination condition
   — `--rounds` is just a ceiling.

3. **Audit.** `run-NNN-audit/` runs the same way but with the pack's
   `profiles/audit-verify.md` profile and the *previous* `run-additions.md` staged in.
   The auditor re-tests each pending finding, confirms or refutes it, and updates
   `master-report.md` (confirmed findings, ruled-out surfaces, session history).

4. **Artifact collection.** `collect_engagement_artifacts()` copies the updated
   `run-additions.md` / `master-report.md` / `app-model.md` back into the engagement
   directory, so the next round starts with the accumulated knowledge.

Exit-code handling: `strix` return codes 0/2, or 1 with "Max turns" in the output, count
as a completed run (turn-limit exhaustion is normal, not a failure).

A desktop notification (`notify-send`) fires on completion, saturation, or abort.

### 1.3 `engage orchestrate` — multi-specialist outer loop

`run_orchestrate()` wraps `run_chain()` with an **LLM coordinator** that decides which
specialist to run next.

- The pack's `specialists.json` is the manifest: each key maps to an explorer/auditor
  profile pair plus a `description`, a `covers` list (attack-surface areas it owns), and
  `triggers`.
- Before each specialist, `_coordinator_call()` sends a single-shot prompt to an LLM
  (direct Anthropic API, or any OpenAI-compatible endpoint via `--llm-api-base`)
  containing: the full `master-report.md`, the list of already-exhausted specialists,
  **pre-computed coverage gaps** (each available specialist's `covers` items that are
  *not* present in the report's `## Ruled Out` section — this prevents the model from
  returning "done" prematurely), and the open `## Leads` from the last specialist.
  The model must reply with exactly one specialist key or `done`. Reasoning-model
  `think` blocks are stripped before parsing; an unknown key is treated as `done`.
- The chosen specialist is run through `run_chain()` with a **temp pack** whose
  `engagement-explore.md` / `audit-verify.md` are the specialist's own profiles, so the
  chain code is reused unchanged. `--rounds-per-specialist` caps its rounds;
  `--start-with` forces the first pick (e.g. on resume).
- State persists in `chain-state.json` (`exhausted`, `current`, `rounds_by_specialist`);
  an interrupted specialist is re-offered on the next invocation.

The shipped `specialists/multi-specialist` pack has 10 entries: the generic
`engagement-explore` first pass, then `auth`, `authz`, `static`, `binary`, `cloud`,
`protocol`, `llm`, `recon`, and `injection` (taint analysis) — each with a matching
auditor profile.

### 1.4 `engage smoke` — image verification

Runs the pack's `profiles/smoke-test.md` against the sandbox image with a loopback
target, and parses the verdict from Strix's native `penetration_test_report.md`
(PASS/FAIL). If the run hit context exhaustion before finishing (detected via a
`context_compaction_skip` / `no_summary_room` event in `audit.jsonl`), it stages the
partial report into the workspace and re-runs (up to `--max-smoke-loops`, default 5),
continuing where it left off. All loops accumulate in `smoke-master-report.md`.

### 1.5 `engage watch` — live dashboard

A Textual TUI (`evals/src/wowbagger_evals/watch.py`) that polls the engagement directory
every 2 seconds. It reads every `audit.jsonl` / `findings.sarif` under the chain and
renders a fixed status panel (specialist progress, coordinator history, turn count,
context-pressure bar, live finding counts derived from `master-report.md`) above a
scrollable full-history activity log. `q` quits, `f`/`G` follows the tail.

### 1.6 `wowbagger-eval` — benchmark adapter

A second, smaller CLI (`evals/src/wowbagger_evals/cli.py` + `bountybench.py`) adapts
**BountyBench** tasks to a Strix run: `plan` resolves a task's `metadata.json` /
`bounty_metadata.json` / codebase into a sanitized run-plan JSON (targets, scan mode,
model, sandbox image, compact bug-bounty profile), and `run --allow-execute` executes
the plan. This is the harness used to benchmark the pipeline against known-bug
corpora rather than live programs.

---

## 2. The Strix runtime (runtime/)

`runtime/` is a fork of OpenAI's **Strix** agent (`strix-agent` 1.5.3, Apache-2.0) — an
LLM agent built on the **OpenAI Agents SDK** (`openai-agents` 0.14.x, pinned; LiteLLM
for model routing, so any provider works: Anthropic, OpenAI, or a local server).
`engage` depends on this fork, not the PyPI package (see `evals/SETUP.md`:
`pip install -e ~/src/wowbagger/runtime/`).

### 2.1 The scan runner

`strix/core/runner.py::run_strix_scan()` is the top-level entry:

1. Creates a run dir under `~/strix-runs/` (or the configured location) with a state dir
   (`agents.json` snapshot + `agents.db` SQLite session store) — this is what makes
   `strix --resume <scan-id>` possible.
2. Brings up the **sandbox session** (`strix/runtime/session_manager.py`) — the Docker
   container from section 3 — mounting local sources (the codebase, the staged
   engagement workspace) into the container's `/workspace`.
3. Builds the **root agent** (`strix/agents/factory.py`): a `SandboxAgent` with a
   rendered system prompt (skills, scan mode, whitebox/diff flags, scope context) and
   the tool set below. `STRIX_COMPACT_ROOT_PROMPT_FILE` (set by `engage`) replaces the
   default root instructions with the specialist profile, wrapped in a
   *system-verified scope block* that the profile cannot override — the authorized
   targets are injected by the platform, not trusted from the prompt.
4. Runs the agent loop (`strix/core/execution.py::run_agent_loop`) with
   `ReportUsageHooks` (`strix/core/hooks.py`): these enforce the **turn budget**
   (graduated warnings at 70/85/95% of `--max-turns`), an optional **USD budget**, and
   the **context-pressure wrap-up** — when input tokens cross
   `STRIX_CONTEXT_WRAP_UP_PRESSURE` (default 0.85), an URGENT directive is injected
   every turn telling the agent to stop exploring and write its report. Context
   compaction (`strix/llm/compaction.py`) summarizes old history before the window
   fills; the model's context window is resolved from LiteLLM metadata
   (`strix/llm/context_budget.py`).
5. On exit it tears down the sandbox, snapshots the coordinator, and records
   `scan_end`. Every run also emits `penetration_test_report.md` (executive report) and
   `findings.sarif`.

The agent can spawn **child agents** (`strix/tools/agents_graph/`, `AgentCoordinator`
in `strix/core/agents.py`) — e.g. to parallelize deep dives — and communicate with them
via message-passing tools; sessions are persisted in `agents.db` so a crashed child can
be respawned on resume.

### 2.2 Tools

Registered in `strix/agents/factory.py`; every tool result is size-bounded
(`strix/tools/output_store.py` — oversized output is spilled to a file in the sandbox
and only a path + preview enter the LLM history) and audited to `audit.jsonl`:

| Area | Tools |
|------|-------|
| Shell & files | `shell` (exec in the sandbox), `apply_patch`, `view_image` |
| Lifecycle | `finish_scan` (writes the report; the only way a non-interactive run ends cleanly), `respond_to_user` (interactive mode) |
| Reasoning | `think`, `todo` (task list), `notes`, `coverage` (surface-coverage tracking), `threat_model` |
| Reporting | `create_vulnerability_report`, `create_dependency_report`, `get_report`, `list_reports` |
| Proxy (Caido) | `list_requests`, `repeat_request`, `view_request`, `scope_rules`, `list_sitemap`, `view_sitemap_entry` |
| Multi-agent | `create_agent`, `send_message_to_agent`, `wait_for_agents`, `view_agent_graph`, `agent_finish`, `stop_agent` |
| Misc | `web_search` (Tavily / SearXNG), `load_skill` (lazy-loads a skill doc into context) |

### 2.3 Skills

`strix/skills/` holds ~60 Markdown skill documents (tooling guides, per-vulnerability
playbooks — IDOR, SSRF, race conditions, prompt injection…; cloud, framework, and
scan-mode skills). The agent loads them on demand via `load_skill`, which keeps the
system prompt small while making deep methodology available.

### 2.4 Audit trail & interfaces

Every run writes `audit.jsonl` — one JSON line per event: `scan_start`, `llm_start`
(turns), `tool_start`/`tool_end`/`tool_error` (with previews and durations), context
compaction events, `scan_end`. `engage watch` and the smoke-test verdict logic both
consume this file.

Strix also ships its own interfaces (not used by `engage`, but part of the fork): a Go
TUI sidecar (`strix/interface/tui/`, built by `runtime/Makefile`), a web viewer
(React frontend + FastAPI server, `strix/interface/viewer/`) with PDF report export,
and telemetry (PostHog/scarf, disabled by `engage` via `STRIX_TELEMETRY=0`).

---

## 3. The sandbox image (containers/)

`containers/Dockerfile` is a two-stage build on **Kali rolling** (digest-pinned):

- **Builder stage** compiles the Go tools (httpx, katana, cvemap, gospider, interactsh,
  govulncheck, grpcurl, waybackurls, gau, dnsx, hakrawler, kxss, amass) so the Go
  toolchain never reaches the runtime image.
- **Runtime stage** installs the rest: nmap/sqlmap/nuclei/subfinder/naabu/ffuf/nikto,
  RE tooling (gdb, strace, ltrace, radare2, ghidra-headless, checksec, binwalk,
  qemu-user-static, afl++), static analysis (semgrep, codeql, trivy, trufflehog,
  gitleaks, bandit, retire), cloud (aws cli, kubectl, pacu, scoutsuite), protocol
  clients (grpcurl, mosquitto, redis-tools, swaks), brute-force (hydra, medusa,
  hashcat), a headless Chromium for `agent-browser`, Caido, Python venvs, SecLists, and
  the `<tool>-parse` wrapper scripts.

The image generates its own MITM CA at build time (`/app/certs/ca.p12`), and
`docker-entrypoint.sh` does the per-run boot:

1. If `STRIX_HOST_UID` is set, re-maps the `pentester` user to the host UID (via
   `setpriv`) so files the agent writes into bind-mounted host directories are
   owned by you, not root.
2. Starts **caido-cli** on port 48080 with that CA and waits for the API.
3. Sets system-wide proxy env (`http_proxy`/`https_proxy` → 127.0.0.1:48080) in
   `/etc/profile.d`, `/etc/environment`, `.bashrc`, `.zshrc`, and `wgetrc`, and adds
   the CA to the browser's NSS trust store — so *every* tool the agent runs, including
   `curl` and `python requests`, goes through the Caido proxy and gets recorded in the
   proxy's request log (which the agent can query via the proxy tools).
4. `exec "$@"` — the keep-alive command.

### 3.1 The patched Docker client

`strix/runtime/docker_client.py` subclasses the SDK's `DockerSandboxClient` (pinned to
`openai-agents==0.14.6`) because the SDK doesn't expose the knobs this image needs:

- **Preserves the image's ENTRYPOINT** — the SDK normally overrides the entrypoint with
  `tail`, which would skip `docker-entrypoint.sh` (and Caido would never start).
  Instead it passes `tail -f /dev/null` as the *command*, so the entrypoint runs setup
  and then keeps the container alive.
- Adds `NET_ADMIN`/`NET_RAW`/`SYS_PTRACE` capabilities + `seccomp:unconfined` (needed
  by `nmap -sS`, strace/ltrace/gdb).
- Maps `host.docker.internal → host-gateway` so the agent can reach apps running on the
  host.
- `STRIX_BLOCK_HOSTS` null-routes domains (→ 0.0.0.0) — the mechanism behind
  `engage --block-host` for out-of-scope domains.
- `STRIX_DOCKER_SANDBOX_NETWORK` switches to a named or `host` network (with matching
  port-resolution behavior in `StrixDockerSandboxSession`).
- Optional cgroup caps (`STRIX_SANDBOX_MEM_LIMIT`, `_SHM_SIZE`, `_CPUS`, `_PIDS_LIMIT`)
  and a **default-on bounded json-file log** (50MB × 3 files) so a runaway tool can't
  fill the host disk.
- Read-only bind mount of a host `nuclei-templates` clone if
  `STRIX_NUCLEI_TEMPLATES_HOST_PATH` is set; bind mounts for local sources
  (the codebase, the staged engagement dir).

### 3.2 The `<tool>-parse` wrappers

Raw scanner output is huge and burns context. Every major tool has a companion script
(`nmap-parse`, `sqlmap-parse`, `ffuf-parse`, `semgrep-parse`, `nuclei-parse`, …) that
reduces its output to a compact JSON summary (10–20× smaller). The specialist profiles
instruct the agent to use them. Custom probes ship too: `race-burst`, `llm-probe`,
`env-dump`, `container-escape`, `docker-probe`, `oauth2-pkce`, `totp-bruteforce`.

### 3.3 CI

`.github/workflows/docker-image.yml` rebuilds and pushes the image to
`ghcr.io/THE-M0P/wowbagger` on any push touching `containers/` (tags: `latest` on
main, `sha-<short>`, version tags), with GHA layer caching, linux/amd64 only.

---

## 4. Specialist packs (specialists/)

A pack is a directory of **Markdown files only** — no code. Three ships:

| Pack | Used by | Contents |
|------|---------|----------|
| `bug-bounty/` | `engage run --mode whitebox` | `engagement-explore.md` + `audit-verify.md` (+ `detect-compact.md` for benchmarks), templates, `AGENTS.md` |
| `bug-bounty-target/` | `engage run --mode target` | explorer + auditor for black-box, templates incl. `instructions.md` (scope, out-of-scope, test accounts, program notes) |
| `multi-specialist/` | `engage orchestrate` + `smoke` | 9 domain explorer/auditor pairs + `smoke-test.md` + `specialists.json` |

An explorer profile defines: the mission, the **attacker boundary** (what it may/may
not do — e.g. "you may send state-changing requests, do not destroy the instance"),
its **chain position** (what it receives from prior specialists, what it produces),
and a **required loop** — a concrete, step-by-step procedure with exact commands
(katana crawl, arjun param discovery, jwt_tool checks, interactsh OOB, …). An auditor
profile defines verification criteria per finding class and how to update
`master-report.md`.

The shared document flow between sessions is what makes the chain work:

```
instructions.md ──┐
                  ├─► explorer ──► run-additions.md  ([pending-audit] findings + leads)
app-model.md ─────┘                    │
                                       ▼
                              auditor ──► master-report.md (confirmed / ruled-out / anomalies)
                                       └─► app-model.md updated (inherited app understanding)
```

Each session reads what the previous one wrote and never re-derives it; the
`app-model.md` (auth mechanism, identity/resource model, route map) is the persistent
"understanding of the application" that compounds across the whole engagement.

---

## 5. A full run, end to end

```
$ engage orchestrate --mode whitebox --codebase ~/src/myapp --target http://localhost:3000 \
      --instructions ~/engagements/myapp/instructions.md \
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001

1. engage resolves config (pack, image, LLM) and loads specialists.json
2. coordinator LLM call → picks "engagement-explore" (the generalist first pass)
3. for each round of that specialist:
     a. stage master-report/app-model/run-additions into run-NNN-explore/workspace/engagement
     b. spawn strix → Docker container (wowbagger image, codebase + workspace mounted,
        Caido proxy up, all traffic proxied)
     c. agent: reads engagement docs → maps surface (katana/arjun/kxss) → tests
        (sqlmap, ffuf, nuclei, manual curl, browser) → writes run-additions.md
        → finish_scan → penetration_test_report.md + findings.sarif
     d. engage collects run-additions.md back into the chain dir
     e. dry-run check: no [pending-audit] items? streak++ → stop after 2
     f. audit run: auditor re-tests each pending finding, updates master-report.md
4. coordinator call again with the updated master-report + coverage gaps
   → next specialist (e.g. "auth") … repeat until "done" or all exhausted
5. chain-state.json + master-report.md + per-run dirs remain in the engagement dir
   (watch it live with: engage watch <engagement dir>)
```

Outputs for an engagement:

```
~/wowbagger-runs/engagements/myapp/chain-001/
  run-001-explore/          manifest.json, strix.stdout.log, strix_runs/ (audit.jsonl,
                            penetration_test_report.md, findings.sarif, workspace/)
  run-001-audit/
  run-002-explore/ …
  master-report.md          ← the consolidated deliverable
  run-additions.md          ← latest explore's handoff
  app-model.md              ← accumulated application model
  chain-state.json          ← orchestration state (exhausted specialists, resume point)
```

---

## 6. Design notes & gotchas

- **Profiles are the API.** To change what the agent does, edit Markdown — no code.
  That's why the repo keeps zero agent logic in Python; `engage` is plumbing.
- **Two independent budgets.** `--max-turns` is a hard turn ceiling;
  `--wrap-up-at-pressure` is the one that actually matters on tool-heavy runs, because
  the context window fills long before the turn limit. Tune it per model
  (0.75 for more write-up headroom, 0.90 to squeeze in exploration).
- **Claude models need the `anthropic/` prefix** in `llm` — a bare `claude-*` name
  routes through the OpenAI client and fails.
- **The SDK pin is load-bearing.** `strix/runtime/docker_client.py` verbatim-copies
  `DockerSandboxClient._create_container` from `openai-agents==0.14.6`; bumping the SDK
  requires re-merging that body.
- **Soft failures are normal.** `strix` exiting 1 with "Max turns" is a completed run;
  the chain continues to the audit phase.
- **Everything is resumable.** Strix sessions persist in `agents.db` (resume a single
  scan with `strix --resume <id>`); the orchestration loop persists in
  `chain-state.json` (an interrupted specialist is re-offered); the smoke test loops
  with the prior report staged when context runs out.
- **Telemetry is off by default under engage** (`STRIX_TELEMETRY=0`, `DO_NOT_TRACK=1`,
  `SCARF_NO_ANALYTICS=true`).

## 7. Repo layout

```
wowbagger/
  containers/                 Kali Dockerfile, docker-entrypoint.sh, <tool>-parse scripts
  runtime/                    strix-agent fork (agent loop, tools, skills, TUI, viewer)
    Makefile                  builds the Go TUI sidecar
  evals/                      wowbagger-evals package: engage CLI, watch TUI,
                              bountybench adapter, config, tests
    config.example.toml
    SETUP.md                  full setup guide
  specialists/                profile packs (bug-bounty, bug-bounty-target, multi-specialist)
  .github/workflows/          docker-image.yml → GHCR
```

---

## 8. Improvement opportunities

*Audit of 2026-11-19, focused on two pain points: (a) the long dead time between
steps, and (b) the ~1-hour image build.*

### 8.1 Where the time actually goes between steps

The single most important structural fact: **every round is a cold start.** Each
explore or audit run spawns a fresh `strix` process, which creates a fresh Docker
container, runs the full entrypoint, bootstraps Caido, does an LLM preflight, and
only then starts the agent. Teardown kills the container at the end of the run
(`session_manager.cleanup`), so nothing carries over to the next round. The per-round
fixed cost, in order of occurrence:

| # | Step | Where | Cost |
|---|------|-------|------|
| 1 | Python startup + heavy imports (agents SDK, litellm, caido_sdk_client, docker) | `strix/interface/main.py` → `strix/llm/warmup.py` | ~2–5 s (partially hidden by the import-warmup thread, but the preflight below blocks on it) |
| 2 | **Model preflight** — a real `"Reply with just 'OK'"` LLM round trip, ×2 if a dedupe model is configured | `strix/interface/main.py::warm_up_llm` → `strix/interface/scan_setup.py::preflight_model_connection` | 5–30+ s per round (more for reasoning models). Pure overhead: engage already proved the model works in the previous round |
| 3 | Container create + `docker-entrypoint.sh`: UID remap with `chown -R /home/pentester` (several GB of tooling: go/bin, .npm-global, tools/, .tree-sitter), Caido start + readiness poll (up to 30 s), `sleep 2`, `certutil` NSS trust-DB rebuild | `containers/docker-entrypoint.sh` | ~15–45 s |
| 4 | Caido bootstrap: `loginAsGuest` retry loop, SDK `connect()`, project create, intercept-disable, tamper rules (3+ GraphQL calls per injected header) | `strix/runtime/caido_bootstrap.py` | ~2–10 s |
| 5 | MCP server connections (fail-open, but each unresponsive configured server adds its full timeout) | `strix/core/runner.py` | 0–30 s |
| 6 | First agent turn: model cold start until the first tool call | `strix/core/execution.py` | ~5–30 s |

So a typical round pays **~1–3 minutes of overhead before the agent does useful
work**. A 5-round chain pays that 10× (explore + audit each); an orchestration over
several specialists pays it dozens of times. That is the "long time to move from one
step to another."

Two secondary observations:

- **The audit on a dry explore is a near-no-op that still pays the full cost.** The
  auditor profiles say "if all three lists are empty, write a one-line note and call
  `finish_scan`" — but the chain still runs a complete container + preflight + agent
  cycle for it (`run_chain` in `evals/src/wowbagger_evals/engage.py` only stops after
  *two* consecutive dry runs, and audits in between).
- **Each run gets a fresh Caido project, so the auditor cannot see the explorer's
  traffic.** The explorer's request history dies with its container; the auditor
  re-derives everything from `run-additions.md` text instead of replaying against the
  actual captured requests. This is a functional loss, not just a speed one.

### 8.2 Quick wins (small changes, no architecture change)

1. **Skip the model preflight after the first round.** Add e.g.
   `STRIX_SKIP_MODEL_PREFLIGHT=1`; `engage` sets it for rounds ≥ 2 of a chain (and for
   every specialist after the first in an orchestration). The preflight's real job —
   catching a misconfigured model — only matters once per engagement. Saves 5–30+ s
   per round.
2. **Skip the audit when the explore was dry.** In `run_chain`, when `_is_dry_run()`
   is true and the streak hasn't reached `--stop-on-dry-runs`, don't launch the audit
   run — record the dry round in `master-report.md`'s session history instead. On a
   saturating target this roughly halves the number of container cycles. (Keep the
   final confirmation audit on the round that *trips* the stop threshold, if desired.)
3. **Bake the NSS trust DB into the image at build time.** The CA is generated during
   the image build and never changes afterwards, yet the entrypoint recreates
   `~/.pki/nssdb` with `certutil -N`/`-A` on every container start. Do it once in the
   Dockerfile; drop it from the entrypoint.
4. **Drop the `sleep 2` after Caido readiness** in `docker-entrypoint.sh` — the
   readiness loop already confirmed the GraphQL API is serving.
5. **Make the post-run `sudo chmod -R a+rX` conditional.** When `STRIX_HOST_UID`
   remapping is active, files are already owned by the host user; the recursive chmod
   is only needed for runs where it isn't.
6. **Bound MCP connection attempts** (short default timeout, connect in parallel)
   so a dead configured server can't stall every run start.

### 8.3 Persistent sandbox per engagement (the big win)

**One long-lived container per engagement chain (or per specialist), not one per
run.** This attacks rows 3–4 of the table above directly, and fixes the lost-proxy-
history problem for free.

Design:

- The runtime fork already labels containers (`strix-run-id`) and caches sessions per
  `scan_id` (`strix/runtime/session_manager.py::_SESSION_CACHE`). Add a **session key**
  concept: `STRIX_SESSION_KEY` (e.g. a hash of the engagement dir, set by `engage`)
  plus `STRIX_ATTACH_CONTAINER=<id>` for cross-process adoption.
- `engage` starts the chain by creating the container as today. For each subsequent
  run it passes the same session key; `session_manager.create_or_reuse` finds the
  running container by label, adopts it (new SDK session, same container — the
  entrypoint has already run, so Caido is up and the trust store exists), and performs
  a **reset**: swap the `/workspace/engagement` bind mount for the newly staged one,
  create a fresh Caido project (or clear the request log), optionally wipe `/tmp` and
  agent scratch dirs via a small `reset` exec script.
- Teardown happens at chain/orchestration end, or on crash: `engage` start prunes
  orphans matching the engagement label with a TTL (e.g. > 24 h). `engage watch` can
  show the container's age/state.
- **Guards:** cap container age (recreate after N runs or H hours) to bound memory
  growth and drift; fresh `/workspace` mount per run is the state-isolation contract;
  the auditor now inherits the explorer's Caido request history via the shared proxy
  (or an exported request log copied into the engagement dir).

Expected effect: round-to-round overhead drops from ~1–3 min to ~10–30 s (adopt +
reset + first turn), and the smoke-test continuation loops (§1.4) get the same benefit.

Simpler interim variant if cross-process adoption feels too invasive: have `engage`
run one `strix` process per *specialist* (not per round) and pass each round's profile
as a new instruction — the SDK session machinery already supports resume + injected
instructions (`strix/core/runner.py`, `resume_instruction`).

### 8.4 Splitting the image (the ~1-hour build)

Why the current build is slow, from `containers/Dockerfile`:

- `apt-get upgrade -y` on `kalilinux/kali-rolling` changes on *every* build (rolling
  distro), invalidating every layer below it. `KALI_TAG` is pinned in name only —
  it's set to `latest`, not a digest.
- Unpinned downloads: gitleaks and websocat are resolved via the GitHub API
  `latest` release at build time; npm uses `@latest` in several places; pipx installs
  are unpinned. Any upstream release busts the cache and makes builds
  non-reproducible.
- Heavy blobs, all in one image: Ghidra (~300 MB), CodeQL (~200 MB), SecLists, AWS
  CLI, kubectl, Chromium, radare2, afl++, qemu-user-static, hashcat, plus a 300 MB+
  Ghidra/CodeQL/venv tail — including a second Python 3.13 venv for pwntools+angr.
- 13 `go install` compiles in the builder stage, 8 pipx envs, 9 npm global packages,
  6 git clones.

Three options, in increasing ambition:

**A. Layered images, built on demand (recommended).**

```
wowbagger-base        Kali + apt core + CA + entrypoint + *-parse + Caido
                      + web-generalist tools (nmap, sqlmap, nuclei, ffuf, httpx,
                      katana, subfinder, naabu, nikto, feroxbuster, …)
├── wowbagger-re      ghidra, codeql, radare2, gdb/strace/ltrace, qemu-user-static,
│                     afl++, binwalk, pwntools+angr venv
├── wowbagger-cloud   awscli, kubectl, pacu, scoutsuite, cloud_enum
├── wowbagger-browser chromium + agent-browser
├── wowbagger-protocol grpcurl, websocat, mosquitto, redis-tools, swaks, ldap-utils
└── wowbagger-static  semgrep, trivy, trufflehog, gitleaks, govulncheck, ast-grep,
                      tree-sitter parsers
```

- Each variant is a thin `FROM wowbagger-base` layer — a cold build of a variant is
  minutes, not an hour; the base rebuilds rarely (only when its apt/tool set changes).
- `specialists.json` gains an optional `image` field (or a pack-level mapping):
  `engagement-explore`/`recon`/`auth`/`authz`/`injection`/`llm` → base (+browser);
  `static` → base+static; `binary` → base+re; `cloud` → base+cloud;
  `protocol` → base+protocol. `engage` resolves the image per specialist, and a
  missing image triggers an on-demand build (or `engage build --for <specialists>`
  to pre-build what an orchestration will need).
- CI: build the base when `containers/base/**` changes; build only the variants whose
  inputs changed; push all to GHCR. The existing workflow already has GHA layer
  caching, so cross-build reuse works out of the box.
- Trade-off: N images to manage and pull; a specialist that wanders outside its domain
  hits a missing tool (mitigated: the agent can `pip install` / `apt-get` in the
  sandbox as it does today, and the base covers the common path).

**B. Single image + build hygiene (if image sprawl is undesirable).**

- Pin the base to a digest; drop `apt-get upgrade` (or gate it behind an explicit
  base-refresh step).
- Pin every `@latest` / GitHub-API-`latest` (gitleaks, websocat, npm, pipx).
- Move the big immutable blobs (Ghidra, CodeQL, SecLists, venvs) to the *bottom* of
  the file so tool tweaks above them don't invalidate them.
- Add BuildKit cache mounts for `go mod`, pip, and npm caches for local builds (CI
  already caches; local rebuilds currently don't).
- Expected: ~30–40 min cold → ~10 min warm-local, still one monolith.

**C. One base image + lazy tool install (middle ground).**

Keep a single slim base image; a `toolkit` helper in the entrypoint installs the
specialist's toolset on first use from a pre-fetched cache volume (wheels/tarballs
mounted read-only from the host, so installs are offline and fast). First use costs
minutes; no image proliferation; worst UX of the three because the first specialist
of each kind pays the install inside the run.

Recommendation: **A, with B's hygiene applied to every layer regardless.**

### 8.5 Other pipeline improvements

- **Parallelize independent specialists** in `orchestrate` (`--parallel N`, opt-in,
  default 1): the coordinator picks a batch of non-conflicting specialists, each gets
  its own container. Watch for shared-target contention (test accounts, rate limits,
  state-changing requests) — keep it opt-in at 2–3.
- **Speculative pre-warm:** while the current round's audit is finishing, start the
  next round's container early. With §8.3 this becomes "pre-adopt/reset ahead of
  time" and hides most of the remaining dead time.
- **Persist Caido request logs across runs** (export to the engagement dir at
  teardown) — even without §8.3 this gives auditors and later specialists the
  explorer's actual traffic.
- **`engage run --resume`:** today a failed round aborts the whole chain with no way
  to continue; orchestrate has `chain-state.json` resume but plain `run` doesn't.
  Record per-round state and let a failed/interrupted chain pick up from the last
  completed round.
- **Surface the overhead in `engage watch`:** add a phase-timing panel (container up,
  Caido ready, preflight done, first turn) per run. Making the dead time visible is
  what makes all of the above tunable.
- **Smoke-test loops** (§1.4) inherit every benefit from §8.3 — continuation loops
  currently pay the full cold start again.
- **BountyBench adapter** (`evals/src/wowbagger_evals/bountybench.py`) flows through
  the same `strix` invocation, so all of the above apply to benchmark runs too;
  benchmark variance from per-run cold starts is a real measurement artifact worth
  removing.
