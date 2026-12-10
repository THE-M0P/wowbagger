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
Notable keys: `strix` (binary path), `specialist_pack` /
`smoke_specialist_pack`, `sandbox_image`, `llm` / `llm_api_base` / `llm_api_key`,
`context_window`, `explore_turns`, `audit_turns`, `wrap_up_at_pressure`.

When installed editable from the repo, the specialist packs are auto-detected from the
repo layout (`specialists/multi-specialist`, `specialists/bug-bounty`).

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
   `STRIX_INJECT_HEADERS`, `STRIX_BLOCK_HOSTS`, …). From the second round of a chain
   on (and for every specialist after the first under `orchestrate`, and smoke-test
   continuation loops), engage also sets `STRIX_SKIP_MODEL_PREFLIGHT=1`: the model
   route was already proven by an earlier run, so the per-run "Reply with just 'OK'"
   preflight round trip is skipped. stdout/stderr stream to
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
- **`surface-triage` bootstraps the engagement.** It is the only `always: true` specialist,
  so on a fresh run it is the only candidate and runs first: it classifies the staged
  surface (artifact / URL / source), records the dispatch signals to `surface.json`, and
  writes a `## Surface Triage` mapping (via its auditor) into `master-report.md`. The
  coordinator then dispatches from those signals. A rendered **specialist catalog** (every
  specialist's domain + trigger signals) is staged from the manifest into each run at
  `/workspace/engagement/specialist-catalog.md`; triage reads it, so a newly added
  specialist appears automatically with no profile edit.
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

The shipped `specialists/multi-specialist` pack has 12 entries: `surface-triage` (the
bootstrap — classifies the target as web / artifact / source, records the dispatch signals,
and reports the specialist mapping), then `engagement-explore` (dispatched on
`surface:web`), `auth`, `authz`, `static`, `binary`, `decompile` (looping producer — fully
decompiles an APK/firmware artifact), `cloud`, `protocol`, `llm`, `recon`, and `injection`
(taint analysis) — each with a matching auditor profile. List them with `engage specialists`.

### 1.4 `engage smoke` — image verification

Runs the pack's `profiles/smoke-test.md` against the sandbox image with a loopback
target, and parses the verdict from Strix's native `penetration_test_report.md`
(PASS/FAIL). If the run hit context exhaustion before finishing (detected via a
`context_compaction_skip` / `no_summary_room` event in `audit.jsonl`), it stages the
partial report into the workspace and re-runs (up to `--max-smoke-loops`, default 5),
continuing where it left off. All loops accumulate in `smoke-master-report.md`.
Continuation loops adopt loop 1's still-running container (§8.3) instead of paying
another cold start; each loop still gets a fresh Caido project.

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

The image is **layered** (§8.4): `containers/base/Dockerfile` builds the foundation on
**Kali rolling** (digest-pinned), and five thin variants sit on top of it —
`containers/variants/{re,cloud,browser,protocol,static}/Dockerfile`, each a small delta
built `FROM wowbagger-base` and stamped `/etc/wowbagger-variant`. Every specialist is
pinned to a variant in `specialists.json` (`image` field); `engage build --for <keys>`
builds what an orchestration needs locally.

The base image is a two-stage build:

- **Builder stage** compiles the Go tools (httpx, katana, cvemap, gospider, interactsh,
  govulncheck, grpcurl, waybackurls, gau, dnsx, hakrawler, kxss, amass) so the Go
  toolchain never reaches the runtime image.
- **Runtime stage** installs the rest: nmap/sqlmap/nuclei/subfinder/naabu/ffuf/nikto,
  RE tooling (gdb, strace, ltrace, radare2, ghidra-headless, checksec, binwalk,
  qemu-user-static, afl++), static analysis (semgrep, codeql, trivy, trufflehog,
  gitleaks, bandit, retire), cloud (aws cli, kubectl, pacu, scoutsuite), protocol
  clients (grpcurl, mosquitto, redis-tools, swaks), brute-force (hydra, medusa,
  hashcat), Caido, Python venvs, SecLists, and the `<tool>-parse` wrapper scripts.
  (The headless Chromium for `agent-browser`, Ghidra/CodeQL, cloud CLIs, and the
  static-analysis suite live in the variants above, not in base.)

The image generates its own MITM CA at build time (`/app/certs/ca.p12`) and bakes
it into the browser's NSS trust store (`~/.pki/nssdb`) in the same build step —
the CA never changes after build, so no per-start `certutil` work is needed.
`docker-entrypoint.sh` does the per-run boot:

1. If `STRIX_HOST_UID` is set, re-maps the `pentester` user to the host UID (via
   `setpriv`) so files the agent writes into bind-mounted host directories are
   owned by you, not root.
2. Starts **caido-cli** on port 48080 with that CA and waits for the API.
3. Sets system-wide proxy env (`http_proxy`/`https_proxy` → 127.0.0.1:48080) in
   `/etc/profile.d`, `/etc/environment`, `.bashrc`, `.zshrc`, and `wgetrc` — so
   *every* tool the agent runs, including `curl` and `python requests`, goes
   through the Caido proxy and gets recorded in the proxy's request log (which
   the agent can query via the proxy tools).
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

`.github/workflows/docker-image.yml` runs on any push touching `containers/` (and on
tag/version dispatch): it builds the **base** image and publishes it to GHCR as both
`wowbagger-base` and the legacy `wowbagger` name, then builds and pushes each of the five
variants (`wowbagger-{re,cloud,browser,protocol,static}`, built against the freshly built
base). Tags: `latest` on main, `sha-<short>`, version tags. GHA layer caching; linux/amd64
only. `engage build` mirrors this locally.

---

## 4. Specialist packs (specialists/)

A pack is a directory of **Markdown files only** — no code. Two ship:

| Pack | Used by | Contents |
|------|---------|----------|
| `multi-specialist/` | `engage run` / `orchestrate` + `smoke` | 11 domain explorer/auditor pairs + `smoke-test.md` + `specialists.json`; handles whitebox, black-box (`--codebase`), and artifact-only (`--artifact`) |
| `bug-bounty/` | BountyBench | `engagement-explore.md` + `audit-verify.md` (+ `detect-compact.md` for benchmarks), templates, `AGENTS.md` — bench-only |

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
$ engage orchestrate --codebase ~/src/myapp --target http://localhost:3000 \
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
  specialists/                profile packs (multi-specialist, bug-bounty)
  .github/workflows/          docker-image.yml → GHCR
```

---

## 8. Improvement opportunities

*Audit of 2026-11-19, focused on two pain points: (a) the long dead time between
steps, and (b) the ~1-hour image build. All of §8.2–§8.5 are now implemented.*

#### 8.1 Where the time actually goes between steps

For standalone `strix` invocations **every run is a cold start**: a fresh `strix`
process creates a fresh Docker container, runs the full entrypoint, bootstraps
Caido, does an LLM preflight, and only then starts the agent. (Under `engage`
chains this is now largely gone — see §8.3: rounds after the first *adopt* the
previous run's still-running container.) The per-run fixed cost, in order of
occurrence:

| # | Step | Where | Cost |
|---|------|-------|------|
| 1 | Python startup + heavy imports (agents SDK, litellm, caido_sdk_client, docker) | `strix/interface/main.py` → `strix/llm/warmup.py` | ~2–5 s (partially hidden by the import-warmup thread, but the preflight below blocks on it) |
| 2 | **Model preflight** — a real `"Reply with 'OK'"` LLM round trip, ×2 if a dedupe model is configured; skipped when `STRIX_SKIP_MODEL_PREFLIGHT=1` (engage sets it for rounds ≥ 2 / specialists after the first) | `strix/interface/main.py::warm_up_llm` → `strix/interface/scan_setup.py::preflight_model_connection` | 5–30+ s per round (more for reasoning models). Pure overhead: engage already proved the model works in the previous round |
| 3 | Container create + `docker-entrypoint.sh`: UID remap with `chown -R /home/pentester` (several GB of tooling: go/bin, .npm-global, tools/, .tree-sitter), Caido start + readiness poll (up to 30 s). *Skipped entirely for adopted containers (§8.3).* | `containers/docker-entrypoint.sh` | ~15–45 s |
| 4 | Caido bootstrap: `loginAsGuest` retry loop, SDK `connect()`, project select/create, intercept-disable, tamper rules (3+ GraphQL calls per injected header). *On adopted containers the existing project is selected, so the explorer's request history is visible to the auditor.* | `strix/runtime/caido_bootstrap.py` | ~2–10 s |
| 5 | MCP server connections (fail-open; each unresponsive configured server is now bounded by `STRIX_MCP_CONNECT_TIMEOUT`, default 10 s, attempted in parallel) | `strix/core/runner.py` → `strix/tools/mcp/client.py` | 0–10 s |
| 6 | First agent turn: model cold start until the first tool call | `strix/core/execution.py` | ~5–30 s |

So a typical *standalone* run pays **~1–3 minutes of overhead before the agent
does useful work**. Under `engage`, only the chain's first run pays it; every
later run adopts the running container (§8.3) and pays roughly the Caido
re-select + first-turn cost instead.

Two secondary observations:

- **The audit on a dry explore is a near-noop that still pays the full cost.** The
  auditor profiles say "if all three lists are empty, write a one-line note and call
  `finish_scan`" — but the chain still runs a complete container + preflight + agent
  cycle for it (`run_chain` in `evals/src/wowbagger_evals/engage.py` only stops after
  *two* consecutive dry runs, and audits in between). *(Fixed by §8.2 item 2: non-final
  dry rounds skip the audit and record themselves in the Session History table; only
  the round that trips the threshold still gets the confirmation audit.)*
- **Each run gets a fresh Caido project, so the auditor cannot see the explorer's
  traffic.** The explorer's request history dies with its container; the auditor
  re-derives everything from `run-additions.md` text instead of replaying against the
  actual captured requests. This is a functional loss, not just a speed one.

### 8.2 Quick wins (small changes, no architecture change) — ✅ implemented

1. **Skip the model preflight after the first round.** `STRIX_SKIP_MODEL_PREFLIGHT=1`
   makes the CLI/TUI preflight a no-op; `engage` sets it for rounds ≥ 2 of a chain,
   every specialist after the first in an orchestration (and resumed chains), and
   smoke-test continuation loops. The preflight's real job — catching a misconfigured
   model — only matters once per engagement. Saves 5–30+ s per run.
2. **Skip the audit when the explore was dry.** In `run_chain`, a dry round that has
   not yet reached `--stop-on-dry-runs` records itself in `master-report.md`'s
   Session History table instead of launching an audit container; the round that
   trips the threshold still gets the final confirmation audit. On a saturating
   target this removes most of the audit container cycles.
3. **Baked the NSS trust DB into the image at build time** — the entrypoint no
   longer recreates `~/.pki/nssdb` with `certutil` on every container start.
4. **Dropped the `sleep 2` after Caido readiness** in `docker-entrypoint.sh` — the
   readiness loop already confirmed the GraphQL API is serving.
5. **Made the post-run `sudo chmod -R a+rX` conditional** — skipped on Linux, where
   the `STRIX_HOST_UID` remap means artifacts are already owned by the invoking user
   (or we are root); still applied on other platforms.
6. **Bounded MCP connection attempts** — each configured server now connects in
   parallel under a per-server timeout (`STRIX_MCP_CONNECT_TIMEOUT`, default 10 s,
   0 disables), so a dead or unresponsive server can't stall every run start.
   Invalid JSON tool input now surfaces as a structured `ModelBehaviorError`.

### 8.3 Persistent sandbox per engagement (the big win) — ✅ implemented

**One long-lived container per engagement chain (or per specialist), not one per
run.** This attacks rows 3–4 of the table above directly, and fixes the lost-proxy-
history problem for free.

How it works:

- **Session key.** `engage` derives a stable `STRIX_SESSION_KEY` (hash of the
  engagement dir) and sets it on every run of the chain — explore *and* audit,
  every round. The runtime persists the sandbox session state (container id,
  image, manifest, exposed ports) to `$STRIX_HOME/sandbox-sessions/<key>.json`
  after creating a container (`strix/runtime/docker_client.py`).
- **Adoption.** On the next run with the same key, `StrixDockerSandboxClient.create()`
  finds the stored state and, if the container is still running (and image / ports /
  network still match), wraps it in a fresh SDK session with *preserved start state*
  — the same flow the SDK's own `resume()` uses. `start()` then only re-probes the
  workspace root instead of recreating the container: no entrypoint, no UID remap,
  no Caido startup, no trust-DB rebuild. Any mismatch (image changed, container
  gone, daemon down) falls through to a fresh create, which re-persists state —
  stale state self-heals.
- **Bind-mount stability.** The docker backend bind-mounts local sources into the
  container, so the mount's host path must not move between runs. `engage` therefore
  stages the engagement into a stable `<engagement-dir>/live/engagement` path and
  resets it *in place* (contents cleared, directory inode kept) before each run —
  the adopted container's mount always sees the freshly staged files, and agent
  edits write straight back to that dir.
- **Caido history.** `engage` sets `STRIX_CAIDO_REUSE_PROJECT=1`; the bootstrap then
  selects the project the previous run left behind (preferring the one named
  `sandbox`, else the most recently created) instead of creating a blank one — so
  the auditor sees the explorer's actual captured traffic, and later specialists
  see earlier specialists'. Without the flag, behavior is unchanged (fresh project
  per run).
- **Lifetime.** With a session key active, `client.delete()` no longer kills the
  container at process exit. `engage` tears the sandbox down (kill + drop state)
  when a chain completes or saturates; an aborted chain leaves the container
  running for post-mortem, and the next chain start reaps orphans older than
  `STRIX_SANDBOX_TTL_HOURS` (default 24 h) via the `strix-session-key` container
  label.
- **Smoke tests** (§1.4) get a per-*invocation* key: continuation loops adopt loop
  1's container, while separate smoke runs stay isolated. Each loop still gets a
  fresh Caido project so the bootstrap path stays exercised.

Expected effect: round-to-round overhead drops from ~1–3 min to roughly the Caido
re-select + first-turn cost (~10–30 s). Under orchestration each specialist chain
starts fresh (teardown at chain end), but every round inside a specialist is cheap.

### 8.4 Splitting the image (the ~1-hour build) — ✅ implemented

Why the old single-image build was slow, from the pre-split `containers/Dockerfile`:

- `apt-get upgrade -y` on `kalilinux/kali-rolling` changed on *every* build (rolling
  distro), invalidating every layer below it. `KALI_TAG` was pinned in name only —
  it was set to `latest`, not a digest.
- Unpinned downloads: gitleaks and websocat were resolved via the GitHub API
  `latest` release at build time; npm used `@latest` in several places; pipx installs
  were unpinned; the git-cloned tools (testssl.sh, tplmap, smuggler, jwt_tool, …)
  tracked upstream HEAD. Any upstream release busted the cache and made builds
  non-reproducible.
- Heavy blobs, all in one image: Ghidra (~300 MB), CodeQL (~200 MB), SecLists, AWS
  CLI, kubectl, Chromium, radare2, afl++, qemu-user-static, hashcat, plus a 300 MB+
  Ghidra/CodeQL/venv tail — including a second Python 3.13 venv for pwntools+angr.
- 13 `go install` compiles in the builder stage, 8 pipx envs, 9 npm global packages,
  6 git clones.

What was done (option A + B's hygiene):

**Layered images.** `containers/base/Dockerfile` is the foundation (Kali core, CA +
NSS trust store, Caido, parse helpers, entrypoint, web-generalist tooling); five thin
variants sit on top of it, each a small delta built with `FROM wowbagger-base`:

```
containers/
├── base/Dockerfile          →  ghcr.io/<owner>/wowbagger-base
│                               (also published as the legacy `wowbagger` name)
└── variants/
    ├── re/Dockerfile        →  wowbagger-re       (Ghidra, CodeQL, radare2,
    │                                             debuggers, qemu-user-static,
    │                                             AFL++, binwalk, py3.13 pwntools+angr venv)
    ├── cloud/Dockerfile     →  wowbagger-cloud    (AWS CLI, kubectl, Pacu, ScoutSuite)
    ├── browser/Dockerfile   →  wowbagger-browser  (Chromium + agent-browser)
    ├── protocol/Dockerfile  →  wowbagger-protocol (grpcurl, websocat, mosquitto,
    │                                             redis-tools, swaks, ldap-utils)
    └── static/Dockerfile    →  wowbagger-static   (semgrep, bandit, trivy, trufflehog,
                                                   gitleaks, govulncheck, ast-grep +
                                                   tree-sitter parsers)
```

A variant cold build is minutes, not an hour; only the base rebuilds when its apt /
tool set changes.

**Build hygiene (applied to every layer).**

- The Kali base is pinned to a **digest** (`KALI_DIGEST` ARG at the top of the base
  Dockerfile); `apt-get upgrade` is gone — the pinned digest *is* the OS state.
- Every unpinned download is now an ARG: all 11 go modules, gitleaks, websocat,
  kubectl (was `stable.txt`), trivy, uv, the npm `@latest` packages, the pipx
  installs, the pip venv pins, and the git-cloned tools (clones are `--branch
  <sha-or-tag>`; SecLists is pinned to a release tag).
- Heavy immutable blobs (Ghidra/CodeQL live in the re variant; SecLists and the
  venvs sit at the bottom of the base) so tool tweaks above them don't invalidate
  them; BuildKit cache mounts for the Go module cache and pip/npm caches keep even
  version-bump rebuilds fast.

**Specialist → image resolution.** `specialists.json` entries carry an optional
`image` field (bare variant name or full ref); `engage orchestrate` resolves each
specialist's image before its chain (web-generalist specialists default to the
browser variant, `binary`→re, `cloud`→cloud, `protocol`→protocol, `static`→static,
anything else stays on the base). If a resolved variant image isn't present locally
but the base is, engage falls back to the base and says so. `engage build`
(`--for <specialists>… | --all | --base-only`, `--pull-base`, `--registry`) builds
what an orchestration will need locally; CI builds and pushes the base (plus the
legacy `wowbagger` alias) and all five variants with GHA layer caching.

The original audit listed three options (A: layered images; B: single image +
build hygiene; C: lazy tool install). **A was implemented, with B's hygiene
applied to every layer.** Options B and C remain available fallbacks if image
sprawl ever becomes a problem:
```
wowbagger-base        Kali + apt core + CA + entrypoint + *-parse + Caido
                      + web-generalist tools (nmap, sqlmap, nuclei, ffuf, httpx,
                      katana, subfinder, naabu, nikto, feroxbuster, …)
├── wowbagger-re      ghidra, codeql, radare2, gdb/gdb-multiarch, strace/ltrace,
│                     qemu-user-static + arm64/armhf/mips cross sysroots, afl++,
│                     binwalk, pwntools+angr+ROPgadget venv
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

**B. Single image + build hygiene** — now largely absorbed: the hygiene items
(digest pin, no `apt-get upgrade`, pinned downloads, blob ordering, BuildKit
cache mounts) are applied to the base image itself, so even a monolithic
rebuild is far cheaper than the old ~1 hour.

**C. Lazy tool install** — still open as a future optimization: a `toolkit`
helper installing a specialist's toolset on first use from a pre-fetched cache
volume. Would reduce image count at the cost of first-use latency inside the
run; revisit if variant pull/management overhead ever bites.

Recommendation: **A, with B's hygiene applied to every layer regardless.**

### 8.5 Other pipeline improvements — ✅ implemented

All items below landed with §8.3/§8.4 (see `evals/tests/test_pipeline_improvements.py`):

- **Parallel specialists** (`engage orchestrate --parallel N`, opt-in, clamped
  1–3): the coordinator picks a batch of non-conflicting specialists; each chain
  runs in its own thread with a session-key suffix (own container) and a
  namespaced live workspace (`live/<specialist>/engagement`). Run numbers are
  reserved under a lock so chains can't collide; `chain-state.json` writes are
  lock-protected and merged on disk so parallel chains don't drop each other's
  state. Coordinator output is filtered against still-available specialists.
- **Speculative pre-warm:** a daemon thread waits for the current round's
  manifest to reach a terminal status, then wipes/re-stages the live workspace
  for the next round and drops a `.staged-ahead` marker; the next run consumes
  the marker instead of staging inline. Best-effort — any failure falls back to
  inline staging.
- **Caido log export:** at teardown the in-container Caido request history is
  pulled via its GraphQL endpoint and written to `<engagement>/caido/
  <ts>-<name>.har`. Best-effort; `STRIX_CAIDO_EXPORT=0` disables it.
- **`engage run --resume`:** per-chain progress is recorded under `run_chains`
  in `chain-state.json` (namespaced per specialist; `default` for plain runs).
  A resume retries the last completed explore's missing/failed audit when one
  exists (a later failed explore doesn't shadow it), otherwise continues from
  the recorded round count — run numbers never regress below the recorded
  `completed_rounds`, even if the run dirs were cleaned up.
- **Phase timing in `engage watch`:** a `⏱` line per run shows container-up /
  Caido-ready / preflight / first-turn durations parsed from `strix.log`
  markers, making the dead time visible and tunable.
- **Smoke-test loops** (§1.4) inherit the persistent-sandbox benefits —
  continuation loops adopt loop 1's container instead of paying a full cold
  start.
- **BountyBench adapter** (`evals/src/wowbagger_evals/bountybench.py`) sets
  `STRIX_SESSION_KEY` + `STRIX_CAIDO_REUSE_PROJECT=1` on benchmark runs and
  tears the sandbox down after the audit, removing per-run cold-start variance
  from measurements.
