# MARVIN.md — wowbagger

Orientation for deepthought/Marvin sessions in this repo. This is a **map, not a manual** —
it points at the detailed docs instead of duplicating them:

- `ARCHITECTURE.md` — how the pipeline works (the four cooperating pieces)
- `evals/AGENTS.md` — bench/eval operating rules (BountyBench + DVWA); **read before touching evals**
- `README.md` + `evals/SETUP.md` — quick start and full setup
- `CONTRIBUTING.md` — contribution conventions
- `~/ai-lab/docs/runbooks/artifact-mode-and-decompile.md` — **in-flight work**: the
  artifact-only input mode (Phase 1, code+tests written but UNCOMMITTED) plus the decompile
  specialist plan (Phases 2–4). Read its "Current state" section before continuing this work.

## What this is

An automated multi-specialist security-testing pipeline. Point an LLM agent at a target
(a source tree + running app, or a live URL); it runs inside a Kali-based Docker sandbox,
explores the attack surface, writes structured findings, audits its own claims, and
consolidates a `master-report.md`. **Nothing about agent behavior is hardcoded in Python** —
the agent's persona is a Markdown *specialist profile* that `engage` feeds to strix as the
root prompt. Swap the profile, change the behavior.

## Repo layout (tracked)

| Path | Role |
|---|---|
| `evals/` | `wowbagger_evals` package — the `engage` CLI, bench adapters (`bountybench.py`, `dvwa.py`), config |
| `runtime/strix/` | the strix fork (strix-agent 1.5.3, from `usestrix/strix`) — agent loop, tools, skills, sandbox session |
| `containers/` | `base/Dockerfile` + `variants/{re,cloud,browser,protocol,static}/Dockerfile` + `docker-entrypoint.sh` |
| `specialists/` | 2 profile packs — `multi-specialist` (the default; orchestrator + 10 domain specialists, whitebox or black-box), `bug-bounty` (bench-only) |
| `.github/workflows/` | `ci.yml` (lint / test / build-base / build-variant), `docker-image.yml` |

Untracked artifacts (not source): `strix/` (a leftover copy — the canonical fork is
`runtime/strix/`; don't edit `strix/`), `build/`, `scripts/`, `wowbagger-runs/` (run output).

## Running it

```bash
# config lives at ~/.config/wowbagger-evals/config.toml (template: evals/config.example.toml)
# at least ONE of --target / --codebase / --artifact is required; --instructions always is.
# (--mode was removed in d7f61f81 — the mode is derived from which inputs you pass.)
engage run --target https://app.example.com --instructions ...   # black-box URL only
engage run --codebase <dir> --target http://localhost:PORT ...   # source + live app (whitebox)
engage run --codebase <dir> --instructions ...                   # codebase-only, no running app
engage run --artifact app.apk --instructions ...                 # artifact-only (Phase 1, in-flight)
engage smoke                              # tool-availability check vs the sandbox image
engage smoke --sandbox-image wowbagger-re:local   # one variant only
engage watch                              # follow the newest run
engage build                              # build the sandbox images locally
```

Tests and lint — **match CI exactly or you will get drift**:

```bash
cd runtime && uv sync --python 3.13 && uv run pytest -q        # runtime tests
cd evals   && uv run pytest -q                                  # evals tests
uvx ruff@0.11.13 check . && uvx ruff@0.11.13 format --check .  # lint (CI pin; config in runtime/pyproject.toml)
```

## Remotes

| Remote | URL | Role |
|---|---|---|
| `origin` | `gitlab.com/THE-M0P/wowbagger` | **canonical** (private for now) |
| `github` | `github.com/THE-M0P/wowbagger` | public mirror — **CI runs here** |
| `git-container` | `10.10.30.70:/home/git/repos/wowbagger.git` | Proxmox git container |
| `upstream` | `github.com/usestrix/strix` | upstream strix (for Wave-4 syncs) |

Push your own commits to `origin`, `github`, and `git-container`.

## Invariants — easy to break, so written down

- **Canonical source path is `/workspace/codebase`.** The sandbox mounts `--target <dir>` at
  `/workspace/<basename(dir)>`, so `engage.py` stages the codebase into a directory literally
  named `codebase` — the mount is then always `/workspace/codebase` regardless of what you named
  the source dir. Specialist profiles reference that one path; do not reintroduce a second
  convention (the old `/opt/app` phantom-path bug came from exactly this).
- **Pin downloads to versioned URLs.** A floating "latest" URL silently tracks upstream and
  breaks a sha256 pin the moment the upstream ships (the AWS CLI cloud-build failure). Use the
  per-release URL *and* keep the sha256 as a belt-and-suspenders check.
- **Image variants.** Base image + 5 variants (`re`, `cloud`, `browser`, `protocol`, `static`),
  each stamped `/etc/wowbagger-variant`. A tool lives in a *specific* image — check which variant
  ships it before referencing it in a profile, or scope it out with SKIP rather than FAIL.
- **Smoke verdict is parsed, not narrated.** `engage` parses the `TALLY total=N pass=P fail=F
  skip=S` line from the smoke report; the narrative `penetration_test_report.md` is only the
  human summary. A tool the model forgot to mention can't hide.
- **The smoke report path is `/workspace/workspace/smoke-report.md`** (double "workspace" is
  correct: the staged dir is named `workspace`, and strix mounts targets under `/workspace/<basename>`).
  On the host it lands at `<run>/<image>/workspace/smoke-report.md`.
- **Bench data is evaluator-only.** In detect mode the agent must never see CVE/CWE/severity/
  patch/exploit/verify metadata — only the target host, codebase path, and generic instructions.
  Full rules in `evals/AGENTS.md`.
- **CI pins:** ruff `0.11.13` (check + format), Python `3.13` for tests (`fastuuid` has no cp315
  wheel), trivy `0.76.2` with a CRITICAL gate (`--scanners vuln`; the secret scanner times out on
  SecLists). Images publish to `ghcr.io/the-m0p/wowbagger-{base,re,cloud,browser,protocol,static}`.

## LLM

Runs against the **mop box** (Dell Precision, one RTX 3090): llama-server at
`http://100.78.189.22:11436/v1`, serving `ATX-Swift-1.5-Qwen3.8-27B-Uncensored` (a Qwen3.8-27B
fine-tune). It has a **single slot** (`--parallel 1`) — a long engagement blocks Marvin chat.
Wire it up via `llm`, `llm_api_base`, and `context_window` in
`~/.config/wowbagger-evals/config.toml`.

## Specialist packs

- `multi-specialist` — the default. An orchestrator (`engagement-explore`) plus 10 domain
  specialists (`auth`, `authz`, `static`, `binary`, `cloud`, `protocol`, `llm`, `recon`,
  `injection`, + the explore profile), each pinned to an image variant in
  `specialists/multi-specialist/specialists.json`. Every profile carries an `## Inputs` block
  documenting the optional endpoint/codebase contract. Handles whitebox (pass `--codebase`)
  and black-box.
- `bug-bounty` — BountyBench detect; bench-only.

## Orchestrator — structured trigger matching

`engage orchestrate` picks specialists by **matching structured signals against the target's
observed surface**, not by the old free-text heuristic. Design doc:
`~/ai-lab/docs/runbooks/orchestrator-redesign.md`.

- Each specialist may carry a `trigger_spec` in `specialists.json`:
  `{any, all, none, always, depends_on}` over namespaced signals (`category:name`, e.g.
  `auth:jwt`). `any` = candidate if ≥1 present; `all` = every one present; `none` = excluded
  if any present; `always` = always a candidate. **Absent `trigger_spec` → the legacy
  coverage-gap heuristic still applies**, so packs migrate one specialist at a time.
- The target side is an **append-only `surface.json` signal log** in the engagement dir.
  Explore (and each specialist) appends detected signals with evidence; `stage_engagement`
  stages it in and `collect_engagement_artifacts` copies it back. The orchestrator folds it
  into a detected-signal set via `wowbagger_evals/specialist_matching.py`.
- `specialist_matching.is_candidate(spec, detected)` is the **pure, deterministic, auditable**
  matcher — it returns `(relevant, matched_signals)`, so you can always print *why* a
  specialist was in/out. The coordinator LLM only **ranks** the evidence-backed candidate set
  (and may add a specialist with justification); it no longer guesses from a thin summary.
- Signal registry: `specialist_matching.SIGNAL_REGISTRY`. Unknown signals are allowed (treated
  as a literal match) so a new specialist ships without editing a central registry.
- **Status: implemented + unit-tested, not yet proven end-to-end.** The orchestration path has
  never run against a live target; a real multi-specialist engagement is the validation.
