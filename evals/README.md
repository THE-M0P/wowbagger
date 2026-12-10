# wowbagger-evals

Automated multi-specialist security testing pipeline. Runs explore→audit chains against any
target — whitebox (source + container), live H1 programs, CTF boxes, or lab VMs —
dispatching domain specialists driven by an LLM coordinator.

## Setup

**1. Clone the repo**
```bash
git clone https://github.com/THE-M0P/wowbagger ~/src/wowbagger
```
Contains the Dockerfile, this evals package, and all specialist packs in one place.

**2. Get the sandbox image**

Pull from GHCR (fastest):
```bash
docker pull ghcr.io/THE-M0P/wowbagger:latest
```

Or build locally (base image; variants on top via `engage build` — first build takes
~30 min, layers cache on rebuild):
```bash
cd ~/src/wowbagger && docker build -t wowbagger-sandbox:local -f containers/base/Dockerfile .
```

**3. Install this package**
```bash
pip install -e ~/src/wowbagger/evals/
```
This installs the `engage` CLI and its dependencies (`rich`, `textual`, `strix-agent`).

**4. Configure**
```bash
mkdir -p ~/.config/wowbagger-evals
cp ~/src/wowbagger/evals/config.example.toml ~/.config/wowbagger-evals/config.toml
# Edit: set specialist_pack, sandbox_image, and your LLM at minimum
```

## Commands

### Verify the image works
```bash
engage smoke
```
Runs all tools against a loopback target inside the container. Exits 0 if everything passes.
Report lands in `~/wowbagger-runs/smoke/smoke-<timestamp>/smoke-master-report.md`.
With `--max-smoke-loops N` (default 5) it loops if the context runs out mid-test, picking up where it left off.

### Whitebox — source code + running container

The mode is derived from the inputs: `--target` (URL), `--codebase` (source tree), or
`--artifact` (APK/firmware) — at least one required; `--instructions` always is.

```bash
engage run \
    --codebase ~/src/myapp \
    --target http://localhost:3000 \
    --instructions ~/engagements/myapp/instructions.md \
    --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \
    --rounds 5 --stop-on-dry-runs 2 \
    --llm anthropic/claude-sonnet-5-5
```

### Multi-specialist orchestration
```bash
engage orchestrate \
    --codebase ~/src/myapp \
    --target http://localhost:3000 \
    --instructions ~/engagements/myapp/instructions.md \
    --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \
    --rounds-per-specialist 5 \
    --llm anthropic/claude-sonnet-5-5
```
Runs **surface-triage** first — it classifies the target (web / artifact / source) and
records the dispatch signals — then the LLM coordinator picks each next specialist from
those signals, repeating until exhausted.

### Black-box target (H1, CTF, lab)
```bash
engage run \
    --target https://app.example.com \
    --instructions ~/programs/example/instructions.md \
    --engagement ~/wowbagger-runs/engagements/example/chain-001 \
    --llm anthropic/claude-sonnet-5-5
```

### Artifact-only (APK / firmware) or source-only
```bash
engage run --artifact ~/samples/app.apk \
    --instructions ~/engagements/samples/instructions.md
engage run --codebase ~/src/myapp \
    --instructions ~/engagements/myapp/instructions.md   # no running app
```
The artifact is wrapped and mounted at `/workspace/artifact/<name>` in the sandbox.

### List specialists / run one directly
```bash
engage specialists                    # keys, images, trigger rules, profile checks
engage run --specialist decompile --artifact ~/samples/firmware.bin \
    --instructions ~/engagements/samples/instructions.md
```
`--specialist KEY` runs that specialist's explorer+auditor chain with no coordinator
(same mechanism orchestrate uses internally; resolves the specialist's image too).

### Watch a running engagement
```bash
engage watch ~/wowbagger-runs/engagements/example/chain-001
```
Textual TUI: status panel (turn, context pressure, findings) + scrollable full-history activity log.
Keybindings: `q` quit · `f`/`G` follow tail · trackpad or ↑↓/Page Up/Down to scroll back.

### Pause / resume a long run
```bash
engage pause     # stop the newest engagement after its current explore+audit round
engage resume    # clear the pause and pick it back up from the last completed round
```
A clean alternative to Ctrl-C (which hard-kills mid-round and can orphan the
sandbox container). `pause` drops a `PAUSE` token in the engagement dir; the chain
checks it at a loop boundary — after the current round, or between specialists under
`orchestrate` — and stops without leaving anything half-done. `resume` clears the
token and re-runs the saved invocation recipe (the CLI argv, secrets stripped) with
`--resume`, restoring the round count and dry-run streak. Both auto-pick the newest
engagement; pass `--engagement <chain-dir>` to target a specific one (e.g. when two
are running). A specialist mid-dry-run resumes with its streak intact, so a
"go until dry" run still terminates correctly after a pause.

## Configuration

All paths can be set in `~/.config/wowbagger-evals/config.toml` (see `config.example.toml`)
or via environment variables:

| Env var | Config key | What it sets |
|---------|------------|--------------|
| `STRIX_BIN` | `strix` | Path to strix binary (auto-detected if strix is in PATH) |
| `ENGAGE_SPECIALIST_PACK` | `specialist_pack` | Default specialist profiles (run + orchestrate) |
| `ENGAGE_SMOKE_SPECIALIST_PACK` | `smoke_specialist_pack` | Smoke-test specialist profiles (defaults to `specialist_pack` if unset) |
| `ENGAGE_SANDBOX_IMAGE` | `sandbox_image` | Docker image for every run |
| `LLM_API_KEY` | — | API key (Anthropic or proxy) |
| `LLM_API_BASE` | — | API base URL (for local models / liteLLM proxy) |

## Specialist packs

A specialist pack is a directory with:
```
profiles/
  engagement-explore.md   ← generic explorer profile
  audit-verify.md         ← generic auditor profile
  auth-specialist.md      ← domain specialist profiles
  audit-auth.md           ← matching auditor profiles
  ...
specialists.json          ← maps specialist keys → profile pairs + descriptions
templates/
  master-report.md
  run-additions.md
```

`specialists.json` drives `engage orchestrate` — the coordinator reads it to decide
which specialist to run next.

A rendered **specialist catalog** (every specialist's domain + trigger signals) is staged
from it into each run at `/workspace/engagement/specialist-catalog.md`. `surface-triage`
reads that catalog to map the observed surface onto the specialists that should handle it,
and reports the mapping to the orchestrator. The catalog is rendered fresh on every stage,
so a newly added specialist appears automatically — no profile edit required.

## Repo structure

```
wowbagger/
  containers/            ← Dockerfile + parser scripts (nmap-parse, etc.)
  evals/                 ← this package
    src/wowbagger_evals/
      config.py          ← central path resolution (env > config file > default)
      engage.py          ← engage run / orchestrate / smoke
    config.example.toml
    SETUP.md
  specialists/           ← specialist packs
    multi-specialist/    ← the default pack (whitebox or black-box; run + orchestrate + smoke)
    bug-bounty/          ← BountyBench (bench-only)
  .github/
    workflows/
      docker-image.yml   ← builds and pushes image to GHCR
```
