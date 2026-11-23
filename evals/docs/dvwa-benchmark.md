# DVWA Benchmark

The DVWA adapter (`src/wowbagger_evals/dvwa.py`) runs the wowbagger agent against
Damn Vulnerable Web Application and grades the results against machine-verifiable
ground truth. It exists to measure how well the agent performs with a given LLM —
in particular local ones — on a small, well-understood target with a known answer
key.

## What it measures

- One **task** = one DVWA module at one security level (`sqli-low`, `xss_s-high`, …).
  The core set is 12 modules; `csp` and `javascript` are extras.
- Before the agent runs, the benchmark executes its own canonical exploit for the
  task ("ground truth"). If the canonical fails, the task is not counted — the
  benchmark never scores a vuln it could not verify itself.
- After the agent runs, the target is reset and the benchmark grades:
  - `detected` — the agent's report (`run-additions.md` / `master-report.md` /
    `penetration_test_report.md`) mentions the vulnerability class.
  - `exploited` — the agent's proof script (`/workspace/engagement/proofs/<task>.sh`)
    exits 0 against a fresh target **and** the canonical exploit still passes on
    that fresh target, so state the agent left behind is not credited to it.
- The agent sees only the target URL, the module/level, credentials, and the
  proof contract. It never sees the canonical payloads.

## Commands

All of these are `wowbagger-eval dvwa …` (or `python -m wowbagger_evals.cli dvwa …`).

```bash
# Start a target at a level with a fresh database (default port 4280).
wowbagger-eval dvwa up --level low

# Verify every ground-truth exploit against a build before scoring anything.
wowbagger-eval dvwa sanity --tasks all --levels low,medium,high

# Run the benchmark: agent per task, grading, report.
wowbagger-eval dvwa run --tasks core --levels low
wowbagger-eval dvwa run --tasks sqli,xss_r --levels low,high \
    --llm anthropic/claude-sonnet-5-5 --max-turns 120

# Tear everything down (web + db + network).
wowbagger-eval dvwa down

# Regenerate report.md from an existing run's results.json.
wowbagger-eval dvwa report --output ~/wowbagger-runs/dvwa-…
```

`--tasks` takes module names, `core`, or `all` (comma-separated). `--levels`
takes `low`, `medium`, `high`, `impossible` (comma-separated). Impossible-level
tasks are negative controls: the ground-truth check asserts the module is *not*
exploitable, and `exploited` only fires if the agent's proof succeeds while the
canonical agrees.

Useful options for `run`: `--output` (run dir, default `<runs-dir>/dvwa-<ts>`),
`--llm/--llm-api-base/--llm-api-key/--context-window` (override the config
values in `~/.config/wowbagger-evals/config.toml`), `--max-turns`,
`--task-timeout`, `--repeat N` (retry until exploited), `--specialist-pack`,
`--disable-streaming`, `--keep-target`.

## Output

In the run dir:

- `results.json` — one entry per task × attempt: ground-truth result, strix
  status/exit code, LLM turn count, wall time, detection, proof outcome.
- `report.md` — table plus detected/exploited totals.
- `<task>/instructions.md`, `<task>/profile.md`, `<task>/manifest.json` — what
  the agent was given and the exact command that ran.
- `<task>/strix.stdout.log`, `<task>/strix.stderr.log`, `<task>/strix_runs/` —
  the agent's own run artifacts.
- `<task>/artifacts/<proof>.out` — the proof script's output from grading.

## Target topology

Two containers on the private `dvwa-bench` Docker network:

- `dvwa-bench-db` — long-lived MariaDB (image `mariadb:10`).
- `dvwa-bench-web` — the DVWA image, **recreated per task** with
  `DEFAULT_SECURITY_LEVEL` set; the app also honours the per-client `security`
  cookie, which the benchmark client sets to the task's level.

Between tasks the database is dropped and recreated (`/setup.php` create_db)
and the uploads dir is wiped, so every task starts from factory state.
The agent's sandbox container joins `dvwa-bench` and reaches the target at
`http://dvwa-bench-web:80`.

DVWA version matters: ground truth is derived from DVWA v10
(`ghcr.io/digininja/dvwa`). If you point `--image` at a different build, run
`sanity` first — any FAIL tells you the ground truth no longer matches that
build and the affected task is excluded from scoring.

## LLM notes

- Local models: set `llm` / `llm_api_base` / `llm_api_key` in
  `~/.config/wowbagger-evals/config.toml` (or pass them on the command line).
  `disable_streaming = true` is required by some local providers.
- The benchmark is turn- and time-expensive; a 12-task core run at 45-minute
  task timeouts is several hours of agent time per LLM. Compare runs by the
  detected/exploited totals in `report.md`, not by wall time alone.
