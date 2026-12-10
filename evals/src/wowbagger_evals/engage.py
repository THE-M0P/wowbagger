"""engage.py — Automated multi-round security testing chain runner.

Runs explore→audit rounds sequentially, stopping on consecutive dry runs
or when the round limit is reached. Notifies on completion.

Modes (derived from the inputs — at least one of target/codebase/artifact is required;
--instructions always is):
  whitebox  Source code + running container (--codebase + --target)
  target    Black-box URL target: live app, H1 program, CTF box, lab VM (--target)
  artifact  APK/firmware/binary blob, no running app (--artifact)

Usage:
  engage run \\
      --codebase ~/src/myapp \\
      --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \\
      --rounds 5 --stop-on-dry-runs 2

  engage run --target https://app.example.com \\
      --instructions ~/programs/example/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/example/chain-001 \\
      --max-rounds 10 --stop-on-dry-runs 2

  engage run --artifact ~/samples/app.apk \\
      --instructions ~/engagements/samples/instructions.md

See ~/ai-lab/docs/runbooks/engage-pipeline-plan.md for the design.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Argparse construction moved to cli_args.py (R-01); re-exported for engage.X users.
from wowbagger_evals.cli_args import build_parser

from wowbagger_evals.common import EngageError
from wowbagger_evals.common import (
    PAUSE_STOP_RC as _PAUSE_STOP_RC,
    PhaseTimer,
    count_llm_turns as _count_llm_turns,
    default_engagement_dir as _default_engagement_dir,
    docker_image_exists as _docker_image_exists,
    is_paused as _is_paused,
    load_resume_recipe as _load_resume_recipe,
    notify as _notify,
    now_iso,
    pause_token_path as _pause_token_path,
    resolve_engagement_dir as _resolve_engagement_dir,
    save_resume_recipe as _save_resume_recipe,
    write_manifest as _write_manifest,  # noqa: F401
)
from wowbagger_evals.config import RUNS_DIR as _RUNS_DIR
from wowbagger_evals.config import SMOKE_SPECIALIST_PACK as _SMOKE_SPECIALIST_PACK
from wowbagger_evals.config import SPECIALIST_PACK as _DEFAULT_SPECIALIST_PACK
from wowbagger_evals.config import STRIX_HOME as _STRIX_HOME

# Coordinator/chain-state/pack assembly moved to orchestrate.py (R-01); the
# second block re-exports names that tests still reference as engage.X.
from wowbagger_evals.orchestrate import (
    _allocate_run_number,
    _latest_incomplete_audit,
    _load_chain_state,
    _load_specialists_json,
    _make_specialist_pack,
    _save_run_chain_state,
    run_orchestrate,
)
from wowbagger_evals.orchestrate import (  # re-exports for engage.X users
    _build_coordinator_prompt,  # noqa: F401
    _chain_state_entry,  # noqa: F401
    _compute_candidates,  # noqa: F401
    _compute_coverage_gaps,  # noqa: F401
    _coordinator_batch_call,  # noqa: F401
    _coordinator_call,  # noqa: F401
    _coordinator_llm_raw,  # noqa: F401
    _next_run_number,  # noqa: F401
    _save_chain_state,  # noqa: F401
    _extract_leads_section,  # noqa: F401
    _llm_anthropic,  # noqa: F401
    _llm_openai_compat,  # noqa: F401
    _llm_post_json,  # noqa: F401
)

# Sandbox lifecycle / Caido export / image resolution moved to sandbox.py (R-01).
# The second block re-exports names that tests and external callers still
# reference as engage.X after the move.
from wowbagger_evals.sandbox import (
    _ALL_VARIANTS,
    _SANDBOX_TTL_HOURS_DEFAULT,
    _VARIANT_IMAGES,
    _reap_stale_sandbox,
    _resolve_specialist_image,
    _session_key_for,
    _teardown_sandbox,
)
from wowbagger_evals.sandbox import (  # noqa: F401
    _CAIDO_EXPORT_MAX_PAGES,
    _caido_exec,  # noqa: F401
    _caido_fetch_requests,  # noqa: F401
    _caido_login,  # noqa: F401
    _caido_node_to_har,  # noqa: F401
    _caido_pick_project,  # noqa: F401
    _container_age_hours,  # noqa: F401
    _docker_session_containers,  # noqa: F401
    _export_caido_logs,  # noqa: F401
    _parse_raw_http,  # noqa: F401
    _variant_image_ref,  # noqa: F401
)

# Engagement staging moved to staging.py (R-01); the second block re-exports
# names that tests still reference as engage.X after the move.
from wowbagger_evals.staging import (
    _bump_stage_gen,  # noqa: F401
    _join_prewarm,
    _stage_gen_path,  # noqa: F401
    _live_artifact_path,  # noqa: F401
    _live_codebase_path,  # noqa: F401
    _live_staged_path,  # noqa: F401
    _manifest_status,  # noqa: F401
    _read_stage_gen,  # noqa: F401
    _stage_artifact,  # noqa: F401
    _stage_codebase,  # noqa: F401
    _stage_live_workspace,  # noqa: F401
    _start_prewarm,
    collect_engagement_artifacts,  # noqa: F401
    stage_engagement,  # noqa: F401
)
from wowbagger_evals.staging import (  # noqa: F401
    _live_workspace_path,  # noqa: F401
    _patch_turn_count,  # noqa: F401
    _prewarm_next_round,  # noqa: F401
    _prepare_live_workspace,  # noqa: F401
    _stage_source,  # noqa: F401
    _three_way_merge,  # noqa: F401
)

# _run_strix + friends moved to strix_run.py (R-03).
from wowbagger_evals.strix_run import _fixup_strix_runs_permissions
from wowbagger_evals.strix_run import _run_strix
from wowbagger_evals.strix_run import write_audit_profile  # noqa: F401
from wowbagger_evals.watch import run_watch


# EngageError + _notify live in wowbagger_evals/common.py (R-01); both are
# re-exported here so existing engage.X call sites and tests keep working.


# ---------------------------------------------------------------------------
# Engagement staging helpers
# ---------------------------------------------------------------------------


# _count_llm_turns moved to wowbagger_evals/common.py (R-04; dvwa shared it).


# _write_manifest moved to wowbagger_evals/common.py (R-04; bountybench shared it).


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


# _notify moved to wowbagger_evals/common.py (R-01); imported above as _notify.


# ---------------------------------------------------------------------------
# Chain round-state (for `engage run --resume`)
#
# Plain `run` persists per-round progress into the same chain-state.json that
# orchestrate uses (extra keys under "run_chains", namespaced per specialist so
# parallel/sequential chains on one engagement don't collide). A failed or
# interrupted chain can then pick up where it left off instead of restarting
# at round 1.
# ---------------------------------------------------------------------------


def _is_dry_run(engagement_dir: Path) -> bool:
    """True if the latest explore produced no [pending-audit] findings or anomalies."""
    additions = engagement_dir / "run-additions.md"
    if not additions.is_file():
        return False
    text = additions.read_text(encoding="utf-8")
    # Ignore unfilled template placeholder headings — only real entries count.
    real_entries = [
        line
        for line in text.splitlines()
        if "[pending-audit]" in line
        and "Finding Title Here" not in line
        and "Anomaly Title Here" not in line
    ]
    return len(real_entries) == 0


def _record_dry_round(
    engagement_dir: Path,
    run_label: str,
    explore_dir: Path,
    streak: int,
    template_master: Path | None = None,
) -> None:
    """Record a dry explore round in the master report's Session History table.

    A skipped audit leaves no auditor-written history entry, so engage writes
    the row itself. If the engagement has no master report yet (first round
    dry, no audit ever ran), the pack's template is seeded first so there is
    something to record into. No-op when neither exists.
    """
    master = engagement_dir / "master-report.md"
    if not master.is_file():
        if template_master is not None and template_master.is_file():
            shutil.copy2(template_master, master)
        else:
            return
    lines = master.read_text(encoding="utf-8").splitlines()

    section_start = None
    for i, line in enumerate(lines):
        if line.strip() == "## Session History":
            section_start = i
            break
    if section_start is None:
        return

    section_end = len(lines)
    for j in range(section_start + 1, len(lines)):
        if lines[j].startswith("## "):
            section_end = j
            break

    last_row = None
    for j in range(section_start + 1, section_end):
        if lines[j].lstrip().startswith("|"):
            last_row = j

    turns = _count_llm_turns(explore_dir)
    row = (
        f"| {run_label} | {now_iso()[:10]} | {turns} | — | 0 | 0 | "
        f"dry run ({streak} consecutive) — audit skipped, no [pending-audit] items |"
    )
    if last_row is not None:
        lines.insert(last_row + 1, row)
    else:
        insert_at = section_end
        while insert_at > section_start + 1 and not lines[insert_at - 1].strip():
            insert_at -= 1
        lines[insert_at:insert_at] = [
            "",
            "| Run | Date | Exp turns | Aud turns | New confirmed | New anomalies | Notes |",
            "|-----|------|-----------|-----------|---------------|---------------|-------|",
            row,
        ]
    master.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Run execution (shared by whitebox and target mode)
# ---------------------------------------------------------------------------


def _build_and_run_whitebox(
    run_dir: Path,
    *,
    codebase_dir: Path,
    target_url: str,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix with source+target, and collect artifacts for one whitebox run."""
    return _run_strix(
        run_dir,
        mode="whitebox",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
        codebase_dir=codebase_dir,
    )


# ---------------------------------------------------------------------------
# Target mode: black-box, URL-only, no codebase
# ---------------------------------------------------------------------------


def _build_and_run_target(
    run_dir: Path,
    *,
    target_url: str,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix, and collect artifacts for one target run."""

    return _run_strix(
        run_dir,
        mode="target",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
    )


# ---------------------------------------------------------------------------
# Artifact mode: a file (APK/firmware/blob), no running app required
# ---------------------------------------------------------------------------


def _build_and_run_artifact(
    run_dir: Path,
    *,
    artifact_file: Path,
    target_url: str | None,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix with the artifact, and collect artifacts.

    Artifact mode wraps the single file in a directory so strix can mount it at
    /workspace/artifact. A target URL is optional (artifact-only runs have none).
    """
    return _run_strix(
        run_dir,
        mode="artifact",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
        artifact_dir=artifact_file,
    )


# ---------------------------------------------------------------------------
# Chain loop (mode-agnostic)
# ---------------------------------------------------------------------------


def _derive_mode(args: argparse.Namespace) -> str:
    """Derive the run mode from the input flags (there is no explicit --mode flag).

    --codebase → whitebox (source tree), --artifact → artifact (a file, no
    running app), else target (URL-only black-box).
    """
    if args.codebase is not None:
        return "whitebox"
    if getattr(args, "artifact", None) is not None:
        return "artifact"
    return "target"


def _require_instructions_file(instructions_file: Path) -> bool:
    """True when the --instructions file resolves; otherwise print the standard error."""
    if instructions_file.is_file():
        return True
    print(
        f"engage: instructions file not found: {instructions_file}\n"
        f"  Copy specialists/multi-specialist/templates/instructions.md to that path "
        f"and fill it in before running.",
        file=sys.stderr,
    )
    return False


def _setup_mode_inputs(
    mode: str,
    args: argparse.Namespace,
    engagement_dir: Path,
    specialist_pack: Path | None,
    strix: Path,
    common_kwargs: dict[str, Any],
) -> Callable[..., dict[str, Any]] | None:
    """Validate the mode-specific inputs and return the run_one closure.

    Returns None when validation fails (the error is already on stderr); the
    caller turns that into exit code 2. Validation order matches the original
    per-mode branches exactly (codebase/artifact before instructions).
    """
    if mode == "whitebox":
        codebase_dir = args.codebase.expanduser().resolve()
        if not codebase_dir.is_dir():
            print(
                f"engage: codebase directory not found: {codebase_dir}", file=sys.stderr
            )
            return None
        instructions_file = args.instructions.expanduser().resolve()
        if not _require_instructions_file(instructions_file):
            return None

        def run_one_whitebox(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_whitebox(
                run_dir,
                codebase_dir=codebase_dir,
                target_url=args.target,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )

        return run_one_whitebox

    if mode == "artifact":
        artifact_file = args.artifact.expanduser().resolve()
        if not artifact_file.is_file():
            print(f"engage: artifact file not found: {artifact_file}", file=sys.stderr)
            return None
        instructions_file = args.instructions.expanduser().resolve()
        if not _require_instructions_file(instructions_file):
            return None

        def run_one_artifact(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_artifact(
                run_dir,
                artifact_file=artifact_file,
                target_url=args.target,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )

        return run_one_artifact

    if mode == "target":
        instructions_file = args.instructions.expanduser().resolve()
        if not _require_instructions_file(instructions_file):
            return None

        def run_one_target(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_target(
                run_dir,
                target_url=args.target,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )

        return run_one_target

    print(f"engage: unknown mode {mode!r}", file=sys.stderr)
    return None


def _run_phase(
    run_one: Callable[..., dict[str, Any]],
    run_dir: Path,
    *,
    label: str,
    phase: str,
    max_turns: int,
    notify: bool,
) -> bool:
    """Run one explore/audit phase; log+notify and return False on error or failure.

    ``phase`` ("explore"/"audit") appears lowercase in logs and capitalized in
    notifications — matching the pre-refactor messages exactly.
    """
    try:
        result = run_one(run_dir, audit_mode=(phase == "audit"), max_turns=max_turns)
    except Exception as exc:
        _log(f"{phase} {label} ERROR: {exc}")
        _notify(
            "Engage — chain aborted",
            f"{phase.capitalize()} {label} error:\n{exc}",
            notify,
        )
        return False
    if result.get("status") != "completed":
        rc = result.get("strix_returncode", "?")
        _log(f"{phase} {label} FAILED (strix_returncode={rc}) — aborting chain")
        _notify(
            "Engage — chain aborted",
            f"{phase.capitalize()} {label} failed (rc={rc})",
            notify,
        )
        return False
    return True


def _timed_phase(
    timer: PhaseTimer,
    run_one: Callable[..., dict[str, Any]],
    run_dir: Path,
    *,
    name: str,
    label: str,
    phase: str,
    max_turns: int,
    notify: bool,
) -> bool:
    """``_run_phase`` plus a wall-clock/turn-count timing entry.

    Records even on failure so an aborted chain still leaves its timing line
    in the log; accumulated entries persist via ``_save_run_chain_state``.
    """
    t0 = time.monotonic()
    ok = _run_phase(
        run_one, run_dir, label=label, phase=phase, max_turns=max_turns, notify=notify
    )
    timer.record(name, time.monotonic() - t0, turns=_count_llm_turns(run_dir))
    entry = timer.entries[-1]
    turns_suffix = f" turns={entry['turns']}" if "turns" in entry else ""
    _log(f"timing: {name} {entry['seconds']:.1f}s{turns_suffix}")
    return ok


def run_chain(args: argparse.Namespace) -> int:
    timer = PhaseTimer()
    mode = _derive_mode(args)
    if getattr(args, "engagement", None) is not None:
        engagement_dir = args.engagement.expanduser().resolve()
    else:
        engagement_dir = _default_engagement_dir(args, _RUNS_DIR)
    if args.strix is None:
        print(
            "engage: strix not found — install strix-agent or set STRIX_BIN / config strix",
            file=sys.stderr,
        )
        return 2
    strix = args.strix.expanduser()
    notify = not args.no_notify
    max_rounds = args.rounds
    stop_threshold = args.stop_on_dry_runs
    explore_turns = args.explore_turns
    audit_turns = args.audit_turns

    # Resolve specialist pack: explicit arg wins; otherwise the configured
    # default pack (multi-specialist). Whitebox and black-box share one pack.
    if args.specialist_pack is not None:
        specialist_pack = args.specialist_pack.expanduser().resolve()
    else:
        specialist_pack = _DEFAULT_SPECIALIST_PACK

    if specialist_pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2

    # Args forwarded unchanged to every build call
    common_kwargs: dict[str, Any] = {
        "scan_mode": args.scan_mode,
        "sandbox_network": args.sandbox_network,
        "sandbox_image": args.sandbox_image,
        "llm": args.llm,
        "llm_api_base": args.llm_api_base,
        "llm_api_key": args.llm_api_key,
        "context_window": args.context_window,
        "wrap_up_at_pressure": args.wrap_up_at_pressure,
        "disable_streaming": args.disable_streaming,
        "inject_headers": args.inject_headers,
        "block_hosts": args.block_hosts,
    }
    # Parallel specialist chains namespace their live workspace; a plain run
    # leaves it unset and uses the default live/engagement path.
    if getattr(args, "stage_namespace", None):
        common_kwargs["stage_namespace"] = args.stage_namespace

    # Mode-specific setup and validation
    run_one = _setup_mode_inputs(
        mode, args, engagement_dir, specialist_pack, strix, common_kwargs
    )
    if run_one is None:
        return 2

    engagement_dir.mkdir(parents=True, exist_ok=True)
    # Persist the invocation recipe (sanitized argv) so `engage resume` can
    # re-run this exact chain later. Idempotent; best-effort.
    with contextlib.suppress(OSError):
        _save_resume_recipe(engagement_dir, list(sys.argv[1:]))

    # Persistent sandbox: one long-lived container for the whole chain — each
    # run adopts the previous run's container instead of paying a fresh create
    # + entrypoint + Caido bootstrap. A mid-chain abort leaves the container
    # running (useful for post-mortem); the TTL reaper collects it before the
    # next chain starts. Parallel specialist chains pass a suffix so each gets
    # its own container.
    session_key = _session_key_for(
        engagement_dir, getattr(args, "session_key_suffix", None)
    )
    common_kwargs["session_key"] = session_key
    common_kwargs["reuse_caido_project"] = True
    try:
        ttl_hours = float(
            os.environ.get("STRIX_SANDBOX_TTL_HOURS", "") or _SANDBOX_TTL_HOURS_DEFAULT
        )
    except ValueError:
        ttl_hours = _SANDBOX_TTL_HOURS_DEFAULT
    _reap_stale_sandbox(session_key, ttl_hours, engagement_dir)

    _log(
        f"chain start — dir={engagement_dir.name}  mode={mode}  "
        f"max_rounds={max_rounds}  stop_on_dry_runs={stop_threshold}  "
        f"explore_turns={explore_turns}  audit_turns={audit_turns}"
    )

    # Per-round chain state (for --resume): same chain-state.json orchestrate
    # uses, namespaced per specialist so parallel chains don't collide. A
    # corrupt file blocks a resume (the error says what to do) but only warns
    # for a fresh chain, which doesn't depend on it.
    chain_key = getattr(args, "chain_state_key", None) or "default"
    resume = bool(getattr(args, "resume", False))
    if resume:
        state = _load_chain_state(engagement_dir)
    else:
        try:
            state = _load_chain_state(engagement_dir)
        except EngageError as exc:
            _log(f"warning: {exc} — starting fresh chain state")
            state = {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": now_iso(),
                "updated_at": now_iso(),
            }

    dry_run_streak = 0
    completed_rounds = 0
    pending_audit: str | None = None
    if resume:
        entry = state.get("run_chains")
        if isinstance(entry, dict):
            entry = entry.get(chain_key)
            if isinstance(entry, dict):
                dry_run_streak = int(entry.get("dry_streak") or 0)
                completed_rounds = int(entry.get("completed_rounds") or 0)
        pending_audit = _latest_incomplete_audit(engagement_dir)
        if pending_audit is not None:
            _log(
                f"resume: {pending_audit} explore completed but its audit did not "
                f"— retrying the audit"
            )
        elif completed_rounds >= max_rounds:
            _log(
                f"resume: all {completed_rounds} recorded round(s) already complete "
                f"— nothing to do"
            )
            return 0
        else:
            _log(
                f"resume: continuing from round {completed_rounds + 1}/{max_rounds} "
                f"(dry streak {dry_run_streak})"
            )

    # Orchestrate sets this for every specialist after the first; plain `run`
    # leaves it unset, so only rounds ≥ 2 skip the model preflight.
    skip_preflight_from_start = bool(getattr(args, "skip_model_preflight", False))

    # Everything before the round loop (validation, mode setup, sandbox reap,
    # chain-state load) counts as one "init" phase in the timing report.
    timer.record("init", timer.elapsed())

    prewarm_thread: threading.Thread | None = None
    for round_num in range(completed_rounds + 1, max_rounds + 1):
        # Clean pause: a PAUSE token (engage pause) stops the chain at this
        # boundary — the current round has already completed, so nothing is
        # half-done and no container is orphaned. Return a distinct rc so
        # orchestrate treats it as interrupted, not exhausted/failed.
        if _is_paused(engagement_dir):
            _log(
                "pause requested — stopping after the current round; "
                "resume with `engage resume`"
            )
            return _PAUSE_STOP_RC
        # The model route was already proven by an earlier run of this chain —
        # don't pay another LLM round trip just to re-verify it.
        common_kwargs["skip_model_preflight"] = (
            skip_preflight_from_start or round_num > 1
        )

        # Collect the previous iteration's pre-warm (it stages the live
        # workspace for this round; the run below consumes the marker).
        # Completion is observable via the thread's event, so we only wait
        # when the pre-warm actually still has work left to do.
        if prewarm_thread is not None:
            _join_prewarm(prewarm_thread)
            prewarm_thread = None

        # ── Resume: retry the interrupted round's audit ─────────────────────
        # Its explore already completed (findings are in run-additions.md);
        # only the verification audit is missing. Wipe the stale failed audit
        # dir and run the audit for the same run label.
        if pending_audit is not None:
            run_label = pending_audit
            pending_audit = None
            audit_dir = engagement_dir / f"{run_label}-audit"
            if audit_dir.is_dir():
                try:
                    shutil.rmtree(audit_dir)
                except OSError:
                    _log(f"warning: could not fully clear stale {audit_dir.name}")
            _log(
                f"=== Round {round_num}/{max_rounds} ({run_label}) — resuming audit ==="
            )
            _log(f"audit:   {run_label}-audit ({audit_turns} turns max)")
            if not _timed_phase(
                timer,
                run_one,
                audit_dir,
                name=f"r{round_num}-resume-audit",
                label=run_label,
                phase="audit",
                max_turns=audit_turns,
                notify=notify,
            ):
                return 1
            _log(f"audit {run_label} done")
            completed_rounds += 1
            _save_run_chain_state(
                engagement_dir,
                state,
                chain_key,
                completed_rounds=completed_rounds,
                dry_streak=dry_run_streak,
                last_run_label=run_label,
                last_phase="audit",
                timings=timer.entries,
            )
            continue

        # A resumed chain may have recorded more completed rounds than the run
        # dirs on disk show (dirs cleaned up, state restored elsewhere) — never
        # reuse a number the previous chain already used. The final number is
        # what gets reserved under the lock, so no orphan dirs are left behind.
        run_n = _allocate_run_number(engagement_dir, completed_rounds + 1)
        run_label = f"run-{run_n:03d}"
        _log(f"=== Round {round_num}/{max_rounds} ({run_label}) ===")

        # ── Explore ──────────────────────────────────────────────────────────
        explore_dir = engagement_dir / f"{run_label}-explore"
        _log(f"explore: {run_label}-explore ({explore_turns} turns max)")
        if not _timed_phase(
            timer,
            run_one,
            explore_dir,
            name=f"r{round_num}-explore",
            label=run_label,
            phase="explore",
            max_turns=explore_turns,
            notify=notify,
        ):
            return 1

        _log(f"explore {run_label} done")

        # ── Dry-run detection ─────────────────────────────────────────────────
        saturating = False
        if _is_dry_run(engagement_dir):
            dry_run_streak += 1
            _log(
                f"dry run — no [pending-audit] items  "
                f"(streak {dry_run_streak}/{stop_threshold})"
            )
            if dry_run_streak < stop_threshold:
                # Auditing a dry explore is a near-no-op that still pays the full
                # container cycle; record the round in the session history and
                # move on. The round that trips the threshold still gets the
                # final confirmation audit below.
                _record_dry_round(
                    engagement_dir,
                    run_label,
                    explore_dir,
                    dry_run_streak,
                    template_master=specialist_pack / "templates" / "master-report.md",
                )
                _log(f"audit skipped for dry {run_label} — recorded in session history")
                completed_rounds += 1
                _save_run_chain_state(
                    engagement_dir,
                    state,
                    chain_key,
                    completed_rounds=completed_rounds,
                    dry_streak=dry_run_streak,
                    last_run_label=run_label,
                    last_phase="explore-dry",
                    timings=timer.entries,
                )
                if round_num < max_rounds:
                    prewarm_thread = _start_prewarm(
                        wait_dir=explore_dir,
                        engagement_dir=engagement_dir,
                        common_kwargs=common_kwargs,
                        specialist_pack=specialist_pack,
                    )
                continue
            saturating = True
        else:
            if dry_run_streak:
                _log(f"findings present — dry-run streak reset (was {dry_run_streak})")
            dry_run_streak = 0

        # ── Audit ─────────────────────────────────────────────────────────────
        audit_dir = engagement_dir / f"{run_label}-audit"
        _log(f"audit:   {run_label}-audit ({audit_turns} turns max)")
        # Speculative pre-warm (§8.5): stage the next round's workspace while
        # this audit is still running — hides the wipe+copy off the
        # inter-round critical path.
        if (not saturating) and round_num < max_rounds:
            prewarm_thread = _start_prewarm(
                wait_dir=audit_dir,
                engagement_dir=engagement_dir,
                common_kwargs=common_kwargs,
                specialist_pack=specialist_pack,
            )
        if not _timed_phase(
            timer,
            run_one,
            audit_dir,
            name=f"r{round_num}-audit",
            label=run_label,
            phase="audit",
            max_turns=audit_turns,
            notify=notify,
        ):
            return 1

        _log(f"audit {run_label} done")
        completed_rounds += 1
        _save_run_chain_state(
            engagement_dir,
            state,
            chain_key,
            completed_rounds=completed_rounds,
            dry_streak=dry_run_streak,
            last_run_label=run_label,
            last_phase="audit",
            timings=timer.entries,
        )

        if saturating:
            msg = (
                f"chain saturated after round {round_num} "
                f"({dry_run_streak} consecutive dry run(s))"
            )
            _log(msg)
            _notify("Engage — chain saturated", msg, notify)
            _log(timer.summary_line())
            if prewarm_thread is not None:
                _join_prewarm(prewarm_thread)
            _teardown_sandbox(session_key, engagement_dir)
            return 0

    if prewarm_thread is not None:
        _join_prewarm(prewarm_thread)
    msg = (
        f"chain complete — {max_rounds} round(s) finished  "
        f"engagement: {engagement_dir.name}"
    )
    _log(msg)
    _notify("Engage — chain complete", msg, notify)
    _log(timer.summary_line())
    _teardown_sandbox(session_key, engagement_dir)
    return 0


# ---------------------------------------------------------------------------
# Smoke test — image verification with optional looping
# ---------------------------------------------------------------------------


def _latest_strix_rundir(run_dir: Path) -> Path | None:
    """Return the most recently modified run subdir inside strix_runs/."""
    strix_runs = run_dir / "strix_runs"
    if not strix_runs.is_dir():
        return None
    subdirs = [
        p for p in strix_runs.iterdir() if p.is_dir() and not p.name.startswith(".")
    ]
    return max(subdirs, key=lambda p: p.stat().st_mtime) if subdirs else None


def _smoke_passed(strix_rundir: Path) -> bool | None:
    """Parse the native penetration_test_report.md for a PASS/FAIL verdict.

    Returns True (pass), False (fail), or None (report absent / verdict unclear).
    """
    report = strix_rundir / "penetration_test_report.md"
    if not report.is_file():
        return None
    text = report.read_text(encoding="utf-8", errors="replace")[:3000].lower()
    if "overall **pass**" in text or "result: pass" in text or ", 0 fail" in text:
        return True
    if "overall **fail**" in text or "result: fail" in text:
        return False
    m = re.search(r"(\d+)\s+fail", text)
    if m:
        try:
            fails = int(m.group(1))
        except ValueError:
            fails = 0
        if fails > 0:
            return False
    return None


def _context_exhausted(strix_rundir: Path) -> bool:
    """Return True if this run hit a no_summary_room compaction skip."""
    audit = strix_rundir / "audit.jsonl"
    if not audit.is_file():
        return False
    try:
        for line in audit.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                if (
                    e.get("kind") == "context_compaction_skip"
                    and e.get("reason") == "no_summary_room"
                ):
                    return True
            except json.JSONDecodeError:
                pass
    except OSError:
        pass
    return False


# Known image set for matrix smoke runs: base + five variants, local tags.
_SMOKE_KNOWN_IMAGES = [
    "wowbagger-sandbox:local",
    "wowbagger-re:local",
    "wowbagger-browser:local",
    "wowbagger-cloud:local",
    "wowbagger-protocol:local",
    "wowbagger-static:local",
]


def _image_exists(image: str) -> bool:
    """True if the image is present in the local Docker daemon."""
    try:
        probe = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return probe.returncode == 0
    except OSError:
        return False


def _discover_smoke_images() -> list[str]:
    """Candidate smoke images: the known set plus any local ``wowbagger*``
    images found in the daemon (any tag except ``<none>``).

    Known images first (deterministic report layout), discovered extras
    alphabetical. A new variant image is picked up automatically — the
    matrix scales with the image set instead of a hard-coded list.
    """
    images = list(_SMOKE_KNOWN_IMAGES)
    try:
        out = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return images
    if out.returncode != 0:
        return images
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line or line.endswith(":<none>"):
            continue
        repo, _, tag = line.rpartition(":")
        if not tag:
            continue
        if (
            repo == "wowbagger" or repo.startswith("wowbagger-")
        ) and line not in images:
            images.append(line)
    known = [i for i in images if i in _SMOKE_KNOWN_IMAGES]
    extras = sorted(i for i in images if i not in _SMOKE_KNOWN_IMAGES)
    return known + extras


def _smoke_report_verdict(report_path: Path) -> bool | None:
    """Parse the smoke-report.md TALLY line for a definitive verdict.

    The profile appends one PASS/FAIL/SKIP line per test unit and finishes
    with ``TALLY total=N pass=P fail=F skip=S``. Returns True (pass), False
    (fail), or None (file absent / no TALLY — caller falls back to the
    narrative report verdict).
    """
    if not report_path.is_file():
        return None
    try:
        text = report_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(
        r"^TALLY\s+total=(\d+)\s+pass=(\d+)\s+fail=(\d+)\s+skip=(\d+)",
        text,
        re.MULTILINE,
    )
    if not m:
        return None
    total, fails = int(m.group(1)), int(m.group(3))
    if total == 0:
        return None
    return fails == 0


def _smoke_run_image(
    args: argparse.Namespace, image: str, run_dir: Path, final_notify: bool = True
) -> bool | None:
    """Run the smoke profile against one image; returns True/False/None.

    Creates the run dir, runs the smoke-test.md profile with loop
    continuation on context exhaustion, writes the master report, tears down
    the sandbox. Verdict comes from the parsed smoke-report.md TALLY when
    available, else from the narrative report.

    ``final_notify=False`` (matrix mode) suppresses the per-image PASS toast
    — the orchestrator sends one summary at the end. FAIL toasts always fire:
    a failing image is worth knowing about immediately.
    """
    strix = args.strix.expanduser()
    specialist_pack = args._smoke_specialist_pack
    notify = not args.no_notify

    run_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir = run_dir / "workspace"
    workspace_dir.mkdir(exist_ok=True)
    workspace_dir.chmod(workspace_dir.stat().st_mode | 0o777)

    profile_file = run_dir / "smoke-test-profile.md"
    shutil.copy2(specialist_pack / "profiles" / "smoke-test.md", profile_file)

    strix_env: dict[str, str] = {
        "STRIX_TELEMETRY": "0",
        "SCARF_NO_ANALYTICS": "true",
        "DO_NOT_TRACK": "1",
        "OPENAI_AGENTS_DISABLE_TRACING": "1",
        "OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA": "0",
        "STRIX_COMPACT_ROOT_PROMPT_FILE": str(profile_file),
        "STRIX_HOME": str(_STRIX_HOME),
        "STRIX_IMAGE": image,
    }
    if args.sandbox_network:
        strix_env["STRIX_DOCKER_SANDBOX_NETWORK"] = args.sandbox_network
    if args.llm:
        strix_env["STRIX_LLM"] = args.llm
    if args.llm_api_base:
        strix_env["LLM_API_BASE"] = args.llm_api_base
    if args.llm_api_key:
        strix_env["LLM_API_KEY"] = args.llm_api_key
    if args.context_window:
        strix_env["STRIX_CONTEXT_WINDOW_TOKENS"] = str(args.context_window)
    if args.wrap_up_at_pressure:
        strix_env["STRIX_CONTEXT_WRAP_UP_PRESSURE"] = str(args.wrap_up_at_pressure)
    if args.disable_streaming:
        strix_env["LLM_DISABLE_STREAMING"] = "1"
    # One persistent sandbox for all loops of this invocation: continuation
    # loops adopt loop 1's container instead of paying another cold start. A
    # fresh key per invocation keeps separate smoke runs isolated. No Caido
    # project reuse — each loop still gets a fresh project, so the bootstrap
    # path stays exercised.
    smoke_session_key = _session_key_for(run_dir)
    strix_env["STRIX_SESSION_KEY"] = smoke_session_key

    instruction_file = run_dir / "instructions.md"
    argv = [
        str(strix),
        "-n",
        "--target",
        str(workspace_dir),
        "--instruction-file",
        str(instruction_file),
        "--scan-mode",
        "standard",
        "--max-turns",
        str(args.max_turns),
    ]

    max_loops = getattr(args, "max_smoke_loops", 5)
    master_sections: list[str] = []
    passed: bool | None = None
    loop_num = 0

    for loop_num in range(1, max_loops + 1):
        if loop_num == 1:
            instruction_file.write_text(
                "# Smoke Test\n\n"
                "Execute the full smoke test procedure defined in your root prompt.\n",
                encoding="utf-8",
            )
        else:
            instruction_file.write_text(
                "# Smoke Test (continued)\n\n"
                "The previous run ran out of context before completing all phases.\n"
                "The previous run's report is at `/workspace/workspace/prev-smoke-report.md`\n"
                "and the per-tool progress file is already at `/workspace/workspace/smoke-report.md`\n"
                "— read both to see what was already covered. Do NOT re-initialize\n"
                "smoke-report.md; keep appending to it, then continue from where it\n"
                "left off.\n",
                encoding="utf-8",
            )

        _log(
            f"smoke test loop {loop_num}/{max_loops} — "
            f"image={image}  turns={args.max_turns}  output={run_dir}"
        )

        stdout_log = run_dir / f"strix-loop-{loop_num:03d}.stdout.log"
        stderr_log = run_dir / f"strix-loop-{loop_num:03d}.stderr.log"
        env = os.environ.copy()
        env.update(strix_env)
        # The model route was already proven by loop 1; continuation loops skip the preflight.
        if loop_num > 1:
            env["STRIX_SKIP_MODEL_PREFLIGHT"] = "1"
        try:
            with (
                open(stdout_log, "w", encoding="utf-8") as out_f,
                open(stderr_log, "w", encoding="utf-8") as err_f,
            ):
                subprocess.run(
                    argv, cwd=run_dir, env=env, stdout=out_f, stderr=err_f, check=False
                )
        except OSError as exc:
            raise EngageError(
                f"smoke loop {loop_num}: could not open strix logs in {run_dir}: {exc}"
            ) from exc

        _fixup_strix_runs_permissions(run_dir / "strix_runs")

        strix_rundir = _latest_strix_rundir(run_dir)
        if strix_rundir is None:
            _log(f"FAIL — strix produced no run dir (loop {loop_num})")
            _notify(
                "Engage — smoke FAIL",
                f"{image}: strix produced no run dir (loop {loop_num})",
                notify,
            )
            _teardown_sandbox(smoke_session_key, run_dir)
            return False

        native_report = strix_rundir / "penetration_test_report.md"
        if not native_report.is_file():
            _log(f"FAIL — penetration_test_report.md not found (loop {loop_num})")
            _notify(
                "Engage — smoke FAIL",
                f"{image}: strix report not written (loop {loop_num})",
                notify,
            )
            _teardown_sandbox(smoke_session_key, run_dir)
            return False

        report_text = native_report.read_text(encoding="utf-8", errors="replace")
        # Verdict: the parsed per-tool file is the evidence of record; the
        # narrative report is the fallback for older profiles that never
        # wrote smoke-report.md.
        passed = _smoke_report_verdict(workspace_dir / "smoke-report.md")
        if passed is None:
            passed = _smoke_passed(strix_rundir)
        exhausted = _context_exhausted(strix_rundir)

        master_sections.append(f"\n## Loop {loop_num}\n\n{report_text}")
        _log(
            f"loop {loop_num} — verdict={'PASS' if passed else 'FAIL' if passed is False else 'unclear'}"
            f"  context_exhausted={exhausted}"
        )

        if not exhausted or passed is False:
            break

        # Context ran out — stage report for next loop and continue.
        # smoke-report.md itself persists (bind-mounted workspace, same
        # container) — only the narrative needs staging.
        _log(
            f"context exhausted — staging report and continuing to loop {loop_num + 1}/{max_loops}"
        )
        (workspace_dir / "prev-smoke-report.md").write_text(
            report_text, encoding="utf-8"
        )

    master_path = run_dir / "smoke-master-report.md"
    master_path.write_text(
        f"# Smoke Master Report\n\nRun: {run_dir.name}  Image: {image}  Loops: {loop_num}\n"
        + "".join(master_sections)
        + "\n",
        encoding="utf-8",
    )

    if passed:
        _log(f"PASS — smoke complete for {image}  report={master_path}")
        _notify(
            "Engage — smoke PASS",
            f"{image}: all tools verified — {master_path}",
            notify and final_notify,
        )
        _teardown_sandbox(smoke_session_key, run_dir)
        return True

    _log(f"FAIL — smoke failed for {image}  report={master_path}")
    _notify(
        "Engage — smoke FAIL", f"{image}: failures detected — {master_path}", notify
    )
    _teardown_sandbox(smoke_session_key, run_dir)
    return False


def run_smoke(args: argparse.Namespace) -> int:
    """Launch the smoke-test specialist.

    Without ``--sandbox-image`` this is a matrix run: every known image that
    is built locally gets a smoke pass, unbuilt images are reported
    ``SKIPPED (not built)``, and an aggregate matrix report is written. With
    ``--sandbox-image``, a single image is smoked (previous behaviour).
    """
    if args.strix is None:
        print(
            "engage: strix not found — install strix-agent or set STRIX_BIN / config strix",
            file=sys.stderr,
        )
        return 2
    specialist_pack_arg = args.specialist_pack or _SMOKE_SPECIALIST_PACK
    if specialist_pack_arg is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    specialist_pack = specialist_pack_arg.expanduser().resolve()
    if not (specialist_pack / "profiles" / "smoke-test.md").is_file():
        print(
            f"engage smoke: smoke-test.md not found in {specialist_pack}",
            file=sys.stderr,
        )
        return 2
    # Stash for _smoke_run_image (argparse Namespace is shared).
    args._smoke_specialist_pack = specialist_pack

    matrix = args.sandbox_image is None
    images = [args.sandbox_image] if matrix is False else _discover_smoke_images()

    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    top_dir = (
        args.output.expanduser().resolve()
        if args.output
        else _RUNS_DIR / "smoke" / f"smoke-{ts}"
    )

    results: list[tuple[str, str, Path | None]] = []
    for image in images:
        if not _image_exists(image):
            _log(f"smoke — {image}: SKIPPED (not built locally)")
            results.append((image, "SKIPPED (not built)", None))
            continue
        image_run_dir = (
            top_dir / image.split(":")[0].replace("wowbagger-", "")
            if matrix
            else top_dir
        )
        _log(f"smoke — {image}: starting  output={image_run_dir}")
        try:
            verdict = _smoke_run_image(
                args, image, image_run_dir, final_notify=not matrix
            )
        except EngageError as exc:
            if not matrix:
                raise  # single-image mode: propagate (existing contract)
            _log(f"smoke — {image}: error: {exc}")
            verdict = None
        results.append(
            (
                image,
                "PASS" if verdict else "FAIL" if verdict is False else "UNCLEAR",
                image_run_dir,
            )
        )

    top_dir.mkdir(parents=True, exist_ok=True)
    if matrix:
        rows = [
            f"| {image} | {verdict} | {d.name if d else '—'} |"
            for image, verdict, d in results
        ]
        green = sum(1 for _, v, _ in results if v == "PASS")
        built = sum(1 for _, v, _ in results if v != "SKIPPED (not built)")
        matrix_path = top_dir / "smoke-matrix-report.md"
        matrix_path.write_text(
            "# Smoke Matrix Report\n\n"
            f"Run: {top_dir.name}  Date: {datetime.now(UTC).isoformat()}\n\n"
            "| Image | Verdict | Run dir |\n"
            "|-------|---------|---------|\n"
            + "\n".join(rows)
            + f"\n\n**Overall:** {green}/{built} built images green, "
            f"{len(results) - built} skipped (not built)\n",
            encoding="utf-8",
        )
        _log(f"matrix report: {matrix_path}")
        # One summary toast for the whole matrix (per-image PASS toasts are
        # suppressed; FAIL toasts already fired per image).
        failed = [img for img, v, _ in results if v in ("FAIL", "UNCLEAR")]
        _notify(
            "Engage — smoke " + ("PASS" if not failed else "FAIL"),
            f"{green}/{built} images green"
            + (f"; failed: {', '.join(failed)}" if failed else "")
            + f" — {matrix_path}",
            not args.no_notify,
        )

    ran = [r for r in results if r[1] != "SKIPPED (not built)"]
    if not ran:
        _log("smoke — no images built locally; nothing to do")
        return 2
    if any(r[1] in ("FAIL", "UNCLEAR") for r in ran):
        return 1
    return 0


# ---------------------------------------------------------------------------
# Orchestrate — multi-specialist outer loop
# ---------------------------------------------------------------------------


def _run_with_specialist(args: argparse.Namespace) -> int:
    """Run one specialist's explorer+auditor chain directly (``--specialist``).

    Mirrors what :func:`run_orchestrate` does per dispatch — a temp pack that
    maps the specialist's profiles onto the standard ``engagement-explore`` /
    ``audit-verify`` filenames, plus its resolved layered image — but skips the
    coordinator entirely: the chain runs until it saturates or hits --rounds.
    """
    if args.specialist_pack is not None:
        base_pack = args.specialist_pack.expanduser().resolve()
    else:
        base_pack = _DEFAULT_SPECIALIST_PACK
    if base_pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    manifest = _load_specialists_json(base_pack)
    key = args.specialist
    if key not in manifest:
        available = ", ".join(sorted(manifest)) or "(none)"
        print(
            f"engage: unknown specialist {key!r} — available: {available}",
            file=sys.stderr,
        )
        return 2
    entry = manifest[key]
    with tempfile.TemporaryDirectory(prefix="engage-run-pack-") as tmpdir:
        temp_pack = _make_specialist_pack(base_pack, key, entry, Path(tmpdir))
        ns = argparse.Namespace(**vars(args))
        ns.specialist_pack = temp_pack
        image = _resolve_specialist_image(key, entry, ns.sandbox_image)
        if image is not None:
            ns.sandbox_image = image
        elif entry.get("image"):
            _log(
                f"specialist: {key} declares image {entry['image']!r} but no base "
                "sandbox image is configured — strix will fall back to its own "
                "default image, which likely lacks this specialist's tools"
            )
        _log(
            f"specialist: {key} ({entry.get('description', 'no description')})  "
            f"image={ns.sandbox_image}"
        )
        return run_chain(ns)


def _describe_trigger(entry: dict[str, Any]) -> str:
    """Human-readable one-liner for a manifest entry's dispatch rule."""
    spec = entry.get("trigger_spec")
    if not isinstance(spec, dict):
        return "legacy coverage-gap heuristic"
    parts: list[str] = []
    if spec.get("always"):
        parts.append("always")
    for key in ("any", "all", "none"):
        signals = spec.get(key) or []
        if signals:
            parts.append(f"{key}: {', '.join(str(s) for s in signals)}")
    depends = spec.get("depends_on") or []
    if depends:
        parts.append(f"after: {', '.join(str(d) for d in depends)}")
    return "; ".join(parts) if parts else "(no constraints)"


def _describe_image(key: str, entry: dict[str, Any]) -> str:
    """The sandbox image an entry resolves to (without touching docker)."""
    requested = entry.get("image")
    if isinstance(requested, str) and requested.strip():
        return requested.strip()
    variant = _VARIANT_IMAGES.get(key)
    return f"{variant} (default)" if variant else "base"


def run_list_specialists(args: argparse.Namespace) -> int:
    """``engage specialists`` — list a pack's specialists with image + trigger info."""
    if args.specialist_pack is not None:
        pack = args.specialist_pack.expanduser().resolve()
    else:
        pack = _DEFAULT_SPECIALIST_PACK
    if pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    manifest = _load_specialists_json(pack)
    rows: list[dict[str, Any]] = []
    for key, entry in manifest.items():
        explorer = str(entry.get("explorer", ""))
        auditor = str(entry.get("auditor", ""))
        profiles_ok = bool(explorer) and (pack / explorer).is_file()
        profiles_ok = profiles_ok and bool(auditor) and (pack / auditor).is_file()
        rows.append(
            {
                "key": key,
                "description": entry.get("description", ""),
                "image": _describe_image(key, entry),
                "trigger": _describe_trigger(entry),
                "explorer": explorer,
                "auditor": auditor,
                "profiles_ok": profiles_ok,
            }
        )
    if args.as_json:
        print(json.dumps({"pack": str(pack), "specialists": rows}, indent=2))
        return 0
    print(f"Pack: {pack}")
    print(f"{len(rows)} specialist(s)\n")
    # One block per specialist, wrapped to the terminal: the old single-row
    # table padded DESCRIPTION to the longest description (~190 chars), wider
    # than any terminal, so rows wrapped mid-word and columns misaligned.
    term_w = max(60, shutil.get_terminal_size().columns)
    broken: list[str] = []
    for r in rows:
        head = f"{r['key']}  [{r['image']}]"
        for line in textwrap.wrap(
            f"triggers: {r['trigger']}",
            width=term_w,
            initial_indent=f"{head}  ",
            subsequent_indent="    ",
        ):
            print(line)
        if r["description"]:
            for line in textwrap.wrap(
                r["description"],
                width=term_w - 4,
                initial_indent="    ",
                subsequent_indent="    ",
            ):
                print(line)
        if not r["profiles_ok"]:
            missing = [
                p
                for p in (r["explorer"], r["auditor"])
                if p and not (pack / p).is_file()
            ]
            print(f"    profiles: MISSING profile file(s): {', '.join(missing)}")
            broken.append(r["key"])
        print()
    if not broken:
        print(f"profiles: ok for all {len(rows)}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _repo_root() -> Path:
    # evals/src/wowbagger_evals/engage.py → up three levels is the repo root.
    return Path(__file__).resolve().parents[3]


def _default_registry() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(_repo_root()), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            check=False,
        )
        url = out.stdout.strip()
        if url.startswith("git@"):
            # git@host:owner/repo.git
            owner = url.split(":", 1)[-1].rsplit("/", 1)[0]
        elif "/" in url:
            # https://host/owner/repo(.git)
            parts = [p for p in url.split("/") if p]
            owner = parts[-2] if len(parts) >= 2 else ""
        else:
            owner = ""
        owner = owner.removesuffix(".git")
        if owner:
            return f"ghcr.io/{owner}"
    except OSError:
        pass
    return "ghcr.io/THE-M0P"


def run_build(args: argparse.Namespace) -> int:
    """Build the layered sandbox images (base + needed variants)."""
    registry = args.registry or _default_registry()
    base_ref = f"{registry}/wowbagger-base"
    root = _repo_root()
    containers = root / "containers"

    if args.base_only:
        variants: list[str] = []
    elif args.all or not args.specialists:
        variants = list(_ALL_VARIANTS)
    else:
        wanted = set()
        for key in args.specialists:
            if key in _VARIANT_IMAGES:
                wanted.add(_VARIANT_IMAGES[key])
            else:
                _log(f"warning: unknown specialist {key!r} — using base image only")
        variants = sorted(wanted)

    cache_flags = ["--no-cache"] if args.no_cache else []

    def _docker_build(dockerfile: Path, ref: str, extra_args: list[str]) -> None:
        cmd = [
            "docker",
            "build",
            "--progress",
            "plain",
            *cache_flags,
            *extra_args,
            "-f",
            str(dockerfile),
            "-t",
            ref,
            str(root),
        ]
        _log(f"building {ref} ({dockerfile.relative_to(root)})")
        result = subprocess.run(cmd, check=False)
        if result.returncode != 0:
            raise EngageError(f"docker build failed for {ref} (rc={result.returncode})")

    if args.pull_base:
        _log(f"pulling {base_ref}")
        result = subprocess.run(["docker", "pull", base_ref], check=False)
        if result.returncode != 0:
            raise EngageError(
                f"docker pull failed for {base_ref} (rc={result.returncode})"
            )
    else:
        _docker_build(containers / "base" / "Dockerfile", base_ref, [])

    for variant in variants:
        ref = f"{registry}/wowbagger-{variant}"
        if _docker_image_exists(ref) and not args.no_cache:
            _log(f"{ref} already present — skipping (use --no-cache to force)")
            continue
        _docker_build(
            containers / "variants" / variant / "Dockerfile",
            ref,
            ["--build-arg", f"BASE_IMAGE={base_ref}"],
        )

    built = [base_ref] + [f"{registry}/wowbagger-{v}" for v in variants]
    _log(f"done — images: {', '.join(built)}")
    return 0


def run_pause(args: argparse.Namespace) -> int:
    """``engage pause`` — request a clean stop of the newest (or named) chain.

    Drops a PAUSE token in the engagement dir; the running chain checks it at
    its next loop boundary (after the current explore+audit round) and stops
    cleanly — no Ctrl-C, no half-done round, no orphaned container.
    """
    engagement_dir = _resolve_engagement_dir(args.engagement, _RUNS_DIR)
    if engagement_dir is None:
        print(f"engage: no engagement found under {_RUNS_DIR}", file=sys.stderr)
        return 2
    if not engagement_dir.is_dir():
        print(
            f"engage: engagement directory not found: {engagement_dir}",
            file=sys.stderr,
        )
        return 2
    _pause_token_path(engagement_dir).write_text(now_iso() + "\n", encoding="utf-8")
    print(f"engage: pause requested for {engagement_dir}")
    print(
        "engage: the running chain stops after its current explore+audit round; "
        "resume later with `engage resume`"
    )
    return 0


def run_resume(args: argparse.Namespace) -> int:
    """``engage resume`` — clear the pause token and re-run the saved invocation.

    Re-invokes ``main`` with the sanitized recipe argv plus ``--resume`` (and a
    pinned ``--engagement`` so the newest-chain pick can't drift). Falls back to
    telling the user to re-run the original command if no recipe was saved.
    """
    engagement_dir = _resolve_engagement_dir(args.engagement, _RUNS_DIR)
    if engagement_dir is None:
        print(f"engage: no engagement found under {_RUNS_DIR}", file=sys.stderr)
        return 2
    token = _pause_token_path(engagement_dir)
    if token.exists():
        token.unlink()
    recipe = _load_resume_recipe(engagement_dir)
    if not recipe:
        print(
            f"engage: no resume recipe in {engagement_dir} — re-run the original "
            "command with --resume",
            file=sys.stderr,
        )
        return 2
    cmd = list(recipe)
    if "--engagement" not in cmd:
        cmd += ["--engagement", str(engagement_dir)]
    if "--resume" not in cmd:
        cmd += ["--resume"]
    print(f"engage: resuming {engagement_dir}")
    return main(cmd)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if not (args.target or args.codebase or args.artifact):
            parser.error(
                "at least one of --target, --codebase, or --artifact is required"
            )
        if not args.instructions:
            parser.error("--instructions is required")
        try:
            rc = (
                _run_with_specialist(args)
                if getattr(args, "specialist", None)
                else run_chain(args)
            )
            if rc == _PAUSE_STOP_RC:
                print("engage: paused — resume with `engage resume`")
                return 0
            return rc
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "orchestrate":
        if not (args.target or args.codebase or args.artifact):
            parser.error(
                "at least one of --target, --codebase, or --artifact is required"
            )
        if not args.instructions:
            parser.error("--instructions is required")
        try:
            return run_orchestrate(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "smoke":
        try:
            return run_smoke(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "watch":
        return run_watch(args)

    if args.command == "build":
        try:
            return run_build(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "specialists":
        try:
            return run_list_specialists(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "pause":
        return run_pause(args)

    if args.command == "resume":
        return run_resume(args)

    parser.error(f"unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
