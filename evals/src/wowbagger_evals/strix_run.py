"""Strix subprocess runner: one engage run = stage + argv/env + execute + collect.

_run_strix moved out of engage.py verbatim (refactor R-03), with its argv and
env construction extracted into _build_strix_argv/_build_strix_env so they are
directly unit-testable. write_audit_profile and _fixup_strix_runs_permissions
moved along: their only production consumers are here and _smoke_run_image
(engage re-imports the latter). common/staging/config hold everything else, so
this module stays cycle-free (strix_run is imported BY engage, never the reverse).
"""

from __future__ import annotations

import os
import shutil
import sys
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from wowbagger_evals.common import EngageError
from wowbagger_evals.common import now_iso
from wowbagger_evals.common import write_manifest as _write_manifest
from wowbagger_evals.config import NUCLEI_TEMPLATES_DIR as _NUCLEI_TEMPLATES_DIR
from wowbagger_evals.config import STRIX_HOME as _STRIX_HOME
from wowbagger_evals.staging import _bump_stage_gen
from wowbagger_evals.staging import _live_artifact_path
from wowbagger_evals.staging import _live_codebase_path
from wowbagger_evals.staging import _live_staged_path
from wowbagger_evals.staging import _stage_artifact
from wowbagger_evals.staging import _stage_codebase
from wowbagger_evals.staging import _stage_live_workspace
from wowbagger_evals.staging import collect_engagement_artifacts
from wowbagger_evals.staging import stage_engagement


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


# NOTE (R-04): bountybench.py has a sibling (raises BountyBenchError, different header);
# the divergence is intentional — different error types and report titles.
def write_audit_profile(output_path: Path, sources: list[Path]) -> None:
    if not sources:
        raise EngageError("audit profile requested but no source files were configured")
    parts = ["# DeepThought Audit Verify Profile", ""]
    for source in sources:
        if not source.is_file():
            raise EngageError(f"audit profile source does not exist: {source}")
        parts.extend(
            [
                f"## Source: {source.name}",
                "",
                source.read_text(encoding="utf-8").strip(),
                "",
            ]
        )
    output_path.write_text("\n".join(parts).rstrip() + "\n", encoding="utf-8")


def _fixup_strix_runs_permissions(strix_runs_dir: Path) -> None:
    """Make strix_runs readable by the host user.

    On Linux the sandbox remaps the in-container user to this process's UID
    (STRIX_HOST_UID), so bind-mounted artifacts are already owned by us — or we
    are root, which reads anything — and the recursive chmod is a no-op. Without
    the remap (other platforms) the container writes as a foreign uid.
    """
    if not strix_runs_dir.is_dir():
        return
    if sys.platform == "linux":
        return
    subprocess.run(["sudo", "chmod", "-R", "a+rX", str(strix_runs_dir)], check=False)


def _build_strix_argv(
    strix: Path,
    *,
    target_url: str | None,
    codebase_target: Path | None,
    artifact_target: Path | None,
    staged_engagement: Path,
    staged_instructions: Path,
    scan_mode: str | None,
    max_turns: int,
) -> list[str]:
    """Build the strix argv: URL (if any), codebase/artifact targets, workspace.

    Extracted verbatim from _run_strix (R-03) so argv construction is directly
    testable. Argument order and flag spellings are part of the contract.
    """
    # strix argv: URL (if any), the codebase target (whitebox only), the
    # artifact target (artifact mode), then the staged engagement workspace.
    argv: list[str] = [str(strix), "-n"]
    if target_url is not None:
        argv.extend(["--target", target_url])
    if codebase_target is not None:
        argv.extend(["--target", str(codebase_target)])
    if artifact_target is not None:
        argv.extend(["--target", str(artifact_target)])
    argv.extend(
        [
            "--target",
            str(staged_engagement),
            "--instruction-file",
            str(staged_instructions),
            "--scan-mode",
            scan_mode or "standard",
            "--max-turns",
            str(max_turns),
        ]
    )
    return argv


def _build_strix_env(
    common_kwargs: dict[str, Any],
    *,
    profile_file: Path,
    target_url: str | None,
) -> dict[str, str]:
    """Build the strix subprocess environment (extracted verbatim from _run_strix, R-03).

    Reads the same module constants and process env as before; keys and values
    are unchanged.
    """
    strix_env: dict[str, str] = {
        "STRIX_TELEMETRY": "0",
        "SCARF_NO_ANALYTICS": "true",
        "DO_NOT_TRACK": "1",
        "OPENAI_AGENTS_DISABLE_TRACING": "1",
        "OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA": "0",
        "STRIX_COMPACT_ROOT_PROMPT_FILE": str(profile_file),
        "STRIX_HOME": str(_STRIX_HOME),
    }
    if v := common_kwargs.get("session_key"):
        strix_env["STRIX_SESSION_KEY"] = v
    if common_kwargs.get("reuse_caido_project"):
        strix_env["STRIX_CAIDO_REUSE_PROJECT"] = "1"
    if v := common_kwargs.get("sandbox_network"):
        strix_env["STRIX_DOCKER_SANDBOX_NETWORK"] = v
        if target_hostname := urlparse(target_url).hostname:
            strix_env["STRIX_SANDBOX_NO_PROXY_EXTRA"] = target_hostname
    if v := common_kwargs.get("sandbox_image"):
        strix_env["STRIX_IMAGE"] = v
    if v := common_kwargs.get("llm"):
        strix_env["STRIX_LLM"] = v
    if v := common_kwargs.get("llm_api_base"):
        strix_env["LLM_API_BASE"] = v
    if v := common_kwargs.get("llm_api_key"):
        strix_env["LLM_API_KEY"] = v
    if v := common_kwargs.get("context_window"):
        strix_env["STRIX_CONTEXT_WINDOW_TOKENS"] = str(v)
    if v := common_kwargs.get("wrap_up_at_pressure"):
        strix_env["STRIX_CONTEXT_WRAP_UP_PRESSURE"] = str(v)
    if common_kwargs.get("skip_model_preflight"):
        strix_env["STRIX_SKIP_MODEL_PREFLIGHT"] = "1"
    if common_kwargs.get("disable_streaming"):
        strix_env["LLM_DISABLE_STREAMING"] = "1"
    if inject_headers := common_kwargs.get("inject_headers"):
        strix_env["STRIX_INJECT_HEADERS"] = ",".join(inject_headers)
    if block_hosts := common_kwargs.get("block_hosts"):
        strix_env["STRIX_BLOCK_HOSTS"] = ",".join(block_hosts)
    if _NUCLEI_TEMPLATES_DIR.is_dir():
        strix_env["STRIX_NUCLEI_TEMPLATES_HOST_PATH"] = str(_NUCLEI_TEMPLATES_DIR)
    if v := os.environ.get("TAVILY_API_KEY"):
        strix_env["TAVILY_API_KEY"] = v
    if v := os.environ.get("SEARXNG_URL"):
        strix_env["SEARXNG_URL"] = v
    return strix_env


def _session_container_images(session_key: str) -> list[str]:
    """Best-effort image refs of containers labeled with this session key.

    Returns ``[]`` when docker is unavailable or the query fails — callers
    treat that as "cannot verify", never as a mismatch.
    """
    try:
        out = subprocess.run(
            [
                "docker",
                "ps",
                "-a",
                "--filter",
                f"label=strix-session-key={session_key}",
                "--format",
                "{{.Image}}",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if out.returncode != 0:
        return []
    return [line.strip() for line in out.stdout.splitlines() if line.strip()]


def _image_ref_matches(expected: str, actual: str) -> bool:
    """Compare a requested image ref to a docker-reported one.

    Docker resolves an untagged ref (``wowbagger-re``) to ``:latest`` and
    reports it that way, so a missing tag on the requested side is not a
    mismatch.
    """
    if expected == actual:
        return True
    if "/" not in expected and ":" not in expected and "@" not in expected:
        return actual == f"{expected}:latest"
    return False


def _verify_sandbox_image(
    plan: dict[str, Any], *, phase: str, common_kwargs: dict[str, Any]
) -> None:
    """Record the actual image of the session's container(s) in the manifest.

    The engage side passes the resolved specialist image via STRIX_IMAGE; if
    the container that actually ran is something else, the phase's results are
    untrustworthy (the 2026-12-09 decompile chain audited on the base image and
    promoted nothing). Best-effort: no docker / no labeled container means
    "cannot verify", which is logged but not an error.
    """
    expected = str(common_kwargs.get("sandbox_image") or "")
    session_key = str(common_kwargs.get("session_key") or "")
    if not expected or not session_key:
        return
    actual = _session_container_images(session_key)
    if not actual:
        _log(
            f"[{phase}] sandbox image check: no container labeled "
            f"{session_key} — cannot verify (requested {expected})"
        )
        return
    if any(_image_ref_matches(expected, ref) for ref in actual):
        _log(f"[{phase}] sandbox image verified: {', '.join(actual)}")
        return
    plan["sandbox_image_mismatch"] = {"requested": expected, "actual": actual}
    _log(
        f"[{phase}] SANDBOX IMAGE MISMATCH: requested {expected}, "
        f"container(s) report {', '.join(actual)}"
    )


def _run_strix(
    run_dir: Path,
    *,
    mode: str,
    target_url: str | None,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
    codebase_dir: Path | None = None,
    artifact_dir: Path | None = None,
) -> dict[str, Any]:
    """Stage workspace, run strix, and collect artifacts for one engage run.

    The single implementation shared by whitebox (source code + running
    container) and target (URL-only) modes — they differ only in the
    codebase target in argv and the adapter/mode labels (plus the
    codebase_dir field) in the plan. One copy means a fix (staging, pre-warm
    marker handling, soft-exit logic, artifact collection) lands in both
    modes instead of drifting between the two.
    """
    if run_dir.exists() and any(run_dir.iterdir()):
        kind = "audit" if audit_mode else "explore"
        raise EngageError(
            f"{kind} dir already exists: {run_dir} — delete it or resume from a later round"
        )

    run_dir.mkdir(parents=True, exist_ok=True)
    if common_kwargs.get("session_key"):
        # Persistent mode: stable staging path so the adopted container's bind
        # mount keeps pointing at the live engagement copy across rounds.
        # Parallel chains namespace the live dir per specialist.
        staged_engagement = _live_staged_path(engagement_dir, common_kwargs)
        staged_engagement.mkdir(parents=True, exist_ok=True)
    else:
        staged_engagement = run_dir / "workspace" / "engagement"
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # Speculative pre-warm (§8.5): if the previous round's pre-warm thread
    # already staged this workspace while its audit was finishing, consume the
    # marker instead of paying the wipe+copy again. Otherwise stage inline.
    # Bumping the staging generation tells any straggler pre-warm thread the
    # workspace is ours now, so it won't wipe it mid-run or leave a stale marker.
    prewarmed_marker = staged_engagement / ".staged-ahead"
    if prewarmed_marker.is_file():
        prewarmed_marker.unlink()
        if common_kwargs.get("session_key"):
            _bump_stage_gen(staged_engagement)
    elif common_kwargs.get("session_key"):
        _stage_live_workspace(
            engagement_dir, staged_engagement, specialist_pack, audit_mode=audit_mode
        )
        _bump_stage_gen(staged_engagement)
    else:
        stage_engagement(
            engagement_dir,
            staged_engagement,
            audit_mode=audit_mode,
            specialist_pack=specialist_pack,
        )

    staged_instructions = run_dir / "instructions.md"
    shutil.copy2(instructions_file, staged_instructions)
    shutil.copy2(instructions_file, staged_engagement / "instructions.md")

    if audit_mode:
        profile_file = run_dir / "audit-verify-profile.md"
        profile_sources = [specialist_pack / "profiles" / "audit-verify.md"]
    else:
        profile_file = run_dir / "engagement-explorer-profile.md"
        profile_sources = [specialist_pack / "profiles" / "engagement-explore.md"]
    write_audit_profile(profile_file, profile_sources)

    # Stage the codebase into a dir named `codebase` so the sandbox mount is
    # canonically /workspace/codebase — the one path every specialist profile
    # references — regardless of what the user named their codebase directory.
    # Persistent chains stage to a stable path and copy in place (dirs_exist_ok)
    # so the adopted container's bind-mount inode survives across rounds; single
    # runs stage fresh under the run dir.
    codebase_target = codebase_dir
    if codebase_dir is not None:
        if common_kwargs.get("session_key"):
            codebase_target = _stage_codebase(
                codebase_dir,
                _live_codebase_path(engagement_dir, common_kwargs),
                wipe=False,
            )
        else:
            codebase_target = _stage_codebase(
                codebase_dir, run_dir / "workspace" / "codebase", wipe=True
            )

    # Stage the artifact (if any) into a dir named `artifact` so the sandbox
    # mount is canonically /workspace/artifact — strix only mounts directories,
    # so the bare file is wrapped. Same persistent-vs-fresh split as the codebase.
    artifact_target = artifact_dir
    if artifact_dir is not None:
        if common_kwargs.get("session_key"):
            artifact_target = _stage_artifact(
                artifact_dir,
                _live_artifact_path(engagement_dir, common_kwargs),
                wipe=False,
            )
        else:
            artifact_target = _stage_artifact(
                artifact_dir, run_dir / "workspace" / "artifact", wipe=True
            )

    argv = _build_strix_argv(
        strix,
        target_url=target_url,
        codebase_target=codebase_target,
        artifact_target=artifact_target,
        staged_engagement=staged_engagement,
        staged_instructions=staged_instructions,
        scan_mode=common_kwargs.get("scan_mode"),
        max_turns=max_turns,
    )
    strix_env = _build_strix_env(
        common_kwargs, profile_file=profile_file, target_url=target_url
    )

    plan: dict[str, Any] = {
        "adapter": f"{mode}-engage",
        "mode": mode,
        "audit_mode": audit_mode,
    }
    if codebase_dir is not None:
        plan["codebase_dir"] = str(codebase_dir)
        if codebase_target is not None and codebase_target != codebase_dir:
            plan["codebase_staged"] = str(codebase_target)
    if artifact_dir is not None:
        plan["artifact_dir"] = str(artifact_dir)
        if artifact_target is not None and artifact_target != artifact_dir:
            plan["artifact_staged"] = str(artifact_target)
    plan.update(
        {
            "target_url": target_url,
            "engagement_dir": str(engagement_dir),
            "staged_engagement_dir": str(staged_engagement),
            "instruction_file": str(staged_instructions),
            "manifest_file": str(run_dir / "manifest.json"),
            "artifacts_dir": str(artifacts_dir),
            "strix": str(strix),
            "strix_argv": argv,
            "strix_env": strix_env,
            "strix_run_dir_hint": str(run_dir / "strix_runs"),
            "max_turns": max_turns,
            "specialist_pack": str(specialist_pack),
            "status": "planned",
            "created_at": now_iso(),
        }
    )
    _write_manifest(run_dir / "manifest.json", plan)

    env = os.environ.copy()
    env.update(strix_env)
    phase = "audit" if audit_mode else "explore"
    _log(
        f"strix env [{phase}]: STRIX_IMAGE={strix_env.get('STRIX_IMAGE', '<unset>')!r} "
        f"STRIX_SESSION_KEY={strix_env.get('STRIX_SESSION_KEY', '<unset>')!r}"
    )
    stdout_log = run_dir / "strix.stdout.log"
    stderr_log = run_dir / "strix.stderr.log"
    started = now_iso()
    try:
        with (
            open(stdout_log, "w", encoding="utf-8") as out_f,
            open(stderr_log, "w", encoding="utf-8") as err_f,
        ):
            result = subprocess.run(
                argv, cwd=run_dir, env=env, stdout=out_f, stderr=err_f, check=False
            )
    except OSError as exc:
        raise EngageError(f"could not open strix logs in {run_dir}: {exc}") from exc
    completed = now_iso()

    strix_runs_dir = run_dir / "strix_runs"
    _fixup_strix_runs_permissions(strix_runs_dir)

    stdout_text = stdout_log.read_text(encoding="utf-8", errors="replace")
    soft_exit = result.returncode in {0, 2} or (
        result.returncode == 1 and "Max turns" in stdout_text
    )
    plan.update(
        {
            "status": "completed" if soft_exit else "failed",
            "strix_returncode": result.returncode,
            "started_at": started,
            "completed_at": completed,
        }
    )
    collect_engagement_artifacts(plan)
    _verify_sandbox_image(plan, phase=phase, common_kwargs=common_kwargs)
    _write_manifest(run_dir / "manifest.json", plan)
    if mismatch := plan.get("sandbox_image_mismatch"):
        raise EngageError(
            f"{phase}: sandbox image mismatch — requested "
            f"{mismatch['requested']!r}, container(s) ran {mismatch['actual']!r}; "
            f"results are untrustworthy (see manifest sandbox_image_mismatch)"
        )
    return plan
