"""Helpers shared across the wowbagger-evals modules (refactors R-04 / R-01).

Only functions verified identical — or trivially equivalent with one variant
strictly more defensive — live here; each module imports them under its
historical name so existing call sites and tests keep working. Functions that
diverged ON PURPOSE keep per-module copies; each copy carries a
cross-reference comment pointing at its sibling and the reason for the split.

Also holds ``EngageError`` and ``notify``: the engage pipeline's shared error
type and desktop-notification helper, moved here in R-01 so the staging /
sandbox / orchestrate modules can use them without importing engage.py
(cycle-free: common imports nothing from wowbagger_evals).
"""

from __future__ import annotations

import contextlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class EngageError(RuntimeError):
    """Standard error type for the engage pipeline."""


def notify(title: str, body: str, enabled: bool) -> None:
    """Desktop notification via notify-send; no-op when disabled."""
    if not enabled:
        return
    subprocess.run(
        ["notify-send", "-a", "engage", "-t", "15000", title, body],
        check=False,
    )


def now_iso() -> str:
    """UTC timestamp, second precision, ISO-8601 (e.g. 2026-12-09T12:00:00+00:00)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def write_manifest(path: Path, plan: dict[str, Any]) -> None:
    """Write a run manifest, keeping it private — strix_env carries the LLM API key."""
    path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        path.chmod(0o600)


def docker_image_exists(image: str) -> bool:
    """True if the image is present in the local Docker daemon."""
    try:
        probe = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return False
    return probe.returncode == 0


def count_llm_turns(run_dir: Path) -> int:
    """Count llm_start events in the most recent audit.jsonl under run_dir/strix_runs/.

    Unifies the engage and dvwa copies (verified equivalent; this variant also
    guards against an unreadable file — strictly more defensive).
    """
    jsonl_files = sorted(
        run_dir.glob("strix_runs/*/audit.jsonl"),
        key=lambda p: p.stat().st_mtime if p.exists() else 0,
    )
    if not jsonl_files:
        return 0
    turn_count = 0
    try:
        with open(jsonl_files[-1], encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    if json.loads(line).get("kind") == "llm_start":
                        turn_count += 1
                except (json.JSONDecodeError, AttributeError):
                    continue
    except OSError:
        pass
    return turn_count
