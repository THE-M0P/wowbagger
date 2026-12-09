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
import time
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


def default_engagement_dir(args: Any, runs_dir: Path) -> Path:
    """Default chain dir when ``--engagement`` is omitted:
    ``<runs_dir>/engagements/<label>/chain-NNN``.

    ``label`` is the target hostname, the artifact stem, or the codebase
    directory name (in that precedence), suffixed with the specialist key for
    ``--specialist`` runs. ``NNN`` is the next free chain number — callers
    that create chains concurrently should pass an explicit --engagement.
    """
    label: str | None = None
    target = getattr(args, "target", None)
    artifact = getattr(args, "artifact", None)
    codebase = getattr(args, "codebase", None)
    if target:
        from urllib.parse import urlparse

        label = urlparse(str(target)).hostname or str(target)
    elif artifact:
        label = Path(str(artifact)).stem
    elif codebase:
        label = Path(str(codebase)).name
    if not label:
        label = "chain"
    specialist = getattr(args, "specialist", None)
    if specialist:
        label = f"{label}-{specialist}"
    base = runs_dir / "engagements" / label
    n = 1
    while (base / f"chain-{n:03d}").exists():
        n += 1
    return base / f"chain-{n:03d}"


class PhaseTimer:
    """Accumulate per-phase wall-clock seconds (and optional turn counts).

    The engage chain records each explore/audit phase under a stable name so a
    run leaves a machine-readable timing breakdown behind instead of only
    ``started_at`` stamps. Pure aggregation — no decisions, no I/O.
    """

    def __init__(self) -> None:
        self._start = time.monotonic()
        self.entries: list[dict[str, Any]] = []

    def elapsed(self) -> float:
        """Seconds since construction."""
        return time.monotonic() - self._start

    @contextlib.contextmanager
    def phase(self, name: str):
        """Context manager recording elapsed time under ``name`` (also on error)."""
        t0 = time.monotonic()
        try:
            yield
        finally:
            self.record(name, time.monotonic() - t0)

    def record(self, name: str, seconds: float, turns: int | None = None) -> None:
        entry: dict[str, Any] = {"phase": name, "seconds": round(seconds, 1)}
        if turns is not None:
            entry["turns"] = turns
        self.entries.append(entry)

    def summary_line(self) -> str:
        parts = [f"total={self.elapsed():.1f}s"]
        for e in self.entries:
            suffix = f"/{e['turns']}t" if "turns" in e else ""
            parts.append(f"{e['phase']}={e['seconds']:.1f}s{suffix}")
        return "timing: " + "  ".join(parts)
