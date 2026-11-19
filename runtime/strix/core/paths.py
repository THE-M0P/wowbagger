"""Run directory path helpers."""

from __future__ import annotations

import os
from pathlib import Path


RUNS_DIR_NAME = "strix_runs"
RUNTIME_STATE_DIR_NAME = ".state"
RUN_RECORD_FILENAME = "run.json"


def strix_home() -> Path:
    """Base directory for Strix's per-user state.

    ``~/.strix`` by default (cli-config.json, mcp-servers.json, viewer auth,
    threat-model cache, telemetry marker). Override with ``STRIX_HOME`` to keep
    that state somewhere else (e.g. under a project directory instead of $HOME).
    """
    override = os.environ.get("STRIX_HOME", "").strip()
    return Path(override).expanduser() if override else Path.home() / ".strix"


def _runs_base(cwd: Path | None) -> Path:
    """Base directory for run dirs: ``STRIX_RUNS_DIR`` if set, else ``cwd``.

    Runs are CWD-relative by default; the env override lets standalone
    ``strix`` invocations keep their ``strix_runs/`` tree out of $HOME.
    """
    override = os.environ.get("STRIX_RUNS_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return cwd or Path.cwd()


def run_dir_for(run_name: str, *, cwd: Path | None = None) -> Path:
    return _runs_base(cwd) / RUNS_DIR_NAME / run_name


def runtime_state_dir(run_dir: Path) -> Path:
    return run_dir / RUNTIME_STATE_DIR_NAME


def run_record_path(run_dir: Path) -> Path:
    return run_dir / RUN_RECORD_FILENAME


def runs_base_dir(*, cwd: Path | None = None) -> Path:
    return _runs_base(cwd) / RUNS_DIR_NAME


def latest_run_dir(*, cwd: Path | None = None) -> Path | None:
    base = runs_base_dir(cwd=cwd)
    if not base.is_dir():
        return None
    candidates = [child for child in base.iterdir() if run_record_path(child).is_file()]
    if not candidates:
        return None
    # run.json is rewritten on status/end changes, so its mtime tracks activity
    # more reliably than the directory mtime (a live run sorts to the top).
    return max(candidates, key=lambda child: run_record_path(child).stat().st_mtime)
