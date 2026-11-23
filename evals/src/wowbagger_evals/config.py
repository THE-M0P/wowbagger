"""Central configuration for wowbagger-evals.

Priority order for every path: CLI flag > env var > config file > auto-detect > last-resort default.

Config file location: $XDG_CONFIG_HOME/wowbagger-evals/config.toml
(defaults to ~/.config/wowbagger-evals/config.toml).
Copy config.example.toml (repo root) there and fill in 4 lines to make this portable.
"""
from __future__ import annotations

import os
import shutil
import sys
import tomllib
from pathlib import Path
from typing import TypeVar


def _config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / "wowbagger-evals"


_CONFIG_PATH = _config_dir() / "config.toml"


def _load_config_file() -> dict:
    if _CONFIG_PATH.is_file():
        try:
            with open(_CONFIG_PATH, "rb") as f:
                return tomllib.load(f)
        except Exception:
            pass
    return {}


_cfg = _load_config_file()


def _resolve(env_var: str, config_key: str) -> Path | None:
    if v := os.environ.get(env_var):
        return Path(v).expanduser()
    if v := _cfg.get(config_key):
        return Path(str(v)).expanduser()
    return None


def _which(name: str) -> Path | None:
    found = shutil.which(name)
    return Path(found) if found else None


# ---------------------------------------------------------------------------
# Resolved defaults — used as fallbacks when CLI flags are not provided
# ---------------------------------------------------------------------------

STRIX_BIN: Path | None = (
    _resolve("STRIX_BIN", "strix")
    or _which("strix")
)

# Auto-detect specialists/ from the cloned repo layout when installed in editable mode.
# __file__ = <repo>/evals/src/wowbagger_evals/config.py
# → .parent×3 = evals/  → .parent = repo root  → repo root / "specialists"
_repo_specialists: Path | None = None
_candidate = Path(__file__).parent.parent.parent.parent / "specialists"
if _candidate.is_dir():
    _repo_specialists = _candidate

SPECIALIST_PACK: Path | None = (
    _resolve("ENGAGE_SPECIALIST_PACK", "specialist_pack")
    or (_repo_specialists / "bug-bounty" if _repo_specialists else None)
)

# Smoke-test pack — must contain profiles/smoke-test.md.
SMOKE_SPECIALIST_PACK: Path | None = (
    _resolve("ENGAGE_SMOKE_SPECIALIST_PACK", "smoke_specialist_pack")
    or (_repo_specialists / "multi-specialist" if _repo_specialists else None)
)

TARGET_SPECIALIST_PACK: Path | None = (
    _resolve("ENGAGE_TARGET_SPECIALIST_PACK", "target_specialist_pack")
    or _resolve("ENGAGE_H1_SPECIALIST_PACK", "h1_specialist_pack")  # legacy alias
    or (_repo_specialists / "bug-bounty-target" if _repo_specialists else None)
)

# The evals repo itself — used only for git commit recording in manifests.
# Auto-detects from __file__ so it works anywhere the package is installed.
EVALS_REPO_DIR: Path = (
    _resolve("ENGAGE_EVALS_REPO", "evals_repo_dir")
    or Path(__file__).parent.parent.parent  # src/wowbagger_evals/ → src/ → repo root
)

# Default Docker sandbox image. Set ENGAGE_SANDBOX_IMAGE or config sandbox_image
# so you don't have to pass --sandbox-image on every invocation.
SANDBOX_IMAGE: str | None = (
    os.environ.get("ENGAGE_SANDBOX_IMAGE")
    or (str(_cfg["sandbox_image"]) if "sandbox_image" in _cfg else None)
)

# ---------------------------------------------------------------------------
# Run output locations — keep these out of $HOME by default
# ---------------------------------------------------------------------------

# Repo root auto-detection: this file lives at <root>/evals/src/wowbagger_evals/config.py.
_repo_root: Path | None = None
_candidate_root = Path(__file__).resolve().parents[3]
if (_candidate_root / "containers").is_dir() and (_candidate_root / "specialists").is_dir():
    _repo_root = _candidate_root

# Base directory for all run outputs: smoke runs (<runs_dir>/smoke/) and the
# default engagement chain dirs (<runs_dir>/engagements/<target-host>/chain-NNN)
# created when --engagement is omitted. Defaults to <repo>/wowbagger-runs when
# installed from a repo checkout, otherwise ~/wowbagger-runs.
# Env var: ENGAGE_RUNS_DIR
RUNS_DIR: Path = (
    _resolve("ENGAGE_RUNS_DIR", "runs_dir")
    or (_repo_root / "wowbagger-runs" if _repo_root else None)
    or (Path.home() / "wowbagger-runs")
)

# Host directory holding a nuclei-templates clone, mounted read-only into the
# sandbox when present. Env var: ENGAGE_NUCLEI_TEMPLATES
NUCLEI_TEMPLATES_DIR: Path = (
    _resolve("ENGAGE_NUCLEI_TEMPLATES", "nuclei_templates_dir")
    or (Path.home() / "nuclei-templates")
)

# Strix runtime per-user state dir (cli-config.json, mcp-servers.json,
# viewer-auth.json, threat-model cache, telemetry marker). Forwarded to the
# strix subprocess as STRIX_HOME. Env var: STRIX_HOME
STRIX_HOME: Path = (
    _resolve("STRIX_HOME", "strix_home")
    or (Path.home() / ".strix")
)

# LLM settings — set in config.toml or env vars to avoid repeating on every invocation.
# Claude models need the anthropic/ prefix (e.g. anthropic/claude-haiku-4-5-20251001).
LLM: str | None = os.environ.get("STRIX_LLM") or _cfg.get("llm")
LLM_API_BASE: str | None = os.environ.get("LLM_API_BASE") or _cfg.get("llm_api_base")
LLM_API_KEY: str | None = os.environ.get("LLM_API_KEY") or _cfg.get("llm_api_key")


NumberT = TypeVar("NumberT", int, float)


def _env_number(name: str, cast: type[NumberT]) -> NumberT | None:
    """Parse a numeric env var, warning instead of crashing on a bad value."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return cast(raw)
    except ValueError:
        print(
            f"wowbagger-evals: ignoring invalid {name}={raw!r} (expected a number)",
            file=sys.stderr,
        )
        return None


def _cfg_number(key: str, cast: type[NumberT]) -> NumberT | None:
    """Read a numeric config.toml value, tolerating string-typed numbers."""
    v = _cfg.get(key)
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return cast(v)
    if isinstance(v, str):
        try:
            return cast(v.strip())
        except ValueError:
            print(
                f"wowbagger-evals: ignoring invalid {key}={v!r} in config.toml "
                f"(expected a number)",
                file=sys.stderr,
            )
            return None
    return None


CONTEXT_WINDOW: int | None = (
    _env_number("STRIX_CONTEXT_WINDOW_TOKENS", int)
    or _cfg_number("context_window", int)
)
DISABLE_STREAMING: bool = (
    os.environ.get("ENGAGE_DISABLE_STREAMING", "").lower() in ("1", "true", "yes")
    or bool(_cfg.get("disable_streaming", False))
)

# Turn limits and context wrap-up — set once in config rather than repeating on every invocation.
EXPLORE_TURNS: int = _env_number("ENGAGE_EXPLORE_TURNS", int) or _cfg_number("explore_turns", int) or 50
AUDIT_TURNS: int = _env_number("ENGAGE_AUDIT_TURNS", int) or _cfg_number("audit_turns", int) or 40
WRAP_UP_AT_PRESSURE: float | None = (
    _env_number("ENGAGE_WRAP_UP_AT_PRESSURE", float)
    or _cfg_number("wrap_up_at_pressure", float)
)
