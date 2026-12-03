"""Tests for config.py resolution rules.

config.py resolves every value at import time (CLI flag > env var > config
file > auto-detect > default), so each test monkeypatches the environment and
reloads the module to observe the resolution.
"""

from __future__ import annotations

import importlib
import tempfile
from pathlib import Path

import pytest

import wowbagger_evals.config as config

REPO_ROOT = Path(__file__).resolve().parents[2]

_ENV_KEYS = (
    "XDG_CONFIG_HOME",
    "STRIX_BIN",
    "ENGAGE_SPECIALIST_PACK",
    "ENGAGE_SMOKE_SPECIALIST_PACK",
    "ENGAGE_TARGET_SPECIALIST_PACK",
    "ENGAGE_H1_SPECIALIST_PACK",
    "ENGAGE_EVALS_REPO",
    "ENGAGE_RUNS_DIR",
    "ENGAGE_NUCLEI_TEMPLATES",
    "STRIX_HOME",
    "STRIX_LLM",
    "LLM_API_BASE",
    "LLM_API_KEY",
    "STRIX_CONTEXT_WINDOW_TOKENS",
    "ENGAGE_DISABLE_STREAMING",
    "ENGAGE_EXPLORE_TURNS",
    "ENGAGE_AUDIT_TURNS",
    "ENGAGE_WRAP_UP_AT_PRESSURE",
    "ENGAGE_SANDBOX_IMAGE",
)


@pytest.fixture()
def clean_env(monkeypatch):
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _reload(monkeypatch, **env: str):
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    # Isolate from any real user config file in ~/.config/wowbagger-evals.
    monkeypatch.setenv("XDG_CONFIG_HOME", tempfile.mkdtemp(prefix="wb-evals-xdg-"))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    importlib.reload(config)
    return config


def _write_config(xdg: Path, toml: str) -> None:
    xdg.mkdir(parents=True, exist_ok=True)
    (xdg / "wowbagger-evals" / "config.toml").parent.mkdir(parents=True, exist_ok=True)
    (xdg / "wowbagger-evals" / "config.toml").write_text(toml, encoding="utf-8")


def test_defaults_with_nothing_set(clean_env, monkeypatch) -> None:
    cfg = _reload(monkeypatch)
    assert cfg.LLM is None
    assert cfg.LLM_API_BASE is None
    assert cfg.LLM_API_KEY is None
    assert cfg.CONTEXT_WINDOW is None
    assert cfg.DISABLE_STREAMING is False
    assert cfg.EXPLORE_TURNS == 50
    assert cfg.AUDIT_TURNS == 40
    assert cfg.WRAP_UP_AT_PRESSURE is None
    assert cfg.SANDBOX_IMAGE is None
    # Home-relative last resorts.
    expected_nuclei = Path.home() / "nuclei-templates"
    expected_strix_home = Path.home() / ".strix"
    assert expected_nuclei == cfg.NUCLEI_TEMPLATES_DIR
    assert expected_strix_home == cfg.STRIX_HOME
    # Auto-detected from this checkout: the repo has specialists/ + containers/.
    if (REPO_ROOT / "specialists").is_dir():
        expected = {
            "SPECIALIST_PACK": REPO_ROOT / "specialists" / "bug-bounty",
            "SMOKE_SPECIALIST_PACK": REPO_ROOT / "specialists" / "multi-specialist",
            "TARGET_SPECIALIST_PACK": REPO_ROOT / "specialists" / "bug-bounty-target",
            "RUNS_DIR": REPO_ROOT / "wowbagger-runs",
            "EVALS_REPO_DIR": REPO_ROOT / "evals",
        }
        for name, want in expected.items():
            assert getattr(cfg, name) == want, name


def test_config_file_values(monkeypatch, tmp_path: Path) -> None:
    xdg = tmp_path / "xdg"
    _write_config(
        xdg,
        "\n".join(
            [
                'strix = "/opt/strix/bin/strix"',
                'specialist_pack = "~/packs/bb"',
                'smoke_specialist_pack = "~/packs/smoke"',
                'h1_specialist_pack = "~/packs/h1"',
                'evals_repo_dir = "/repo/evals"',
                'runs_dir = "/out/runs"',
                'nuclei_templates_dir = "/tpl/nuclei"',
                'strix_home = "/state/strix"',
                'sandbox_image = "custom-image:latest"',
                'llm = "anthropic/claude-test"',
                'llm_api_base = "http://llm.local"',
                'llm_api_key = "sk-test"',
                "context_window = 128000",
                "disable_streaming = true",
                "explore_turns = 77",
                "audit_turns = 33",
                "wrap_up_at_pressure = 0.9",
            ]
        ),
    )
    cfg = _reload(monkeypatch, XDG_CONFIG_HOME=str(xdg))
    expected = {
        "STRIX_BIN": Path("/opt/strix/bin/strix"),
        "SPECIALIST_PACK": Path("~/packs/bb").expanduser(),
        "SMOKE_SPECIALIST_PACK": Path("~/packs/smoke").expanduser(),
        "TARGET_SPECIALIST_PACK": Path("~/packs/h1").expanduser(),
        "EVALS_REPO_DIR": Path("/repo/evals"),
        "RUNS_DIR": Path("/out/runs"),
        "NUCLEI_TEMPLATES_DIR": Path("/tpl/nuclei"),
        "STRIX_HOME": Path("/state/strix"),
    }
    for name, want in expected.items():
        assert getattr(cfg, name) == want, name
    assert cfg.SANDBOX_IMAGE == "custom-image:latest"
    assert cfg.LLM == "anthropic/claude-test"
    assert cfg.LLM_API_BASE == "http://llm.local"
    assert cfg.LLM_API_KEY == "sk-test"
    assert cfg.CONTEXT_WINDOW == 128000
    assert cfg.DISABLE_STREAMING is True
    assert cfg.EXPLORE_TURNS == 77
    assert cfg.AUDIT_TURNS == 33
    assert cfg.WRAP_UP_AT_PRESSURE == 0.9


def test_env_beats_config_file(monkeypatch, tmp_path: Path) -> None:
    xdg = tmp_path / "xdg"
    _write_config(xdg, 'specialist_pack = "/from/file"\nllm = "file-llm"\n')
    cfg = _reload(
        monkeypatch,
        XDG_CONFIG_HOME=str(xdg),
        ENGAGE_SPECIALIST_PACK="/from/env",
        STRIX_LLM="env-llm",
    )
    env_pack = Path("/from/env")
    assert env_pack == cfg.SPECIALIST_PACK
    assert cfg.LLM == "env-llm"


def test_legacy_h1_alias(monkeypatch) -> None:
    cfg = _reload(monkeypatch, ENGAGE_H1_SPECIALIST_PACK="/alias/pack")
    alias_pack = Path("/alias/pack")
    assert alias_pack == cfg.TARGET_SPECIALIST_PACK
    # Explicit target pack wins over the legacy alias.
    cfg = _reload(
        monkeypatch,
        ENGAGE_H1_SPECIALIST_PACK="/alias/pack",
        ENGAGE_TARGET_SPECIALIST_PACK="/target/pack",
    )
    target_pack = Path("/target/pack")
    assert target_pack == cfg.TARGET_SPECIALIST_PACK


def test_llm_env_var_parsing(monkeypatch) -> None:
    cfg = _reload(
        monkeypatch,
        STRIX_LLM="ollama_chat/local",
        LLM_API_BASE="http://ollama:11434",
        LLM_API_KEY="ollama",
        STRIX_CONTEXT_WINDOW_TOKENS="65536",
        ENGAGE_DISABLE_STREAMING="true",
        ENGAGE_EXPLORE_TURNS="120",
        ENGAGE_AUDIT_TURNS="60",
        ENGAGE_WRAP_UP_AT_PRESSURE="0.85",
        ENGAGE_SANDBOX_IMAGE="img:tag",
    )
    assert cfg.LLM == "ollama_chat/local"
    assert cfg.LLM_API_BASE == "http://ollama:11434"
    assert cfg.LLM_API_KEY == "ollama"
    assert cfg.CONTEXT_WINDOW == 65536
    assert cfg.DISABLE_STREAMING is True
    assert cfg.EXPLORE_TURNS == 120
    assert cfg.AUDIT_TURNS == 60
    assert cfg.WRAP_UP_AT_PRESSURE == 0.85
    assert cfg.SANDBOX_IMAGE == "img:tag"


def test_disable_streaming_false_values(monkeypatch) -> None:
    for value in ("0", "false", "no", ""):
        cfg = _reload(monkeypatch, ENGAGE_DISABLE_STREAMING=value)
        assert cfg.DISABLE_STREAMING is False, value


def test_corrupt_config_file_is_ignored(monkeypatch, tmp_path: Path) -> None:
    xdg = tmp_path / "xdg"
    xdg.mkdir(parents=True)
    (xdg / "wowbagger-evals").mkdir()
    (xdg / "wowbagger-evals" / "config.toml").write_text(
        "not [valid toml", encoding="utf-8"
    )
    cfg = _reload(monkeypatch, XDG_CONFIG_HOME=str(xdg), STRIX_LLM="still-works")
    assert cfg.LLM == "still-works"
    assert cfg.SANDBOX_IMAGE is None


def test_strix_bin_falls_back_to_path(monkeypatch, tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    strix = bin_dir / "strix"
    strix.write_text("#!/bin/sh\n")
    strix.chmod(strix.stat().st_mode | 0o111)
    old_path = __import__("os").environ.get("PATH", "")
    monkeypatch.setenv("PATH", f"{bin_dir}{__import__('os').pathsep}{old_path}")
    cfg = _reload(monkeypatch)
    assert strix == cfg.STRIX_BIN


def test_invalid_numeric_values_fall_back(monkeypatch, capsys) -> None:
    """Bad numeric values warn and fall back to defaults instead of crashing at import."""
    cfg = _reload(
        monkeypatch,
        STRIX_CONTEXT_WINDOW_TOKENS="not-a-number",
        ENGAGE_EXPLORE_TURNS="abc",
        ENGAGE_AUDIT_TURNS="12x",
        ENGAGE_WRAP_UP_AT_PRESSURE="high",
    )
    assert cfg.CONTEXT_WINDOW is None
    assert cfg.EXPLORE_TURNS == 50
    assert cfg.AUDIT_TURNS == 40
    assert cfg.WRAP_UP_AT_PRESSURE is None
    err = capsys.readouterr().err
    assert "STRIX_CONTEXT_WINDOW_TOKENS" in err
    assert "ENGAGE_EXPLORE_TURNS" in err


def test_config_file_number_tolerances(monkeypatch, tmp_path: Path, capsys) -> None:
    """Numeric config values: string-typed numbers are cast; bad strings and
    booleans fall back to the default with a warning instead of crashing."""
    xdg = tmp_path / "xdg"
    _write_config(
        xdg,
        "\n".join(
            [
                'explore_turns = "77"',  # string-typed number → cast
                'audit_turns = "not-a-number"',  # bad string → default
                "wrap_up_at_pressure = true",  # bool → ignored
            ]
        ),
    )
    cfg = _reload(monkeypatch, XDG_CONFIG_HOME=str(xdg))
    assert cfg.EXPLORE_TURNS == 77
    assert cfg.AUDIT_TURNS == 40  # fell back to the default
    assert cfg.WRAP_UP_AT_PRESSURE is None
    assert "ignoring invalid audit_turns" in capsys.readouterr().err
