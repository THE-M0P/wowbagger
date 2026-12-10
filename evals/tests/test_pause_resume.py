"""Tests for ``engage pause`` / ``engage resume`` — the clean-stop mechanism.

A PAUSE token in the engagement dir stops the chain at a loop boundary (after
the current explore+audit round, or between specialists) instead of a Ctrl-C
mid-flight. ``engage resume`` clears the token and re-runs the saved invocation
recipe. These cover the pure helpers and the two subcommands; the loop checks
themselves are thin ``is_paused()`` guards over ``run_chain`` / orchestrate.

No Docker, no LLM.
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

import pytest

from wowbagger_evals import common
from wowbagger_evals import engage


def _make_chain(runs: Path, label: str, n: int = 1) -> Path:
    """Create a minimal engagement chain dir with a chain-state.json."""
    d = runs / "engagements" / label / f"chain-{n:03d}"
    d.mkdir(parents=True)
    (d / "chain-state.json").write_text("{}")
    return d


# ── sanitize_argv ──────────────────────────────────────────────────────────


def test_sanitize_argv_strips_space_form_secrets() -> None:
    argv = [
        "orchestrate",
        "--artifact",
        "/x/app.apk",
        "--llm-api-key",
        "sk-secret",
        "--instructions",
        "/x/i.md",
    ]
    assert common.sanitize_argv(argv) == [
        "orchestrate",
        "--artifact",
        "/x/app.apk",
        "--instructions",
        "/x/i.md",
    ]


def test_sanitize_argv_strips_equals_form_secrets() -> None:
    argv = [
        "run",
        "--llm-api-key=sk-secret",
        "--inject-header=Authorization:Bearer x",
        "--target",
        "http://x",
    ]
    assert common.sanitize_argv(argv) == ["run", "--target", "http://x"]


def test_sanitize_argv_keeps_non_secrets_verbatim() -> None:
    argv = ["run", "--target", "http://x", "--rounds", "3", "--specialist", "decompile"]
    assert common.sanitize_argv(argv) == argv


# ── newest_engagement_dir / resolve_engagement_dir ─────────────────────────


def test_newest_engagement_dir_picks_most_recent(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    old = _make_chain(runs, "a", 1)
    time.sleep(0.02)
    new = _make_chain(runs, "b", 1)
    # old must not be the pick even if its state file is touched later
    assert common.newest_engagement_dir(runs) == new.resolve()
    assert old.resolve() != new.resolve()


def test_newest_engagement_dir_none_when_absent(tmp_path: Path) -> None:
    assert common.newest_engagement_dir(tmp_path / "nope") is None


def test_resolve_engagement_dir_explicit_wins(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    _make_chain(runs, "a", 1)
    explicit = tmp_path / "other"
    explicit.mkdir()
    assert common.resolve_engagement_dir(explicit, runs) == explicit.resolve()


def test_resolve_engagement_dir_auto_picks_newest(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    d = _make_chain(runs, "a", 1)
    assert common.resolve_engagement_dir(None, runs) == d.resolve()


# ── recipe round-trip ──────────────────────────────────────────────────────


def test_resume_recipe_round_trip_strips_secrets(tmp_path: Path) -> None:
    d = tmp_path / "chain-001"
    argv = ["orchestrate", "--artifact", "/x/a.apk", "--llm-api-key", "secret"]
    common.save_resume_recipe(d, argv)
    assert common.load_resume_recipe(d) == ["orchestrate", "--artifact", "/x/a.apk"]


def test_load_resume_recipe_missing_returns_none(tmp_path: Path) -> None:
    assert common.load_resume_recipe(tmp_path / "nope") is None


def test_load_resume_recipe_corrupt_returns_none(tmp_path: Path) -> None:
    d = tmp_path / "chain-001"
    d.mkdir()
    (d / common.RESUME_RECIPE_NAME).write_text("not json")
    assert common.load_resume_recipe(d) is None


# ── is_paused / pause_token_path ───────────────────────────────────────────


def test_is_paused_reflects_token(tmp_path: Path) -> None:
    d = tmp_path / "chain-001"
    d.mkdir()
    assert not common.is_paused(d)
    common.pause_token_path(d).write_text("x")
    assert common.is_paused(d)


# ── run_pause / run_resume ─────────────────────────────────────────────────


def test_run_pause_writes_token_to_newest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    d = _make_chain(runs, "a", 1)
    monkeypatch.setattr(engage, "_RUNS_DIR", runs)
    assert engage.run_pause(argparse.Namespace(engagement=None)) == 0
    assert common.is_paused(d)


def test_run_pause_explicit_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    _make_chain(runs, "a", 1)  # newest, but NOT the one we pause
    target = _make_chain(runs, "b", 1)
    monkeypatch.setattr(engage, "_RUNS_DIR", runs)
    assert engage.run_pause(argparse.Namespace(engagement=target)) == 0
    assert common.is_paused(target)


def test_run_pause_no_engagement_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    runs.mkdir()
    monkeypatch.setattr(engage, "_RUNS_DIR", runs)
    assert engage.run_pause(argparse.Namespace(engagement=None)) == 2


def test_run_resume_clears_token_and_reinvokes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    d = _make_chain(runs, "a", 1)
    common.pause_token_path(d).write_text("x")
    common.save_resume_recipe(d, ["orchestrate", "--artifact", "/x/a.apk"])
    monkeypatch.setattr(engage, "_RUNS_DIR", runs)
    seen: list[list[str]] = []
    monkeypatch.setattr(engage, "main", lambda cmd: seen.append(cmd) or 0)
    assert engage.run_resume(argparse.Namespace(engagement=None)) == 0
    assert not common.is_paused(d)
    assert len(seen) == 1
    cmd = seen[0]
    assert cmd[:3] == ["orchestrate", "--artifact", "/x/a.apk"]
    assert "--resume" in cmd
    assert "--engagement" in cmd
    assert Path(cmd[cmd.index("--engagement") + 1]).resolve() == d.resolve()


def test_run_resume_no_recipe_is_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = tmp_path / "runs"
    d = _make_chain(runs, "a", 1)
    monkeypatch.setattr(engage, "_RUNS_DIR", runs)
    # no recipe saved → resume can't reconstruct the invocation
    assert engage.run_resume(argparse.Namespace(engagement=None)) == 2
    # token (if any) was still cleared
    assert not common.is_paused(d)


def test_pause_stop_rc_is_distinct_from_success_and_failure() -> None:
    # PAUSE_STOP_RC must not collide with 0 (success) or 1 (failure)
    assert common.PAUSE_STOP_RC not in (0, 1)
