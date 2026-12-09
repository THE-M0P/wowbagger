"""Unit tests for PhaseTimer and the chain-state timings plumbing."""

from __future__ import annotations

from pathlib import Path

import pytest

from wowbagger_evals.common import PhaseTimer
from wowbagger_evals.orchestrate import _load_chain_state, _save_run_chain_state


def test_phase_timer_record_and_summary_line() -> None:
    timer = PhaseTimer()
    timer.record("init", 1.234)
    timer.record("r1-explore", 456.0, turns=37)
    line = timer.summary_line()
    assert "total=" in line
    assert "init=1.2s" in line
    assert "r1-explore=456.0s/37t" in line


def test_phase_timer_records_elapsed_on_exception() -> None:
    timer = PhaseTimer()
    with pytest.raises(ValueError), timer.phase("boom"):
        raise ValueError("x")
    assert len(timer.entries) == 1
    assert timer.entries[0]["phase"] == "boom"
    assert timer.entries[0]["seconds"] >= 0.0


def test_save_run_chain_state_persists_timings(tmp_path: Path) -> None:
    state: dict = {"run_chains": {}}
    _save_run_chain_state(
        tmp_path,
        state,
        "default",
        completed_rounds=1,
        dry_streak=0,
        last_run_label="run-001",
        last_phase="audit",
        timings=[{"phase": "r1-explore", "seconds": 42.0, "turns": 3}],
    )
    loaded = _load_chain_state(tmp_path)
    entry = loaded["run_chains"]["default"]
    assert entry["phase_timings"][0]["turns"] == 3


def test_save_run_chain_state_without_timings_omits_key(tmp_path: Path) -> None:
    state: dict = {"run_chains": {}}
    _save_run_chain_state(
        tmp_path,
        state,
        "default",
        completed_rounds=0,
        dry_streak=0,
        last_run_label=None,
        last_phase=None,
    )
    loaded = _load_chain_state(tmp_path)
    assert "phase_timings" not in loaded["run_chains"]["default"]
