"""Integration tests for engage run's dry-run handling and persistent sandbox.

Uses a fake `strix` executable so no Docker image or LLM is needed:

- Dry explores (no [pending-audit] items) skip the audit run; the round is
  recorded in the master report's Session History table instead.
- The round that trips --stop-on-dry-runs still gets the final confirmation
  audit, then the chain declares itself saturated.
- STRIX_SKIP_MODEL_PREFLIGHT is set for every run after the first one.
- Persistent sandbox: every run of a chain gets the same STRIX_SESSION_KEY and
  STRIX_CAIDO_REUSE_PROJECT, stages through the stable engagement live dir,
  and the chain tears the sandbox down when it finishes cleanly (but leaves it
  running when it aborts, so a retry can adopt it).
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from wowbagger_evals import engage

REPO_ROOT = Path(__file__).resolve().parents[2]

FAKE_STRIX = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
manifest = json.loads((cwd / "manifest.json").read_text())
staged = Path(manifest["staged_engagement_dir"])
audit_mode = bool(manifest.get("audit_mode"))

log_path = cwd.parent / "fake-strix-env.log"
prior = log_path.read_text().splitlines() if log_path.exists() else []
prior_explores = sum(1 for line in prior if not json.loads(line)["audit_mode"])

master = staged / "master-report.md"
record = {
    "audit_mode": audit_mode,
    "skip_preflight": os.environ.get("STRIX_SKIP_MODEL_PREFLIGHT"),
    "session_key": os.environ.get("STRIX_SESSION_KEY"),
    "reuse_caido": os.environ.get("STRIX_CAIDO_REUSE_PROJECT"),
    "staged_dir": str(staged),
    "had_scratch": (staged / "scratch.txt").is_file(),
    "master_has_audit": master.is_file() and "Audited by fake." in master.read_text(),
}
with log_path.open("a") as f:
    f.write(json.dumps(record) + "\n")

run_dir = cwd / "strix_runs" / "test-run"
run_dir.mkdir(parents=True, exist_ok=True)
(run_dir / "audit.jsonl").write_text('{"kind": "llm_start"}\n{"kind": "llm_start"}\n')

if audit_mode:
    text = master.read_text() if master.is_file() else "# Master Report\n"
    master.write_text(text.rstrip() + "\n\nAudited by fake.\n")
else:
    # Simulate agent scratch written into the workspace during the run.
    (staged / "scratch.txt").write_text("agent scratch\n")
    # Third explore onward produces a real pending finding; earlier ones leave
    # the template untouched (dry).
    if prior_explores >= 2:
        additions = staged / "run-additions.md"
        with additions.open("a") as f:
            f.write("\n- [pending-audit] Fake finding — reproducible via curl\n")
if os.environ.get("STRIX_FAKE_FAIL"):
    raise SystemExit(1)
raise SystemExit(0)
"""


@pytest.fixture()
def env(tmp_path: Path):
    """Build a minimal specialist pack, instructions file, and fake strix."""
    pack = tmp_path / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "templates").mkdir()
    (pack / "profiles" / "engagement-explore.md").write_text("# Explorer\n")
    (pack / "profiles" / "audit-verify.md").write_text("# Auditor\n")
    for name in ("master-report.md", "run-additions.md"):
        src = REPO_ROOT / "specialists" / "multi-specialist" / "templates" / name
        (pack / "templates" / name).write_text(src.read_text())

    instructions = tmp_path / "instructions.md"
    instructions.write_text("# Instructions\nTest the target.\n")

    fake = tmp_path / "fake-strix.py"
    fake.write_text(FAKE_STRIX)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    engagement = tmp_path / "engagements" / "chain-001"
    return {
        "pack": pack,
        "instructions": instructions,
        "fake": fake,
        "engagement": engagement,
    }


def _run(env: dict, capsys, rounds: int = 3, stop_on_dry: int = 2) -> int:
    parser = engage.build_parser()
    args = parser.parse_args(
        [
            "run",
            "--mode",
            "target",
            "--target",
            "http://example.com",
            "--instructions",
            str(env["instructions"]),
            "--engagement",
            str(env["engagement"]),
            "--specialist-pack",
            str(env["pack"]),
            "--strix",
            str(env["fake"]),
            "--rounds",
            str(rounds),
            "--stop-on-dry-runs",
            str(stop_on_dry),
            "--no-notify",
        ]
    )
    return engage.run_chain(args)


def test_dry_rounds_skip_audit_until_threshold(env, capsys):
    rc = _run(env, capsys)
    out = capsys.readouterr().out
    assert rc == 0
    assert "chain saturated" in out

    eng = env["engagement"]
    # Round 1 dry -> audit skipped; round 2 dry -> trips threshold -> final audit runs.
    assert (eng / "run-001-explore").is_dir()
    assert not (eng / "run-001-audit").exists()
    assert (eng / "run-002-explore").is_dir()
    assert (eng / "run-002-audit").is_dir()
    assert not (eng / "run-003-explore").exists()

    # The skipped audit was recorded in the session history, seeded from the template.
    master = (eng / "master-report.md").read_text()
    assert "dry run (1 consecutive) — audit skipped" in master
    # The final confirmation audit ran and updated the report.
    assert "Audited by fake." in master

    # Preflight runs for the first invocation only.
    log = [
        json.loads(line)
        for line in (eng / "fake-strix-env.log").read_text().splitlines()
    ]
    assert [e["audit_mode"] for e in log] == [False, False, True]
    assert log[0]["skip_preflight"] is None
    assert log[1]["skip_preflight"] == "1"
    assert log[2]["skip_preflight"] == "1"


def test_findings_reset_streak_and_run_audit(env, capsys, tmp_path):
    """A non-dry explore resets the streak and always gets its audit."""
    # Force every explore to produce a finding by pre-seeding the log with two
    # prior explore entries, so the fake's counter starts at 2. The fake writes
    # its log to run_dir.parent, i.e. the engagement dir itself.
    env["engagement"].mkdir(parents=True)
    log = env["engagement"] / "fake-strix-env.log"
    log.write_text(
        json.dumps({"audit_mode": False, "skip_preflight": None})
        + "\n"
        + json.dumps({"audit_mode": False, "skip_preflight": "1"})
        + "\n"
    )
    rc = _run(env, capsys, rounds=2, stop_on_dry=3)
    out = capsys.readouterr().out
    assert rc == 0
    assert "chain complete" in out
    assert "dry run" not in out

    eng = env["engagement"]
    assert (eng / "run-001-audit").is_dir()
    assert (eng / "run-002-audit").is_dir()
    master = (eng / "master-report.md").read_text()
    assert "Audited by fake." in master
    assert "audit skipped" not in master


# ---------------------------------------------------------------------------
# Persistent sandbox (§8.3)
# ---------------------------------------------------------------------------


def test_session_key_is_stable_per_engagement(tmp_path):
    key_a = engage._session_key_for(tmp_path / "eng" / "chain-001")
    key_b = engage._session_key_for(tmp_path / "eng" / "chain-001")
    key_c = engage._session_key_for(tmp_path / "eng" / "chain-002")
    assert key_a == key_b
    assert key_a != key_c
    assert key_a.startswith("wb-")


def test_prepare_live_workspace_clears_contents_keeps_inode(tmp_path):
    """The live dir is cleared in place so a bind mount on it stays valid."""
    live = tmp_path / "live" / "engagement"
    live.mkdir(parents=True)
    (live / "old.txt").write_text("x")
    (live / "sub").mkdir()
    (live / "sub" / "nested.txt").write_text("y")
    inode_before = live.stat().st_ino

    engage._prepare_live_workspace(live)

    assert live.is_dir()
    assert live.stat().st_ino == inode_before
    assert list(live.iterdir()) == []

    # A missing dir is simply (re)created.
    gone = tmp_path / "other" / "engagement"
    engage._prepare_live_workspace(gone)
    assert gone.is_dir()


def test_chain_uses_persistent_sandbox(env, capsys, monkeypatch):
    """Every run shares one session key + Caido reuse; clean end tears down."""
    reaped: list[tuple[str, float]] = []
    torn_down: list[str] = []
    monkeypatch.setattr(
        engage, "_reap_stale_sandbox", lambda k, t, *a: reaped.append((k, t))
    )
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: torn_down.append(k))

    # Pre-seed findings so both rounds run an audit (full E/A/E/A sequence).
    env["engagement"].mkdir(parents=True)
    (env["engagement"] / "fake-strix-env.log").write_text(
        json.dumps({"audit_mode": False, "skip_preflight": None})
        + "\n"
        + json.dumps({"audit_mode": False, "skip_preflight": "1"})
        + "\n"
    )

    rc = _run(env, capsys, rounds=2, stop_on_dry=3)
    assert rc == 0

    expected_key = engage._session_key_for(env["engagement"])
    assert reaped == [(expected_key, 24.0)]
    assert torn_down == [expected_key]

    log = [
        json.loads(line)
        for line in (env["engagement"] / "fake-strix-env.log").read_text().splitlines()
    ]
    runs = log[2:]  # skip the two pre-seeded lines
    assert [e["audit_mode"] for e in runs] == [False, True, False, True]
    # Same session key on every run of the chain...
    assert all(e["session_key"] == expected_key for e in runs)
    # ...and Caido project reuse enabled on every run.
    assert all(e["reuse_caido"] == "1" for e in runs)
    # Staging goes through the stable live dir, not per-run dirs.
    live = str(env["engagement"]) + "/live/engagement"
    assert all(e["staged_dir"] == live for e in runs)
    # The live dir is wiped between runs: agent scratch never survives a restage.
    assert all(not e["had_scratch"] for e in runs)
    # Continuity: the audit's master-report edit is harvested back and restaged
    # for the next explore.
    assert [e["master_has_audit"] for e in runs] == [False, False, True, True]


def test_chain_abort_leaves_sandbox_running(env, capsys, monkeypatch):
    """An aborted chain keeps the container for post-mortem; TTL reaps it later."""
    torn_down: list[str] = []
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda k, t, *a: None)
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: torn_down.append(k))
    monkeypatch.setenv("STRIX_FAKE_FAIL", "1")

    rc = _run(env, capsys, rounds=2, stop_on_dry=3)
    assert rc == 1
    assert torn_down == []


def test_teardown_removes_container_and_state(tmp_path, monkeypatch):
    """_teardown_sandbox kills labelled containers and drops the state file."""
    docker_bin = tmp_path / "docker"
    docker_bin.write_text(
        "#!/bin/sh\n"
        'echo "$@" >> "' + str(tmp_path / "docker-calls.log") + '"\n'
        'if [ "$1" = "ps" ]; then echo "abc123def456"; fi\n'
    )
    docker_bin.chmod(docker_bin.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(engage, "_STRIX_HOME", tmp_path / "strix-home")

    state_dir = tmp_path / "strix-home" / "sandbox-sessions"
    state_dir.mkdir(parents=True)
    state_file = state_dir / "wb-testkey.json"
    state_file.write_text("{}")

    engage._teardown_sandbox("wb-testkey")

    calls_log = (tmp_path / "docker-calls.log").read_text().splitlines()
    assert "rm -f abc123def456" in calls_log
    assert not state_file.exists()
