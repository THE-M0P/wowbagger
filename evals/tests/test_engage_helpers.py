"""Unit tests for engage.py helper functions: chain state, run numbering,
dry-round recording, smoke verdicts, image resolution, coordinator LLM calls,
and the build command."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from wowbagger_evals import common
from wowbagger_evals import engage
from wowbagger_evals import orchestrate
from wowbagger_evals import sandbox
from wowbagger_evals import strix_run
from wowbagger_evals.engage import EngageError

# ---------------------------------------------------------------------------
# Engagement staging helpers
# ---------------------------------------------------------------------------


def test_count_llm_turns(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    assert engage._count_llm_turns(run_dir) == 0
    d = run_dir / "strix_runs" / "scan1"
    d.mkdir(parents=True)
    (d / "audit.jsonl").write_text(
        '{"kind": "llm_start"}\nnot-json\n{"kind": "tool_start"}\n{"kind": "llm_start"}\n',
        encoding="utf-8",
    )
    assert engage._count_llm_turns(run_dir) == 2


def test_patch_turn_count_engage(tmp_path: Path) -> None:
    additions = tmp_path / "additions.md"
    additions.write_text("Explorer turns used: TBD\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    engage._patch_turn_count(additions, run_dir)
    assert additions.read_text() == "Explorer turns used: TBD\n"
    jsonl_dir = run_dir / "strix_runs" / "scan1"
    jsonl_dir.mkdir(parents=True)
    (jsonl_dir / "audit.jsonl").write_text(
        '{"kind": "llm_start"}\n' * 3, encoding="utf-8"
    )
    engage._patch_turn_count(additions, run_dir)
    assert "3 (adapter-counted)" in additions.read_text()


def test_collect_artifacts_audit_three_way_merge(tmp_path: Path) -> None:
    """Both chains edited the master report from the same base → merged."""
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    base = "# Master\n\n- a\n"
    ours = base + "- our-finding\n"
    theirs = base + "- their-finding\n"
    (staged / "master-report.md").write_text(ours, encoding="utf-8")
    (staged / ".merge-base-master.md").write_text(base, encoding="utf-8")
    (eng / "master-report.md").write_text(theirs, encoding="utf-8")
    plan = {
        "engagement_dir": str(eng),
        "staged_engagement_dir": str(staged),
        "audit_mode": True,
    }
    engage.collect_engagement_artifacts(plan)
    merged = (eng / "master-report.md").read_text()
    assert "- our-finding" in merged
    assert "- their-finding" in merged


def test_collect_artifacts_audit_fast_path_copy(tmp_path: Path) -> None:
    """Sequential run: on-disk master still equals the base → plain copy."""
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    base = "# Master\n"
    (staged / "master-report.md").write_text(base + "audited\n", encoding="utf-8")
    (staged / ".merge-base-master.md").write_text(base, encoding="utf-8")
    (eng / "master-report.md").write_text(base, encoding="utf-8")
    engage.collect_engagement_artifacts(
        {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": True,
        }
    )
    assert (eng / "master-report.md").read_text() == base + "audited\n"


def test_collect_artifacts_audit_noop_keeps_theirs(tmp_path: Path) -> None:
    """Auditor left the master report unchanged (ours == base) while a parallel
    chain edited it — the on-disk edits must survive, not be clobbered by base."""
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    base = "# Master\n\n- a\n"
    (staged / "master-report.md").write_text(base, encoding="utf-8")
    (staged / ".merge-base-master.md").write_text(base, encoding="utf-8")
    theirs = base + "- their-finding\n"
    (eng / "master-report.md").write_text(theirs, encoding="utf-8")
    engage.collect_engagement_artifacts(
        {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": True,
        }
    )
    assert (eng / "master-report.md").read_text() == theirs


def test_collect_artifacts_audit_identical_edits_no_rewrite(tmp_path: Path) -> None:
    """Both chains made the identical edit — the on-disk content stays as-is."""
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    base = "# Master\n"
    both = base + "- same-finding\n"
    (staged / "master-report.md").write_text(both, encoding="utf-8")
    (staged / ".merge-base-master.md").write_text(base, encoding="utf-8")
    (eng / "master-report.md").write_text(both, encoding="utf-8")
    engage.collect_engagement_artifacts(
        {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": True,
        }
    )
    assert (eng / "master-report.md").read_text() == both


def test_collect_artifacts_explorer(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    (staged / "run-additions.md").write_text(
        "Explorer turns used: TBD\n- [pending-audit] f\n", encoding="utf-8"
    )
    (staged / "app-model.md").write_text("# model\n", encoding="utf-8")
    jsonl_dir = tmp_path / "run" / "strix_runs" / "scan1"
    jsonl_dir.mkdir(parents=True)
    (jsonl_dir / "audit.jsonl").write_text('{"kind": "llm_start"}\n', encoding="utf-8")
    engage.collect_engagement_artifacts(
        {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": False,
            "manifest_file": str(tmp_path / "run" / "manifest.json"),
        }
    )
    additions = (eng / "run-additions.md").read_text()
    assert "1 (adapter-counted)" in additions
    assert (eng / "app-model.md").read_text() == "# model\n"


def test_write_audit_profile_engage(tmp_path: Path) -> None:
    src = tmp_path / "audit-verify.md"
    src.write_text("# Auditor\n", encoding="utf-8")
    out = tmp_path / "profile.md"
    engage.write_audit_profile(out, [src])
    text = out.read_text()
    assert "## Source: audit-verify.md" in text
    assert "# Auditor" in text
    with pytest.raises(EngageError, match="no source files"):
        engage.write_audit_profile(tmp_path / "x.md", [])
    with pytest.raises(EngageError, match="does not exist"):
        engage.write_audit_profile(tmp_path / "y.md", [tmp_path / "missing.md"])


def test_write_manifest_private(tmp_path: Path) -> None:
    """Run manifests carry the LLM API key — they must not be world-readable."""
    p = tmp_path / "manifest.json"
    engage._write_manifest(p, {"status": "planned"})
    assert p.stat().st_mode & 0o777 == 0o600
    assert json.loads(p.read_text())["status"] == "planned"


def test_notify(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **kw: calls.append(list(argv))
        or subprocess.CompletedProcess(argv, 0),
    )
    engage._notify("t", "b", enabled=False)
    assert calls == []
    engage._notify("title", "body", enabled=True)
    assert calls[0][:4] == ["notify-send", "-a", "engage", "-t"]
    assert "title" in calls[0] and "body" in calls[0]


def test_fixup_strix_runs_permissions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **kw: calls.append(list(argv))
        or subprocess.CompletedProcess(argv, 0),
    )
    # Missing dir → no-op.
    engage._fixup_strix_runs_permissions(tmp_path / "nope")
    assert calls == []
    d = tmp_path / "strix_runs"
    d.mkdir()
    # Linux: remapped UIDs mean the chmod is a no-op.
    monkeypatch.setattr(engage.sys, "platform", "linux")
    engage._fixup_strix_runs_permissions(d)
    assert calls == []
    # Non-linux: sudo chmod runs.
    monkeypatch.setattr(engage.sys, "platform", "darwin")
    engage._fixup_strix_runs_permissions(d)
    assert calls[0][0] == "sudo"
    assert "a+rX" in calls[0]


# ---------------------------------------------------------------------------
# Persistent sandbox lifecycle
# ---------------------------------------------------------------------------


def _fake_docker_ps(
    monkeypatch: pytest.MonkeyPatch, ids: list[str], rc: int = 0
) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(
                argv, rc, stdout="\n".join(ids) + "\n", stderr=""
            )
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)


def test_docker_session_containers(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker_ps(monkeypatch, ["abc123", "", "def456"])
    assert engage._docker_session_containers("wb-x") == ["abc123", "def456"]
    _fake_docker_ps(monkeypatch, [], rc=1)
    assert engage._docker_session_containers("wb-x") == []

    def boom(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        raise OSError("no docker")

    monkeypatch.setattr(engage.subprocess, "run", boom)
    assert engage._docker_session_containers("wb-x") == []


def test_container_age_hours(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(
                argv, 0, stdout="2026-01-01T00:00:00Z\n", stderr=""
            )
        raise AssertionError(f"unexpected: {argv}")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)
    age = engage._container_age_hours("c")
    assert age is not None
    assert age > 0

    def fail_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fail_run)
    assert engage._container_age_hours("c") is None

    def bad_ts_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 0, stdout="not-a-date\n", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", bad_ts_run)
    assert engage._container_age_hours("c") is None


def test_reap_stale_sandbox(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    reaped: list[str] = []
    exported: list[Any] = []
    monkeypatch.setattr(
        sandbox, "_docker_session_containers", lambda k: ["fresh1", "stale1"]
    )
    ages = {"fresh1": 1.0, "stale1": 30.0}
    monkeypatch.setattr(sandbox, "_container_age_hours", lambda cid: ages[cid])
    monkeypatch.setattr(
        sandbox,
        "_export_caido_logs",
        lambda key, eng, containers=None: exported.append(containers),
    )

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "rm"]:
            reaped.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)
    engage._reap_stale_sandbox("wb-x", 24.0, tmp_path / "eng")
    assert reaped == ["stale1"]
    assert exported == [["stale1"]]


def test_teardown_sandbox_drops_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    removed: list[str] = []
    monkeypatch.setattr(sandbox, "_docker_session_containers", lambda k: ["cid9"])
    monkeypatch.setattr(sandbox, "_export_caido_logs", lambda *a, **k: None)

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "rm"]:
            removed.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)
    state_dir = tmp_path / "strix-home" / "sandbox-sessions"
    state_dir.mkdir(parents=True)
    state_file = state_dir / "wb-key.json"
    state_file.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sandbox, "_STRIX_HOME", tmp_path / "strix-home")

    engage._teardown_sandbox("wb-key")
    assert removed == ["cid9"]
    assert not state_file.exists()


# ---------------------------------------------------------------------------
# Chain round-state
# ---------------------------------------------------------------------------


def test_chain_state_entry_repairs_corrupt_state() -> None:
    state: dict[str, Any] = {"run_chains": "garbage"}
    entry = engage._chain_state_entry(state, "alpha")
    assert entry == {}
    assert state["run_chains"]["alpha"] == {}
    # Fresh state gets the structure created.
    fresh: dict[str, Any] = {}
    engage._chain_state_entry(fresh, "beta")
    assert fresh["run_chains"]["beta"] == {}


def test_save_run_chain_state(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    engage._save_run_chain_state(
        eng,
        {"exhausted": []},
        "default",
        completed_rounds=3,
        dry_streak=1,
        last_run_label="run-003",
        last_phase="audit",
    )
    state = json.loads((eng / "chain-state.json").read_text())
    entry = state["run_chains"]["default"]
    assert entry["completed_rounds"] == 3
    assert entry["dry_streak"] == 1
    assert entry["last_run_label"] == "run-003"
    assert entry["last_phase"] == "audit"


def test_manifest_status(tmp_path: Path) -> None:
    assert engage._manifest_status(tmp_path / "nope") is None
    d = tmp_path / "run"
    d.mkdir()
    (d / "manifest.json").write_text("{bad", encoding="utf-8")
    assert engage._manifest_status(d) is None
    (d / "manifest.json").write_text(json.dumps({"status": "failed"}), encoding="utf-8")
    assert engage._manifest_status(d) == "failed"


def test_allocate_run_number_is_unique(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    first = engage._allocate_run_number(eng)
    second = engage._allocate_run_number(eng)
    assert (first, second) == (1, 2)
    assert (eng / "run-001-explore").is_dir()
    assert (eng / "run-002-explore").is_dir()


def test_allocate_run_number_minimum_matches_reservation(tmp_path: Path) -> None:
    """A resumed chain whose recorded rounds exceed the dirs on disk must get a
    number that is BOTH reserved under the lock and correct — no orphan dirs."""
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "run-001-explore").mkdir()
    n = engage._allocate_run_number(eng, minimum=5)
    assert n == 5
    assert (eng / "run-005-explore").is_dir()
    assert sorted(p.name for p in eng.iterdir()) == [
        "run-001-explore",
        "run-005-explore",
    ]


def test_live_staged_path_namespacing(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert engage._live_staged_path(eng, {}) == eng / "live" / "engagement"
    assert (
        engage._live_staged_path(eng, {"stage_namespace": "live/alpha"})
        == eng / "live" / "alpha" / "engagement"
    )


def test_next_run_number(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    assert engage._next_run_number(eng) == 1
    eng.mkdir()
    (eng / "run-004-explore").mkdir()
    (eng / "run-002-audit").mkdir()
    (eng / "not-a-run").mkdir()
    assert engage._next_run_number(eng) == 5


def test_is_dry_run(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    # No additions file → not dry (nothing to judge).
    assert engage._is_dry_run(eng) is False
    # Unfilled template placeholders only → dry.
    (eng / "run-additions.md").write_text(
        "## Findings\n- [pending-audit] Finding Title Here\n- [anomaly] Anomaly Title Here\n",
        encoding="utf-8",
    )
    assert engage._is_dry_run(eng) is True
    # A real pending-audit entry → not dry.
    (eng / "run-additions.md").write_text(
        "- [pending-audit] SQLi via /api/login\n", encoding="utf-8"
    )
    assert engage._is_dry_run(eng) is False


def test_record_dry_round_appends_to_existing_table(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    explore = eng / "run-001-explore"
    explore.mkdir()
    (eng / "master-report.md").write_text(
        "## Session History\n\n"
        "| Run | Date | Exp turns | Aud turns | New confirmed | New anomalies | Notes |\n"
        "|-----|------|-----------|-----------|---------------|---------------|-------|\n"
        "| run-000 | 2026-01-01 | 5 | 5 | 1 | 0 | found one |\n"
        "\n## Next Steps\n",
        encoding="utf-8",
    )
    engage._record_dry_round(eng, "run-001", explore, streak=1)
    lines = (eng / "master-report.md").read_text().splitlines()
    # New row goes after the last table row, before the next section.
    idx = next(i for i, line in enumerate(lines) if line.startswith("| run-001"))
    assert "dry run (1 consecutive)" in lines[idx]
    assert idx < next(i for i, line in enumerate(lines) if line == "## Next Steps")
    # Turn count comes from the explore run's audit.jsonl.
    assert " 0 " in lines[idx]


def test_record_dry_round_seeds_from_template(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    explore = eng / "run-001-explore"
    explore.mkdir()
    (explore / "strix_runs" / "scan1").mkdir(parents=True)
    (explore / "strix_runs" / "scan1" / "audit.jsonl").write_text(
        '{"kind": "llm_start"}\n{"kind": "llm_start"}\n', encoding="utf-8"
    )
    template = tmp_path / "template.md"
    template.write_text("## Session History\n\n## Other\n", encoding="utf-8")
    # No master yet → seeded from the pack template, then recorded.
    engage._record_dry_round(
        eng, "run-001", explore, streak=2, template_master=template
    )
    master = (eng / "master-report.md").read_text()
    assert "| run-001 |" in master
    assert " 2 |" in master  # two llm turns counted
    assert "dry run (2 consecutive)" in master
    # Table header was synthesized because the seeded section had none.
    assert "| Run | Date |" in master


def test_record_dry_round_noop_without_master_or_template(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    explore = eng / "run-001-explore"
    explore.mkdir()
    engage._record_dry_round(
        eng, "run-001", explore, streak=1, template_master=tmp_path / "missing.md"
    )
    assert not (eng / "master-report.md").exists()


def test_record_dry_round_no_section(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    explore = eng / "run-001-explore"
    explore.mkdir()
    (eng / "master-report.md").write_text(
        "# Report\n\n## Findings\n- x\n", encoding="utf-8"
    )
    before = (eng / "master-report.md").read_text()
    engage._record_dry_round(eng, "run-001", explore, streak=1)
    assert (eng / "master-report.md").read_text() == before


# ---------------------------------------------------------------------------
# Smoke-test verdict helpers
# ---------------------------------------------------------------------------


def test_latest_strix_rundir(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    assert engage._latest_strix_rundir(run_dir) is None
    s1 = run_dir / "strix_runs" / "old"
    s2 = run_dir / "strix_runs" / "new"
    hidden = run_dir / "strix_runs" / ".hidden"
    s1.mkdir(parents=True)
    s2.mkdir(parents=True)
    hidden.mkdir(parents=True)
    past = time.time() - 100
    os.utime(s1, (past, past))
    assert engage._latest_strix_rundir(run_dir) == s2


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Overall **PASS** — all checks green", True),
        ("Result: PASS", True),
        ("Checks: 5 pass, 0 fail", True),
        ("Overall **FAIL**", False),
        ("Result: FAIL", False),
        ("Checks: 4 pass, 2 fail", False),
        ("Checks: 5 pass, 1 skip", None),
    ],
)
def test_smoke_passed(text: str, expected: bool | None) -> None:
    rundir = Path("/nonexistent")
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        rundir = Path(td)
        (rundir / "penetration_test_report.md").write_text(text, encoding="utf-8")
        assert engage._smoke_passed(rundir) is expected


def test_smoke_passed_missing_report() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        assert engage._smoke_passed(Path(td)) is None


def test_context_exhausted(tmp_path: Path) -> None:
    rundir = tmp_path / "r"
    rundir.mkdir()
    assert engage._context_exhausted(rundir) is False
    (rundir / "audit.jsonl").write_text(
        '{"kind": "context_compaction_skip", "reason": "other"}\n'
        "not-json\n"
        '{"kind": "context_compaction_skip", "reason": "no_summary_room"}\n',
        encoding="utf-8",
    )
    assert engage._context_exhausted(rundir) is True


# ---------------------------------------------------------------------------
# Orchestrate helpers
# ---------------------------------------------------------------------------


def test_load_specialists_json(tmp_path: Path) -> None:
    with pytest.raises(EngageError, match="specialists.json not found"):
        engage._load_specialists_json(tmp_path)
    p = tmp_path / "specialists.json"
    p.write_text("{bad", encoding="utf-8")
    with pytest.raises(EngageError, match="could not read"):
        engage._load_specialists_json(tmp_path)
    p.write_text('{"authz": {"description": "x"}}', encoding="utf-8")
    assert engage._load_specialists_json(tmp_path) == {"authz": {"description": "x"}}


def test_variant_image_ref() -> None:
    assert (
        engage._variant_image_ref("ghcr.io/THE-M0P/wowbagger:latest", "re")
        == "ghcr.io/THE-M0P/wowbagger-re"
    )
    assert (
        engage._variant_image_ref("ghcr.io/THE-M0P/wowbagger@sha256:abc", "cloud")
        == "ghcr.io/THE-M0P/wowbagger-cloud"
    )
    # Custom image: naming scheme not assumed.
    assert (
        engage._variant_image_ref("myregistry/custom:1", "re") == "myregistry/custom:1"
    )


def test_resolve_specialist_image(monkeypatch: pytest.MonkeyPatch) -> None:
    exists: dict[str, bool] = {}

    def fake_exists(image: str) -> bool:
        return exists.get(image, True)

    monkeypatch.setattr(sandbox, "_docker_image_exists", fake_exists)
    base = "ghcr.io/THE-M0P/wowbagger:latest"

    assert engage._resolve_specialist_image("x", {}, None) is None
    # Explicit bare variant name.
    assert (
        engage._resolve_specialist_image("x", {"image": "re"}, base)
        == "ghcr.io/THE-M0P/wowbagger-re"
    )
    # Explicit full ref wins over the mapping.
    assert (
        engage._resolve_specialist_image("static", {"image": "custom/img:1"}, base)
        == "custom/img:1"
    )
    # Key-mapped default variant.
    assert (
        engage._resolve_specialist_image("static", {}, base)
        == "ghcr.io/THE-M0P/wowbagger-static"
    )
    # Unknown specialist key → base image.
    assert engage._resolve_specialist_image("mystery", {}, base) == base
    # Variant missing locally but base present → fall back to base.
    exists["ghcr.io/THE-M0P/wowbagger-re"] = False
    assert engage._resolve_specialist_image("x", {"image": "re"}, base) == base


def test_docker_image_exists(monkeypatch: pytest.MonkeyPatch) -> None:
    def ok(argv: list[str], **kw: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", ok)
    assert engage._docker_image_exists("img") is True

    def bad(argv: list[str], **kw: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", bad)
    assert engage._docker_image_exists("img") is False

    def boom(argv: list[str], **kw: Any) -> subprocess.CompletedProcess:
        raise OSError("no docker")

    monkeypatch.setattr(engage.subprocess, "run", boom)
    assert engage._docker_image_exists("img") is False


def test_load_chain_state_corrupt(tmp_path: Path) -> None:
    assert engage._load_chain_state(tmp_path)["exhausted"] == []
    (tmp_path / "chain-state.json").write_text("{bad", encoding="utf-8")
    with pytest.raises(EngageError, match="corrupt chain state"):
        engage._load_chain_state(tmp_path)
    (tmp_path / "chain-state.json").write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(EngageError, match="expected an object"):
        engage._load_chain_state(tmp_path)


def test_save_chain_state_merges_parallel_keys(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    # Another chain wrote its keys first.
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": ["other"],
                "rounds_by_specialist": {"other": 3},
                "run_chains": {"other": {"completed_rounds": 3}},
                "started_at": "earlier",
            }
        ),
        encoding="utf-8",
    )
    engage._save_chain_state(
        eng,
        {
            "exhausted": ["me"],
            "rounds_by_specialist": {"me": 1},
            "run_chains": {"me": {"completed_rounds": 1}},
            "current": None,
        },
    )
    state = json.loads((eng / "chain-state.json").read_text())
    assert set(state["exhausted"]) == {"other", "me"}
    assert state["rounds_by_specialist"] == {"other": 3, "me": 1}
    assert set(state["run_chains"]) == {"other", "me"}
    assert state["started_at"] == "earlier"  # preserved, not clobbered
    assert state["updated_at"] != "earlier"


def test_make_specialist_pack(tmp_path: Path) -> None:
    base = tmp_path / "base"
    (base / "profiles" / "web").mkdir(parents=True)
    (base / "profiles" / "web" / "explore.md").write_text(
        "# web explore\n", encoding="utf-8"
    )
    (base / "profiles" / "web" / "audit.md").write_text(
        "# web audit\n", encoding="utf-8"
    )
    (base / "templates").mkdir()
    (base / "templates" / "master-report.md").write_text("# t\n", encoding="utf-8")
    pack = engage._make_specialist_pack(
        base,
        "web",
        {"explorer": "profiles/web/explore.md", "auditor": "profiles/web/audit.md"},
        tmp_path / "tmp",
    )
    assert (
        pack / "profiles" / "engagement-explore.md"
    ).read_text() == "# web explore\n"
    assert (pack / "profiles" / "audit-verify.md").read_text() == "# web audit\n"
    assert (pack / "templates" / "master-report.md").read_text() == "# t\n"


def test_make_specialist_pack_copies_manifest(tmp_path: Path) -> None:
    # The temp pack must carry specialists.json so stage_engagement can render the
    # specialist catalog (surface-triage maps the observed surface onto it).
    base = tmp_path / "base"
    (base / "profiles" / "web").mkdir(parents=True)
    (base / "profiles" / "web" / "explore.md").write_text("# e\n", encoding="utf-8")
    (base / "profiles" / "web" / "audit.md").write_text("# a\n", encoding="utf-8")
    (base / "specialists.json").write_text('{"web": {}}', encoding="utf-8")
    pack = engage._make_specialist_pack(
        base,
        "web",
        {"explorer": "profiles/web/explore.md", "auditor": "profiles/web/audit.md"},
        tmp_path / "tmp",
    )
    assert (pack / "specialists.json").read_text() == '{"web": {}}'


def _catalog_pack(tmp_path: Path, manifest: dict) -> Path:
    pack = tmp_path / "pack"
    pack.mkdir(parents=True, exist_ok=True)
    (pack / "specialists.json").write_text(json.dumps(manifest), encoding="utf-8")
    return pack


_MANIFEST = {
    "surface-triage": {
        "description": "classify the surface",
        "trigger_spec": {
            "any": [],
            "all": [],
            "none": [],
            "always": True,
            "depends_on": [],
        },
    },
    "decompile": {
        "description": "decompile artifacts",
        "trigger_spec": {
            "any": ["binary:firmware"],
            "all": [],
            "none": [],
            "always": False,
            "depends_on": [],
        },
    },
}


def test_render_specialist_catalog(tmp_path: Path) -> None:
    from wowbagger_evals.staging import _render_specialist_catalog

    cat = _render_specialist_catalog(_catalog_pack(tmp_path, _MANIFEST))
    assert cat is not None
    assert "surface-triage" in cat and "decompile" in cat
    assert "binary:firmware" in cat  # trigger signals are surfaced
    assert "always" in cat  # triage's always flag is rendered


def test_render_specialist_catalog_missing_manifest(tmp_path: Path) -> None:
    from wowbagger_evals.staging import _render_specialist_catalog

    # No specialists.json -> None (catalog is optional, never a hard failure).
    assert _render_specialist_catalog(tmp_path) is None


def test_render_specialist_catalog_corrupt_manifest(tmp_path: Path) -> None:
    from wowbagger_evals.staging import _render_specialist_catalog

    (tmp_path / "specialists.json").write_text("{not json", encoding="utf-8")
    assert _render_specialist_catalog(tmp_path) is None


def test_stage_engagement_stages_catalog(tmp_path: Path) -> None:
    pack = _catalog_pack(tmp_path, _MANIFEST)
    (pack / "templates").mkdir(exist_ok=True)
    (pack / "templates" / "master-report.md").write_text("# M\n", encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    staged = tmp_path / "staged"
    engage.stage_engagement(src, staged, audit_mode=False, specialist_pack=pack)
    cat = staged / "specialist-catalog.md"
    assert cat.is_file()
    text = cat.read_text()
    assert "decompile" in text and "binary:firmware" in text


def test_stage_engagement_without_manifest_has_no_catalog(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    (pack / "templates").mkdir(parents=True)
    src = tmp_path / "src"
    src.mkdir()
    staged = tmp_path / "staged"
    engage.stage_engagement(src, staged, audit_mode=False, specialist_pack=pack)
    assert not (staged / "specialist-catalog.md").exists()


def test_extract_leads_section() -> None:
    report = "# R\n\n## Findings\n- x\n\n## Leads\n\n- lead one\n- lead two\n\n## Ruled Out\n- y\n"
    leads = engage._extract_leads_section(report)
    assert "lead one" in leads and "lead two" in leads
    assert "Ruled Out" not in leads
    assert engage._extract_leads_section("# R\n\n## Findings\n- x\n") == ""


def test_compute_coverage_gaps() -> None:
    manifest = {
        "authz": {"covers": ["IDOR", "broken access control"]},
        "injection": {"covers": ["SQL injection"]},
        "done": {"covers": ["session fixation"]},
    }
    report = (
        "## Ruled Out\n\n- IDOR tested via curl\n- SQL injection covered by sqlmap\n"
    )
    gaps = engage._compute_coverage_gaps(
        report, manifest, ["authz", "injection", "done"]
    )
    # authz: IDOR ruled out, but "broken access control" still untested.
    assert gaps["authz"] == ["broken access control"]
    # injection fully covered; done has an untested cover.
    assert "injection" not in gaps
    assert gaps["done"] == ["session fixation"]
    # Word-level match: every significant word present counts as covered,
    # even when the full phrase is not contiguous.
    report2 = "## Ruled Out\n\n- access and control are broken here\n"
    gaps2 = engage._compute_coverage_gaps(
        report2, {"authz": {"covers": ["broken access control"]}}, ["authz"]
    )
    assert gaps2 == {}


def test_build_coordinator_prompt_batches() -> None:
    prompt = engage._build_coordinator_prompt(
        "(no findings yet)",
        {"a": {"covers": ["x"]}, "b": {"covers": ["y"]}},
        ["a", "b"],
        [],
        [("a", ["auth:jwt"], "structured")],  # candidates with evidence
        {"auth:jwt"},  # detected signals
        batch_limit=2,
    )
    assert "up to 2" in prompt
    assert "IN PARALLEL" in prompt
    assert "none" in prompt  # exhausted list empty
    assert "auth:jwt" in prompt  # candidate evidence is surfaced
    single = engage._build_coordinator_prompt(
        "report", {"a": {"covers": ["x"]}}, ["a"], ["old"], [], set(), batch_limit=1
    )
    assert "old" in single
    assert "IN PARALLEL" not in single


# ---------------------------------------------------------------------------
# Coordinator LLM plumbing
# ---------------------------------------------------------------------------


class FakeLLMResp:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> FakeLLMResp:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None


def test_llm_post_json(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_urlopen(req: Any, timeout: int = 600) -> FakeLLMResp:
        seen["url"] = req.full_url
        seen["headers"] = req.headers
        seen["body"] = req.data
        return FakeLLMResp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(orchestrate.urllib.request, "urlopen", fake_urlopen)
    data = engage._llm_post_json(
        "https://api.example.com/v1", b'{"x": 1}', {"Content-Type": "application/json"}
    )
    assert data == {"ok": True}
    assert seen["url"] == "https://api.example.com/v1"

    with pytest.raises(EngageError, match="unsupported URL scheme"):
        engage._llm_post_json("ftp://example.com", b"", {})

    def bad_json_urlopen(req: Any, timeout: int = 600) -> FakeLLMResp:
        return FakeLLMResp(b"not json")

    monkeypatch.setattr(orchestrate.urllib.request, "urlopen", bad_json_urlopen)
    with pytest.raises(EngageError, match="invalid JSON"):
        engage._llm_post_json("https://api.example.com/v1", b"", {})


def test_llm_anthropic_and_openai_compat(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_post(url: str, body: bytes, headers: dict[str, str]) -> dict:
        captured["url"] = url
        captured["headers"] = headers
        captured["body"] = json.loads(body)
        if "anthropic" in url:
            return {"content": [{"text": "authz"}]}
        return {"choices": [{"message": {"content": "done"}}]}

    monkeypatch.setattr(orchestrate, "_llm_post_json", fake_post)
    assert engage._llm_anthropic("claude-x", "prompt", "key-123") == "authz"
    assert captured["headers"]["x-api-key"] == "key-123"
    assert captured["body"]["model"] == "claude-x"
    assert engage._llm_openai_compat("gpt-x", "prompt", "http://base/", "tok") == "done"
    assert captured["url"] == "http://base/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer tok"


def test_coordinator_llm_raw_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    # llm_api_base must be set explicitly: without it (and without an ambient
    # LLM_API_BASE) the claude-* name dispatches to a real Anthropic API call.
    ns = argparse.Namespace(
        llm="claude-x",
        llm_api_base="http://fake:8080/v1",
        llm_api_key="k",
        coordinator_llm=None,
    )
    with pytest.raises(EngageError, match="set --llm or --coordinator-llm"):
        engage._coordinator_llm_raw(
            "p",
            argparse.Namespace(
                llm=None, llm_api_base=None, llm_api_key=None, coordinator_llm=None
            ),
        )

    # api_base routes through the OpenAI-compatible path.
    monkeypatch.setattr(
        orchestrate, "_llm_openai_compat", lambda m, p, b, k: "via-base"
    )
    assert engage._coordinator_llm_raw("p", ns) == "via-base"

    # Claude without any key (and no API base anywhere).
    ns_noke = argparse.Namespace(
        llm="claude-x", llm_api_base=None, llm_api_key=None, coordinator_llm=None
    )
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("LLM_API_BASE", raising=False)
    with pytest.raises(EngageError, match="LLM_API_KEY"):
        engage._coordinator_llm_raw("p", ns_noke)

    # Non-Claude without a base.
    ns_other = argparse.Namespace(
        llm="gpt-x", llm_api_base=None, llm_api_key="k", coordinator_llm=None
    )
    with pytest.raises(EngageError, match="--llm-api-base"):
        engage._coordinator_llm_raw("p", ns_other)

    # coordinator_llm overrides llm.
    monkeypatch.setattr(orchestrate, "_llm_anthropic", lambda m, p, k: f"model={m}")
    ns_override = argparse.Namespace(
        llm="claude-x",
        llm_api_base=None,
        llm_api_key="k",
        coordinator_llm="claude-coord",
    )
    assert engage._coordinator_llm_raw("p", ns_override) == "model=claude-coord"

    # LiteLLM-style provider-prefixed Claude id (the documented config.toml
    # format) routes to the direct Anthropic call with the prefix stripped.
    ns_prefixed = argparse.Namespace(
        llm="anthropic/claude-haiku-4-5-20251001",
        llm_api_base=None,
        llm_api_key="k",
        coordinator_llm=None,
    )
    assert (
        engage._coordinator_llm_raw("p", ns_prefixed)
        == "model=claude-haiku-4-5-20251001"
    )


def test_coordinator_call_parsing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ns = argparse.Namespace(
        llm="claude-x", llm_api_base=None, llm_api_key="k", coordinator_llm=None
    )
    available = ["authz", "injection"]
    manifest = {"authz": {}, "injection": {}}
    engagement_dir = tmp_path

    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", lambda p, a: "authz")
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "authz"
    )

    # Reasoning-model think blocks are stripped before parsing — both the
    # curly-quote flavor (Qwen3) and the angle-bracket flavor.
    monkeypatch.setattr(
        orchestrate,
        "_coordinator_llm_raw",
        lambda p,
        a: "\u201cthink\u201d\nlong reasoning\n\u201c/think\u201d\ninjection\n",
    )
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "injection"
    )
    monkeypatch.setattr(
        orchestrate,
        "_coordinator_llm_raw",
        lambda p, a: "\u003cthink\nreasoning\n\u003c/think>authz\n",
    )
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "authz"
    )

    # Unknown key collapses to done.
    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", lambda p, a: "zzz")
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "done"
    )

    # Empty response → done.
    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", lambda p, a: "   ")
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "done"
    )

    # Transient failure → done, but EngageError propagates.
    def transient(p: str, a: Any) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", transient)
    assert (
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)
        == "done"
    )

    def config_error(p: str, a: Any) -> str:
        raise EngageError("no model")

    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", config_error)
    with pytest.raises(EngageError):
        engage._coordinator_call("r", manifest, available, [], ns, engagement_dir)


# ---------------------------------------------------------------------------
# run_build
# ---------------------------------------------------------------------------


@pytest.fixture()
def build_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    root = tmp_path / "repo"
    (root / "containers" / "base").mkdir(parents=True)
    (root / "containers" / "base" / "Dockerfile").write_text(
        "FROM python\n", encoding="utf-8"
    )
    for variant in ("re", "cloud", "browser", "protocol", "static"):
        d = root / "containers" / "variants" / variant
        d.mkdir(parents=True)
        (d / "Dockerfile").write_text("FROM base\n", encoding="utf-8")
    monkeypatch.setattr(engage, "_repo_root", lambda: root)
    monkeypatch.setattr(engage, "_default_registry", lambda: "ghcr.io/tester")
    builds: list[str] = []
    pulls: list[str] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "build"]:
            builds.append(argv[argv.index("-t") + 1])
        elif argv[:2] == ["docker", "pull"]:
            pulls.append(argv[2])
        elif argv[:2] == ["docker", "image"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)
    monkeypatch.setattr(engage, "_docker_image_exists", lambda img: False)
    return {"root": root, "builds": builds, "pulls": pulls}


def _build_args(**overrides: Any) -> argparse.Namespace:
    base: dict[str, Any] = {
        "registry": None,
        "specialists": [],
        "all": False,
        "base_only": False,
        "pull_base": False,
        "no_cache": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def test_build_base_only(build_env: dict[str, Any]) -> None:
    assert engage.run_build(_build_args(base_only=True)) == 0
    assert build_env["builds"] == ["ghcr.io/tester/wowbagger-base"]


def test_build_all_variants(build_env: dict[str, Any]) -> None:
    assert engage.run_build(_build_args(all=True)) == 0
    refs = build_env["builds"]
    assert refs[0] == "ghcr.io/tester/wowbagger-base"
    assert len(refs) == 1 + len(engage._ALL_VARIANTS)
    assert "ghcr.io/tester/wowbagger-re" in refs


def test_build_specific_specialists(build_env: dict[str, Any], capsys) -> None:
    assert engage.run_build(_build_args(specialists=["static", "unknown-one"])) == 0
    assert build_env["builds"] == [
        "ghcr.io/tester/wowbagger-base",
        "ghcr.io/tester/wowbagger-static",
    ]
    assert "unknown specialist" in capsys.readouterr().out


def test_build_pull_base_and_skip_present(
    build_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Only the 're' variant (used by 'binary') is already present locally.
    monkeypatch.setattr(
        engage, "_docker_image_exists", lambda img: img == "ghcr.io/tester/wowbagger-re"
    )
    assert (
        engage.run_build(_build_args(pull_base=True, specialists=["binary", "cloud"]))
        == 0
    )
    assert build_env["pulls"] == ["ghcr.io/tester/wowbagger-base"]
    # base was pulled, not built; 're' skipped (present); 'cloud' built.
    assert "ghcr.io/tester/wowbagger-base" not in build_env["builds"]
    assert build_env["builds"] == ["ghcr.io/tester/wowbagger-cloud"]


def test_build_failure_raises(
    build_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "build"]:
            return subprocess.CompletedProcess(argv, 9, stdout="", stderr="boom")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", failing_run)
    with pytest.raises(EngageError, match="docker build failed"):
        engage.run_build(_build_args(base_only=True))


def test_default_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    def make_fake(stdout: str) -> Any:
        def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
            return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

        return fake_run

    monkeypatch.setattr(
        engage.subprocess,
        "run",
        make_fake("https://github.com/THE-M0P/wowbagger.git\n"),
    )
    assert engage._default_registry() == "ghcr.io/THE-M0P"
    monkeypatch.setattr(
        engage.subprocess, "run", make_fake("git@github.com:THE-M0P/wowbagger.git\n")
    )
    assert engage._default_registry() == "ghcr.io/THE-M0P"
    monkeypatch.setattr(engage.subprocess, "run", make_fake(""))
    assert engage._default_registry() == "ghcr.io/THE-M0P"

    def boom(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        raise OSError("no git")

    monkeypatch.setattr(engage.subprocess, "run", boom)
    assert engage._default_registry() == "ghcr.io/THE-M0P"


# ---------------------------------------------------------------------------
# main() dispatch
# ---------------------------------------------------------------------------


def test_main_run_requires_target_and_instructions(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        engage.main(["run", "--engagement", "chain-dir"])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "--target" in err


def test_main_run_accepts_artifact_without_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--artifact alone (no --target) passes the input validation and reaches
    run_chain — artifact-only mode is a valid engagement input."""
    seen: dict[str, Any] = {}
    monkeypatch.setattr(
        engage, "run_chain", lambda args: seen.update(args=vars(args)) or 0
    )
    rc = engage.main(
        [
            "run",
            "--engagement",
            "/tmp/e",
            "--instructions",
            "/tmp/i.md",
            "--artifact",
            "/tmp/app.apk",
        ]
    )
    assert rc == 0
    assert str(seen["args"]["artifact"]) == "/tmp/app.apk"
    assert seen["args"]["target"] is None


def test_main_watch_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(
        engage, "run_watch", lambda args: seen.update(args=vars(args)) or 7
    )
    assert engage.main(["watch", str(tmp_path)]) == 7
    assert seen["args"]["engagement"] == tmp_path


def test_main_smoke_and_build_error_mapping(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    def raise_err(args: Any) -> int:
        raise EngageError("kaboom")

    monkeypatch.setattr(engage, "run_smoke", raise_err)
    assert engage.main(["smoke"]) == 2
    assert "kaboom" in capsys.readouterr().err
    monkeypatch.setattr(engage, "run_build", raise_err)
    assert engage.main(["build"]) == 2
    assert "kaboom" in capsys.readouterr().err


def test_build_parser_subcommands() -> None:
    parser = engage.build_parser()
    args = parser.parse_args(["run", "--engagement", "/e"])
    assert args.command == "run"
    assert args.codebase is None
    assert args.rounds == 5
    orch = parser.parse_args(["orchestrate", "--engagement", "/e"])
    assert orch.rounds == 999  # replaced by rounds_per_specialist semantics
    assert orch.parallel == 1
    assert orch.start_with is None
    smoke = parser.parse_args(["smoke"])
    assert smoke.max_turns == 999
    assert smoke.max_smoke_loops == 5
    watch = parser.parse_args(["watch", "/e"])
    assert watch.engagement == Path("/e")
    assert watch.interval == 2.0
    build = parser.parse_args(["build", "--for", "re", "--all"])
    assert build.specialists == ["re"]
    assert build.all is True


def test_run_parser_engagement_optional() -> None:
    parser = engage.build_parser()
    args = parser.parse_args(
        ["run", "--target", "https://app.example.com", "--instructions", "/i"]
    )
    assert args.engagement is None
    orch = parser.parse_args(["orchestrate", "--instructions", "/i"])
    assert orch.engagement is None


def test_default_engagement_dir_target_host(tmp_path: Path) -> None:
    args = argparse.Namespace(
        target="https://app.example.com/x",
        artifact=None,
        codebase=None,
        specialist=None,
    )
    assert (
        common.default_engagement_dir(args, tmp_path)
        == tmp_path / "engagements" / "app.example.com" / "chain-001"
    )


def test_default_engagement_dir_artifact_specialist_increments(tmp_path: Path) -> None:
    base = tmp_path / "engagements" / "app-decompile"
    (base / "chain-001").mkdir(parents=True)
    (base / "chain-002").mkdir()
    args = argparse.Namespace(
        target=None, artifact="/x/app.apk", codebase=None, specialist="decompile"
    )
    assert common.default_engagement_dir(args, tmp_path) == base / "chain-003"


def test_build_pull_base_failure(
    build_env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing `docker pull` aborts the build with an EngageError."""
    fixture_run = engage.subprocess.run

    def failing_pull(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "pull"]:
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="denied")
        return fixture_run(argv, **kwargs)

    monkeypatch.setattr(engage.subprocess, "run", failing_pull)
    with pytest.raises(engage.EngageError, match="docker pull failed"):
        engage.run_build(_build_args(pull_base=True))


# ---------------------------------------------------------------------------
# engage run --specialist / engage specialists
# ---------------------------------------------------------------------------


def _make_test_pack(tmp_path: Path) -> Path:
    """A two-entry fixture pack: one complete, one missing its explorer file."""
    pack = tmp_path / "pack"
    profiles = pack / "profiles"
    profiles.mkdir(parents=True)
    (profiles / "e.md").write_text("# explorer\n", encoding="utf-8")
    (profiles / "a.md").write_text("# auditor\n", encoding="utf-8")
    manifest = {
        "myspec": {
            "explorer": "profiles/e.md",
            "auditor": "profiles/a.md",
            "description": "test specialist",
            "image": "re",
            "trigger_spec": {"any": ["binary:apk"], "always": False},
        },
        "broken": {
            "explorer": "profiles/missing.md",
            "auditor": "profiles/a.md",
            "description": "has no explorer file",
        },
    }
    (pack / "specialists.json").write_text(json.dumps(manifest), encoding="utf-8")
    return pack


def test_parser_specialist_flags() -> None:
    parser = engage.build_parser()
    args = parser.parse_args(
        ["run", "--specialist", "x", "--engagement", "/e", "--target", "http://h"]
    )
    assert args.specialist == "x"
    spec = parser.parse_args(["specialists", "--json"])
    assert spec.as_json is True
    assert spec.specialist_pack is None


def test_main_run_specialist_unknown_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """An unknown --specialist key exits 2 and lists the available keys."""
    pack = _make_test_pack(tmp_path)
    rc = engage.main(
        [
            "run",
            "--specialist",
            "nope",
            "--engagement",
            "/tmp/e",
            "--instructions",
            "/tmp/i.md",
            "--artifact",
            "/tmp/a.apk",
            "--specialist-pack",
            str(pack),
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "unknown specialist" in err
    assert "myspec" in err and "broken" in err


def test_main_run_specialist_builds_temp_pack_and_resolves_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--specialist maps the profiles onto the standard filenames and resolves
    the entry's image through the variant scheme, then reaches run_chain."""
    pack = _make_test_pack(tmp_path)
    seen: dict[str, Any] = {}

    def fake_run_chain(args: argparse.Namespace) -> int:
        seen["ns"] = args
        profiles = Path(args.specialist_pack) / "profiles"
        seen["explore_text"] = (profiles / "engagement-explore.md").read_text(
            encoding="utf-8"
        )
        seen["audit_text"] = (profiles / "audit-verify.md").read_text(encoding="utf-8")
        return 0

    monkeypatch.setattr(engage, "run_chain", fake_run_chain)
    monkeypatch.setattr(sandbox, "_docker_image_exists", lambda img: True)
    rc = engage.main(
        [
            "run",
            "--specialist",
            "myspec",
            "--engagement",
            str(tmp_path / "e"),
            "--instructions",
            "/tmp/i.md",
            "--artifact",
            "/tmp/a.apk",
            "--specialist-pack",
            str(pack),
            "--sandbox-image",
            "ghcr.io/the-m0p/wowbagger-base",
        ]
    )
    assert rc == 0
    assert seen["explore_text"] == "# explorer\n"
    assert seen["audit_text"] == "# auditor\n"
    assert seen["ns"].sandbox_image == "ghcr.io/the-m0p/wowbagger-re"


def test_list_specialists_text_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """engage specialists prints keys/images/triggers, flags missing profile
    files, and --json emits the same data machine-readably."""
    pack = _make_test_pack(tmp_path)
    rc = engage.main(["specialists", "--specialist-pack", str(pack)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "myspec" in out and "broken" in out
    assert "re" in out  # image column
    assert "any: binary:apk" in out  # trigger column
    assert "MISSING profile file" in out

    # The text layout wraps to the terminal: no line may exceed it.
    monkeypatch.setenv("COLUMNS", "100")
    rc = engage.main(["specialists", "--specialist-pack", str(pack)])
    out = capsys.readouterr().out
    assert rc == 0
    assert all(len(line) <= 100 for line in out.splitlines())

    rc = engage.main(["specialists", "--specialist-pack", str(pack), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["pack"] == str(pack.resolve())
    by_key = {s["key"]: s for s in data["specialists"]}
    assert set(by_key) == {"myspec", "broken"}
    assert by_key["myspec"]["profiles_ok"] is True
    assert by_key["broken"]["profiles_ok"] is False
    assert by_key["myspec"]["image"] == "re"


def test_list_specialists_missing_pack(tmp_path: Path, capsys) -> None:
    """A pack without specialists.json exits 2 with a clear error."""
    rc = engage.main(["specialists", "--specialist-pack", str(tmp_path / "nope")])
    assert rc == 2
    assert "specialists.json" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# _build_strix_argv / _build_strix_env (R-03: direct tests for the extracted builders)
# ---------------------------------------------------------------------------


def test_build_strix_argv_order() -> None:
    """Argv order and flag spellings are the contract with the strix CLI."""
    argv = strix_run._build_strix_argv(
        Path("/usr/local/bin/strix"),
        target_url="http://app.local/",
        codebase_target=Path("/ws/codebase"),
        artifact_target=None,
        staged_engagement=Path("/ws/engagement"),
        staged_instructions=Path("/run/instructions.md"),
        scan_mode=None,
        max_turns=7,
    )
    assert argv == [
        "/usr/local/bin/strix",
        "-n",
        "--target",
        "http://app.local/",
        "--target",
        "/ws/codebase",
        "--target",
        "/ws/engagement",
        "--instruction-file",
        "/run/instructions.md",
        "--scan-mode",
        "standard",
        "--max-turns",
        "7",
    ]


def test_build_strix_argv_artifact_and_scan_mode() -> None:
    """Artifact target slots in after codebase; explicit scan_mode passes through."""
    argv = strix_run._build_strix_argv(
        Path("strix"),
        target_url=None,
        codebase_target=None,
        artifact_target=Path("/ws/artifact"),
        staged_engagement=Path("/ws/e"),
        staged_instructions=Path("/i"),
        scan_mode="deep",
        max_turns=3,
    )
    assert argv == [
        "strix",
        "-n",
        "--target",
        "/ws/artifact",
        "--target",
        "/ws/e",
        "--instruction-file",
        "/i",
        "--scan-mode",
        "deep",
        "--max-turns",
        "3",
    ]


def test_build_strix_env_keys() -> None:
    """Env assembly: base keys always, conditional keys only when set."""
    env = strix_run._build_strix_env(
        {"session_key": "wb-abc", "sandbox_network": "net1", "llm": "m1"},
        profile_file=Path("/run/profile.md"),
        target_url="http://example.com/x",
    )
    assert env["STRIX_TELEMETRY"] == "0"
    assert env["STRIX_COMPACT_ROOT_PROMPT_FILE"] == "/run/profile.md"
    assert env["STRIX_SESSION_KEY"] == "wb-abc"
    assert env["STRIX_DOCKER_SANDBOX_NETWORK"] == "net1"
    # NO_PROXY_EXTRA is derived from the target URL's hostname only.
    assert env["STRIX_SANDBOX_NO_PROXY_EXTRA"] == "example.com"
    assert env["STRIX_LLM"] == "m1"

    env2 = strix_run._build_strix_env({}, profile_file=Path("/p"), target_url=None)
    assert "STRIX_SESSION_KEY" not in env2
    assert "STRIX_SANDBOX_NO_PROXY_EXTRA" not in env2
    assert env2["STRIX_COMPACT_ROOT_PROMPT_FILE"] == "/p"
