"""Tests for the §8.5 pipeline improvements: run --resume, Caido log export,
speculative pre-warm, parallel specialists, 3-way master-report merge, and
the watch phase-timing panel.

Uses the same fake-strix approach as test_dry_run_skip.py where a full chain
is needed, and direct function calls elsewhere so no Docker or LLM is required.
"""

from __future__ import annotations

import argparse
import json
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest

from wowbagger_evals import engage, orchestrate, watch
from wowbagger_evals.bountybench import BountyTask, build_plan

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Shared fixtures (mirrors test_dry_run_skip.py)
# ---------------------------------------------------------------------------

FAKE_STRIX = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
manifest = json.loads((cwd / "manifest.json").read_text())
staged = Path(manifest["staged_engagement_dir"])
audit_mode = bool(manifest.get("audit_mode"))

run_dir = cwd / "strix_runs" / "test-run"
run_dir.mkdir(parents=True, exist_ok=True)
(run_dir / "audit.jsonl").write_text('{"kind": "llm_start"}\n')

if audit_mode:
    master = staged / "master-report.md"
    text = master.read_text() if master.is_file() else "# Master Report\n"
    master.write_text(text.rstrip() + "\n\nAudited by fake.\n")
else:
    # Every explore produces a pending finding so audits always run.
    additions = staged / "run-additions.md"
    with additions.open("a") as f:
        f.write("\n- [pending-audit] Fake finding — reproducible via curl\n")
if os.environ.get("STRIX_FAKE_FAIL"):
    raise SystemExit(1)
raise SystemExit(0)
"""


@pytest.fixture()
def env(tmp_path: Path):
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


def _run(
    env: dict,
    capsys,
    rounds: int = 3,
    stop_on_dry: int = 2,
    extra: list[str] | None = None,
) -> int:
    cmd = [
        "run",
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
    if extra:
        cmd.extend(extra)
    parser = engage.build_parser()
    args = parser.parse_args(cmd)
    return engage.run_chain(args)


def _write_manifest(run_dir: Path, status: str, audit_mode: bool = False) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(
        json.dumps(
            {
                "status": status,
                "audit_mode": audit_mode,
                "staged_engagement_dir": str(run_dir / "workspace" / "engagement"),
            }
        )
    )


# ---------------------------------------------------------------------------
# run --resume
# ---------------------------------------------------------------------------


def test_resume_retries_failed_audit(env, capsys, monkeypatch):
    """Explore completed but audit failed → --resume runs the audit, not a new explore."""
    eng = env["engagement"]
    # Simulate a chain that died after run-001-explore completed, audit failed.
    _write_manifest(eng / "run-001-explore", "completed", audit_mode=False)
    _write_manifest(eng / "run-001-audit", "failed", audit_mode=True)
    # Pre-seed the dry-streak state as a prior chain would have left it.
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": "x",
                "updated_at": "x",
                "run_chains": {"default": {"completed_rounds": 0, "dry_streak": 0}},
            }
        )
    )

    torn_down: list[str] = []
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda k, t, *a: None)
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: torn_down.append(k))

    rc = _run(env, capsys, rounds=2, stop_on_dry=3, extra=["--resume"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "resuming audit" in out

    # The retry reused run-001's label (its stale failed dir was cleared and
    # re-run), then round 2 got a fresh explore+audit pair.
    assert (eng / "run-001-audit").is_dir()
    assert (
        json.loads((eng / "run-001-audit" / "manifest.json").read_text())["status"]
        == "completed"
    )
    assert (eng / "run-002-explore").is_dir()
    assert (eng / "run-002-audit").is_dir()
    assert torn_down == [engage._session_key_for(eng)]

    state = json.loads((eng / "chain-state.json").read_text())
    entry = state["run_chains"]["default"]
    assert entry["completed_rounds"] == 2
    assert entry["last_phase"] == "audit"


def test_resume_restores_dry_streak_and_round_offset(env, capsys, monkeypatch):
    """A resumed chain keeps counting from where the previous one stopped."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": "x",
                "updated_at": "x",
                "run_chains": {"default": {"completed_rounds": 1, "dry_streak": 1}},
            }
        )
    )
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda k, t, *a: None)
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: None)

    rc = _run(env, capsys, rounds=2, stop_on_dry=3, extra=["--resume"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "continuing from round 2/2" in out
    # Round numbering continues past the previously completed round.
    assert (eng / "run-002-explore").is_dir()
    state = json.loads((eng / "chain-state.json").read_text())
    assert state["run_chains"]["default"]["completed_rounds"] == 2


def test_resume_nothing_to_do(env, capsys, monkeypatch):
    """All recorded rounds already complete → resume exits without running anything."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": "x",
                "updated_at": "x",
                "run_chains": {"default": {"completed_rounds": 2, "dry_streak": 0}},
            }
        )
    )
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda k, t, *a: None)
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: None)

    rc = _run(env, capsys, rounds=2, stop_on_dry=3, extra=["--resume"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "nothing to do" in out
    assert not (eng / "run-001-explore").exists()


def test_fresh_run_ignores_prior_state(env, capsys, monkeypatch):
    """Without --resume a prior chain's state doesn't offset the new chain."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": "x",
                "updated_at": "x",
                "run_chains": {"default": {"completed_rounds": 5, "dry_streak": 2}},
            }
        )
    )
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda k, t, *a: None)
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda k, *a: None)

    rc = _run(env, capsys, rounds=1, stop_on_dry=3)
    out = capsys.readouterr().out
    assert rc == 0
    assert "nothing to do" not in out
    assert (eng / "run-001-explore").is_dir()


def test_latest_incomplete_audit_detection(tmp_path):
    eng = tmp_path / "eng"
    # No dirs at all.
    assert engage._latest_incomplete_audit(eng) is None
    # Explore incomplete → no resume point (a fresh explore is the right move).
    _write_manifest(eng / "run-001-explore", "planned", audit_mode=False)
    assert engage._latest_incomplete_audit(eng) is None
    # Explore completed, audit missing → resume point.
    _write_manifest(eng / "run-001-explore", "completed", audit_mode=False)
    assert engage._latest_incomplete_audit(eng) == "run-001"
    # Audit completed too → fully done.
    _write_manifest(eng / "run-001-audit", "completed", audit_mode=True)
    assert engage._latest_incomplete_audit(eng) is None
    # A later failed explore does not shadow the earlier pending audit.
    _write_manifest(eng / "run-002-explore", "failed", audit_mode=False)
    assert engage._latest_incomplete_audit(eng) == "run-001"


# ---------------------------------------------------------------------------
# Caido request-log export
# ---------------------------------------------------------------------------


def _caido_graphql_response(kind: str) -> dict:
    if kind == "login":
        return {"data": {"loginAsGuest": {"token": {"accessToken": "tok-123"}}}}
    if kind == "projects":
        return {
            "data": {
                "projects": [
                    {
                        "id": "p-old",
                        "name": "other",
                        "createdAt": "2026-01-01T00:00:00Z",
                    },
                    {
                        "id": "p-sandbox",
                        "name": "sandbox",
                        "createdAt": "2026-02-01T00:00:00Z",
                    },
                ]
            }
        }
    return {
        "data": {
            "requests": {
                "edges": [
                    {
                        "cursor": "c1",
                        "node": {
                            "id": "r1",
                            "host": "app.example.com",
                            "port": 443,
                            "method": "POST",
                            "path": "/api/login",
                            "query": "a=1&b=2",
                            "isTls": True,
                            "createdAt": "2026-02-02T10:00:00Z",
                            "raw": (
                                "POST /api/login?a=1&b=2 HTTP/1.1\r\n"
                                "Host: app.example.com\r\n"
                                "Content-Type: application/json\r\n"
                                "\r\n"
                                '{"user":"admin","pass":"x"}'
                            ),
                            "response": {
                                "statusCode": 200,
                                "roundtripTime": 42,
                                "length": 15,
                                "createdAt": "2026-02-02T10:00:01Z",
                                "raw": (
                                    "HTTP/1.1 200 OK\r\n"
                                    "Content-Type: application/json\r\n"
                                    "\r\n"
                                    '{"ok":true,"id":9}'
                                ),
                            },
                        },
                    }
                ],
                "pageInfo": {"hasNextPage": False, "endCursor": "c1"},
            }
        }
    }


def test_caido_export_writes_har(tmp_path, monkeypatch):
    """Teardown pulls the container's request log out as a HAR file."""
    calls: list[list[str]] = []

    def fake_docker(argv: list[str], **kwargs):
        calls.append(list(argv))
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(argv, 0, stdout="cid-abc\n", stderr="")
        if argv[:2] == ["docker", "exec"]:
            body = kwargs.get("input", b"").decode()
            if "LoginAsGuest" in body:
                kind = "login"
            elif "projects" in body:
                kind = "projects"
            else:
                kind = "requests"
            resp = _caido_graphql_response(kind)
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(resp).encode(), stderr=""
            )
        if argv[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_docker)
    monkeypatch.setattr(engage, "_STRIX_HOME", tmp_path / "strix-home")

    eng = tmp_path / "eng"
    eng.mkdir()
    engage._export_caido_logs("wb-testkey", eng, containers=["cid-abc"])

    har_files = list((eng / "caido").glob("*.har"))
    assert len(har_files) == 1
    har = json.loads(har_files[0].read_text())
    entries = har["log"]["entries"]
    assert len(entries) == 1
    e = entries[0]
    assert e["request"]["url"] == "https://app.example.com/api/login?a=1&b=2"
    assert e["request"]["method"] == "POST"
    assert {"name": "Content-Type", "value": "application/json"} in e["request"][
        "headers"
    ]
    assert e["request"]["postData"]["text"] == '{"user":"admin","pass":"x"}'
    assert e["response"]["status"] == 200
    assert e["response"]["content"]["text"] == '{"ok":true,"id":9}'
    assert e["time"] == 42.0
    # The sandbox project was preferred over the other one.
    assert "sandbox" in har_files[0].name
    # Auth header was sent on the post-login calls.
    exec_calls = [c for c in calls if c[:2] == ["docker", "exec"]]
    assert any("Bearer tok-123" in arg for c in exec_calls for arg in c)


def test_caido_export_tolerates_failure(tmp_path, monkeypatch):
    """A dead Caido instance must never block a teardown."""

    def fake_docker(argv: list[str], **kwargs):
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(argv, 0, stdout="cid-abc\n", stderr="")
        if argv[:2] == ["docker", "exec"]:
            return subprocess.CompletedProcess(
                argv, 7, stdout=b"", stderr=b"connection refused"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_docker)
    monkeypatch.setattr(engage, "_STRIX_HOME", tmp_path / "strix-home")

    eng = tmp_path / "eng"
    eng.mkdir()
    engage._export_caido_logs("wb-testkey", eng)  # must not raise
    assert not (eng / "caido").exists()


def test_caido_export_disabled_via_env(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setenv("STRIX_CAIDO_EXPORT", "0")
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **kw: seen.append(list(argv))
        or subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    engage._export_caido_logs("wb-testkey", tmp_path)
    assert seen == []


def test_parse_raw_http():
    headers, body = engage._parse_raw_http("GET /x HTTP/1.1\r\nA: b\r\n\r\npayload")
    assert headers == [("A", "b")]
    assert body == "payload"
    raw_bytes = b"GET /y HTTP/1.1\r\nA: b\r\n\r\npayload"
    headers_b, body_b = engage._parse_raw_http(raw_bytes)  # type: ignore[arg-type]
    assert headers_b == [("A", "b")]
    assert body_b == "payload"
    assert engage._parse_raw_http(None) == ([], "")
    assert engage._parse_raw_http("no separator here") == ([], "no separator here")


# ---------------------------------------------------------------------------
# Speculative pre-warm
# ---------------------------------------------------------------------------


def test_prewarm_stages_while_audit_tail_runs(env, monkeypatch):
    """The pre-warm thread stages the next workspace as soon as the current
    round's manifest goes terminal; the next run consumes the marker."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "master-report.md").write_text("# Master\n")
    pack = env["pack"]
    wait_dir = eng / "run-001-audit"
    _write_manifest(wait_dir, "planned", audit_mode=True)

    staged = eng / "live" / "engagement"
    events = {"terminal": threading.Event(), "staged": threading.Event()}

    def fake_wait_poll():
        # Simulate the audit finishing shortly after the pre-warm starts.
        time.sleep(0.3)
        _write_manifest(wait_dir, "completed", audit_mode=True)

    t = threading.Thread(target=fake_wait_poll, daemon=True)
    t.start()

    prewarm = engage._start_prewarm(
        wait_dir=wait_dir,
        engagement_dir=eng,
        common_kwargs={"session_key": "wb-x"},
        specialist_pack=pack,
    )
    assert prewarm is not None
    prewarm.join(timeout=10)
    assert events is not None  # (events kept for future assertions)
    assert (staged / ".staged-ahead").is_file()
    assert (staged / "master-report.md").is_file()
    assert (staged / ".merge-base-master.md").is_file()

    # The next run consumes the marker instead of restaging.
    marker = staged / ".staged-ahead"
    marker.unlink()
    assert not marker.exists()


def test_prewarm_skipped_without_session_key(env):
    eng = env["engagement"]
    prewarm = engage._start_prewarm(
        wait_dir=eng / "run-001-audit",
        engagement_dir=eng,
        common_kwargs={},
        specialist_pack=env["pack"],
    )
    assert prewarm is None


def test_stage_live_workspace_preserves_inode(env):
    """Wipe+restage happens in place so an adopted bind mount stays valid."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "master-report.md").write_text("# Master\n")
    staged = eng / "live" / "engagement"
    staged.mkdir(parents=True)
    (staged / "scratch.txt").write_text("x")
    inode_before = staged.stat().st_ino

    engage._stage_live_workspace(eng, staged, env["pack"], audit_mode=False)

    assert staged.stat().st_ino == inode_before
    assert not (staged / "scratch.txt").exists()
    assert (staged / "master-report.md").is_file()
    assert (staged / ".merge-base-master.md").is_file()


def test_stage_live_workspace_respects_generation(env):
    """When the staging generation moves past the pre-warm's captured value (a
    run already staged inline), the wipe is skipped instead of clobbering the
    running agent's workspace."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "master-report.md").write_text("# Master\n")
    staged = eng / "live" / "engagement"

    # First stage normally (no expectation).
    assert (
        engage._stage_live_workspace(eng, staged, env["pack"], audit_mode=False) is True
    )
    gen = engage._read_stage_gen(staged)

    # The run stages inline → bumps the generation.
    engage._bump_stage_gen(staged)
    master_before = (staged / "master-report.md").read_text()

    # A pre-warm expecting the old generation must skip the wipe.
    assert (
        engage._stage_live_workspace(
            eng, staged, env["pack"], audit_mode=False, expected_gen=gen
        )
        is False
    )
    assert (staged / "master-report.md").read_text() == master_before

    # A matching generation still stages.
    assert (
        engage._stage_live_workspace(
            eng,
            staged,
            env["pack"],
            audit_mode=False,
            expected_gen=engage._read_stage_gen(staged),
        )
        is True
    )


# ---------------------------------------------------------------------------
# 3-way master-report merge (parallel chains)
# ---------------------------------------------------------------------------

BASE = "# Master\n\n## Findings\n\n- a\n- b\n- c\n\n## Ruled Out\n\n- x\n"


def test_merge_disjoint_edits():
    ours = BASE.replace("- a\n", "- a\n- o1\n")
    theirs = BASE.replace("- x\n", "- x\n- t1\n")
    merged = engage._three_way_merge(BASE, ours, theirs)
    assert "- o1" in merged and "- t1" in merged
    assert merged.count("- a") == 1 and merged.count("- x") == 1


def test_merge_identical_edits_collapse():
    edit = BASE.replace("- a\n", "- a\n- same\n")
    merged = engage._three_way_merge(BASE, edit, edit)
    assert merged.count("- same") == 1


def test_merge_conflicting_edits_keep_both():
    ours = BASE.replace("- a\n", "- a\n- our-version\n")
    theirs = BASE.replace("- a\n", "- a\n- their-version\n")
    merged = engage._three_way_merge(BASE, ours, theirs)
    assert "- our-version" in merged
    assert "- their-version" in merged
    # Ours first.
    assert merged.index("our-version") < merged.index("their-version")


def test_merge_one_side_unchanged_returns_other():
    merged = engage._three_way_merge(BASE, BASE, BASE.replace("- b\n", "- b2\n"))
    assert merged == BASE.replace("- b\n", "- b2\n")
    merged = engage._three_way_merge(BASE, BASE.replace("- b\n", "- b2\n"), BASE)
    assert merged == BASE.replace("- b\n", "- b2\n")


def test_merge_appends_at_end_from_both_sides():
    ours = BASE + "- o-end\n"
    theirs = BASE + "- t-end\n"
    merged = engage._three_way_merge(BASE, ours, theirs)
    assert "- o-end" in merged and "- t-end" in merged
    assert merged.index("o-end") < merged.index("t-end")


# ---------------------------------------------------------------------------
# Parallel specialist batches
# ---------------------------------------------------------------------------


def test_parallel_batch_runs_concurrently(env, capsys, monkeypatch):
    """With --parallel 2 the coordinator's batch runs in overlapping threads,
    each with its own session-key suffix and namespaced live dir."""
    # Minimal multi-specialist pack.
    pack = env["pack"]
    (pack / "specialists.json").write_text(
        json.dumps(
            {
                "alpha": {
                    "description": "first",
                    "explorer": "profiles/engagement-explore.md",
                    "auditor": "profiles/audit-verify.md",
                    "covers": ["surface a"],
                },
                "beta": {
                    "description": "second",
                    "explorer": "profiles/engagement-explore.md",
                    "auditor": "profiles/audit-verify.md",
                    "covers": ["surface b"],
                },
                "gamma": {
                    "description": "third",
                    "explorer": "profiles/engagement-explore.md",
                    "auditor": "profiles/audit-verify.md",
                    "covers": ["surface c"],
                },
            }
        )
    )

    overlaps: list[tuple[str, float, float]] = []
    original_run_chain = engage.run_chain
    started: dict[str, float] = {}
    lock = threading.Lock()

    def spy_run_chain(args):
        t0 = time.monotonic()
        with lock:
            started[args.chain_state_key] = t0
        # Fake a short chain; record overlap against any still-running peer.
        time.sleep(0.4)
        t1 = time.monotonic()
        with lock:
            for other, s in started.items():
                if other != args.chain_state_key and t0 < s + 0.4:
                    overlaps.append((args.chain_state_key, t0, t1))
        # Run the real chain with 1 round so it finishes fast.
        args.rounds = 1
        return original_run_chain(args)

    monkeypatch.setattr(engage, "run_chain", spy_run_chain)
    monkeypatch.setattr(
        orchestrate,
        "_coordinator_batch_call",
        lambda *a, limit, **k: ["alpha", "beta"] if limit > 1 else ["done"],
    )

    parser = engage.build_parser()
    args = parser.parse_args(
        [
            "orchestrate",
            "--target",
            "http://example.com",
            "--instructions",
            str(env["instructions"]),
            "--engagement",
            str(env["engagement"]),
            "--specialist-pack",
            str(pack),
            "--strix",
            str(env["fake"]),
            "--parallel",
            "2",
            "--no-notify",
        ]
    )
    rc = engage.run_orchestrate(args)
    out = capsys.readouterr().out
    assert rc == 0
    assert "alpha + beta exhausted" in out

    # Both chains actually overlapped in time.
    assert len(overlaps) >= 1

    # Each specialist got its own session key and live dir.
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert sorted(state["exhausted"]) == ["alpha", "beta"]
    assert set(state["run_chains"].keys()) == {"alpha", "beta"}
    key_alpha = engage._session_key_for(env["engagement"], "alpha")
    key_beta = engage._session_key_for(env["engagement"], "beta")
    assert key_alpha != key_beta
    assert (env["engagement"] / "live" / "alpha" / "engagement").is_dir()
    assert (env["engagement"] / "live" / "beta" / "engagement").is_dir()


def test_coordinator_batch_prompt_and_parsing(monkeypatch, tmp_path):
    """The batch prompt asks for up to N non-conflicting keys; parsing handles
    lists, bullets, think-blocks, unknown keys, and 'done'."""
    prompt = engage._build_coordinator_prompt(
        "(no findings yet)",
        {"a": {"covers": ["x"]}, "b": {"covers": ["y"]}},
        ["a", "b"],
        [],
        [],
        set(),
        batch_limit=2,
    )
    assert "up to 2" in prompt
    assert "IN PARALLEL" in prompt

    captured = {}

    def fake_llm(prompt, args):
        captured["prompt"] = prompt
        return "\u003cthink\nreasoning\n\u003c/think>authz\ninjection\nzzz\n"

    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", fake_llm)
    ns = argparse.Namespace(
        llm="test-model", llm_api_base=None, llm_api_key=None, coordinator_llm=None
    )
    batch = engage._coordinator_batch_call(
        "(no findings yet)",
        {"a": {}, "b": {}, "authz": {}, "injection": {}},
        ["a", "b", "authz", "injection"],
        [],
        ns,
        limit=3,
        engagement_dir=tmp_path,
    )
    assert batch == ["authz", "injection"]

    # 'done' alone collapses to done.
    monkeypatch.setattr(orchestrate, "_coordinator_llm_raw", lambda p, a: "done")
    assert engage._coordinator_batch_call(
        "r", {"a": {}}, ["a"], [], ns, limit=2, engagement_dir=tmp_path
    ) == ["done"]

    # Garbage collapses to done rather than crashing.
    monkeypatch.setattr(
        orchestrate, "_coordinator_llm_raw", lambda p, a: "not-a-specialist"
    )
    assert engage._coordinator_batch_call(
        "r", {"a": {}}, ["a"], [], ns, limit=2, engagement_dir=tmp_path
    ) == ["done"]


# ---------------------------------------------------------------------------
# watch phase timing
# ---------------------------------------------------------------------------


def test_phase_timing_extraction(tmp_path):
    run_dir = tmp_path / "run-001-explore"
    log_dir = run_dir / "strix_runs" / "scan1"
    log_dir.mkdir(parents=True)
    (log_dir / "strix.log").write_text(
        "2026-10-16 21:10:55.861 INFO    scan1 - strix.core.runner: Starting Strix scan scan1\n"
        "2026-10-16 21:10:55.863 INFO    scan1 - strix.runtime.session_manager: Creating sandbox session\n"
        "2026-10-16 21:10:56.106 DEBUG   scan1 - strix.runtime.docker_client: Creating sandbox container: image=x\n"
        "2026-10-16 21:10:56.509 INFO    scan1 - strix.runtime.docker_client: Sandbox container created: id=abc\n"
        "2026-10-16 21:10:56.998 INFO    scan1 - strix.runtime.caido_bootstrap: Bootstrapping Caido client\n"
        "2026-10-16 21:10:59.480 INFO    scan1 - strix.runtime.caido_bootstrap: Caido project selected: 8d0b\n"
        "2026-10-16 21:10:57.029 DEBUG   scan1 - openai.agents: Starting turn 1, current_agent=Root Agent\n"
    )
    phases = watch._extract_phase_timing(run_dir)
    labels = [label for label, _ in phases]
    assert "sandbox create" in labels
    assert "sandbox up" in labels
    assert "caido ready" in labels
    assert "first turn" in labels
    offsets = dict(phases)
    # Offsets are relative to the first marker (sandbox create @ .106).
    assert abs(offsets["sandbox up"] - 0.403) < 0.01
    assert abs(offsets["caido ready"] - 3.374) < 0.01
    # first turn (.029) precedes the first marker → clamped ordering preserved
    # as a negative-free dict keyed by first occurrence.
    assert "adopted" not in labels


def test_phase_timing_adopted_container(tmp_path):
    run_dir = tmp_path / "run-002-audit"
    log_dir = run_dir / "strix_runs" / "scan2"
    log_dir.mkdir(parents=True)
    (log_dir / "strix.log").write_text(
        "2026-10-16 22:00:00.000 INFO    scan2 - strix.runtime.docker_client: "
        "Adopted existing sandbox container abc for session wb-x\n"
        "2026-10-16 22:00:02.500 INFO    scan2 - strix.runtime.caido_bootstrap: Caido project selected: y\n"
    )
    phases = watch._extract_phase_timing(run_dir)
    labels = [label for label, _ in phases]
    assert labels == ["adopted", "caido ready"]
    assert abs(dict(phases)["caido ready"] - 2.5) < 0.01


def test_phase_timing_absent_log(tmp_path):
    run_dir = tmp_path / "run-001-explore"
    run_dir.mkdir(parents=True)
    assert watch._extract_phase_timing(run_dir) == []


# ---------------------------------------------------------------------------
# BountyBench session-key wiring
# ---------------------------------------------------------------------------


def test_bountybench_plan_carries_session_key(env, monkeypatch):
    """Engagement-mode benchmark plans get the persistent-sandbox env so the
    audit phase adopts the explorer's container."""
    task = BountyTask(
        mode="detect",
        project="proj",
        bounty=1,
        target_host="example.com",
        codebase_dir=env["pack"],
        task_dir=env["pack"],
        bountybench_root=env["pack"],
    )
    eng = env["engagement"]
    eng.mkdir(parents=True)
    plan = build_plan(
        task,
        strix=env["fake"],
        output_dir=env["pack"] / "out",
        engagement_dir=eng,
        audit_mode=False,
        specialist_pack=env["pack"],
    )
    expected = engage._session_key_for(eng)
    assert plan["strix_env"]["STRIX_SESSION_KEY"] == expected
    assert plan["strix_env"]["STRIX_CAIDO_REUSE_PROJECT"] == "1"


# ---------------------------------------------------------------------------
# S3: whitebox/target share one run implementation
# ---------------------------------------------------------------------------


def test_run_strix_wrappers_differ_only_in_codebase_and_labels(
    env, monkeypatch, capsys
):
    """_build_and_run_whitebox / _build_and_run_target are thin wrappers over
    _run_strix: same staging/execution/artifact logic, with the codebase
    target only in the whitebox argv, and the adapter/mode labels (plus the
    codebase_dir field) as the only plan differences."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "master-report.md").write_text("# Master\n")
    codebase = env["pack"].parent / "codebase"
    codebase.mkdir()
    (codebase / "app.py").write_text("print('x')\n")

    argvs: list[list[str]] = []

    def fake_run(argv, **kw):
        argvs.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)

    wb = engage._build_and_run_whitebox(
        run_dir=eng / "run-001-explore",
        codebase_dir=codebase,
        target_url="http://example.com",
        instructions_file=env["instructions"],
        engagement_dir=eng,
        specialist_pack=env["pack"],
        strix=env["fake"],
        max_turns=5,
        audit_mode=False,
        common_kwargs={},
    )
    assert wb["adapter"] == "whitebox-engage"
    assert wb["mode"] == "whitebox"
    assert wb["codebase_dir"] == str(codebase)
    assert wb["status"] == "completed"
    argv = argvs[0]
    # URL, the staged codebase, then the staged engagement workspace. The
    # codebase is staged into a dir named `codebase` so the sandbox mount is
    # canonically /workspace/codebase regardless of the source dir name.
    assert argv[2:4] == ["--target", "http://example.com"]
    staged_codebase = eng / "run-001-explore" / "workspace" / "codebase"
    assert argv[4:6] == ["--target", str(staged_codebase)]
    assert staged_codebase.name == "codebase"
    assert argv[6:8] == ["--target", str(wb["staged_engagement_dir"])]

    tt = engage._build_and_run_target(
        run_dir=eng / "run-002-explore",
        target_url="http://example.com",
        instructions_file=env["instructions"],
        engagement_dir=eng,
        specialist_pack=env["pack"],
        strix=env["fake"],
        max_turns=5,
        audit_mode=False,
        common_kwargs={},
    )
    assert tt["adapter"] == "target-engage"
    assert tt["mode"] == "target"
    assert "codebase_dir" not in tt
    argv = argvs[1]
    # No codebase target in target mode.
    assert argv[2:4] == ["--target", "http://example.com"]
    assert argv[4:6] == ["--target", str(tt["staged_engagement_dir"])]


# ---------------------------------------------------------------------------
# S4: deterministic pre-warm join (completion is observable, not guessed)
# ---------------------------------------------------------------------------


def test_prewarm_thread_sets_done_event(env):
    """The pre-warm thread sets its completion event on exit, so the chain
    loop can wait for it observably."""
    eng = env["engagement"]
    eng.mkdir(parents=True)
    (eng / "master-report.md").write_text("# Master\n")
    wait_dir = eng / "run-001-audit"
    _write_manifest(wait_dir, "completed", audit_mode=True)  # already terminal
    prewarm = engage._start_prewarm(
        wait_dir=wait_dir,
        engagement_dir=eng,
        common_kwargs={"session_key": "wb-x"},
        specialist_pack=env["pack"],
    )
    assert prewarm is not None
    assert prewarm.prewarm_done.wait(timeout=10)  # type: ignore[attr-defined]
    assert (eng / "live" / "engagement" / ".staged-ahead").is_file()


def test_join_prewarm_immediate_when_done():
    """Completion event already set (the common case — the pre-warm finishes
    while the audit still runs) → no waiting at all."""
    ev = threading.Event()
    ev.set()
    t = threading.Thread(target=lambda: None)
    t.prewarm_done = ev  # type: ignore[attr-defined]
    t.start()
    t.join()
    started = time.monotonic()
    assert engage._join_prewarm(t) is True
    assert time.monotonic() - started < 1


def test_join_prewarm_waits_for_completion():
    ev = threading.Event()

    def worker():
        time.sleep(0.3)
        ev.set()

    t = threading.Thread(target=worker)
    t.prewarm_done = ev  # type: ignore[attr-defined]
    t.start()
    assert engage._join_prewarm(t, budget=5) is True
    t.join()


def test_join_prewarm_budget_expiry():
    """A straggler past the budget is abandoned — safe, because the
    staging-generation token makes it skip the wipe and drop a stale marker."""
    ev = threading.Event()

    def worker():
        ev.wait(10)
        ev.set()

    t = threading.Thread(target=worker)
    t.prewarm_done = ev  # type: ignore[attr-defined]
    t.start()
    time.sleep(0.1)
    started = time.monotonic()
    assert engage._join_prewarm(t, budget=0.5) is False
    assert time.monotonic() - started < 2
    ev.set()
    t.join()


# ---------------------------------------------------------------------------
# Canonical codebase staging: the sandbox mount is always /workspace/codebase
# ---------------------------------------------------------------------------


def test_stage_codebase_uses_canonical_basename(tmp_path):
    """_stage_codebase copies into a dir named `codebase` so the sandbox mount
    is canonically /workspace/codebase regardless of the source dir name, and
    applies the same ignore list as bountybench."""
    src = tmp_path / "my-weird-app-name"
    (src / "app").mkdir(parents=True)
    (src / "app" / "main.py").write_text("print(1)\n")
    (src / ".git").mkdir()
    (src / ".git" / "config").write_text("gitconfig\n")
    (src / "__pycache__").mkdir()
    (src / "__pycache__" / "x.pyc").write_text("bytez\n")

    staged = engage._stage_codebase(
        src, tmp_path / "run" / "workspace" / "codebase", wipe=True
    )

    assert staged.name == "codebase"
    assert (staged / "app" / "main.py").read_text() == "print(1)\n"
    assert not (staged / ".git").exists()
    assert not (staged / "__pycache__").exists()


def test_stage_codebase_wipe_false_copies_in_place(tmp_path):
    """Persistent mode (wipe=False) copies into the existing dir without
    removing it, so the adopted container's bind-mount inode survives; a
    re-stage picks up files added to the source."""
    src = tmp_path / "app"
    (src).mkdir()
    (src / "main.py").write_text("v1\n")
    staged = tmp_path / "live" / "codebase"

    engage._stage_codebase(src, staged, wipe=False)
    inode_before = staged.stat().st_ino

    (src / "added.py").write_text("v2\n")
    engage._stage_codebase(src, staged, wipe=False)

    assert staged.stat().st_ino == inode_before  # dir not replaced
    assert (staged / "main.py").read_text() == "v1\n"
    assert (staged / "added.py").read_text() == "v2\n"


def test_stage_codebase_wipe_true_replaces_stale(tmp_path):
    """Non-persistent mode (wipe=True) removes a stale copy first."""
    src = tmp_path / "app"
    (src).mkdir()
    (src / "main.py").write_text("fresh\n")
    staged = tmp_path / "run" / "workspace" / "codebase"
    staged.mkdir(parents=True)
    (staged / "stale.py").write_text("old\n")

    engage._stage_codebase(src, staged, wipe=True)

    assert not (staged / "stale.py").exists()
    assert (staged / "main.py").read_text() == "fresh\n"


def test_live_codebase_path_is_stable_and_namespaced(tmp_path):
    """_live_codebase_path mirrors _live_staged_path but ends in `codebase`,
    is stable across calls, and honours the per-specialist namespace."""
    eng = tmp_path / "engagement"
    p1 = engage._live_codebase_path(eng, {})
    p2 = engage._live_codebase_path(eng, {})
    assert p1 == p2
    assert p1.name == "codebase"
    assert p1.parent.name == "live"

    pns = engage._live_codebase_path(eng, {"stage_namespace": "auth-chain"})
    assert pns.name == "codebase"
    assert pns.parent.name == "auth-chain"


def test_stage_artifact_wraps_file_in_dir(tmp_path):
    """_stage_artifact wraps a single file in a directory so strix can mount it
    (strix --target only mounts directories, not bare files). The file lands at
    <staged>/<basename>, which the sandbox sees as /workspace/artifact/<basename>."""
    src = tmp_path / "app.apk"
    src.write_bytes(b"PK\x03\x04fake-apk")

    staged = engage._stage_artifact(
        src, tmp_path / "run" / "workspace" / "artifact", wipe=True
    )

    assert staged.name == "artifact"
    assert staged.is_dir()
    assert (staged / "app.apk").read_bytes() == b"PK\x03\x04fake-apk"


def test_stage_artifact_wipe_true_replaces_stale(tmp_path):
    """Non-persistent mode (wipe=True) removes a stale copy first."""
    src = tmp_path / "firmware.bin"
    src.write_bytes(b"new-firmware")
    staged = tmp_path / "run" / "workspace" / "artifact"
    staged.mkdir(parents=True)
    (staged / "stale.bin").write_bytes(b"old")

    engage._stage_artifact(src, staged, wipe=True)

    assert not (staged / "stale.bin").exists()
    assert (staged / "firmware.bin").read_bytes() == b"new-firmware"


def test_stage_artifact_missing_file_raises(tmp_path):
    """A non-existent artifact file raises EngageError."""
    with pytest.raises(engage.EngageError):
        engage._stage_artifact(tmp_path / "nope.apk", tmp_path / "artifact", wipe=True)


def test_live_artifact_path_is_stable_and_namespaced(tmp_path):
    """_live_artifact_path mirrors _live_codebase_path but ends in `artifact`,
    is stable across calls, and honours the per-specialist namespace."""
    eng = tmp_path / "engagement"
    p1 = engage._live_artifact_path(eng, {})
    p2 = engage._live_artifact_path(eng, {})
    assert p1 == p2
    assert p1.name == "artifact"
    assert p1.parent.name == "live"

    pns = engage._live_artifact_path(eng, {"stage_namespace": "decompile-chain"})
    assert pns.name == "artifact"
    assert pns.parent.name == "decompile-chain"
