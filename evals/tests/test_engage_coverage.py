"""Coverage for the engage.py branches the scenario tests don't reach:
Caido export helpers, docker sandbox lifecycle, 3-way-merge edge cases,
_run_strix env/argv assembly, run_chain validation and failure paths,
run_orchestrate validation/loop exits, and main() dispatch.

Uses fakes (monkeypatched subprocess / run_chain / coordinator) throughout —
no Docker, no LLM.
"""

from __future__ import annotations

import json
import subprocess
import threading
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest

from wowbagger_evals import engage

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Caido export helpers
# ---------------------------------------------------------------------------


def _fake_exec_out(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdout: Any = "",
    rc: int = 0,
    raise_oserror: bool = False,
) -> None:
    """Point engage.subprocess.run at a canned response."""

    def fake_run(argv, **kw):
        if raise_oserror:
            raise OSError("docker missing")
        return subprocess.CompletedProcess(argv, rc, stdout=stdout, stderr="")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)


def test_caido_exec_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_exec_out(monkeypatch, raise_oserror=True)
    assert engage._caido_exec("cid", {"query": "q"}, None) is None
    _fake_exec_out(monkeypatch, rc=1)
    assert engage._caido_exec("cid", {"query": "q"}, None) is None
    _fake_exec_out(monkeypatch, stdout="not json")
    assert engage._caido_exec("cid", {"query": "q"}, None) is None


def test_caido_exec_bytes_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, stdout=b'{"ok": true}', stderr=b"")

    monkeypatch.setattr(engage.subprocess, "run", fake_run)
    assert engage._caido_exec("cid", "raw-body", None) == {"ok": True}


def test_caido_login_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    payloads = iter(
        [
            None,  # _caido_exec returned nothing
            {"data": {"loginAsGuest": None}},  # malformed
            {"data": {"loginAsGuest": {"token": {"accessToken": "tok-1"}}}},
        ]
    )

    def fake_exec(cid, body, token):
        return next(payloads)

    monkeypatch.setattr(engage, "_caido_exec", fake_exec)
    assert engage._caido_login("cid") is None
    assert engage._caido_login("cid") is None
    assert engage._caido_login("cid") == "tok-1"


def test_caido_pick_project_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    def run_case(resp):
        def fake_exec(cid, body, token):
            return resp

        monkeypatch.setattr(engage, "_caido_exec", fake_exec)
        return engage._caido_pick_project("cid", "tok")

    assert run_case(None) is None
    assert run_case({"data": {}}) is None
    assert run_case({"data": {"projects": []}}) is None
    # 'sandbox' wins even when another project is newer
    assert run_case(
        {
            "data": {
                "projects": [
                    {"id": "p1", "name": "other", "createdAt": "2026-02-02"},
                    {"id": "p2", "name": "sandbox", "createdAt": "2026-01-01"},
                ]
            }
        }
    ) == ("p2", "sandbox")
    # no 'sandbox' → most recent by createdAt, name falls back to "project"
    assert run_case(
        {
            "data": {
                "projects": [
                    {"id": "p1", "createdAt": "2026-01-01"},
                    {"id": "p2", "createdAt": "2026-02-02"},
                ]
            }
        }
    ) == ("p2", "project")


def test_caido_fetch_requests_pagination(monkeypatch: pytest.MonkeyPatch) -> None:
    def run_case(responses):
        calls = {"n": 0}

        def fake_exec(cid, body, token):
            calls["n"] += 1
            return responses[min(calls["n"], len(responses)) - 1]

        monkeypatch.setattr(engage, "_caido_exec", fake_exec)
        return engage._caido_fetch_requests("cid", "tok", "proj"), calls["n"]

    page1 = {
        "data": {
            "requests": {
                "edges": [{"node": {"id": "n1"}}],
                "pageInfo": {"hasNextPage": True, "endCursor": "c1"},
            }
        }
    }
    page2 = {
        "data": {
            "requests": {
                "edges": [{"node": {"id": "n2"}}],
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            }
        }
    }
    nodes, n = run_case([page1, page2])
    assert [x["id"] for x in nodes] == ["n1", "n2"]
    assert n == 2

    # None response stops the loop
    nodes, n = run_case([None])
    assert nodes == [] and n == 1
    # malformed page stops the loop
    nodes, n = run_case([{"data": {}}])
    assert nodes == [] and n == 1
    # hasNextPage true but no endCursor stops the loop
    nodes, n = run_case(
        [
            {
                "data": {
                    "requests": {
                        "edges": [],
                        "pageInfo": {"hasNextPage": True, "endCursor": None},
                    }
                }
            }
        ]
    )
    assert nodes == [] and n == 1


def test_caido_node_to_har_variants() -> None:
    assert engage._caido_node_to_har({}) is None
    # TLS default port is omitted from the URL; non-default ports are kept
    node = {
        "host": "example.com",
        "port": 443,
        "isTls": True,
        "path": "/a",
        "query": "x=1&y=2",
        "method": "GET",
        "createdAt": "2026-01-01T00:00:00Z",
        "raw": b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\nbody",
        "response": {
            "statusCode": 200,
            "roundtripTime": 5,
            "raw": b"HTTP/1.1 200 OK\r\n\r\nok",
        },
    }
    entry = engage._caido_node_to_har(node)
    assert entry is not None
    assert entry["request"]["url"] == "https://example.com/a?x=1&y=2"
    assert entry["request"]["queryString"] == [
        {"name": "x", "value": "1"},
        {"name": "y", "value": "2"},
    ]
    assert entry["request"]["headers"][0] == {"name": "Host", "value": "example.com"}
    assert entry["request"]["postData"]["text"] == "body"
    assert entry["response"]["status"] == 200
    assert entry["response"]["content"]["text"] == "ok"
    node2 = dict(node, port=8443, isTls=False)
    entry2 = engage._caido_node_to_har(node2)
    assert entry2 is not None
    assert entry2["request"]["url"] == "http://example.com:8443/a?x=1&y=2"
    # missing path defaults to "/"
    entry3 = engage._caido_node_to_har({"host": "h", "isTls": False})
    assert entry3 is not None
    assert entry3["request"]["url"] == "http://h/"


def test_export_caido_logs_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()

    def fake_exec(*a, **k):
        raise AssertionError(
            "_caido_exec should not be called with explicit containers"
        )

    monkeypatch.setattr(engage, "_caido_exec", fake_exec)

    # Disabled via env
    monkeypatch.setenv("STRIX_CAIDO_EXPORT", "0")
    monkeypatch.setattr(engage, "_caido_login", lambda cid: "tok")
    monkeypatch.setattr(engage, "_caido_pick_project", lambda cid, tok: ("pid", "proj"))
    engage._export_caido_logs("key", eng, containers=["cid1"])
    assert not (eng / "caido").exists()
    monkeypatch.delenv("STRIX_CAIDO_EXPORT")

    # No guest token → skipped
    monkeypatch.setattr(engage, "_caido_login", lambda cid: None)
    engage._export_caido_logs("key", eng, containers=["cid1"])
    assert not (eng / "caido").exists()

    # No project → skipped
    monkeypatch.setattr(engage, "_caido_login", lambda cid: "tok")
    monkeypatch.setattr(engage, "_caido_pick_project", lambda cid, tok: None)
    engage._export_caido_logs("key", eng, containers=["cid1"])
    assert not (eng / "caido").exists()

    # Success: one request exported to a .har
    monkeypatch.setattr(
        engage, "_caido_pick_project", lambda cid, tok: ("pid", "my proj!")
    )
    monkeypatch.setattr(
        engage,
        "_caido_fetch_requests",
        lambda cid, tok, pid: [{"host": "example.com", "method": "GET"}],
    )
    engage._export_caido_logs("key", eng, containers=["cid1"])
    har_files = list((eng / "caido").glob("*.har"))
    assert len(har_files) == 1
    har = json.loads(har_files[0].read_text())
    assert har["log"]["version"] == "1.2"
    assert len(har["log"]["entries"]) == 1

    # Exception mid-export is swallowed (best effort)
    def boom(cid, tok, pid):
        raise RuntimeError("boom")

    monkeypatch.setattr(engage, "_caido_fetch_requests", boom)
    engage._export_caido_logs("key", eng, containers=["cid1"])  # must not raise
    out = capsys.readouterr().out
    assert "caido export: failed for" in out


# ---------------------------------------------------------------------------
# Docker sandbox lifecycle
# ---------------------------------------------------------------------------


def test_docker_session_containers_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_exec_out(monkeypatch, raise_oserror=True)
    assert engage._docker_session_containers("k") == []
    _fake_exec_out(monkeypatch, rc=1)
    assert engage._docker_session_containers("k") == []
    _fake_exec_out(monkeypatch, stdout="abc123\n\ndef456\n")
    assert engage._docker_session_containers("k") == ["abc123", "def456"]


def test_container_age_hours_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_exec_out(monkeypatch, raise_oserror=True)
    assert engage._container_age_hours("c") is None
    _fake_exec_out(monkeypatch, rc=1)
    assert engage._container_age_hours("c") is None
    _fake_exec_out(monkeypatch, stdout="not-a-date")
    assert engage._container_age_hours("c") is None
    _fake_exec_out(monkeypatch, stdout="2026-01-01T00:00:00Z")
    age = engage._container_age_hours("c")
    assert age is not None and age > 0  # positive, in hours


def test_reap_stale_sandbox(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **k: calls.append(list(argv))
        or subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    monkeypatch.setattr(
        engage, "_docker_session_containers", lambda k: ["fresh", "old"]
    )
    ages = {"fresh": 0.5, "old": 10.0}
    monkeypatch.setattr(engage, "_container_age_hours", lambda cid: ages[cid])
    exported = []
    monkeypatch.setattr(
        engage,
        "_export_caido_logs",
        lambda key, eng, containers=None: exported.extend(containers or []),
    )

    # No dir: fresh kept, stale removed
    engage._reap_stale_sandbox("key", 5.0)
    assert any(a[1:3] == ["rm", "-f"] and a[3] == "old" for a in calls)
    assert not any(a[1:3] == ["rm", "-f"] and a[3] == "fresh" for a in calls)
    assert exported == []

    # With dir: the stale container's caido logs are exported before removal
    exported.clear()
    calls.clear()
    engage._reap_stale_sandbox("key", 5.0, tmp_path / "eng")
    assert exported == ["old"]


def test_teardown_sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state_dir = tmp_path / "sandbox-sessions"
    state_dir.mkdir(parents=True)
    (state_dir / "key.json").write_text("{}")
    monkeypatch.setattr(engage, "_STRIX_HOME", tmp_path)
    monkeypatch.setattr(
        engage, "_docker_session_containers", lambda k: ["cid1", "cid2"]
    )
    calls: list[list[str]] = []
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **k: calls.append(list(argv))
        or subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    monkeypatch.setattr(engage, "_export_caido_logs", lambda *a, **k: None)

    engage._teardown_sandbox("key", tmp_path / "eng")
    assert [c[3] for c in calls] == ["cid1", "cid2"]
    assert all(c[1:3] == ["rm", "-f"] for c in calls)
    assert not (state_dir / "key.json").exists()

    # No containers: still drops the state file
    (state_dir / "key2.json").write_text("{}")
    monkeypatch.setattr(engage, "_docker_session_containers", lambda k: [])
    engage._teardown_sandbox("key2")
    assert not (state_dir / "key2.json").exists()


# ---------------------------------------------------------------------------
# _three_way_merge: nested-edit branches (start < pos)
# ---------------------------------------------------------------------------


def test_merge_nested_edits_appended_once() -> None:
    # ours rewrites the middle block; theirs edits inside that same range —
    # its replacement is appended at the spot, exactly once.
    base = "l1\nl2\nl3\nl4\nl5\n"
    ours = "l1\nX\nY\nl5\n"
    theirs = "l1\nl2\nZ\nl4\nl5\n"
    merged = engage._three_way_merge(base, ours, theirs)
    assert merged == "l1\nX\nY\nZ\nl5\n"


def test_merge_nested_identical_edit_not_duplicated() -> None:
    # Same as above but the nested edit's block is already present in the
    # replacement → not appended again.
    base = "l1\nl2\nl3\nl4\nl5\n"
    ours = "l1\nZ\nl5\n"
    theirs = "l1\nl2\nZ\nl4\nl5\n"
    merged = engage._three_way_merge(base, ours, theirs)
    assert merged == "l1\nZ\nl5\n"


# ---------------------------------------------------------------------------
# _run_strix: validation, env assembly, execution errors
# ---------------------------------------------------------------------------


def _run_strix_env(tmp_path: Path) -> dict:
    """Pack + engagement + instructions for direct _run_strix calls."""
    pack = tmp_path / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "templates").mkdir()
    (pack / "profiles" / "engagement-explore.md").write_text("# E\n")
    (pack / "profiles" / "audit-verify.md").write_text("# A\n")
    (pack / "templates" / "master-report.md").write_text("# Master\n")
    (pack / "templates" / "run-additions.md").write_text("# Additions\n")
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "master-report.md").write_text("# Master\n")
    instructions = tmp_path / "instructions.md"
    instructions.write_text("# I\n")
    return {
        "pack": pack,
        "eng": eng,
        "instructions": instructions,
        "strix": tmp_path / "strix",
    }


def test_run_strix_rejects_nonempty_run_dir(tmp_path: Path) -> None:
    env = _run_strix_env(tmp_path)
    run_dir = env["eng"] / "run-001-explore"
    run_dir.mkdir()
    (run_dir / "stale.txt").write_text("x")
    with pytest.raises(engage.EngageError, match="explore dir already exists"):
        engage._run_strix(
            run_dir,
            mode="target",
            target_url="http://x",
            instructions_file=env["instructions"],
            engagement_dir=env["eng"],
            specialist_pack=env["pack"],
            strix=env["strix"],
            max_turns=1,
            audit_mode=False,
            common_kwargs={},
        )
    with pytest.raises(engage.EngageError, match="audit dir already exists"):
        engage._run_strix(
            run_dir,
            mode="target",
            target_url="http://x",
            instructions_file=env["instructions"],
            engagement_dir=env["eng"],
            specialist_pack=env["pack"],
            strix=env["strix"],
            max_turns=1,
            audit_mode=True,
            common_kwargs={},
        )


def test_run_strix_env_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every optional common_kwargs / env var lands in strix_env; a URL without
    a hostname skips NO_PROXY_EXTRA."""
    env = _run_strix_env(tmp_path)
    argvs: list[list[str]] = []
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda argv, **k: argvs.append(list(argv))
        or subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    monkeypatch.setenv("TAVILY_API_KEY", "tav-key")
    monkeypatch.setenv("SEARXNG_URL", "http://searxng.local")
    monkeypatch.setattr(engage, "_NUCLEI_TEMPLATES_DIR", tmp_path / "nuclei")
    (tmp_path / "nuclei").mkdir()

    plan = engage._run_strix(
        env["eng"] / "run-001-explore",
        mode="target",
        target_url="http:///no-host",
        instructions_file=env["instructions"],
        engagement_dir=env["eng"],
        specialist_pack=env["pack"],
        strix=env["strix"],
        max_turns=7,
        audit_mode=False,
        common_kwargs={
            "scan_mode": "quick",
            "sandbox_network": "net1",
            "sandbox_image": "img:1",
            "llm": "model-x",
            "llm_api_base": "http://llm",
            "llm_api_key": "k",
            "context_window": 1000,
            "wrap_up_at_pressure": 0.9,
            "skip_model_preflight": True,
            "disable_streaming": True,
            "inject_headers": ["A: 1"],
            "block_hosts": ["bad.example"],
        },
    )
    se = plan["strix_env"]
    assert se["STRIX_DOCKER_SANDBOX_NETWORK"] == "net1"
    assert "STRIX_SANDBOX_NO_PROXY_EXTRA" not in se  # no hostname in "http:///no-host"
    assert se["STRIX_IMAGE"] == "img:1"
    assert se["STRIX_LLM"] == "model-x"
    assert se["LLM_API_BASE"] == "http://llm"
    assert se["LLM_API_KEY"] == "k"
    assert se["STRIX_CONTEXT_WINDOW_TOKENS"] == "1000"
    assert se["STRIX_CONTEXT_WRAP_UP_PRESSURE"] == "0.9"
    assert se["STRIX_SKIP_MODEL_PREFLIGHT"] == "1"
    assert se["LLM_DISABLE_STREAMING"] == "1"
    assert se["STRIX_INJECT_HEADERS"] == "A: 1"
    assert se["STRIX_BLOCK_HOSTS"] == "bad.example"
    assert se["TAVILY_API_KEY"] == "tav-key"
    assert se["SEARXNG_URL"] == "http://searxng.local"
    assert se["STRIX_NUCLEI_TEMPLATES_HOST_PATH"] == str(tmp_path / "nuclei")
    # scan_mode forwarded into argv
    argv = argvs[0]
    assert argv[argv.index("--scan-mode") + 1] == "quick"

    # A URL with a hostname sets the no-proxy extra
    plan2 = engage._run_strix(
        env["eng"] / "run-002-explore",
        mode="target",
        target_url="http://app.example:8080",
        instructions_file=env["instructions"],
        engagement_dir=env["eng"],
        specialist_pack=env["pack"],
        strix=env["strix"],
        max_turns=7,
        audit_mode=False,
        common_kwargs={"sandbox_network": "net1"},
    )
    assert plan2["strix_env"]["STRIX_SANDBOX_NO_PROXY_EXTRA"] == "app.example"


def test_run_strix_log_open_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins

    env = _run_strix_env(tmp_path)
    run_dir = env["eng"] / "run-001-explore"
    original_open = builtins.open

    def fake_open(path, *a, **k):
        if str(path).endswith("strix.stdout.log"):
            raise OSError("disk full")
        return original_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)
    with pytest.raises(engage.EngageError, match="could not open strix logs"):
        engage._run_strix(
            run_dir,
            mode="target",
            target_url="http://x",
            instructions_file=env["instructions"],
            engagement_dir=env["eng"],
            specialist_pack=env["pack"],
            strix=env["strix"],
            max_turns=1,
            audit_mode=False,
            common_kwargs={},
        )


# ---------------------------------------------------------------------------
# run_chain: validation + failure paths (fake run_one via _build_and_run_target)
# ---------------------------------------------------------------------------


def _chain_env(tmp_path: Path) -> dict:
    pack = tmp_path / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "templates").mkdir()
    (pack / "profiles" / "engagement-explore.md").write_text("# E\n")
    (pack / "profiles" / "audit-verify.md").write_text("# A\n")
    (pack / "templates" / "master-report.md").write_text("# Master\n")
    (pack / "templates" / "run-additions.md").write_text("# Additions\n")
    instructions = tmp_path / "instructions.md"
    instructions.write_text("# I\n")
    return {
        "pack": pack,
        "instructions": instructions,
        "strix": tmp_path / "strix",
        "tmp": tmp_path,
    }


def _chain_ns(env: dict, **overrides: Any) -> Namespace:
    base: dict[str, Any] = {
        "mode": "target",
        "strix": env["strix"],
        "no_notify": True,
        "specialist_pack": None,
        "codebase": env["tmp"] / "codebase",
        "instructions": env["instructions"],
        "target": "http://example.com",
        "engagement": env["tmp"] / "eng",
        "rounds": 1,
        "stop_on_dry_runs": 3,
        "explore_turns": 3,
        "audit_turns": 3,
        "scan_mode": None,
        "sandbox_network": None,
        "sandbox_image": None,
        "llm": None,
        "llm_api_base": None,
        "llm_api_key": None,
        "context_window": None,
        "wrap_up_at_pressure": None,
        "disable_streaming": False,
        "inject_headers": None,
        "block_hosts": None,
        "resume": False,
    }
    base.update(overrides)
    return Namespace(**base)


@pytest.fixture()
def chain_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    env = _chain_env(tmp_path)
    monkeypatch.setattr(engage, "_TARGET_SPECIALIST_PACK", env["pack"])
    monkeypatch.setattr(engage, "_DEFAULT_SPECIALIST_PACK", env["pack"])
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda *a: None)
    torn_down = []
    monkeypatch.setattr(
        engage, "_teardown_sandbox", lambda key, *a: torn_down.append(key)
    )
    env["torn_down"] = torn_down
    return env


def _install_fake_run_one(monkeypatch: pytest.MonkeyPatch, fake) -> list:
    """Replace the target-mode builder; the fake records calls and returns a
    plan (writing a terminal manifest so any pre-warm thread can finish)."""
    calls: list[dict] = []

    def builder(run_dir, **kw):
        rec = {"run_dir": run_dir, **kw}
        calls.append(rec)
        result = fake(rec)
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "status": result.get("status", "completed"),
                }
            )
        )
        return result

    monkeypatch.setattr(engage, "_build_and_run_target", builder)
    return calls


def test_run_chain_validation_failures(chain_env, monkeypatch, capsys) -> None:
    env = chain_env
    _install_fake_run_one(monkeypatch, lambda rec: {"status": "completed"})

    # No strix
    assert engage.run_chain(_chain_ns(env, strix=None)) == 2
    assert "strix not found" in capsys.readouterr().err

    # No specialist pack configured anywhere
    monkeypatch.setattr(engage, "_TARGET_SPECIALIST_PACK", None)
    assert engage.run_chain(_chain_ns(env)) == 2
    assert "specialist_pack not configured" in capsys.readouterr().err
    monkeypatch.setattr(engage, "_TARGET_SPECIALIST_PACK", env["pack"])

    # Unknown mode
    ns = _chain_ns(env)
    ns.mode = "weird"
    assert engage.run_chain(ns) == 2
    assert "unknown mode" in capsys.readouterr().err

    # Whitebox: missing codebase
    ns = _chain_ns(env, mode="whitebox")
    ns.codebase = env["instructions"].parent / "nope"
    assert engage.run_chain(ns) == 2
    assert "codebase directory not found" in capsys.readouterr().err
    # Whitebox: missing instructions (codebase must exist — it's checked first)
    ns = _chain_ns(env, mode="whitebox")
    ns.codebase.mkdir(parents=True, exist_ok=True)
    ns.instructions = env["strix"].parent / "nope.md"
    assert engage.run_chain(ns) == 2
    assert "instructions file not found" in capsys.readouterr().err
    # Target: missing instructions
    ns = _chain_ns(env)
    ns.instructions = env["strix"].parent / "nope.md"
    assert engage.run_chain(ns) == 2
    assert "instructions file not found" in capsys.readouterr().err


def test_run_chain_invalid_ttl_env_uses_default(chain_env, monkeypatch, capsys) -> None:
    env = chain_env
    calls = _install_fake_run_one(monkeypatch, lambda rec: {"status": "completed"})
    monkeypatch.setenv("STRIX_SANDBOX_TTL_HOURS", "not-a-number")
    monkeypatch.setattr(
        engage,
        "_reap_stale_sandbox",
        lambda key, ttl, eng=None: calls.append({"ttl": ttl}),
    )
    ns = _chain_ns(env)
    ns.engagement.mkdir(parents=True, exist_ok=True)
    assert engage.run_chain(ns) == 0
    ttl = [c for c in calls if "ttl" in c][0]["ttl"]
    assert isinstance(ttl, float) and ttl > 0


def test_run_chain_corrupt_state_fresh_chain_starts_fresh(
    chain_env, monkeypatch, capsys
) -> None:
    env = chain_env
    calls = _install_fake_run_one(monkeypatch, lambda rec: {"status": "completed"})
    eng = env["strix"].parent / "eng"
    eng.mkdir(parents=True)
    (eng / "chain-state.json").write_text("{bad json")
    assert engage.run_chain(_chain_ns(env)) == 0
    out = capsys.readouterr().out
    assert "starting fresh chain state" in out
    # The chain ran one explore (fake makes it non-dry by writing a finding)
    assert any(c["audit_mode"] is False for c in calls)


def test_run_chain_explore_error_and_failure(chain_env, monkeypatch, capsys) -> None:
    env = chain_env

    def raising(rec):
        raise RuntimeError("exploded")

    _install_fake_run_one(monkeypatch, raising)
    assert engage.run_chain(_chain_ns(env)) == 1
    out = capsys.readouterr().out
    assert "explore" in out and "ERROR" in out

    _install_fake_run_one(
        monkeypatch, lambda rec: {"status": "failed", "strix_returncode": 3}
    )
    assert engage.run_chain(_chain_ns(env)) == 1
    assert "strix_returncode=3" in capsys.readouterr().out


def test_run_chain_audit_error_and_failure(chain_env, monkeypatch, capsys) -> None:
    env = chain_env

    def audit_raising(rec):
        if not rec["audit_mode"]:
            return _explore_result(rec)
        raise RuntimeError("audit exploded")

    _install_fake_run_one(monkeypatch, audit_raising)
    assert engage.run_chain(_chain_ns(env)) == 1
    out = capsys.readouterr().out
    assert "audit" in out and "ERROR" in out

    def audit_failed(rec):
        if not rec["audit_mode"]:
            return _explore_result(rec)
        return {"status": "failed", "strix_returncode": 4}

    _install_fake_run_one(monkeypatch, audit_failed)
    assert engage.run_chain(_chain_ns(env)) == 1
    assert "strix_returncode=4" in capsys.readouterr().out


def _explore_result(rec: dict) -> dict:
    """A non-dry explore: writes a [pending-audit] finding into the engagement dir."""
    rec["run_dir"].parent.joinpath("run-additions.md").write_text(
        "- [pending-audit] finding X\n", encoding="utf-8"
    )
    return {"status": "completed"}


def test_run_chain_saturation_with_prewarm(chain_env, monkeypatch, capsys) -> None:
    """A dry streak that hits the threshold runs the final confirmation audit,
    joins the speculative pre-warm, and tears the sandbox down."""
    env = chain_env

    def dry_explore(rec):
        # run-additions.md exists but holds only the unfilled template
        # placeholder → _is_dry_run reports dry.
        rec["run_dir"].parent.joinpath("run-additions.md").write_text(
            "# Additions\n- [pending-audit] Finding Title Here\n", encoding="utf-8"
        )
        return {"status": "completed"}

    calls = _install_fake_run_one(monkeypatch, dry_explore)
    ns = _chain_ns(env, rounds=3)  # 3 dry rounds hit the default-3 threshold
    assert engage.run_chain(ns) == 0
    out = capsys.readouterr().out
    assert "saturated" in out
    # Rounds 1-2 record and pre-warm; the saturating round 3 gets the audit.
    assert [c["audit_mode"] for c in calls] == [False, False, False, True]
    assert env["torn_down"]  # sandbox torn down at saturation


def test_run_chain_resume_audit_paths(chain_env, monkeypatch, capsys) -> None:
    env = chain_env
    eng = env["strix"].parent / "eng"

    def reset_prior_chain() -> None:
        # Prior chain: explore-001 completed, audit failed, 0 rounds completed.
        for label, status in (
            ("run-001-explore", "completed"),
            ("run-001-audit", "failed"),
        ):
            d = eng / label
            d.mkdir(parents=True, exist_ok=True)
            (d / "manifest.json").write_text(json.dumps({"status": status}))
        (eng / "chain-state.json").write_text(
            json.dumps(
                {
                    "exhausted": [],
                    "current": None,
                    "rounds_by_specialist": {},
                    "run_chains": {"default": {"completed_rounds": 0, "dry_streak": 0}},
                }
            )
        )
        (eng / "run-additions.md").write_text("- [pending-audit] f\n")

    reset_prior_chain()

    # Success: the audit runs and completes → rc 0, round counted
    calls = _install_fake_run_one(monkeypatch, lambda rec: {"status": "completed"})
    assert engage.run_chain(_chain_ns(env, resume=True)) == 0
    out = capsys.readouterr().out
    assert "retrying the audit" in out
    assert all(c["audit_mode"] is True for c in calls)  # no explore re-run
    state = json.loads((eng / "chain-state.json").read_text())
    assert state["run_chains"]["default"]["completed_rounds"] == 1

    # Audit fails → rc 1
    reset_prior_chain()
    _install_fake_run_one(
        monkeypatch, lambda rec: {"status": "failed", "strix_returncode": 9}
    )
    assert engage.run_chain(_chain_ns(env, resume=True)) == 1
    assert "strix_returncode=9" in capsys.readouterr().out

    # Audit raises → rc 1
    reset_prior_chain()

    def audit_raising(rec):
        raise RuntimeError("audit boom")

    _install_fake_run_one(monkeypatch, audit_raising)
    assert engage.run_chain(_chain_ns(env, resume=True)) == 1
    out = capsys.readouterr().out
    assert "audit" in out and "ERROR" in out

    # rmtree of the stale audit dir fails → warning, but the audit still runs
    reset_prior_chain()
    _install_fake_run_one(monkeypatch, lambda rec: {"status": "completed"})
    original_rmtree = engage.shutil.rmtree

    def boom_rmtree(path, **k):
        raise OSError("busy")

    monkeypatch.setattr(engage.shutil, "rmtree", boom_rmtree)
    try:
        assert engage.run_chain(_chain_ns(env, resume=True)) == 0
    finally:
        monkeypatch.setattr(engage.shutil, "rmtree", original_rmtree)
    assert "could not fully clear" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# run_orchestrate: validation and loop exits
# ---------------------------------------------------------------------------


def _orch_ns(env: dict, **overrides: Any) -> Namespace:
    base: dict[str, Any] = {
        "mode": "target",
        "strix": env["strix"],
        "no_notify": True,
        "specialist_pack": env["pack"],
        "codebase": env["tmp"] / "codebase",
        "instructions": env["instructions"],
        "target": "http://example.com",
        "engagement": env["tmp"] / "eng",
        "rounds_per_specialist": 1,
        "parallel": 1,
        "start_with": None,
        "llm": None,
        "llm_api_base": None,
        "llm_api_key": None,
        "coordinator_llm": None,
        "sandbox_image": None,
    }
    base.update(overrides)
    return Namespace(**base)


MANIFEST = {
    "alpha": {
        "description": "a",
        "explorer": "profiles/e.md",
        "auditor": "profiles/a.md",
        "covers": ["x"],
    },
    "beta": {
        "description": "b",
        "explorer": "profiles/e.md",
        "auditor": "profiles/a.md",
        "covers": ["y"],
    },
}


def _orch_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, specialists: dict | None = None
) -> dict:
    env = _chain_env(tmp_path)
    # Profile files referenced by MANIFEST — _make_specialist_pack copies them.
    (env["pack"] / "profiles" / "e.md").write_text("# E\n")
    (env["pack"] / "profiles" / "a.md").write_text("# A\n")
    (env["pack"] / "specialists.json").write_text(json.dumps(specialists or MANIFEST))
    eng = tmp_path / "eng"
    eng.mkdir(parents=True, exist_ok=True)
    env["engagement"] = eng
    monkeypatch.setattr(engage, "_reap_stale_sandbox", lambda *a: None)
    torn_down = []
    monkeypatch.setattr(
        engage, "_teardown_sandbox", lambda key, *a: torn_down.append(key)
    )
    env["torn_down"] = torn_down
    return env


def test_orchestrate_validation_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)

    # No strix
    ns = _orch_ns(env, strix=None)
    assert engage.run_orchestrate(ns) == 2
    assert "strix not found" in capsys.readouterr().err

    # No pack configured (mode target → default pack, monkeypatched to None)
    monkeypatch.setattr(engage, "_TARGET_SPECIALIST_PACK", None)
    ns = _orch_ns(env, specialist_pack=None)
    assert engage.run_orchestrate(ns) == 2
    assert "specialist_pack not configured" in capsys.readouterr().err
    monkeypatch.setattr(engage, "_TARGET_SPECIALIST_PACK", env["pack"])

    # Missing specialists.json (separate tmp so _chain_env's mkdirs don't collide;
    # _chain_env itself never creates specialists.json)
    env2 = _chain_env(tmp_path / "second")
    assert not (env2["pack"] / "specialists.json").exists()
    ns = _orch_ns(env2)
    ns.engagement = env2["tmp"] / "eng"
    ns.engagement.mkdir(parents=True, exist_ok=True)
    assert engage.run_orchestrate(ns) == 2
    assert "specialists.json not found" in capsys.readouterr().err

    # Corrupt specialists.json
    (env2["pack"] / "specialists.json").write_text("{bad")
    assert engage.run_orchestrate(ns) == 2
    assert "could not read" in capsys.readouterr().err


def test_orchestrate_all_exhausted_completes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    (env["engagement"] / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": ["alpha", "beta"],
                "current": None,
                "rounds_by_specialist": {"alpha": 1, "beta": 1},
            }
        )
    )
    calls = []
    monkeypatch.setattr(
        engage, "run_chain", lambda ns: calls.append(ns.chain_state_key) or 0
    )
    assert engage.run_orchestrate(_orch_ns(env)) == 0
    assert "all specialists exhausted" in capsys.readouterr().out
    assert calls == []  # no chain needed


def test_orchestrate_start_with_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    monkeypatch.setattr(engage, "run_chain", lambda ns: 0)
    assert engage.run_orchestrate(_orch_ns(env, start_with="nope")) == 2
    assert "unknown specialist" in capsys.readouterr().err


def test_orchestrate_coordinator_error_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    monkeypatch.setattr(
        engage,
        "_coordinator_call",
        lambda *a, **k: (_ for _ in ()).throw(engage.EngageError("llm down")),
    )
    assert engage.run_orchestrate(_orch_ns(env)) == 1
    assert "coordinator error" in capsys.readouterr().out


def test_orchestrate_coordinator_offers_nothing_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """Batch filtered to empty (coordinator only offers exhausted/unknown
    keys) → orchestration completes cleanly."""
    env = _orch_env(tmp_path, monkeypatch)

    # First call: only offer a specialist that the filter will drop
    def fake_coordinator(*a, **k):
        return "beta"

    monkeypatch.setattr(engage, "_coordinator_call", fake_coordinator)
    # Pre-exhaust beta so the only offer gets filtered out
    (env["engagement"] / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": ["beta"],
                "current": None,
                "rounds_by_specialist": {"beta": 2},
            }
        )
    )
    monkeypatch.setattr(engage, "run_chain", lambda ns: 0)
    assert engage.run_orchestrate(_orch_ns(env)) == 0
    assert "no further specialists" in capsys.readouterr().out


def test_orchestrate_worker_failure_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)

    def fake_run_chain(ns):
        raise RuntimeError("chain crashed")

    monkeypatch.setattr(engage, "run_chain", fake_run_chain)
    monkeypatch.setattr(engage, "_coordinator_call", lambda *a, **k: "alpha")
    assert engage.run_orchestrate(_orch_ns(env)) == 1
    out = capsys.readouterr().out
    assert "specialist chain(s) failed" in out
    assert "alpha: chain crashed" in out
    # current points at the failed specialist for a later resume
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert state["current"] == ["alpha"]
    assert state["exhausted"] == []


def test_orchestrate_success_exhausts_and_loops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    # Coordinator offers alpha, then done
    answers = iter(["alpha", "done"])
    monkeypatch.setattr(engage, "_coordinator_call", lambda *a, **k: next(answers))
    ran = []
    monkeypatch.setattr(
        engage, "run_chain", lambda ns: (ran.append(ns.chain_state_key), 0)[1]
    )
    assert engage.run_orchestrate(_orch_ns(env)) == 0
    assert ran == ["alpha"]
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert state["exhausted"] == ["alpha"]
    assert state["current"] is None
    assert "alpha exhausted" in capsys.readouterr().out


def test_orchestrate_state_normalization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Garbage non-list/non-dict values in restored state are coerced, and the
    normalized shape is what gets persisted. The 'done' exit saves nothing, so
    route through one specialist batch, whose save rewrites the file."""
    env = _orch_env(tmp_path, monkeypatch)
    (env["engagement"] / "chain-state.json").write_text(
        json.dumps(
            {
                "exhausted": "garbage-string",
                "current": "alpha",
                "rounds_by_specialist": "not-a-dict",
                "run_chains": {"alpha": "garbage", "beta": {"completed_rounds": 1}},
            }
        )
    )
    monkeypatch.setattr(engage, "run_chain", lambda ns: 0)
    # First offer: alpha (its batch triggers the save); second: done.
    offers = iter(["alpha", "done"])
    monkeypatch.setattr(engage, "_coordinator_call", lambda *a, **k: next(offers))
    assert engage.run_orchestrate(_orch_ns(env)) == 0
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert isinstance(state["run_chains"], dict)
    assert state["run_chains"]["alpha"] == {}  # normalized, not the file's garbage
    assert state["run_chains"]["beta"] == {"completed_rounds": 1}
    assert isinstance(state["started_at"], str)
    assert state["exhausted"] == ["alpha"]  # string coerced to list, then appended
    assert isinstance(state["rounds_by_specialist"], dict)


# ---------------------------------------------------------------------------
# main(): dispatch + argument validation
# ---------------------------------------------------------------------------


def test_main_run_validation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys
) -> None:
    eng = str(tmp_path / "eng")
    monkeypatch.setattr(engage, "run_chain", lambda a: 0)
    # whitebox without --codebase → argparse error (SystemExit 2)
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "run",
                "--mode",
                "whitebox",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
    assert exc.value.code == 2
    # missing --target
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "run",
                "--mode",
                "target",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
    assert exc.value.code == 2
    # missing --instructions
    with pytest.raises(SystemExit) as exc:
        engage.main(
            ["run", "--mode", "target", "--target", "http://x", "--engagement", eng]
        )
    assert exc.value.code == 2
    # missing --engagement (argparse-level required)
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "run",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
            ]
        )
    assert exc.value.code == 2
    # happy path dispatches to run_chain
    monkeypatch.setattr(engage, "run_chain", lambda a: 3)
    assert (
        engage.main(
            [
                "run",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
        == 3
    )

    # run_chain raising EngageError → 2 + message
    def raising(a):
        raise engage.EngageError("boom")

    monkeypatch.setattr(engage, "run_chain", raising)
    assert (
        engage.main(
            [
                "run",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
        == 2
    )
    assert "boom" in capsys.readouterr().err


def test_main_orchestrate_validation_and_build_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys
) -> None:
    eng = str(tmp_path / "eng")
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "orchestrate",
                "--mode",
                "whitebox",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "orchestrate",
                "--mode",
                "target",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        engage.main(
            [
                "orchestrate",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--engagement",
                eng,
            ]
        )
    assert exc.value.code == 2
    monkeypatch.setattr(engage, "run_orchestrate", lambda a: 5)
    assert (
        engage.main(
            [
                "orchestrate",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
        == 5
    )

    def raising(a):
        raise engage.EngageError("orch boom")

    monkeypatch.setattr(engage, "run_orchestrate", raising)
    assert (
        engage.main(
            [
                "orchestrate",
                "--mode",
                "target",
                "--target",
                "http://x",
                "--instructions",
                str(tmp_path / "i.md"),
                "--engagement",
                eng,
            ]
        )
        == 2
    )
    assert "orch boom" in capsys.readouterr().err

    # build: EngageError → 2
    def build_raising(a):
        raise engage.EngageError("build boom")

    monkeypatch.setattr(engage, "run_build", build_raising)
    assert engage.main(["build"]) == 2
    assert "build boom" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Coordinator batch call: think-blocks, dedupe, limits, failure modes
# ---------------------------------------------------------------------------


def test_coordinator_batch_call_variants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Direct coverage of _coordinator_batch_call's parsing branches."""
    manifest: dict[str, Any] = {"alpha": {}, "beta": {}, "gamma": {}}
    available = ["alpha", "beta", "gamma"]
    exhausted: list[str] = []
    args = Namespace(llm="m", coordinator_llm=None)

    def call(raw: Any, limit: int) -> list[str]:
        monkeypatch.setattr(engage, "_coordinator_llm_raw", lambda p, a: raw)
        return engage._coordinator_batch_call(
            "r",
            manifest,
            available,
            exhausted,
            args,
            limit=limit,
            engagement_dir=tmp_path,
        )

    # Multi-key response, respecting the limit (break at limit)
    assert call("alpha\n- beta\ngamma", 2) == ["alpha", "beta"]
    # Blank line → continue
    assert call("alpha\n\nbeta", 3) == ["alpha", "beta"]
    # 'done' marker stops the list
    assert call("alpha\ndone\nbeta", 3) == ["alpha"]
    # Only unusable specialists offered → 'done'
    assert call("nope, nada", 3) == ["done"]
    # Curly-quoted think block stripped before parsing
    assert call("\u201cthink\u201d scratch \u201c/think\u201d\nalpha", 3) == ["alpha"]

    # Generic exception → ['done']
    def boom(p, a):
        raise RuntimeError("llm down")

    monkeypatch.setattr(engage, "_coordinator_llm_raw", boom)
    assert engage._coordinator_batch_call(
        "r", manifest, available, exhausted, args, limit=2, engagement_dir=tmp_path
    ) == ["done"]

    # EngageError is re-raised (the caller turns it into an abort)
    def raising(p, a):
        raise engage.EngageError("no llm")

    monkeypatch.setattr(engage, "_coordinator_llm_raw", raising)
    with pytest.raises(engage.EngageError):
        engage._coordinator_batch_call(
            "r", manifest, available, exhausted, args, limit=2, engagement_dir=tmp_path
        )


# ---------------------------------------------------------------------------
# Smoke verdict / context-exhausted / run-dir / turn-count helpers
# ---------------------------------------------------------------------------


def test_smoke_passed_verdicts(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir()
    report = d / "penetration_test_report.md"
    # Absent report
    empty = tmp_path / "empty"
    empty.mkdir()
    assert engage._smoke_passed(empty) is None
    # Pass verdicts
    report.write_text("Overall **PASS** — all checks green")
    assert engage._smoke_passed(d) is True
    report.write_text("RESULT: PASS")
    assert engage._smoke_passed(d) is True
    report.write_text("summary, 0 fail, 12 pass")
    assert engage._smoke_passed(d) is True
    # Fail verdicts
    report.write_text("Overall **FAIL** — browser broken")
    assert engage._smoke_passed(d) is False
    report.write_text("RESULT: FAIL")
    assert engage._smoke_passed(d) is False
    report.write_text("tools: 3 fail 10 pass")
    assert engage._smoke_passed(d) is False
    # Unclear → None
    report.write_text("everything looks fine")
    assert engage._smoke_passed(d) is None


def test_context_exhausted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    d = tmp_path / "run"
    d.mkdir()
    audit = d / "audit.jsonl"
    assert engage._context_exhausted(d) is False  # no file
    audit.write_text(
        "\n" + json.dumps({"kind": "other"}) + "\n"
    )  # blank line → continue
    assert engage._context_exhausted(d) is False
    audit.write_text(
        "not json\n"
        + json.dumps({"kind": "context_compaction_skip", "reason": "no_summary_room"})
        + "\n"
    )
    assert engage._context_exhausted(d) is True

    # Read fails mid-scan (OSError) → swallowed, returns False.
    # Path.read_text goes through io.open, so that's what we patch.
    import io

    orig_open = io.open

    def fake_open(path, *a, **k):
        if str(path).endswith("audit.jsonl"):
            raise OSError("read error")
        return orig_open(path, *a, **k)

    monkeypatch.setattr(io, "open", fake_open)
    try:
        assert engage._context_exhausted(d) is False
    finally:
        monkeypatch.setattr(io, "open", orig_open)


def test_latest_strix_rundir(tmp_path: Path) -> None:
    d = tmp_path / "run"
    d.mkdir()
    assert engage._latest_strix_rundir(d) is None  # no strix_runs dir
    runs = d / "strix_runs"
    runs.mkdir()
    assert engage._latest_strix_rundir(d) is None  # empty
    a = runs / "scan-1"
    b = runs / "scan-2"
    a.mkdir()
    b.mkdir()
    (runs / ".hidden").mkdir()
    import os

    old = float(b.stat().st_mtime - 10)
    os.utime(a, (old, old))
    assert engage._latest_strix_rundir(d) == b  # dotdir ignored, newest wins


def test_count_llm_turns(tmp_path: Path) -> None:
    d = tmp_path / "run"
    assert engage._count_llm_turns(d) == 0  # no strix_runs at all
    run = d / "strix_runs" / "scan-1"
    run.mkdir(parents=True)
    assert engage._count_llm_turns(d) == 0  # no audit.jsonl yet
    (run / "audit.jsonl").write_text(
        json.dumps({"kind": "llm_start"})
        + "\n"
        + "\n"  # blank line → continue
        + "garbage line\n"
        + json.dumps({"kind": "llm_start"})
        + "\n"
        + json.dumps({"kind": "tool"})
        + "\n"
    )
    assert engage._count_llm_turns(d) == 2

    # Unreadable jsonl (broken symlink) → OSError branch, not a crash
    d2 = tmp_path / "run2"
    s = d2 / "strix_runs" / "scan-1"
    s.mkdir(parents=True)
    (s / "audit.jsonl").symlink_to(tmp_path / "gone.jsonl")
    assert engage._count_llm_turns(d2) == 0


# ---------------------------------------------------------------------------
# _prepare_live_workspace / _join_prewarm / _prewarm_next_round
# ---------------------------------------------------------------------------


def test_prepare_live_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    # Missing dir → created
    fresh = tmp_path / "staged"
    engage._prepare_live_workspace(fresh)
    assert fresh.is_dir()

    # Existing dir with children → cleared in place (same inode)
    populated = tmp_path / "staged2"
    (populated / "sub").mkdir(parents=True)
    (populated / "sub" / "deep.txt").write_text("x")
    (populated / "file.txt").write_text("x")
    before = populated.stat().st_ino
    engage._prepare_live_workspace(populated)
    assert populated.stat().st_ino == before  # inode preserved
    assert list(populated.iterdir()) == []

    # A subdir that resists rmtree → warning, not crash
    stubborn = tmp_path / "staged3"
    stubborn.mkdir()
    (stubborn / "sub").mkdir()
    (stubborn / "file.txt").write_text("x")

    def boom(p, **k):
        raise OSError("busy")

    monkeypatch.setattr(engage.shutil, "rmtree", boom)
    try:
        engage._prepare_live_workspace(stubborn)
    finally:
        monkeypatch.setattr(engage.shutil, "rmtree", boom)
    assert "could not clear" in capsys.readouterr().out


def test_join_prewarm_variants() -> None:
    # Done event already set → True without blocking
    ev = threading.Event()
    ev.set()
    t = threading.Thread(target=lambda: None, daemon=True)
    t.prewarm_done = ev  # pyright: ignore[reportAttributeAccessIssue]
    assert engage._join_prewarm(t, budget=1) is True

    # Event never set → wait times out → False
    ev2 = threading.Event()
    t2 = threading.Thread(target=lambda: None, daemon=True)
    t2.prewarm_done = ev2  # pyright: ignore[reportAttributeAccessIssue]
    t2.start()
    t2.join()
    assert engage._join_prewarm(t2, budget=1) is False

    # No event attr → plain join path on a finished thread
    t3 = threading.Thread(target=lambda: None, daemon=True)
    t3.start()
    t3.join()
    assert engage._join_prewarm(t3, budget=1) is True


def _prewarm_env(tmp_path: Path) -> dict[str, Any]:
    pack = tmp_path / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "profiles" / "engagement-explore.md").write_text("# E\n")
    (pack / "profiles" / "audit-verify.md").write_text("# A\n")
    (pack / "templates").mkdir()
    (pack / "templates" / "run-additions.md").write_text("# A\n")
    (pack / "templates" / "master-report.md").write_text("# M\n")
    eng = tmp_path / "eng"
    eng.mkdir()
    wait_dir = eng / "run-001-explore"
    wait_dir.mkdir()
    (wait_dir / "manifest.json").write_text(json.dumps({"status": "completed"}))
    return {
        "pack": pack,
        "eng": eng,
        "wait_dir": wait_dir,
        "staged": eng / "live" / "engagement",
    }


def test_prewarm_next_round_stages_and_marks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Normal path: manifest terminal → workspace staged, marker left, done set."""
    env = _prewarm_env(tmp_path)
    done = threading.Event()

    def fake_stage(eng, s, pack, audit_mode=False, expected_gen=None):
        s.mkdir(parents=True, exist_ok=True)  # real staging creates the dir
        return True

    monkeypatch.setattr(engage, "_stage_live_workspace", fake_stage)
    engage._prewarm_next_round(
        wait_dir=env["wait_dir"],
        engagement_dir=env["eng"],
        staged=env["staged"],
        specialist_pack=env["pack"],
        done=done,
    )
    assert done.is_set()
    assert (env["staged"] / ".staged-ahead").is_file()


def test_prewarm_next_round_gen_moved_drops_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """The run staged inline (gen moved past ours) → no stale marker left behind."""
    env = _prewarm_env(tmp_path)
    done = threading.Event()
    staged = env["staged"]

    def fake_stage(eng, s, pack, audit_mode=False, expected_gen=None):
        s.mkdir(parents=True, exist_ok=True)
        (s.parent / ".stage-gen").write_text("2", encoding="utf-8")
        return True

    monkeypatch.setattr(engage, "_stage_live_workspace", fake_stage)
    engage._prewarm_next_round(
        wait_dir=env["wait_dir"],
        engagement_dir=env["eng"],
        staged=staged,
        specialist_pack=env["pack"],
        done=done,
    )
    assert done.is_set()
    assert not (staged / ".staged-ahead").exists()
    assert "marker dropped" in capsys.readouterr().out


def test_prewarm_next_round_staging_failure_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _prewarm_env(tmp_path)
    done = threading.Event()

    def boom(eng, s, pack, audit_mode=False, expected_gen=None):
        raise OSError("disk full")

    monkeypatch.setattr(engage, "_stage_live_workspace", boom)
    engage._prewarm_next_round(
        wait_dir=env["wait_dir"],
        engagement_dir=env["eng"],
        staged=env["staged"],
        specialist_pack=env["pack"],
        done=done,
    )
    assert done.is_set()  # finally: done set even on failure
    assert "staging failed" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# _variant_image_ref: custom (non-wowbagger) base images pass through
# ---------------------------------------------------------------------------


def test_variant_image_ref_untagged_base() -> None:
    """Untagged image (no :, no @) — the else-branch prefix path."""
    assert engage._variant_image_ref("wowbagger-base", "re") == "wowbagger-re"
    # Non-wowbagger untagged name also passes through unchanged
    assert engage._variant_image_ref("plain-app", "re") == "plain-app"


# ---------------------------------------------------------------------------
# run_chain in whitebox mode (covers the whitebox run_one closure)
# ---------------------------------------------------------------------------


def test_run_chain_whitebox_mode(
    chain_env, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = chain_env
    codebase = env["tmp"] / "codebase"
    codebase.mkdir(parents=True)
    calls: list[dict] = []

    def fake_whitebox(run_dir, **kw):
        rec = {"run_dir": run_dir, **kw}
        calls.append(rec)
        # Dry explore: additions file with only the unfilled placeholder.
        run_dir.parent.joinpath("run-additions.md").write_text(
            "# Additions\n- [pending-audit] Finding Title Here\n", encoding="utf-8"
        )
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "manifest.json").write_text(json.dumps({"status": "completed"}))
        return {"status": "completed"}

    monkeypatch.setattr(engage, "_build_and_run_whitebox", fake_whitebox)
    ns = _chain_ns(env, mode="whitebox")
    ns.codebase = codebase
    assert engage.run_chain(ns) == 0
    # The whitebox closure forwarded the resolved codebase + instructions
    assert len(calls) == 1
    assert calls[0]["codebase_dir"] == codebase
    assert calls[0]["instructions_file"].name == "instructions.md"
    assert calls[0]["audit_mode"] is False
    assert "chain complete" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# run_orchestrate with --parallel > 1 (batch workers, per-specialist namespaces)
# ---------------------------------------------------------------------------


def test_orchestrate_parallel_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    monkeypatch.setattr(
        engage, "_coordinator_batch_call", lambda *a, **k: ["alpha", "beta"]
    )
    ran: list[Namespace] = []

    def fake_run_chain(ns):
        ran.append(ns)
        return 0

    monkeypatch.setattr(engage, "run_chain", fake_run_chain)
    assert engage.run_orchestrate(_orch_ns(env, parallel=2)) == 0

    assert len(ran) == 2
    by_key = {r.chain_state_key: r for r in ran}
    assert set(by_key) == {"alpha", "beta"}
    for sp, r in by_key.items():
        assert r.session_key_suffix == sp  # own container
        assert r.stage_namespace == f"live/{sp}"  # own live workspace
        assert r.no_notify is True  # outer loop handles notify
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert sorted(state["exhausted"]) == ["alpha", "beta"]
    assert state["current"] is None
    assert "alpha + beta exhausted" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# _next_run_number: scans run-NNN-explore dirs, ignores files/other names
# ---------------------------------------------------------------------------


def test_next_run_number_scans_dirs(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    assert engage._next_run_number(eng) == 1  # empty dir
    (eng / "run-002-explore").mkdir()
    (eng / "run-001-audit").mkdir()  # audit dir is not an explore marker
    (eng / "chain-state.json").write_text("{}")  # a file, not a dir
    assert engage._next_run_number(eng) == 3


# ---------------------------------------------------------------------------
# run_orchestrate: --start-with with a valid specialist
# ---------------------------------------------------------------------------


def test_orchestrate_start_with_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    monkeypatch.setattr(engage, "run_chain", lambda ns: 0)
    monkeypatch.setattr(engage, "_coordinator_call", lambda *a, **k: "done")
    assert engage.run_orchestrate(_orch_ns(env, start_with="alpha")) == 0
    assert "using --start-with: alpha" in capsys.readouterr().out
    state = json.loads((env["engagement"] / "chain-state.json").read_text())
    assert state["exhausted"] == ["alpha"]  # the chain ran and exhausted
    assert state["current"] is None


# ---------------------------------------------------------------------------
# stage_engagement: an agent-produced app-model.md is staged for the next run
# ---------------------------------------------------------------------------


def test_stage_engagement_copies_app_model(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app-model.md").write_text("# model\n", encoding="utf-8")
    pack = tmp_path / "pack"
    (pack / "templates").mkdir(parents=True)
    (pack / "templates" / "master-report.md").write_text("# M\n", encoding="utf-8")
    staged = tmp_path / "staged"
    engage.stage_engagement(source, staged, audit_mode=False, specialist_pack=pack)
    assert (staged / "app-model.md").read_text() == "# model\n"
    # No master report in the source → the pack template is seeded instead
    assert (staged / "master-report.md").read_text() == "# M\n"


# ---------------------------------------------------------------------------
# engage __main__ guard
# ---------------------------------------------------------------------------


def test_main_module_guard_engage(monkeypatch) -> None:
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["engage"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("wowbagger_evals.engage", run_name="__main__")
    assert exc.value.code == 2  # argparse: subcommand required


# ---------------------------------------------------------------------------
# run_orchestrate in whitebox mode resolves the default (non-target) pack
# ---------------------------------------------------------------------------


def test_orchestrate_whitebox_default_pack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    env = _orch_env(tmp_path, monkeypatch)
    monkeypatch.setattr(engage, "_DEFAULT_SPECIALIST_PACK", env["pack"])
    monkeypatch.setattr(engage, "run_chain", lambda ns: 0)
    monkeypatch.setattr(engage, "_coordinator_call", lambda *a, **k: "done")
    ns = _orch_ns(env, mode="whitebox", specialist_pack=None)
    ns.codebase = env["tmp"] / "codebase"
    ns.codebase.mkdir(parents=True)
    assert engage.run_orchestrate(ns) == 0
    assert "orchestrate start" in capsys.readouterr().out
