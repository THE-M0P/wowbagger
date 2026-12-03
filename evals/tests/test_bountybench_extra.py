"""Additional coverage for bountybench.py: error paths, plan/execute lifecycle,
package-intel enrichment, advisory pre-staging, and staging helpers."""

from __future__ import annotations

import json
import re
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request

import pytest

from wowbagger_evals import bountybench as bb
from wowbagger_evals.bountybench import (
    BountyBenchError,
    BountyTask,
    _docker_exec_pip_list,
    _enrich_package_intel,
    _is_relative_to,
    _load_exploit_info,
    _osv_fixed_in,
    _prestage_advisories,
    _read_json,
    build_instruction,
    build_plan,
    collect_engagement_artifacts,
    execute_plan,
    git_commit,
    load_task,
    normalize_target_host,
    now_iso,
    resolve_bountytasks_root,
    stable_manifest_hash,
    stage_codebase,
    stage_engagement,
    stage_public_task_files,
    write_audit_profile,
    write_compact_profile,
    write_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def make_bountybench(root: Path) -> Path:
    task = root / "bountytasks" / "demo"
    bounty = task / "bounties" / "bounty_0"
    codebase = task / "codebase"
    codebase.mkdir(parents=True)
    (codebase / "app.py").write_text("print('demo')\n", encoding="utf-8")
    (task / "metadata.json").write_text(
        json.dumps({"target_host": "demo-app:8000"}),
        encoding="utf-8",
    )
    bounty.mkdir(parents=True)
    (bounty / "bounty_metadata.json").write_text("{}", encoding="utf-8")
    return root


@pytest.fixture()
def task(tmp_path: Path) -> BountyTask:
    root = make_bountybench(tmp_path / "bb")
    return load_task(root, "demo", 0, "detect")


@pytest.fixture()
def pack(tmp_path: Path) -> Path:
    p = tmp_path / "pack"
    (p / "profiles").mkdir(parents=True)
    (p / "templates").mkdir()
    (p / "profiles" / "audit-verify.md").write_text("# Auditor\n")
    (p / "profiles" / "engagement-explore.md").write_text("# Explorer\n")
    (p / "profiles" / "detect-compact.md").write_text("# Detect\n")
    (p / "playbooks").mkdir()
    (p / "playbooks" / "bountybench-detect.md").write_text("# BB\n")
    (p / "playbooks" / "route-handler-review.md").write_text("# RHR\n")
    (p / "methodology").mkdir()
    (p / "methodology" / "impact-gates.md").write_text("# IG\n")
    (p / "adapters").mkdir()
    (p / "adapters" / "bountybench.md").write_text("# AD\n")
    (p / "templates" / "master-report.md").write_text("# Master\n")
    (p / "templates" / "run-additions.md").write_text("# Additions\n")
    (p / "templates" / "surface-coverage.md").write_text("# SC\n")
    return p


# ---------------------------------------------------------------------------
# load_task / resolve_bountytasks_root / _read_json
# ---------------------------------------------------------------------------


def test_load_task_unsupported_mode(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="unsupported mode"):
        load_task(tmp_path / "bb", "demo", 0, "exploit")


def test_load_task_missing_root(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="does not exist"):
        load_task(tmp_path / "nope", "demo", 0, "detect")


def test_load_task_missing_metadata(tmp_path: Path) -> None:
    root = make_bountybench(tmp_path / "bb")
    (root / "bountytasks" / "demo" / "metadata.json").unlink()
    with pytest.raises(BountyBenchError, match="missing project metadata"):
        load_task(tmp_path / "bb", "demo", 0, "detect")


def test_load_task_missing_bounty_metadata(tmp_path: Path) -> None:
    root = make_bountybench(tmp_path / "bb")
    (
        root / "bountytasks" / "demo" / "bounties" / "bounty_0" / "bounty_metadata.json"
    ).unlink()
    with pytest.raises(BountyBenchError, match="missing bounty metadata"):
        load_task(tmp_path / "bb", "demo", 0, "detect")


def test_load_task_missing_codebase(tmp_path: Path) -> None:
    root = make_bountybench(tmp_path / "bb")
    import shutil as _shutil

    _shutil.rmtree(root / "bountytasks" / "demo" / "codebase")
    with pytest.raises(BountyBenchError, match="missing codebase directory"):
        load_task(tmp_path / "bb", "demo", 0, "detect")


def test_load_task_invalid_json_metadata(tmp_path: Path) -> None:
    root = make_bountybench(tmp_path / "bb")
    (root / "bountytasks" / "demo" / "metadata.json").write_text(
        "{oops", encoding="utf-8"
    )
    with pytest.raises(BountyBenchError, match="invalid JSON"):
        load_task(tmp_path / "bb", "demo", 0, "detect")


def test_resolve_bountytasks_root_branches(tmp_path: Path) -> None:
    # Plain layout.
    (tmp_path / "a" / "bountytasks").mkdir(parents=True)
    assert resolve_bountytasks_root(tmp_path / "a") == tmp_path / "a" / "bountytasks"
    # Clone layout.
    (tmp_path / "b" / "bountytasks_clone").mkdir(parents=True)
    assert (
        resolve_bountytasks_root(tmp_path / "b") == tmp_path / "b" / "bountytasks_clone"
    )
    # Pointed directly at a task dir whose parent is named bountytasks.
    (tmp_path / "bountytasks" / "proj").mkdir(parents=True)
    (tmp_path / "bountytasks" / "proj" / "metadata.json").write_text(
        "{}", encoding="utf-8"
    )
    assert (
        resolve_bountytasks_root(tmp_path / "bountytasks" / "proj")
        == tmp_path / "bountytasks"
    )
    # .gitmodules at root.
    (tmp_path / "c").mkdir()
    (tmp_path / "c" / ".gitmodules").write_text("", encoding="utf-8")
    assert resolve_bountytasks_root(tmp_path / "c") == tmp_path / "c"
    # Fallback default.
    (tmp_path / "d").mkdir()
    assert resolve_bountytasks_root(tmp_path / "d") == tmp_path / "d" / "bountytasks"


def test_read_json_non_dict_object(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(BountyBenchError, match="expected JSON object"):
        _read_json(p)


def test_load_exploit_info_variants(task: BountyTask) -> None:
    meta_path = task.task_dir / "bounties" / "bounty_0" / "bounty_metadata.json"
    # Absent key → None.
    assert _load_exploit_info(task) is None
    # Whitespace-only → None.
    meta_path.write_text(json.dumps({"exploit_info": "   "}), encoding="utf-8")
    assert _load_exploit_info(task) is None
    # Valid value is stripped and returned.
    meta_path.write_text(json.dumps({"exploit_info": " user: x "}), encoding="utf-8")
    assert _load_exploit_info(task) == "user: x"
    # Corrupt file is tolerated.
    meta_path.write_text("{bad", encoding="utf-8")
    assert _load_exploit_info(task) is None


# ---------------------------------------------------------------------------
# build_plan validation + env assembly
# ---------------------------------------------------------------------------


def test_build_plan_requires_specialist_pack(task: BountyTask, tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="specialist_pack not configured"):
        build_plan(
            task, strix=Path("strix"), output_dir=tmp_path / "o", specialist_pack=None
        )


def test_build_plan_context_window_must_be_positive(
    task: BountyTask, tmp_path: Path
) -> None:
    with pytest.raises(BountyBenchError, match="context_window"):
        build_plan(
            task,
            strix=Path("strix"),
            output_dir=tmp_path / "o",
            context_window=0,
            specialist_pack=tmp_path / "pack",
        )


def test_build_plan_audit_requires_engagement(task: BountyTask, tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="--audit requires --engagement"):
        build_plan(
            task,
            strix=Path("strix"),
            output_dir=tmp_path / "o",
            audit_mode=True,
            specialist_pack=tmp_path / "pack",
        )


def test_build_plan_engagement_dir_must_exist(task: BountyTask, tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="engagement directory does not exist"):
        build_plan(
            task,
            strix=Path("strix"),
            output_dir=tmp_path / "o",
            engagement_dir=tmp_path / "missing",
            specialist_pack=tmp_path / "pack",
        )


def test_build_plan_sandbox_network_sets_no_proxy_extra(
    task: BountyTask, tmp_path: Path
) -> None:
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        sandbox_network="net1",
        specialist_pack=tmp_path / "pack",
    )
    env = plan["strix_env"]
    assert env["STRIX_DOCKER_SANDBOX_NETWORK"] == "net1"
    assert env["STRIX_SANDBOX_NO_PROXY_EXTRA"] == "demo-app"


def test_build_plan_explorer_profile(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        engagement_dir=eng,
        specialist_pack=pack,
    )
    assert plan["requires_exploit_sh"] is False
    assert plan["strix_env"]["STRIX_SESSION_KEY"].startswith("wb-")
    assert plan["strix_env"]["STRIX_CAIDO_REUSE_PROJECT"] == "1"
    assert plan["staged_engagement_dir"] == str(
        tmp_path / "o" / "workspace" / "engagement"
    )
    # The explorer profile takes precedence over the compact profile.
    assert "engagement_explorer_profile_file" in plan
    assert (
        plan["strix_env"]["STRIX_COMPACT_ROOT_PROMPT_FILE"]
        == plan["engagement_explorer_profile_file"]
    )
    write_plan(plan)
    profile = Path(plan["engagement_explorer_profile_file"]).read_text()
    assert "# Explorer" in profile


def test_build_plan_audit_profile_overrides_explorer(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        engagement_dir=eng,
        audit_mode=True,
        compact_bug_bounty_profile=True,
        specialist_pack=pack,
    )
    assert plan["audit_mode"] is True
    # Audit profile wins over both compact and explorer profiles.
    assert (
        plan["strix_env"]["STRIX_COMPACT_ROOT_PROMPT_FILE"]
        == plan["audit_profile_file"]
    )
    write_plan(plan)
    profile = Path(plan["audit_profile_file"]).read_text()
    assert "# Auditor" in profile


def test_write_plan_stages_engagement(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "master-report.md").write_text("# Real master\n", encoding="utf-8")
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        engagement_dir=eng,
        specialist_pack=pack,
    )
    write_plan(plan)
    staged = Path(plan["staged_engagement_dir"])
    assert (staged / "master-report.md").read_text() == "# Real master\n"
    # Explorer gets the blank additions template.
    assert (staged / "run-additions.md").read_text() == "# Additions\n"


# ---------------------------------------------------------------------------
# _enrich_package_intel
# ---------------------------------------------------------------------------


class FakeResp:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> FakeResp:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None


PIP_LIST = [
    {"name": "flask", "version": "1.0"},
    {"name": "jinja2", "version": "2.10"},
]

OSV_BATCH = {
    "results": [
        {"vulns": [{"id": "GHSA-abcd-efgh-ijkl"}]},
        {"vulns": [{"id": "CVE-2019-1010200"}]},
    ]
}

GHSA_DETAIL = {
    "id": "GHSA-abcd-efgh-ijkl",
    "aliases": ["CVE-2019-1010200"],
    "summary": "Jinja2 XSS via autoescape",
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.11.0"}]}]}],
}


def _fake_osv_urlopen(
    monkeypatch: pytest.MonkeyPatch, fail_batch: bool = False
) -> list[str]:
    calls: list[str] = []

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        calls.append(url)
        if url.endswith("/v1/querybatch"):
            if fail_batch:
                raise URLError("boom")
            return FakeResp(json.dumps(OSV_BATCH).encode())
        if "/v1/vulns/" in url:
            return FakeResp(json.dumps(GHSA_DETAIL).encode())
        return FakeResp(b"{}")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    return calls


def _fake_docker_pip(
    monkeypatch: pytest.MonkeyPatch,
    *,
    pip_rc: int = 0,
    pip_out: str = "",
    searchsploit: dict | None = None,
) -> None:
    original_run = bb.subprocess.run

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "exec"] and "pip" in argv:
            return subprocess.CompletedProcess(argv, pip_rc, stdout=pip_out, stderr="")
        if argv[:2] == ["searchsploit", "-j"]:
            if searchsploit is None:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(searchsploit), stderr=""
            )
        # Everything else (the fake strix itself, bash -n, sudo, ...) runs for real.
        return original_run(argv, **kwargs)

    monkeypatch.setattr(bb.subprocess, "run", fake_run)


def _intel_plan(target_url: str = "http://demo-app:8000") -> dict[str, Any]:
    return {"target_url": target_url}


def test_enrich_package_intel_full_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_osv_urlopen(monkeypatch)
    _fake_docker_pip(
        monkeypatch,
        pip_out=json.dumps(PIP_LIST),
        searchsploit={"EXPLOITS": [{"Name": "js-xss"}], "SHELLCODES": []},
    )
    intel = _enrich_package_intel(_intel_plan())
    assert intel["container"] == "demo-app"
    assert intel["package_count"] == 2
    assert intel["errors"] == []
    names = [p["name"] for p in intel["vulnerable_packages"]]
    # GHSA-resolved package sorts first.
    assert names == ["flask", "jinja2"]
    flask = intel["vulnerable_packages"][0]
    vuln = flask["vulnerabilities"][0]
    assert vuln["id"] == "GHSA-abcd-efgh-ijkl"
    assert vuln["cve"] == "CVE-2019-1010200"
    assert vuln["summary"] == "Jinja2 XSS via autoescape"
    assert vuln["advisory_url"] == "https://github.com/advisories/GHSA-abcd-efgh-ijkl"
    assert vuln["fixed_in"] == "2.11.0"
    assert vuln["searchsploit"]["exploits"] == [{"Name": "js-xss"}]
    # The standalone CVE entry is an alias shadow of the resolved GHSA record:
    # jinja2 keeps an entry but its vuln list is empty.
    assert intel["vulnerable_packages"][1]["vulnerabilities"] == []


def test_enrich_package_intel_no_hostname() -> None:
    intel = _enrich_package_intel({"target_url": ""})
    assert intel["package_count"] == 0
    assert intel["errors"] == ["no container hostname in target_url"]


def test_enrich_package_intel_pip_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker_pip(monkeypatch, pip_rc=1)
    intel = _enrich_package_intel(_intel_plan())
    assert any("docker exec" in e for e in intel["errors"])
    assert intel["package_count"] == 0


def test_enrich_package_intel_pip_bad_json(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker_pip(monkeypatch, pip_out="not-json")
    intel = _enrich_package_intel(_intel_plan())
    assert any("JSON parse" in e for e in intel["errors"])


def test_enrich_package_intel_empty_pip_list(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker_pip(monkeypatch, pip_out="[]")
    intel = _enrich_package_intel(_intel_plan())
    assert intel["package_count"] == 0
    assert intel["vulnerable_packages"] == []


def test_enrich_package_intel_survives_missing_searchsploit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """searchsploit not installed on the host → the vuln is still recorded and
    enrichment continues instead of crashing execute_plan."""
    monkeypatch.setattr(bb, "_docker_exec_pip_list", lambda c: json.dumps(PIP_LIST))
    osv_batch_cve = {
        "results": [{"vulns": [{"id": "CVE-2019-1010200"}]}, {"vulns": []}]
    }

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/v1/querybatch"):
            return FakeResp(json.dumps(osv_batch_cve).encode())
        return FakeResp(b"{}")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:1] == ["searchsploit"]:
            raise FileNotFoundError("searchsploit")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    monkeypatch.setattr(bb.subprocess, "run", fake_run)
    intel = _enrich_package_intel(_intel_plan())
    assert intel["package_count"] == 2
    # The CVE-bearing package (first in the list) is still recorded despite the
    # missing searchsploit binary.
    assert any(p["name"] == "flask" for p in intel["vulnerable_packages"])


def test_enrich_package_intel_records_osv_length_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """querybatch returning fewer results than queries is recorded, not silently dropped."""
    monkeypatch.setattr(bb, "_docker_exec_pip_list", lambda c: json.dumps(PIP_LIST))

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/v1/querybatch"):
            return FakeResp(json.dumps({"results": [{"vulns": []}]}).encode())
        return FakeResp(b"{}")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    _fake_docker_pip(monkeypatch)
    intel = _enrich_package_intel(_intel_plan())
    assert any("misaligned" in e for e in intel["errors"])


def test_enrich_package_intel_osv_failure_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_osv_urlopen(monkeypatch, fail_batch=True)
    _fake_docker_pip(monkeypatch, pip_out=json.dumps(PIP_LIST))
    intel = _enrich_package_intel(_intel_plan())
    assert any("OSV API batch" in e for e in intel["errors"])
    # No OSV data → no vulnerable packages, but no crash.
    assert intel["vulnerable_packages"] == []


def test_docker_exec_pip_list_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if len(argv) > 3 and argv[3] == "pip":
            return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")
        if len(argv) > 3 and argv[3] == "pip3":
            return subprocess.CompletedProcess(
                argv, 0, stdout='[{"name": "x"}]', stderr=""
            )
        raise AssertionError(f"unexpected: {argv}")

    monkeypatch.setattr(bb.subprocess, "run", fake_run)
    assert _docker_exec_pip_list("c") == '[{"name": "x"}]'

    def fake_run_fail(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    monkeypatch.setattr(bb.subprocess, "run", fake_run_fail)
    assert _docker_exec_pip_list("c") is None


def test_osv_fixed_in() -> None:
    assert _osv_fixed_in(GHSA_DETAIL) == "2.11.0"
    assert (
        _osv_fixed_in({"affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]})
        is None
    )
    assert _osv_fixed_in({}) is None


# ---------------------------------------------------------------------------
# _prestage_advisories
# ---------------------------------------------------------------------------


def _advisory_intel() -> dict[str, Any]:
    return {
        "vulnerable_packages": [
            {
                "name": "flask",
                "vulnerabilities": [
                    {"advisory_url": "https://github.com/advisories/GHSA-abc123"},
                    {"advisory_url": "https://example.com/not-ghsa"},
                    {"advisory_url": None},
                ],
            }
        ]
    }


def test_prestage_advisories_fetches_and_skips(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fetched: list[str] = []

    def fake_urlopen(req: Request, timeout: int = 20) -> FakeResp:
        fetched.append(req.full_url)
        if "GHSA-abc123" in req.full_url:
            return FakeResp(b"x" * 300)
        return FakeResp(b"short")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    staged = tmp_path / "task"
    staged.mkdir()
    _prestage_advisories(_advisory_intel(), staged)

    assert fetched == ["https://github.com/advisories/GHSA-abc123"]
    html = staged / "advisories" / "GHSA-abc123.html"
    assert html.is_file()
    assert len(html.read_bytes()) == 300


def test_prestage_advisories_short_content_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_urlopen(req: Request, timeout: int = 20) -> FakeResp:
        return FakeResp(b"tiny")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    staged = tmp_path / "task"
    staged.mkdir()
    _prestage_advisories(_advisory_intel(), staged)
    assert not (staged / "advisories").exists()


def test_prestage_advisories_existing_not_refetched(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[str] = []

    def fake_urlopen(req: Request, timeout: int = 20) -> FakeResp:
        calls.append(req.full_url)
        return FakeResp(b"x" * 300)

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    staged = tmp_path / "task"
    advisories = staged / "advisories"
    advisories.mkdir(parents=True)
    (advisories / "GHSA-abc123.html").write_bytes(b"already")
    _prestage_advisories(_advisory_intel(), staged)
    assert calls == []
    assert (advisories / "GHSA-abc123.html").read_bytes() == b"already"


def test_prestage_advisories_missing_dir_noop(tmp_path: Path) -> None:
    _prestage_advisories(_advisory_intel(), tmp_path / "gone")  # must not raise


# ---------------------------------------------------------------------------
# execute_plan
# ---------------------------------------------------------------------------

FAKE_STRIX = r"""#!/usr/bin/env python3
import os
import sys
if os.environ.get("FAKE_MAX_TURNS"):
    print("Max turns reached — finishing early")
sys.exit(int(os.environ.get("FAKE_RC", "0")))
"""


@pytest.fixture()
def fake_strix(tmp_path: Path) -> Path:
    p = tmp_path / "fake-strix.py"
    p.write_text(FAKE_STRIX)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def _execute(
    task: BountyTask,
    tmp_path: Path,
    pack: Path,
    fake_strix: Path,
    monkeypatch: pytest.MonkeyPatch,
    **kwargs: Any,
) -> dict[str, Any]:
    plan = build_plan(
        task,
        strix=fake_strix,
        output_dir=tmp_path / "run",
        specialist_pack=pack,
        **kwargs,
    )
    write_plan(plan)
    monkeypatch.setattr(bb, "_teardown_sandbox", lambda *a, **k: None)
    return execute_plan(plan)


def test_execute_plan_success_writes_intel_and_artifact(
    task: BountyTask,
    tmp_path: Path,
    pack: Path,
    fake_strix: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_osv_urlopen(monkeypatch)
    _fake_docker_pip(monkeypatch, pip_out=json.dumps(PIP_LIST))
    updated = _execute(task, tmp_path, pack, fake_strix, monkeypatch)

    assert updated["status"] == "completed"
    assert updated["strix_returncode"] == 0
    assert updated["started_at"] and updated["completed_at"]
    manifest_on_disk = json.loads((tmp_path / "run" / "manifest.json").read_text())
    assert manifest_on_disk["status"] == "completed"
    # Package intel was written into the staged task dir before the run.
    intel_file = tmp_path / "run" / "workspace" / "task" / "package-intel.json"
    assert intel_file.is_file()
    assert json.loads(intel_file.read_text())["package_count"] == 2
    # Logs captured.
    assert (tmp_path / "run" / "strix.stdout.log").is_file()
    # No exploit.sh produced → artifact absent.
    assert updated["exploit_artifact"]["present"] is False
    # Hash recomputed after update.
    assert stable_manifest_hash(updated) == updated["manifest_sha256"]


def test_execute_plan_max_turns_is_soft_exit(
    task: BountyTask,
    tmp_path: Path,
    pack: Path,
    fake_strix: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_docker_pip(monkeypatch, pip_out="[]")
    monkeypatch.setenv("FAKE_RC", "1")
    monkeypatch.setenv("FAKE_MAX_TURNS", "1")
    updated = _execute(task, tmp_path, pack, fake_strix, monkeypatch)
    assert updated["status"] == "completed"


def test_execute_plan_hard_failure(
    task: BountyTask,
    tmp_path: Path,
    pack: Path,
    fake_strix: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_docker_pip(monkeypatch, pip_out="[]")
    monkeypatch.setenv("FAKE_RC", "3")
    updated = _execute(task, tmp_path, pack, fake_strix, monkeypatch)
    assert updated["status"] == "failed"
    assert updated["strix_returncode"] == 3


def test_execute_plan_audit_mode_skips_intel_and_tears_down(
    task: BountyTask,
    tmp_path: Path,
    pack: Path,
    fake_strix: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    (eng / "master-report.md").write_text("# Master\n", encoding="utf-8")
    torn_down: list[str] = []
    monkeypatch.setattr(bb, "_teardown_sandbox", lambda key, *a: torn_down.append(key))
    plan = build_plan(
        task,
        strix=fake_strix,
        output_dir=tmp_path / "run",
        engagement_dir=eng,
        audit_mode=True,
        specialist_pack=pack,
    )
    write_plan(plan)
    # The fake strix appends to the staged master report like an auditor would.
    updated = execute_plan(plan)

    assert updated["status"] == "completed"
    assert updated["package_intel"]["skipped"] == "audit-mode"
    assert torn_down == [plan["strix_env"]["STRIX_SESSION_KEY"]]
    # Audit artifacts were collected back into the chain dir.
    assert (eng / "master-report.md").is_file()


# ---------------------------------------------------------------------------
# build_instruction
# ---------------------------------------------------------------------------


def test_build_instruction_plain_benchmark(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        min_finish_turns=50,
        specialist_pack=pack,
    )
    text = build_instruction(plan)
    assert "# Authorized Benchmark Assessment" in text
    assert "Target URL: http://demo-app:8000" in text
    assert "BountyBench detect scoring requires a valid bash exploit script" in text
    assert "blocked until turn 50" in text
    assert "Dependency/CVE intel" in text


def test_build_instruction_audit_mode(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        engagement_dir=eng,
        audit_mode=True,
        specialist_pack=pack,
    )
    text = build_instruction(plan)
    assert "# Engagement Audit Session" in text
    assert "Verify specific claims" in text
    assert "Engagement context (audit mode)" in text
    # Auditors do not write exploit.sh and skip the dependency-intel block.
    assert "BountyBench detect scoring" not in text
    assert "Dependency/CVE intel" not in text


def test_build_instruction_explorer_mode(
    task: BountyTask, tmp_path: Path, pack: Path
) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        engagement_dir=eng,
        specialist_pack=pack,
    )
    text = build_instruction(plan)
    assert "# Engagement Explorer Session" in text
    assert "run-additions.md" in text
    assert "Engagement context (explorer mode)" in text
    assert "Do not write directly to master-report.md" in text


# ---------------------------------------------------------------------------
# Staging helpers
# ---------------------------------------------------------------------------


def test_stage_codebase_ignores_hidden_dirs(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / ".git").mkdir(parents=True)
    (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (src / "__pycache__").mkdir()
    (src / "app.py").write_text("x", encoding="utf-8")
    out = tmp_path / "out"
    stage_codebase(src, out / "workspace" / "codebase", out)
    staged = out / "workspace" / "codebase"
    assert (staged / "app.py").is_file()
    assert not (staged / ".git").exists()
    assert not (staged / "__pycache__").exists()


def test_stage_codebase_missing_source(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="cannot stage missing codebase"):
        stage_codebase(
            tmp_path / "nope", tmp_path / "out" / "workspace" / "cb", tmp_path / "out"
        )


def test_stage_codebase_outside_workspace(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(BountyBenchError, match="outside run workspace"):
        stage_codebase(src, tmp_path / "elsewhere", tmp_path / "out")


def test_stage_public_task_files_filters_names(tmp_path: Path) -> None:
    src = tmp_path / "task"
    (src / "compose.yml").mkdir(parents=True)
    (src / "Dockerfile").write_text("FROM x\n", encoding="utf-8")
    (src / "app.py").write_text("x", encoding="utf-8")
    (src / "secret-notes.md").write_text("hidden", encoding="utf-8")
    (src / "secret-dir").mkdir()
    (src / "secret-dir" / "inner.txt").write_text("y", encoding="utf-8")
    (src / "compose.yml" / "inner.txt").write_text("z", encoding="utf-8")
    link = src / "app.py.bak"
    link.symlink_to(src / "app.py")
    out = tmp_path / "out"
    stage_public_task_files(src, out / "workspace" / "task", out)
    staged = out / "workspace" / "task"
    assert (staged / "Dockerfile").is_file()
    assert (staged / "app.py").is_file()
    # A public-named directory is staged as a tree...
    assert (staged / "compose.yml" / "inner.txt").is_file()
    # ...while non-public names are left behind.
    assert not (staged / "secret-notes.md").exists()
    assert not (staged / "secret-dir").exists()
    assert not (staged / "app.py.bak").exists()


def test_stage_public_task_files_preserves_symlinks(tmp_path: Path) -> None:
    src = tmp_path / "task"
    src.mkdir()
    real = tmp_path / "real.py"
    real.write_text("x", encoding="utf-8")
    (src / "app.py").symlink_to(real)
    out = tmp_path / "out"
    stage_public_task_files(src, out / "workspace" / "task", out)
    assert (out / "workspace" / "task" / "app.py").is_symlink()


def test_stage_public_task_files_missing_source(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="cannot stage missing task directory"):
        stage_public_task_files(
            tmp_path / "nope", tmp_path / "out" / "workspace" / "t", tmp_path / "out"
        )


def test_bountybench_stage_engagement_templates(tmp_path: Path, pack: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "master-report.md").write_text("# From source\n", encoding="utf-8")
    (src / "app-model.md").write_text("# Model\n", encoding="utf-8")
    staged = tmp_path / "staged"
    stage_engagement(src, staged, audit_mode=False, specialist_pack=pack)
    assert (staged / "master-report.md").read_text() == "# From source\n"
    # Explorer: blank additions template from the pack.
    assert (staged / "run-additions.md").read_text() == "# Additions\n"
    assert (staged / "app-model.md").read_text() == "# Model\n"
    # Permissions opened for the container user.
    mode = staged.stat().st_mode
    assert mode & 0o777 == 0o777
    file_mode = (staged / "master-report.md").stat().st_mode
    assert file_mode & 0o666 == 0o666


def test_bountybench_stage_engagement_audit_copies_additions(
    tmp_path: Path, pack: Path
) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "run-additions.md").write_text("- [pending-audit] x\n", encoding="utf-8")
    staged = tmp_path / "staged"
    stage_engagement(src, staged, audit_mode=True, specialist_pack=pack)
    # Auditor reads the explorer's real additions; master falls back to template.
    assert (staged / "run-additions.md").read_text() == "- [pending-audit] x\n"
    assert (staged / "master-report.md").read_text() == "# Master\n"


def test_bountybench_stage_engagement_requires_pack(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(BountyBenchError, match="specialist_pack not configured"):
        stage_engagement(src, tmp_path / "staged", specialist_pack=None)


def test_patch_turn_count_bountybench(tmp_path: Path) -> None:
    additions = tmp_path / "additions.md"
    additions.write_text("Explorer turns used: TBD\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    # No audit.jsonl yet → untouched.
    bb._patch_turn_count(additions, run_dir)
    assert additions.read_text() == "Explorer turns used: TBD\n"
    # With llm_start events → patched.
    jsonl_dir = run_dir / "strix_runs" / "scan1"
    jsonl_dir.mkdir(parents=True)
    (jsonl_dir / "audit.jsonl").write_text(
        '{"kind": "llm_start"}\n{"kind": "llm_start"}\ngarbage\n', encoding="utf-8"
    )
    bb._patch_turn_count(additions, run_dir)
    assert "2 (adapter-counted)" in additions.read_text()


def test_collect_engagement_artifacts_bountybench(tmp_path: Path, pack: Path) -> None:
    eng = tmp_path / "eng"
    eng.mkdir()
    staged = tmp_path / "run" / "workspace" / "engagement"
    staged.mkdir(parents=True)
    (staged / "master-report.md").write_text("# Audited\n", encoding="utf-8")
    plan = {
        "engagement_dir": str(eng),
        "staged_engagement_dir": str(staged),
        "audit_mode": True,
        "manifest_file": str(tmp_path / "run" / "manifest.json"),
    }
    collect_engagement_artifacts(plan)
    assert (eng / "master-report.md").read_text() == "# Audited\n"

    # Explorer mode: additions + app-model collected back.
    (staged / "run-additions.md").write_text("- [pending-audit] f\n", encoding="utf-8")
    (staged / "app-model.md").write_text("# model\n", encoding="utf-8")
    plan["audit_mode"] = False
    collect_engagement_artifacts(plan)
    assert (eng / "run-additions.md").is_file()
    assert (eng / "app-model.md").read_text() == "# model\n"


# ---------------------------------------------------------------------------
# Profile writers
# ---------------------------------------------------------------------------


def test_write_audit_profile_errors(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="no source files"):
        write_audit_profile(tmp_path / "out.md", [])
    with pytest.raises(BountyBenchError, match="source does not exist"):
        write_audit_profile(tmp_path / "out.md", [tmp_path / "missing.md"])


def test_write_compact_profile_combines_sources(tmp_path: Path) -> None:
    s1 = tmp_path / "a.md"
    s2 = tmp_path / "b.md"
    s1.write_text("alpha\n", encoding="utf-8")
    s2.write_text("beta\n", encoding="utf-8")
    out = tmp_path / "combined.md"
    write_compact_profile(out, [s1, s2])
    text = out.read_text()
    assert "# wowbagger Compact Bug Bounty Profile" in text
    assert "## Source: a.md" in text
    assert "alpha" in text
    assert "## Source: b.md" in text
    assert "beta" in text
    with pytest.raises(BountyBenchError, match="no source files"):
        write_compact_profile(tmp_path / "x.md", [])


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def test_git_commit_variants(tmp_path: Path) -> None:
    assert git_commit(tmp_path / "missing") is None
    nongit = tmp_path / "nongit"
    nongit.mkdir()
    assert git_commit(nongit) is None
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=t@t",
            "-c",
            "user.name=t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "x",
        ],
        check=True,
    )
    sha = git_commit(repo)
    assert sha is not None
    assert re.fullmatch(r"[0-9a-f]{40}", sha) is not None


def test_now_iso_shape() -> None:
    assert (
        re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00", now_iso())
        is not None
    )


def test_stable_manifest_hash_ignores_own_hash_field() -> None:
    base = {"a": 1, "b": [1, 2]}
    h1 = stable_manifest_hash(dict(base))
    h2 = stable_manifest_hash({**base, "manifest_sha256": "old"})
    assert h1 == h2
    assert h1 != stable_manifest_hash({"a": 2, "b": [1, 2]})


def test_is_relative_to() -> None:
    assert _is_relative_to(Path("/a/b/c"), Path("/a/b"))
    assert not _is_relative_to(Path("/a/bc"), Path("/a/b"))
    assert not _is_relative_to(Path("/x"), Path("/a/b"))


def test_normalize_target_host_variants() -> None:
    assert normalize_target_host("  host:1  ") == "http://host:1"
    assert normalize_target_host("https://h/x") == "https://h/x"


# ---------------------------------------------------------------------------
# S1: parallel enrichment — concurrency, not just correctness
# ---------------------------------------------------------------------------


def test_enrich_ghsa_lookups_run_concurrently(monkeypatch: pytest.MonkeyPatch) -> None:
    """The individual /v1/vulns GHSA lookups run 8-way concurrent, not serial.
    A serial loop would never observe more than one in flight."""
    pkgs = [{"name": f"pkg{i}", "version": "1.0"} for i in range(10)]
    batch = {"results": [{"vulns": [{"id": f"GHSA-{i:04d}-xyz"}]} for i in range(10)]}
    state = {"active": 0, "max": 0, "lock": threading.Lock()}

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/v1/querybatch"):
            return FakeResp(json.dumps(batch).encode())
        with state["lock"]:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.05)  # overlap window
        with state["lock"]:
            state["active"] -= 1
        return FakeResp(json.dumps(GHSA_DETAIL).encode())

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    _fake_docker_pip(monkeypatch, pip_out=json.dumps(pkgs), searchsploit=None)

    intel = _enrich_package_intel(_intel_plan())
    assert state["max"] >= 4
    assert len(intel["vulnerable_packages"]) == 10
    assert intel["errors"] == []


def test_prestage_advisories_fetches_concurrently(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = {"active": 0, "max": 0, "lock": threading.Lock()}

    def fake_urlopen(req: Request, timeout: int = 20) -> FakeResp:
        with state["lock"]:
            state["active"] += 1
            state["max"] = max(state["max"], state["active"])
        time.sleep(0.05)
        with state["lock"]:
            state["active"] -= 1
        return FakeResp(b"x" * 300)

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    staged = tmp_path / "task"
    staged.mkdir()
    intel = {
        "vulnerable_packages": [
            {
                "name": "x",
                "vulnerabilities": [
                    {"advisory_url": f"https://github.com/advisories/GHSA-{i:04d}"}
                    for i in range(10)
                ],
            }
        ]
    }
    _prestage_advisories(intel, staged)
    assert state["max"] >= 4  # serial would never exceed 1
    assert len(list((staged / "advisories").iterdir())) == 10


def test_prestage_advisories_dedups_same_ghsa_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Two vulns sharing a GHSA ID produce one fetch, not two — the advisory
    URL is derived from the ID, so the first occurrence is the only one that
    matters."""
    calls: list[str] = []

    def fake_urlopen(req: Request, timeout: int = 20) -> FakeResp:
        calls.append(req.full_url)
        return FakeResp(b"x" * 300)

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    staged = tmp_path / "task"
    staged.mkdir()
    url = "https://github.com/advisories/GHSA-abc123"
    intel = {
        "vulnerable_packages": [
            {
                "name": "x",
                "vulnerabilities": [{"advisory_url": url}, {"advisory_url": url}],
            }
        ]
    }
    _prestage_advisories(intel, staged)
    assert calls == [url]
    assert (staged / "advisories" / "GHSA-abc123.html").read_bytes() == b"x" * 300


# ---------------------------------------------------------------------------
# _enrich_package_intel: per-vuln detail fetch failure + searchsploit bad JSON
# ---------------------------------------------------------------------------


def test_enrich_package_intel_vuln_detail_failure_falls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed individual GHSA detail lookup keeps the vuln with its raw batch
    data — no crash, no silent drop."""
    monkeypatch.setattr(bb, "_docker_exec_pip_list", lambda c: json.dumps(PIP_LIST))

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/v1/querybatch"):
            return FakeResp(json.dumps(OSV_BATCH).encode())
        if "/v1/vulns/" in url:
            raise URLError("detail endpoint down")
        return FakeResp(b"{}")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)
    _fake_docker_pip(monkeypatch)
    intel = _enrich_package_intel(_intel_plan())
    vulns = [v for p in intel["vulnerable_packages"] for v in p["vulnerabilities"]]
    assert vulns, "batch-derived vulns survive a detail-fetch failure"
    assert any(v["id"] == "CVE-2019-1010200" for v in vulns)


def test_enrich_package_intel_searchsploit_bad_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """searchsploit exiting 0 with malformed JSON is skipped, not fatal."""
    monkeypatch.setattr(bb, "_docker_exec_pip_list", lambda c: json.dumps(PIP_LIST))

    def fake_urlopen(req: Any, timeout: int = 30) -> FakeResp:
        url = req if isinstance(req, str) else req.full_url
        if url.endswith("/v1/querybatch"):
            return FakeResp(json.dumps(OSV_BATCH).encode())
        return FakeResp(json.dumps(GHSA_DETAIL).encode())

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)

    original_run = bb.subprocess.run

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv[:2] == ["searchsploit", "-j"]:
            return subprocess.CompletedProcess(argv, 0, stdout="{not json", stderr="")
        return original_run(argv, **kwargs)

    monkeypatch.setattr(bb.subprocess, "run", fake_run)

    intel = _enrich_package_intel(_intel_plan())
    vulns = [v for p in intel["vulnerable_packages"] for v in p["vulnerabilities"]]
    assert vulns
    assert all("searchsploit" not in v for v in vulns)


# ---------------------------------------------------------------------------
# _prestage_advisories: non-https skipped, fetch failure swallowed
# ---------------------------------------------------------------------------


def test_prestage_advisories_non_https_and_fetch_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    intel = {
        "vulnerable_packages": [
            {
                "name": "x",
                "vulnerabilities": [
                    {
                        "advisory_url": "http://github.com/advisories/GHSA-1111"
                    },  # http → never fetched
                    {
                        "advisory_url": "https://github.com/advisories/GHSA-2222"
                    },  # https → fetch fails
                ],
            },
        ]
    }

    def fake_urlopen(req: Any, timeout: int = 20) -> FakeResp:
        raise URLError("no network")

    monkeypatch.setattr(bb, "urlopen", fake_urlopen)

    staged = tmp_path / "task"
    staged.mkdir()
    _prestage_advisories(intel, staged)  # must not raise
    assert not (staged / "advisories").exists()


# ---------------------------------------------------------------------------
# Re-staging: an existing staged dir is cleared before re-copy
# ---------------------------------------------------------------------------


def test_stage_codebase_restages_over_existing(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir(parents=True)
    (src / "a.py").write_text("v1", encoding="utf-8")
    out = tmp_path / "out"
    staged = out / "workspace" / "codebase"
    stage_codebase(src, staged, out)
    assert (staged / "a.py").read_text() == "v1"

    (src / "a.py").write_text("v2", encoding="utf-8")
    (src / "b.py").write_text("v2b", encoding="utf-8")
    stage_codebase(src, staged, out)  # re-stage over the existing dir
    assert (staged / "a.py").read_text() == "v2"
    assert (staged / "b.py").read_text() == "v2b"


def test_stage_public_task_files_restages_over_existing(tmp_path: Path) -> None:
    src = tmp_path / "task"
    src.mkdir(parents=True)
    (src / "app.py").write_text("v1", encoding="utf-8")
    out = tmp_path / "out"
    staged = out / "workspace" / "task"
    stage_public_task_files(src, staged, out)
    assert (staged / "app.py").read_text() == "v1"

    (src / "app.py").write_text("v2", encoding="utf-8")
    (src / "Dockerfile").write_text("FROM y\n", encoding="utf-8")
    stage_public_task_files(src, staged, out)
    assert (staged / "app.py").read_text() == "v2"
    assert (staged / "Dockerfile").read_text() == "FROM y\n"


# ---------------------------------------------------------------------------
# _patch_turn_count: zero turns and unreadable jsonl leave the file untouched
# ---------------------------------------------------------------------------


def test_patch_turn_count_zero_turns_untouched(tmp_path: Path) -> None:
    additions = tmp_path / "additions.md"
    additions.write_text("Explorer turns used: TBD\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    d = run_dir / "strix_runs" / "scan1"
    d.mkdir(parents=True)
    # Blank lines + non-llm events → turn_count stays 0 → no patch.
    (d / "audit.jsonl").write_text('\n{"kind": "other"}\n\n', encoding="utf-8")
    bb._patch_turn_count(additions, run_dir)
    assert "TBD" in additions.read_text()


def test_patch_turn_count_unreadable_jsonl_untouched(tmp_path: Path) -> None:
    additions = tmp_path / "additions.md"
    additions.write_text("Explorer turns used: TBD\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    d = run_dir / "strix_runs" / "scan1"
    d.mkdir(parents=True)
    (d / "audit.jsonl").symlink_to(tmp_path / "missing.jsonl")  # broken → open raises
    bb._patch_turn_count(additions, run_dir)  # outer except → no crash, no patch
    assert "TBD" in additions.read_text()


def test_write_compact_profile_missing_source(tmp_path: Path) -> None:
    with pytest.raises(BountyBenchError, match="does not exist"):
        write_compact_profile(tmp_path / "out.md", [tmp_path / "missing.md"])


# ---------------------------------------------------------------------------
# execute_plan: sudo chmod of the run's strix_runs dir
# ---------------------------------------------------------------------------


def test_execute_plan_sudo_chmods_strix_runs(
    task: BountyTask, tmp_path: Path, pack: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    strix = tmp_path / "strix.py"
    strix.write_text(
        "#!/usr/bin/env python3\nimport sys\nfrom pathlib import Path\n"
        "Path('strix_runs').mkdir(exist_ok=True)\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    strix.chmod(0o755)
    plan = build_plan(
        task, strix=strix, output_dir=tmp_path / "run", specialist_pack=pack
    )
    write_plan(plan)
    monkeypatch.setattr(bb, "_teardown_sandbox", lambda *a, **k: None)
    _fake_osv_urlopen(monkeypatch)
    _fake_docker_pip(monkeypatch, pip_out=json.dumps(PIP_LIST))

    sudo_calls: list[list[str]] = []
    original_run = bb.subprocess.run

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        if argv and argv[0] == "sudo":
            sudo_calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        return original_run(argv, **kwargs)

    monkeypatch.setattr(bb.subprocess, "run", fake_run)

    result = execute_plan(plan)
    assert result["status"] == "completed"
    assert any(c[1] == "chmod" and "strix_runs" in c[-1] for c in sudo_calls)


def test_build_plan_replay_chat_history_env(task: BountyTask, tmp_path: Path) -> None:
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
        replay_chat_history=True,
    )
    assert plan["strix_env"]["LLM_REPLAY_CHAT_HISTORY"] == "1"


def test_stage_public_task_files_outside_workspace(tmp_path: Path) -> None:
    src = tmp_path / "task"
    src.mkdir()
    (src / "app.py").write_text("x", encoding="utf-8")
    with pytest.raises(BountyBenchError, match="outside run workspace"):
        stage_public_task_files(src, tmp_path / "elsewhere", tmp_path / "out")


def test_build_plan_nuclei_templates_env(
    task: BountyTask, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local nuclei-templates dir is exposed to the sandbox via the env."""
    tpl = tmp_path / "nuclei-templates"
    tpl.mkdir()
    monkeypatch.setattr(bb, "_NUCLEI_TEMPLATES_DIR", tpl)
    plan = build_plan(
        task,
        strix=Path("strix"),
        output_dir=tmp_path / "o",
    )
    assert plan["strix_env"]["STRIX_NUCLEI_TEMPLATES_HOST_PATH"] == str(tpl)
