"""Tests for engage run_smoke: verdict parsing, context-exhausted continuation
loops, and failure modes — driven by a fake strix that writes strix's native
penetration_test_report.md."""

from __future__ import annotations

import stat
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest

from wowbagger_evals import engage

REPO_ROOT = Path(__file__).resolve().parents[2]


def _smoke_pack(tmp_path: Path) -> Path:
    pack = tmp_path / "smoke-pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "profiles" / "smoke-test.md").write_text("# Smoke\n", encoding="utf-8")
    return pack


def _fake_strix(
    tmp_path: Path, report: str, audit_events: list[dict] | None = None
) -> Path:
    """A fake strix that writes a run dir with the native report + audit.jsonl."""
    body = f"""#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
loop = int(os.environ.get("FAKE_LOOP", "1"))
run_dir = cwd / "strix_runs" / f"scan-{{loop}}"
run_dir.mkdir(parents=True, exist_ok=True)
run_dir.joinpath("penetration_test_report.md").write_text({report!r})
events = {audit_events!r}
run_dir.joinpath("audit.jsonl").write_text(
    "".join(json.dumps(e) + "\\n" for e in events)
)
raise SystemExit(int(os.environ.get("FAKE_RC", "0")))
"""
    p = tmp_path / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return p


def _smoke_args(tmp_path: Path, **overrides: Any) -> Namespace:
    base: dict[str, Any] = {
        "strix": tmp_path / "fake-strix.py",
        "specialist_pack": tmp_path / "smoke-pack",
        "no_notify": True,
        "output": tmp_path / "smoke-out",
        # Explicit image → single-image mode (None now means matrix run).
        "sandbox_image": "test:img",
        "sandbox_network": None,
        "llm": None,
        "llm_api_base": None,
        "llm_api_key": None,
        "context_window": None,
        "wrap_up_at_pressure": None,
        "disable_streaming": False,
        "max_turns": 50,
        "max_smoke_loops": 5,
    }
    base.update(overrides)
    return Namespace(**base)


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    torn_down: list[str] = []
    monkeypatch.setattr(
        engage, "_teardown_sandbox", lambda key, *a: torn_down.append(key)
    )
    # Default: the requested image exists. Matrix tests override this with a
    # specific built-set (later monkeypatch.setattr wins).
    monkeypatch.setattr(engage, "_image_exists", lambda img: True)
    _smoke_pack(tmp_path)
    return {"tmp": tmp_path, "torn_down": torn_down}


def test_smoke_pass(env: dict[str, Any], capsys) -> None:
    tmp = env["tmp"]
    _fake_strix(tmp, "Overall **PASS** — all tools verified.")
    rc = engage.run_smoke(_smoke_args(tmp))
    out = capsys.readouterr().out
    assert rc == 0
    assert "PASS" in out
    master = (tmp / "smoke-out" / "smoke-master-report.md").read_text()
    assert "## Loop 1" in master
    # The persistent sandbox is torn down after a clean smoke run.
    assert len(env["torn_down"]) == 1
    assert env["torn_down"][0].startswith("wb-")


def test_smoke_fail_verdict(env: dict[str, Any], capsys) -> None:
    tmp = env["tmp"]
    _fake_strix(tmp, "Overall **FAIL** — sqlmap missing")
    rc = engage.run_smoke(_smoke_args(tmp))
    assert rc == 1
    assert "FAIL" in capsys.readouterr().out
    master = (tmp / "smoke-out" / "smoke-master-report.md").read_text()
    assert "sqlmap missing" in master


def test_smoke_no_run_dir(env: dict[str, Any], capsys) -> None:
    tmp = env["tmp"]
    body = "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n"
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    rc = engage.run_smoke(_smoke_args(tmp))
    assert rc == 1
    assert "no run dir" in capsys.readouterr().out


def test_smoke_missing_report(env: dict[str, Any], capsys) -> None:
    tmp = env["tmp"]
    body = (
        "#!/usr/bin/env python3\n"
        "from pathlib import Path\n"
        "d = Path.cwd() / 'strix_runs' / 'scan-1'\n"
        "d.mkdir(parents=True, exist_ok=True)\n"
        "raise SystemExit(0)\n"
    )
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    rc = engage.run_smoke(_smoke_args(tmp))
    assert rc == 1
    assert "penetration_test_report.md not found" in capsys.readouterr().out


def test_smoke_context_exhaustion_continues_loop(
    env: dict[str, Any], capsys, monkeypatch
) -> None:
    """Unclear verdict + no_summary_room → loop 2 runs with the previous report
    staged and the model preflight skipped."""
    tmp = env["tmp"]
    seen_preflight: list[str | None] = []
    real_run = engage.subprocess.run

    def recording_run(argv: list[str], **kwargs: Any):
        env_copy = kwargs.get("env", {})
        seen_preflight.append(env_copy.get("STRIX_SKIP_MODEL_PREFLIGHT"))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(engage.subprocess, "run", recording_run)

    body = """#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
runs_root = cwd / "strix_runs"
existing = sorted(runs_root.glob("scan-*")) if runs_root.is_dir() else []
loop = len(existing) + 1
run_dir = runs_root / f"scan-{loop}"
run_dir.mkdir(parents=True, exist_ok=True)
if loop == 1:
    # Unclear verdict + context exhausted → must continue.
    run_dir.joinpath("penetration_test_report.md").write_text("partial coverage so far")
    run_dir.joinpath("audit.jsonl").write_text(
        '{"kind": "context_compaction_skip", "reason": "no_summary_room"}\\n'
    )
else:
    run_dir.joinpath("penetration_test_report.md").write_text("Overall **PASS** — done")
    run_dir.joinpath("audit.jsonl").write_text("")
raise SystemExit(0)
"""
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)

    rc = engage.run_smoke(_smoke_args(tmp, max_smoke_loops=3))
    out = capsys.readouterr().out
    assert rc == 0
    assert "context exhausted" in out
    # Loop 1 ran without preflight skip; loop 2 skipped it.
    assert seen_preflight[:2] == [None, "1"]
    # The continuation instruction references the staged previous report.
    instructions = (tmp / "smoke-out" / "instructions.md").read_text()
    assert "prev-smoke-report.md" in instructions
    # The previous report was staged into the workspace.
    assert (tmp / "smoke-out" / "workspace" / "prev-smoke-report.md").is_file()
    master = (tmp / "smoke-out" / "smoke-master-report.md").read_text()
    assert "## Loop 1" in master and "## Loop 2" in master
    assert "Loops: 2" in master


def test_smoke_unclear_but_not_exhausted_stops(env: dict[str, Any], capsys) -> None:
    """Unclear verdict without context exhaustion → no continuation loop."""
    tmp = env["tmp"]
    body = """#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
run_dir = cwd / "strix_runs" / "scan-1"
run_dir.mkdir(parents=True, exist_ok=True)
run_dir.joinpath("penetration_test_report.md").write_text("all good, no verdict line")
run_dir.joinpath("audit.jsonl").write_text('{"kind": "llm_start"}\\n')
raise SystemExit(0)
"""
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)

    rc = engage.run_smoke(_smoke_args(tmp, max_smoke_loops=3))
    out = capsys.readouterr().out
    assert rc == 1  # unclear verdict is not a pass
    assert "context exhausted" not in out
    master = (tmp / "smoke-out" / "smoke-master-report.md").read_text()
    assert "Loops: 1" in master


def test_smoke_missing_profile(env: dict[str, Any], capsys) -> None:
    tmp = env["tmp"]
    pack = tmp / "bare-pack"
    pack.mkdir()
    args = _smoke_args(tmp, specialist_pack=pack)
    rc = engage.run_smoke(args)
    assert rc == 2
    assert "smoke-test.md not found" in capsys.readouterr().err


def test_smoke_missing_strix_and_pack(capsys, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(engage, "_teardown_sandbox", lambda *a: None)
    args = _smoke_args(tmp_path, strix=None)
    assert engage.run_smoke(args) == 2
    assert "strix not found" in capsys.readouterr().err

    # No pack configured anywhere.
    monkeypatch.delenv("ENGAGE_SMOKE_SPECIALIST_PACK", raising=False)
    monkeypatch.setattr(engage, "_SMOKE_SPECIALIST_PACK", None)
    args = _smoke_args(tmp_path, specialist_pack=None)
    assert engage.run_smoke(args) == 2
    assert "specialist_pack not configured" in capsys.readouterr().err


def test_smoke_env_assembly(env: dict[str, Any], monkeypatch) -> None:
    """The smoke run sets the telemetry-off env, image, and session key."""
    tmp = env["tmp"]
    captured: dict[str, Any] = {}
    real_run = engage.subprocess.run

    def capturing_run(argv: list[str], **kwargs: Any) -> Any:
        captured["argv"] = list(argv)
        captured["env"] = dict(kwargs.get("env", {}))
        run_dir = Path(kwargs["cwd"]) / "strix_runs" / "scan-1"
        run_dir.mkdir(parents=True, exist_ok=True)
        run_dir.joinpath("penetration_test_report.md").write_text("Overall **PASS**")
        run_dir.joinpath("audit.jsonl").write_text("")
        return real_run.__self__ if False else type("R", (), {"returncode": 0})()

    monkeypatch.setattr(engage.subprocess, "run", capturing_run)
    _fake_strix(tmp, "unused")
    rc = engage.run_smoke(
        _smoke_args(
            tmp,
            sandbox_image="img:1",
            sandbox_network="net1",
            llm="m",
            llm_api_base="http://x",
            llm_api_key="k",
            context_window=999,
            wrap_up_at_pressure=0.8,
        )
    )
    assert rc == 0
    env_out = captured["env"]
    assert env_out["STRIX_TELEMETRY"] == "0"
    assert env_out["DO_NOT_TRACK"] == "1"
    assert env_out["STRIX_IMAGE"] == "img:1"
    assert env_out["STRIX_DOCKER_SANDBOX_NETWORK"] == "net1"
    assert env_out["STRIX_LLM"] == "m"
    assert env_out["LLM_API_BASE"] == "http://x"
    assert env_out["LLM_API_KEY"] == "k"
    assert env_out["STRIX_CONTEXT_WINDOW_TOKENS"] == "999"
    assert env_out["STRIX_CONTEXT_WRAP_UP_PRESSURE"] == "0.8"
    assert env_out["STRIX_SESSION_KEY"].startswith("wb-")
    assert "STRIX_CAIDO_REUSE_PROJECT" not in env_out  # fresh project per loop
    assert captured["argv"][1] == "-n"
    assert "--target" in captured["argv"]


def test_smoke_wrap_up_pressure_env(
    env: dict[str, Any], capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    """wrap_up_at_pressure is forwarded into the strix env."""
    tmp = env["tmp"]
    _fake_strix(tmp, "Overall **PASS** — all tools verified.")
    seen: list[str | None] = []
    real_run = engage.subprocess.run

    def recording_run(argv: list[str], **kwargs: Any):
        e = kwargs.get("env", {})
        seen.append(e.get("STRIX_CONTEXT_WRAP_UP_PRESSURE"))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(engage.subprocess, "run", recording_run)
    rc = engage.run_smoke(_smoke_args(tmp, wrap_up_at_pressure=0.9))
    assert rc == 0
    assert seen and seen[0] == "0.9"


def test_smoke_log_open_error(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the strix log files can't be opened, the loop aborts with an EngageError."""
    import builtins

    tmp = env["tmp"]
    _fake_strix(tmp, "Overall **PASS** — all tools verified.")
    orig_open = builtins.open

    def fake_open(path, *a, **k):
        if str(path).endswith(".stdout.log"):
            raise OSError("disk full")
        return orig_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)
    try:
        with pytest.raises(engage.EngageError, match="could not open strix logs"):
            engage.run_smoke(_smoke_args(tmp))
    finally:
        monkeypatch.setattr(builtins, "open", orig_open)


def test_smoke_disable_streaming_env(
    env: dict[str, Any], capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    """disable_streaming is forwarded into the strix env."""
    tmp = env["tmp"]
    _fake_strix(tmp, "Overall **PASS** — all tools verified.")
    seen: list[str | None] = []
    real_run = engage.subprocess.run

    def recording_run(argv: list[str], **kwargs: Any):
        e = kwargs.get("env", {})
        seen.append(e.get("LLM_DISABLE_STREAMING"))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(engage.subprocess, "run", recording_run)
    rc = engage.run_smoke(_smoke_args(tmp, disable_streaming=True))
    assert rc == 0
    assert seen and seen[0] == "1"


# ---------------------------------------------------------------------------
# smoke-report.md TALLY verdict (evidence-of-record file parsing)
# ---------------------------------------------------------------------------


def _write_report(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "smoke-report.md"
    p.write_text(text, encoding="utf-8")
    return p


def test_smoke_report_verdict_pass(tmp_path: Path) -> None:
    p = _write_report(
        tmp_path,
        "# Smoke Report\nPASS nmap\nFAIL gdb — missing\n"
        "TALLY total=10 pass=9 fail=1 skip=0\n",
    )
    assert engage._smoke_report_verdict(p) is False


def test_smoke_report_verdict_all_pass(tmp_path: Path) -> None:
    p = _write_report(
        tmp_path, "PASS nmap\nPASS sqlmap\nTALLY total=2 pass=2 fail=0 skip=0\n"
    )
    assert engage._smoke_report_verdict(p) is True


def test_smoke_report_verdict_absent_file(tmp_path: Path) -> None:
    assert engage._smoke_report_verdict(tmp_path / "nope.md") is None


def test_smoke_report_verdict_no_tally(tmp_path: Path) -> None:
    p = _write_report(tmp_path, "PASS nmap\nPASS sqlmap\n")
    assert engage._smoke_report_verdict(p) is None


def test_smoke_report_verdict_zero_total(tmp_path: Path) -> None:
    p = _write_report(tmp_path, "TALLY total=0 pass=0 fail=0 skip=0\n")
    assert engage._smoke_report_verdict(p) is None


def test_smoke_file_verdict_overrides_narrative(
    env: dict[str, Any], capsys, monkeypatch
) -> None:
    """A TALLY file with fail=0 passes even when the narrative is unclear."""
    tmp = env["tmp"]
    monkeypatch.setattr(engage, "_image_exists", lambda img: True)
    body = """#!/usr/bin/env python3
import os
from pathlib import Path

cwd = Path.cwd()
run_dir = cwd / "strix_runs" / "scan-1"
run_dir.mkdir(parents=True, exist_ok=True)
run_dir.joinpath("penetration_test_report.md").write_text("all good, no verdict line")
run_dir.joinpath("audit.jsonl").write_text("")
(cwd / "workspace").mkdir(exist_ok=True)
(cwd / "workspace" / "smoke-report.md").write_text(
    "PASS nmap\\nTALLY total=1 pass=1 fail=0 skip=0\\n"
)
raise SystemExit(0)
"""
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | 0o111)
    rc = engage.run_smoke(_smoke_args(tmp))
    assert rc == 0, capsys.readouterr().out


def test_smoke_file_verdict_fail_overrides_narrative(
    env: dict[str, Any], capsys, monkeypatch
) -> None:
    """A TALLY file with fail>0 fails even when the narrative says pass."""
    tmp = env["tmp"]
    monkeypatch.setattr(engage, "_image_exists", lambda img: True)
    body = """#!/usr/bin/env python3
from pathlib import Path

cwd = Path.cwd()
run_dir = cwd / "strix_runs" / "scan-1"
run_dir.mkdir(parents=True, exist_ok=True)
run_dir.joinpath("penetration_test_report.md").write_text("Overall **PASS** — done")
run_dir.joinpath("audit.jsonl").write_text("")
(cwd / "workspace").mkdir(exist_ok=True)
(cwd / "workspace" / "smoke-report.md").write_text(
    "PASS nmap\\nFAIL gdb — missing\\nTALLY total=2 pass=1 fail=1 skip=0\\n"
)
raise SystemExit(0)
"""
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | 0o111)
    rc = engage.run_smoke(_smoke_args(tmp))
    assert rc == 1, capsys.readouterr().out


# ---------------------------------------------------------------------------
# Matrix mode (no --sandbox-image → smoke every built known image)
# ---------------------------------------------------------------------------


def test_smoke_matrix_skips_unbuilt(
    env: dict[str, Any], capsys, monkeypatch
) -> None:
    """No images built locally → everything SKIPPED, rc 2, strix never runs."""
    tmp = env["tmp"]
    monkeypatch.setattr(
        engage, "_discover_smoke_images", lambda: list(engage._SMOKE_KNOWN_IMAGES)
    )
    monkeypatch.setattr(engage, "_image_exists", lambda img: False)
    ran: list[str] = []
    real_run = engage.subprocess.run

    def recording_run(argv, **kw):
        ran.append(argv[0])
        return real_run(argv, **kw)

    monkeypatch.setattr(engage.subprocess, "run", recording_run)
    rc = engage.run_smoke(_smoke_args(tmp, sandbox_image=None))
    out = capsys.readouterr().out
    assert rc == 2
    assert "nothing to do" in out
    # The docker-image probe ran, but the fake strix never did.
    assert not any(a.endswith("fake-strix.py") for a in ran)
    # Matrix report written with all rows SKIPPED.
    matrix = (tmp / "smoke-out" / "smoke-matrix-report.md").read_text()
    assert matrix.count("SKIPPED (not built)") == len(engage._SMOKE_KNOWN_IMAGES)


def test_smoke_matrix_runs_built_images(
    env: dict[str, Any], capsys, monkeypatch
) -> None:
    """Two built images → both smoked in separate run dirs, aggregate report."""
    tmp = env["tmp"]
    built = {
        "wowbagger-sandbox:local",
        "wowbagger-static:local",
    }
    monkeypatch.setattr(
        engage, "_discover_smoke_images", lambda: list(engage._SMOKE_KNOWN_IMAGES)
    )
    monkeypatch.setattr(
        engage, "_image_exists", lambda img: img in built
    )
    body = """#!/usr/bin/env python3
from pathlib import Path

cwd = Path.cwd()
run_dir = cwd / "strix_runs" / "scan-1"
run_dir.mkdir(parents=True, exist_ok=True)
run_dir.joinpath("penetration_test_report.md").write_text("Overall **PASS**")
run_dir.joinpath("audit.jsonl").write_text("")
raise SystemExit(0)
"""
    p = tmp / "fake-strix.py"
    p.write_text(body)
    p.chmod(p.stat().st_mode | 0o111)
    rc = engage.run_smoke(_smoke_args(tmp, sandbox_image=None))
    out = capsys.readouterr().out
    assert rc == 0, out
    # Per-image run dirs created for the built images.
    assert (tmp / "smoke-out" / "sandbox" / "smoke-master-report.md").is_file()
    assert (tmp / "smoke-out" / "static" / "smoke-master-report.md").is_file()
    # Aggregate matrix report reflects 2 green, 4 skipped.
    matrix = (tmp / "smoke-out" / "smoke-matrix-report.md").read_text()
    assert "2/2 built images green" in matrix
    assert matrix.count("SKIPPED (not built)") == 4


def test_smoke_discovery_finds_extra_images(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """docker images scan: wowbagger* repos are candidates (any tag),
    <none> tags and foreign images are not; known order is preserved."""
    docker_images_out = "".join(
        s + "\n"
        for s in (
            "wowbagger-sandbox:local",
            "wowbagger-mobile:local",      # new variant → picked up
            "wowbagger-sandbox:custom",    # odd tag → picked up
            "wowbagger-re:<none>",         # dangling → excluded
            "nginx:latest",                # foreign → excluded
            "ghcr.io/the-m0p/wowbagger:latest",  # namespaced → excluded
        )
    )
    monkeypatch.setattr(
        engage.subprocess,
        "run",
        lambda *a, **k: type("R", (), {"returncode": 0, "stdout": docker_images_out})(),
    )
    result = engage._discover_smoke_images()
    # Known six first, in order...
    assert result[:6] == engage._SMOKE_KNOWN_IMAGES
    # ...then discovered extras, sorted.
    assert result[6:] == ["wowbagger-mobile:local", "wowbagger-sandbox:custom"]
    assert "nginx:latest" not in result
    assert not any("<none>" in r for r in result)
