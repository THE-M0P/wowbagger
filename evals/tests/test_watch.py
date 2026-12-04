"""Tests for watch.py: data collection, formatting helpers, renderables, and
the Textual app tick."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any

from rich.text import Text

from wowbagger_evals import watch

# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def test_fmt_elapsed() -> None:
    assert watch._fmt_elapsed(65) == "01:05"
    assert watch._fmt_elapsed(3661) == "1h01m01s"
    assert watch._fmt_elapsed(0) == "00:00"


def test_truncate() -> None:
    assert watch._truncate("short", 10) == "short"
    out = watch._truncate("a" * 20, 5)
    assert len(out) == 5
    assert out.endswith("…")


def test_pressure_style() -> None:
    assert watch._pressure_style(0.9) == "bold red"
    assert watch._pressure_style(0.7) == "bold yellow"
    assert watch._pressure_style(0.1) == "bold green"


def test_fmt_duration() -> None:
    assert watch._fmt_duration(None) == ""
    assert watch._fmt_duration(250) == "250ms"
    assert watch._fmt_duration(1500) == "1.5s"


def test_clean_tool_output() -> None:
    raw = (
        "Chunk ID: abc123\n"
        "Wall time: 0.5 sec\n"
        "Process exited with code 0\n"
        "Output:\n"
        "real output line\n"
        "====================\n"
        "\x1b[31mcolored\x1b[0m\n"
        "\n\n\n\n"
        "end"
    )
    cleaned = watch._clean_tool_output(raw)
    assert "Chunk ID" not in cleaned
    assert "====================" not in cleaned
    assert "\x1b[" not in cleaned
    assert "real output line" in cleaned
    assert "\n\n\n" not in cleaned
    assert cleaned.endswith("end")


def test_clean_exec_input() -> None:
    # Leading shell function definitions are stripped, the command remains.
    inp = "my_func() { echo hi; }\ncurl http://x"
    assert watch._clean_exec_input(inp) == "curl http://x"
    # Nothing to strip → unchanged.
    assert watch._clean_exec_input("plain command") == "plain command"
    # If stripping removes everything, fall back to the original.
    assert watch._clean_exec_input("only() { body }") == "only() { body }"


def test_append_output_styling_and_cap() -> None:
    text = Text()
    watch._append_output(
        text,
        "PASS first\nFAIL second\nnoise\n" + "\n".join(f"line{i}" for i in range(10)),
    )
    plain = text.plain
    assert "PASS" in plain
    assert "FAIL" in plain
    # 13 non-empty lines, cap of 8 → 5 omitted.
    assert "+5 more lines" in plain
    styles = {span.style for span in text._spans}  # type: ignore[attr-defined]
    assert "bold green" in styles
    assert "bold red" in styles


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------


def test_read_jsonl(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    p.write_text('{"kind": "a"}\nnot-json\n\n{"kind": "b"}\n', encoding="utf-8")
    events = watch._read_jsonl(p)
    assert [e["kind"] for e in events] == ["a", "b"]
    assert watch._read_jsonl(tmp_path / "missing.jsonl") == []


def test_find_audit_jsonls_sorted_by_mtime(tmp_path: Path) -> None:
    old = tmp_path / "run-001-audit" / "strix_runs" / "s1"
    new = tmp_path / "run-002-audit" / "strix_runs" / "s2"
    old.mkdir(parents=True)
    new.mkdir(parents=True)
    old_file = old / "audit.jsonl"
    new_file = new / "audit.jsonl"
    old_file.write_text("{}\n", encoding="utf-8")
    new_file.write_text("{}\n", encoding="utf-8")
    past = time.time() - 100
    os.utime(old_file, (past, past))
    found = watch._find_all_audit_jsonls(tmp_path)
    assert found == [old_file, new_file]
    assert watch._find_all_findings_sarifs(tmp_path) == []
    (new / "findings.sarif").write_text("{}", encoding="utf-8")
    assert watch._find_all_findings_sarifs(tmp_path) == [new / "findings.sarif"]


def test_count_findings_from_report(tmp_path: Path) -> None:
    assert watch._count_findings_from_report(tmp_path) is None
    (tmp_path / "master-report.md").write_text(
        "# Report\n"
        "## [verified: high] SQLi\n"
        "### [verified: med] XSS\n"
        "- [anomaly-active] odd behavior\n"
        "- [lead] maybe interesting\n"
        "not a lead\n",
        encoding="utf-8",
    )
    counts = watch._count_findings_from_report(tmp_path)
    assert counts == {"confirmed": 2, "anomaly": 1, "lead": 1}


def test_count_findings_from_sarif(tmp_path: Path) -> None:
    sarif = tmp_path / "findings.sarif"
    sarif.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "results": [
                            {"level": "error", "kind": "fail"},
                            {"level": "warning", "kind": "fail"},
                            {"level": "note", "kind": "fail"},
                            {"level": "none", "kind": "fail"},
                            {"level": "error", "kind": "pass"},
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert watch._count_findings([sarif]) == {"confirmed": 2, "anomaly": 1, "lead": 1}
    # Malformed sarif is tolerated.
    bad = tmp_path / "bad.sarif"
    bad.write_text("{oops", encoding="utf-8")
    assert watch._count_findings([bad]) == {"confirmed": 0, "anomaly": 0, "lead": 0}
    assert watch._count_findings([]) == {"confirmed": 0, "anomaly": 0, "lead": 0}


def test_load_chain_state(tmp_path: Path) -> None:
    assert watch._load_chain_state(tmp_path) == {}
    (tmp_path / "chain-state.json").write_text('{"a": 1}', encoding="utf-8")
    assert watch._load_chain_state(tmp_path) == {"a": 1}
    (tmp_path / "chain-state.json").write_text("{bad", encoding="utf-8")
    assert watch._load_chain_state(tmp_path) == {}


def test_extract_phase_timing_needs_two_markers(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-001-explore"
    log_dir = run_dir / "strix_runs" / "s1"
    log_dir.mkdir(parents=True)
    (log_dir / "strix.log").write_text(
        "2026-10-16 21:10:56.106 DEBUG   s1 - Creating sandbox container: image=x\n",
        encoding="utf-8",
    )
    assert watch._extract_phase_timing(run_dir) == []


# ---------------------------------------------------------------------------
# collect_state
# ---------------------------------------------------------------------------


def _seed_engagement(base: Path) -> Path:
    """Build an engagement dir with one completed explore and a live audit run."""
    eng = base / "eng"
    audit = eng / "run-002-audit" / "strix_runs" / "scan1"
    audit.mkdir(parents=True)
    (eng / "run-001-explore").mkdir(parents=True)
    (eng / "chain-state.json").write_text(
        json.dumps(
            {
                "started_at": "2026-01-01T00:00:00+00:00",
                "current": "alpha",
                "exhausted": ["beta"],
                "rounds_by_specialist": {"beta": 2},
            }
        ),
        encoding="utf-8",
    )
    (eng / "master-report.md").write_text(
        "## [verified: high] SQLi\n- [lead] maybe\n", encoding="utf-8"
    )
    (eng / "run-002-audit" / "engagement-explorer-profile.md").write_text(
        "# p\n", encoding="utf-8"
    )
    (audit / "audit.jsonl").write_text(
        "\n".join(
            json.dumps(e)
            for e in [
                {
                    "kind": "scan_start",
                    "max_turns": 120,
                    "ts": "2026-01-01T00:00:05+00:00",
                },
                {"kind": "llm_start", "turn": 1},
                {
                    "kind": "tool_start",
                    "tool": "exec_command",
                    "input_preview": {"text": '{"cmd": "ls"}'},
                },
                {
                    "kind": "tool_end",
                    "output_preview": {"text": "ok"},
                    "duration_ms": 1234,
                },
                {"kind": "llm_end", "input_context_pressure": 0.85},
                {"kind": "context_compaction_skip", "reason": "no_summary_room"},
                {"kind": "llm_start", "turn": 2},
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return eng


def test_collect_state_full_pipeline(tmp_path: Path) -> None:
    eng = _seed_engagement(tmp_path)
    state = watch.collect_state(eng)

    assert state["current_run"] == "run-002-audit"
    assert state["current_phase"] == "auditor"
    assert (
        state["specialist_round"] == 1
    )  # 1 explore dir - 2 exhausted runs, clamped to 1
    assert state["turn"] == 2
    assert state["max_turns"] == 120
    assert state["context_pressure"] == 0.85
    assert state["compactions"] == 1
    assert state["thinking"] is True
    assert state["status"] == "idle"
    assert state["active_profile"] == "engagement-explorer"
    assert state["findings"] == {"confirmed": 1, "anomaly": 0, "lead": 1}
    assert state["elapsed"] >= 0
    tools = state["all_tools"]
    assert len(tools) == 1
    assert tools[0]["turn"] == 1
    assert tools[0]["tool"] == "exec_command"
    assert tools[0]["output"] == "ok"
    assert tools[0]["duration_ms"] == 1234


def test_collect_state_scan_end_marks_done(tmp_path: Path) -> None:
    eng = _seed_engagement(tmp_path)
    audit_jsonl = eng / "run-002-audit" / "strix_runs" / "scan1" / "audit.jsonl"
    lines = audit_jsonl.read_text().splitlines()
    lines[-1] = json.dumps({"kind": "scan_end"})
    audit_jsonl.write_text("\n".join(lines) + "\n", encoding="utf-8")
    state = watch.collect_state(eng)
    assert state["status"] == "done"
    assert state["thinking"] is False


def test_collect_state_without_audit_files(tmp_path: Path) -> None:
    eng = tmp_path / "empty-eng"
    eng.mkdir()
    (eng / "master-report.md").write_text("## [verified: low] x\n", encoding="utf-8")
    state = watch.collect_state(eng)
    assert state["current_run"] is None
    assert state["turn"] == 0
    assert state["findings"] == {"confirmed": 1, "anomaly": 0, "lead": 0}
    assert state["all_tools"] == []


def test_collect_state_sarif_fallback_when_no_report(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    audit = eng / "run-001-audit" / "strix_runs" / "s1"
    audit.mkdir(parents=True)
    (audit / "audit.jsonl").write_text('{"kind": "llm_start"}\n', encoding="utf-8")
    (audit / "findings.sarif").write_text(
        json.dumps({"runs": [{"results": [{"level": "error", "kind": "fail"}]}]}),
        encoding="utf-8",
    )
    state = watch.collect_state(eng)
    assert state["findings"] == {"confirmed": 1, "anomaly": 0, "lead": 0}


def test_collect_state_unpaired_tool_start_dropped(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    audit = eng / "run-001-audit" / "strix_runs" / "s1"
    audit.mkdir(parents=True)
    (audit / "audit.jsonl").write_text(
        '{"kind": "tool_start", "tool": "think", "input_preview": {"text": "hmm"}}\n',
        encoding="utf-8",
    )
    state = watch.collect_state(eng)
    assert state["all_tools"] == []


# ---------------------------------------------------------------------------
# Incremental state cache (S2): appended tails only, no re-scan while the
# tree structure is unchanged
# ---------------------------------------------------------------------------


def test_collect_state_increments_on_append(tmp_path, monkeypatch) -> None:
    """Appending to audit.jsonl changes no directory mtime, so the rglob is
    skipped and only the appended tail is parsed — not the whole MB-sized
    file re-read every tick."""
    eng = _seed_engagement(tmp_path)
    audit = eng / "run-002-audit" / "strix_runs" / "scan1" / "audit.jsonl"
    calls = {"rglob": 0}
    original = watch._find_all_audit_jsonls

    def counting(path):
        calls["rglob"] += 1
        return original(path)

    monkeypatch.setattr(watch, "_find_all_audit_jsonls", counting)

    assert watch.collect_state(eng)["turn"] == 2
    assert calls["rglob"] == 1

    with audit.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"kind": "llm_start", "turn": 3}) + "\n")
    state = watch.collect_state(eng)
    assert state["turn"] == 3
    assert state["thinking"] is True
    assert calls["rglob"] == 1  # appended tail → no re-scan
    # Full tool history is retained across incremental updates.
    assert len(state["all_tools"]) == 1
    assert state["all_tools"][0]["tool"] == "exec_command"


def test_collect_state_detects_inplace_rewrite(tmp_path, monkeypatch) -> None:
    """A same-inode rewrite — same size but a new mtime — triggers a full
    re-parse instead of a spurious tail."""
    eng = _seed_engagement(tmp_path)
    audit = eng / "run-002-audit" / "strix_runs" / "scan1" / "audit.jsonl"
    original = audit.read_text(encoding="utf-8")
    assert watch.collect_state(eng)["turn"] == 2

    def mk(pad: str) -> str:
        return json.dumps({"kind": "llm_start", "turn": 9, "pad": pad}) + "\n"

    k = len(original) - len(mk(""))  # pad to exactly the original size
    assert k > 0
    content = mk("x" * k)
    assert len(content) == len(original)
    audit.write_text(content, encoding="utf-8")
    future = time.time() + 1  # force an mtime change (coarse-fs safety)
    os.utime(audit, (future, future))

    state = watch.collect_state(eng)
    assert state["turn"] == 1  # re-parsed from scratch, not tacked on
    assert state["thinking"] is True


def test_phase_timing_incremental_append(tmp_path) -> None:
    """Marker lines appended after the initial read are picked up from the
    tail only (same cache instance across calls — the collect_state path)."""
    run_dir = tmp_path / "run-001-explore"
    log_dir = run_dir / "strix_runs" / "s1"
    log_dir.mkdir(parents=True)
    log = log_dir / "strix.log"
    log.write_text(
        "2026-10-16 21:10:56.106 DEBUG - Creating sandbox container: image=x\n"
        "2026-10-16 21:11:01.000 DEBUG - Sandbox container created: abc\n",
        encoding="utf-8",
    )
    cache = watch._EngagementWatch()
    phases = watch._extract_phase_timing(run_dir, cache)
    assert [p[0] for p in phases] == ["sandbox create", "sandbox up"]

    with log.open("a", encoding="utf-8") as f:
        f.write("2026-10-16 21:11:05.000 INFO - Starting turn 1, model=x\n")
    phases = watch._extract_phase_timing(run_dir, cache)
    assert [p[0] for p in phases] == ["sandbox create", "sandbox up", "first turn"]
    # 21:11:05.000 - 21:10:56.106 = 8.894s
    assert abs(phases[-1][1] - 8.894) < 0.01


def test_phase_timing_resets_when_log_changes(tmp_path) -> None:
    """When a different strix.log becomes the newest (a new scan dir), the
    watch resets and follows it."""
    run_dir = tmp_path / "run-001-explore"
    log_dir = run_dir / "strix_runs" / "s1"
    log_dir.mkdir(parents=True)
    (log_dir / "strix.log").write_text(
        "2026-10-16 21:10:56.106 DEBUG - Creating sandbox container: image=x\n"
        "2026-10-16 21:11:01.000 DEBUG - Sandbox container created: abc\n",
        encoding="utf-8",
    )
    cache = watch._EngagementWatch()
    assert [p[0] for p in watch._extract_phase_timing(run_dir, cache)] == [
        "sandbox create",
        "sandbox up",
    ]

    time.sleep(0.01)
    (log_dir / "strix.log").unlink()
    log2 = run_dir / "strix_runs" / "s2"
    log2.mkdir()
    (log2 / "strix.log").write_text(
        "2026-10-17 08:00:00.000 DEBUG - Caido project selected: p\n"
        "2026-10-17 08:00:02.000 INFO - Starting turn 1, model=x\n",
        encoding="utf-8",
    )
    phases = watch._extract_phase_timing(run_dir, cache)
    assert [p[0] for p in phases] == ["caido ready", "first turn"]


def test_reset_watch_cache(tmp_path) -> None:
    eng = _seed_engagement(tmp_path)
    watch.collect_state(eng)
    assert eng in watch._WATCHES
    watch.reset_watch_cache(eng)
    assert eng not in watch._WATCHES
    watch.reset_watch_cache()
    assert watch._WATCHES == {}


# ---------------------------------------------------------------------------
# Renderables
# ---------------------------------------------------------------------------


def _state(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "chain_state": {},
        "turn": 3,
        "max_turns": 120,
        "context_pressure": 0.75,
        "compactions": 1,
        "thinking": True,
        "findings": {"confirmed": 2, "anomaly": 1, "lead": 3},
        "elapsed": 3661,
        "current_run": None,
        "active_profile": None,
        "current_phase": None,
        "specialist_round": None,
        "status": "idle",
        "phase_timing": [],
    }
    base.update(overrides)
    return base


def test_render_status_plain_run() -> None:
    rendered = watch._render_status(_state())
    text = _render_to_text(rendered)
    assert "Turn 3/120" in text
    assert "75%" in text
    assert "compact×1" in text
    assert "1h01m01s" in text
    assert "Confirmed" in text


def test_render_status_with_chain_state() -> None:
    state = _state(
        chain_state={
            "current": ["alpha", "beta"],
            "exhausted": ["gamma"],
            "rounds_by_specialist": {"gamma": 4},
        },
        current_phase="auditor",
        specialist_round=2,
        status="done",
        thinking=False,
    )
    text = _render_to_text(watch._render_status(state))
    # A parallel batch counts as one current specialist slot.
    assert "Specialist 2" in text
    assert "alpha beta" in text
    assert "gamma" in text
    assert "r2·auditor" in text
    assert "✓ DONE" in text
    assert "⟳" not in text


def test_render_status_phase_timing() -> None:
    state = _state(phase_timing=[("sandbox create", 0.0), ("first turn", 5.2)])
    text = _render_to_text(watch._render_status(state))
    assert "sandbox create 0.0s" in text
    assert "first turn 5.2s" in text
    assert "dead 5s before first turn" in text
    # Under 2s of dead time: no annotation.
    state = _state(phase_timing=[("sandbox create", 0.0), ("first turn", 1.0)])
    text = _render_to_text(watch._render_status(state))
    assert "dead" not in text


def test_render_tool_call_exec_command_json() -> None:
    tc = {
        "turn": 1,
        "tool": "exec_command",
        "input": '{"cmd": "curl http://x", "workdir": "/tmp"}',
        "output": "HTTP 200",
        "duration_ms": 1500,
    }
    text = watch._render_tool_call(tc).plain
    assert "curl http://x" in text
    assert "1.5s" in text
    assert "HTTP 200" in text


def test_render_tool_call_exec_command_regex_fallback() -> None:
    tc = {
        "turn": 2,
        "tool": "exec_command",
        "input": 'prefix "cmd": "whoami\\necho hi" suffix',
        "output": "",
        "duration_ms": None,
    }
    text = watch._render_tool_call(tc).plain
    assert "whoami" in text


def test_render_tool_call_think_hides_output() -> None:
    tc = {
        "turn": 3,
        "tool": "think",
        "input": "pondering",
        "output": "SECRET OUTPUT",
        "duration_ms": None,
    }
    text = watch._render_tool_call(tc).plain
    assert "SECRET OUTPUT" not in text
    assert "pondering" in text


def test_render_tool_call_todo_summarizes() -> None:
    tc = {
        "turn": 4,
        "tool": "create_todo",
        "input": "",
        "output": json.dumps(
            {"created": [{"title": "first task"}, {"title": "second"}]}
        ),
        "duration_ms": None,
    }
    text = watch._render_tool_call(tc).plain
    assert "first task (+1 more)" in text


def test_render_tool_call_todo_unparseable_output_renders_empty() -> None:
    for output in ("not json at all", "[1, 2, 3]", "null"):
        tc = {
            "turn": 4,
            "tool": "update_todo",
            "input": "",
            "output": output,
            "duration_ms": None,
        }
        text = watch._render_tool_call(tc).plain
        assert "Traceback" not in text


def test_render_tool_call_todo_non_dict_entries() -> None:
    tc = {
        "turn": 4,
        "tool": "complete_todo",
        "input": "",
        "output": json.dumps({"updated": ["plain string task"]}),
        "duration_ms": None,
    }
    text = watch._render_tool_call(tc).plain
    assert "plain string task" in text


def test_render_tool_call_generic_output_cleaned() -> None:
    tc = {
        "turn": 5,
        "tool": "read_file",
        "input": "some/file.txt",
        "output": "Chunk ID: zzz\nWall time: 1s\nProcess ok\nOutput:\nPASS check",
        "duration_ms": 90,
    }
    text = watch._render_tool_call(tc).plain
    assert "Chunk ID" not in text
    assert "PASS" in text
    assert "90ms" in text


def _render_to_text(renderable: Any) -> str:
    import io

    from rich.console import Console

    buf = io.StringIO()
    console = Console(width=100, force_terminal=False, legacy_windows=False, file=buf)
    console.print(renderable)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# run_watch + WatchApp tick
# ---------------------------------------------------------------------------


def test_run_watch_missing_dir(capsys) -> None:
    args = argparse.Namespace(engagement="/nonexistent/engagement-dir-xyz", interval=2)
    assert watch.run_watch(args) == 2
    assert "directory not found" in capsys.readouterr().out


def test_run_watch_launches_app(tmp_path: Path, monkeypatch) -> None:
    seen: dict[str, Any] = {}

    class FakeApp:
        def __init__(self, engagement_dir: Path, interval: int = 2) -> None:
            seen["dir"] = engagement_dir
            seen["interval"] = interval

        def run(self) -> None:
            seen["ran"] = True

    monkeypatch.setattr(watch, "WatchApp", FakeApp)
    eng = tmp_path / "eng"
    eng.mkdir()
    args = argparse.Namespace(engagement=str(eng), interval=5)
    assert watch.run_watch(args) == 0
    assert seen["ran"] is True
    assert seen["interval"] == 5
    assert seen["dir"] == eng


def test_watch_app_tick_updates_title_and_log(tmp_path: Path) -> None:
    eng = _seed_engagement(tmp_path)
    app = watch.WatchApp(eng, interval=3600)

    async def drive() -> None:
        async with app.run_test():
            await asyncio.sleep(0.05)

    asyncio.run(drive())
    # Title carries the engagement name plus the current run.
    assert "eng" in app.title
    assert "run-002-audit" in app.title
    # The pending tool call was written to the log during the mount tick.
    assert app._rendered_count == 1  # type: ignore[attr-defined]
    assert app._thinking_shown is True  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# _append_output: ERROR/WARN tokens and ==== separator styling
# ---------------------------------------------------------------------------


def test_append_output_error_warn_separator_styles() -> None:
    text = Text()
    watch._append_output(text, "ERROR boom\nWARN leak\n==== phase ====\nplain noise")
    styles = [span.style for span in text._spans]
    assert "bold yellow" in styles  # ERROR/WARN tokens
    assert "dim italic" in styles  # ==== separator
    assert "bold green" not in styles  # no PASS/FAIL in this input
    assert text.plain.count("ERROR") == 1


# ---------------------------------------------------------------------------
# _render_status: plain-run active profile; phase without round number
# ---------------------------------------------------------------------------


def test_render_status_plain_run_shows_active_profile() -> None:
    rendered = watch._render_status(_state(active_profile="engagement-explore"))
    text = _render_to_text(rendered)
    assert "engagement-explore" in text


def test_render_status_phase_without_round() -> None:
    """current_phase renders without a round number when specialist_round is unset."""
    state = _state(
        chain_state={"exhausted": [], "current": "alpha"},
        current_phase="caido bootstrap",
        specialist_round=None,
    )
    text = _render_to_text(watch._render_status(state))
    assert "alpha" in text
    assert "caido bootstrap" in text
    assert "r1" not in text


# ---------------------------------------------------------------------------
# _log_consume_lines: marker line with a digit-valid but unparseable timestamp
# ---------------------------------------------------------------------------


def test_log_consume_lines_bad_timestamp_skipped() -> None:
    p = Path("/nonexistent/strix.log")
    w = watch._LogWatch(path=p)
    # The regex only checks digit shapes; 2026-13-45 99:99:99 matches it but
    # fromisoformat rejects it → the marker line is skipped, not a crash.
    watch._log_consume_lines(
        w,
        "2026-13-45 99:99:99.1 Creating sandbox container: nope\n"
        "2026-01-01 00:00:00.1 Creating sandbox container: ok\n",
    )
    assert "sandbox create" in w.first_hits
    assert w.hit_count >= 1


# ---------------------------------------------------------------------------
# collect_state: a broken findings.sarif (stat → OSError) is skipped cleanly
# ---------------------------------------------------------------------------


def test_collect_state_broken_sarif_skipped(tmp_path: Path) -> None:
    eng = tmp_path / "eng"
    run = eng / "run-001-audit"
    run.mkdir(parents=True)
    (run / "findings.sarif").symlink_to(run / "missing.sarif")  # broken symlink
    # No master report → findings fall back to the (broken) sarif list.
    state = watch.collect_state(eng)
    assert state["findings"] == {"confirmed": 0, "anomaly": 0, "lead": 0}


# ---------------------------------------------------------------------------
# WatchApp: the follow action scrolls the log
# ---------------------------------------------------------------------------


def test_watch_app_action_follow(tmp_path: Path) -> None:
    eng = _seed_engagement(tmp_path)
    app = watch.WatchApp(eng, interval=3600)

    async def drive() -> None:
        async with app.run_test():
            await asyncio.sleep(0.05)
            app.action_follow()  # must not raise once mounted

    asyncio.run(drive())


# ---------------------------------------------------------------------------
# _newest_run_dir — auto-follow the newest run
# ---------------------------------------------------------------------------


def _make_run(root: Path, rel: str, mtime: float) -> Path:
    d = root / rel
    (d / "strix_runs").mkdir(parents=True, exist_ok=True)
    import os

    os.utime(d, (mtime, mtime))
    return d


def test_newest_run_dir_picks_newest(tmp_path: Path) -> None:
    t0 = 1_000_000.0
    _make_run(tmp_path, "smoke/smoke-20260101T000000/sandbox", t0)
    _make_run(tmp_path, "smoke/smoke-20260102T000000/sandbox", t0 + 100)
    _make_run(
        tmp_path, "engagements/example.com/chain-001", t0 + 200
    )
    newest = watch._newest_run_dir(tmp_path)
    assert newest == tmp_path / "engagements" / "example.com" / "chain-001"


def test_newest_run_dir_ignores_dirs_without_strix_runs(
    tmp_path: Path,
) -> None:
    t0 = 1_000_000.0
    # A parent/aggregate dir with no strix_runs of its own must not win,
    # even if its mtime is the newest.
    _make_run(tmp_path, "smoke/smoke-20260101T000000/sandbox", t0)
    parent = tmp_path / "smoke" / "smoke-20260101T000000"
    import os

    os.utime(parent, (t0 + 999, t0 + 999))
    newest = watch._newest_run_dir(tmp_path)
    assert newest == tmp_path / "smoke" / "smoke-20260101T000000" / "sandbox"


def test_newest_run_dir_empty_root(tmp_path: Path) -> None:
    assert watch._newest_run_dir(tmp_path) is None


def test_newest_run_dir_missing_root(tmp_path: Path) -> None:
    assert watch._newest_run_dir(tmp_path / "nope") is None
