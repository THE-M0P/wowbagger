"""engage watch — live terminal viewer for engage orchestrate/run.

Polls the engagement directory every 2 seconds and displays a Textual
dashboard: specialist progress, coordinator history, context pressure,
live findings, and a scrollable full-history activity log.

Scroll: trackpad / arrow keys / Page Up-Down.  f = follow tail.  q = quit.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Group
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.widgets import Footer, RichLog, Static

from wowbagger_evals.config import RUNS_DIR as _RUNS_DIR

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fmt_elapsed(seconds: int) -> str:
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h{m:02d}m{s:02d}s"
    return f"{m:02d}:{s:02d}"


def _truncate(text: str, maxlen: int) -> str:
    if len(text) <= maxlen:
        return text
    return text[: maxlen - 1] + "…"


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    events = []
    try:
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    with contextlib.suppress(json.JSONDecodeError):
                        events.append(json.loads(line))
    except OSError:
        pass
    return events


def _find_all_audit_jsonls(engagement_dir: Path) -> list[Path]:
    found = []
    try:
        for p in engagement_dir.rglob("audit.jsonl"):
            found.append(p)
    except OSError:
        pass
    found.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0)
    return found


def _find_all_findings_sarifs(engagement_dir: Path) -> list[Path]:
    found = []
    try:
        for p in engagement_dir.rglob("findings.sarif"):
            found.append(p)
    except OSError:
        pass
    return found


def _count_findings_from_report(engagement_dir: Path) -> dict[str, int] | None:
    report = engagement_dir / "master-report.md"
    if not report.is_file():
        return None
    try:
        text = report.read_text(encoding="utf-8")
    except OSError:
        return None
    confirmed = len(re.findall(r"^#{1,4}\s*\[verified:", text, re.MULTILINE))
    anomaly = len(re.findall(r"^\s*-\s*\[anomaly-active\]", text, re.MULTILINE))
    lead = len(re.findall(r"^\s*-\s*\[lead\]", text, re.MULTILINE))
    return {"confirmed": confirmed, "anomaly": anomaly, "lead": lead}


def _count_findings(sarif_paths: list[Path]) -> dict[str, int]:
    confirmed = anomaly = lead = 0
    for p in sarif_paths:
        try:
            sarif = json.loads(p.read_text(encoding="utf-8"))
            results = sarif.get("runs", [{}])[0].get("results", [])
            for r in results:
                level = r.get("level", "")
                kind = r.get("kind", "")
                if kind == "pass":
                    continue
                if level in ("error", "warning"):
                    confirmed += 1
                elif level == "note":
                    anomaly += 1
                else:
                    lead += 1
        except (OSError, json.JSONDecodeError, IndexError, KeyError):
            pass
    return {"confirmed": confirmed, "anomaly": anomaly, "lead": lead}


# NOTE (R-04): engage.py has a strict sibling (raises EngageError on corrupt state).
# This copy is intentionally lenient — the TUI must not crash on a half-written file.
def _load_chain_state(engagement_dir: Path) -> dict[str, Any]:
    p = engagement_dir / "chain-state.json"
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {}


# Phase markers from the run's strix.log, in the order they are expected to
# appear. Timestamps on these lines are local wall clock; only deltas between
# markers are shown, so the timezone is irrelevant.
_PHASE_MARKERS: list[tuple[str, str]] = [
    ("sandbox create", r"Creating sandbox container:"),
    ("sandbox up", r"Sandbox container created:"),
    ("adopted", r"Adopted existing sandbox container"),
    ("caido bootstrap", r"Bootstrapping Caido client"),
    ("caido ready", r"Caido project selected:"),
    ("first turn", r"Starting turn 1,"),
]

_LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)")


# ---------------------------------------------------------------------------
# Incremental state cache
#
# collect_state() runs every 2 seconds, and the engagement tree only ever
# grows: new run dirs appear, and the active audit.jsonl / strix.log keep
# appending (audit.jsonl reaches MBs over a 120-turn run — re-reading and
# re-parsing it whole on every tick is O(n²) over the run). The cache below
# keeps per-file (inode, size, mtime) state and parses only appended tails.
# The directory walk (rglob) is skipped entirely while a cheap structural
# fingerprint shows the tree is unchanged.
# ---------------------------------------------------------------------------

_MAX_BOUNDARY_LINE = 2000  # larger last-line disables the continuity check


@dataclass
class _AuditWatch:
    """Incremental parse state for one appending audit.jsonl."""

    inode: int | None = None
    mtime_ns: int | None = None
    offset: int = 0  # bytes consumed (end of last complete line)
    last_line_bytes: bytes | None = None  # raw last complete line, ≤2000 bytes
    turn: int = 0
    cur_turn: int = 0
    max_turns: int | None = None
    scan_start_ts: str | None = None
    scan_start_seen: bool = False
    context_pressure: float = 0.0
    compactions: int = 0
    last_kind: str | None = None
    pending_tool: dict[str, Any] | None = None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class _LogWatch:
    """Incremental marker scan for one appending strix.log (phase timing)."""

    path: Path | None = None
    inode: int | None = None
    offset: int = 0
    t0: datetime | None = None
    hit_count: int = 0
    first_hits: dict[str, datetime] = field(default_factory=dict)


@dataclass
class _EngagementWatch:
    fingerprint: tuple | None = None
    audit_files: list[Path] = field(default_factory=list)
    sarif_paths: list[Path] = field(default_factory=list)
    audits: dict[Path, _AuditWatch] = field(default_factory=dict)
    log_watch: _LogWatch = field(default_factory=_LogWatch)
    report_key: tuple | None = None
    report_counts: dict[str, int] | None = None
    sarif_counts: dict[Path, tuple] = field(default_factory=dict)


_WATCHES: dict[Path, _EngagementWatch] = {}


def reset_watch_cache(engagement_dir: Path | None = None) -> None:
    """Drop cached state — for one engagement dir, or all of it."""
    if engagement_dir is None:
        _WATCHES.clear()
    else:
        _WATCHES.pop(engagement_dir, None)


def _get_watch(engagement_dir: Path) -> _EngagementWatch:
    w = _WATCHES.get(engagement_dir)
    if w is None:
        w = _WATCHES[engagement_dir] = _EngagementWatch()
    return w


def _tree_fingerprint(engagement_dir: Path) -> tuple:
    """Cheap structural fingerprint: three levels of (name, mtime, size) stats.

    Appending to a file only changes that file's own stat — the parent
    directory's mtime is untouched — so a growing audit.jsonl does NOT
    invalidate the fingerprint. What does: new/deleted entries at levels 1-2
    (a new run dir, a new scan dir) or entries added to a strix_runs/ dir
    (level 3 — e.g. the first audit.jsonl of a run). While the fingerprint
    is stable, collect_state reuses the cached file lists and only stats the
    known files to detect growth.
    """
    fp: list = []
    try:
        entries = sorted(engagement_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return (f"missing:{engagement_dir}",)
    for e in entries:
        try:
            st = e.stat()
        except OSError:
            continue
        fp.append((e.name, st.st_mtime_ns, st.st_size))
        if not e.is_dir():
            continue
        try:
            children = sorted(e.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for c in children:
            try:
                cst = c.stat()
            except OSError:
                continue
            fp.append((c.name, cst.st_mtime_ns, cst.st_size))
            if c.name != "strix_runs":
                continue
            try:
                subs = sorted(c.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for s in subs:
                try:
                    sst = s.stat()
                except OSError:
                    continue
                fp.append((s.name, sst.st_mtime_ns, sst.st_size))
    return tuple(fp)


def _consume_events(w: _AuditWatch, events: list[dict[str, Any]]) -> None:
    """Fold events into the watch's counters.

    Same semantics as the original full-scan in collect_state, but stateful:
    safe to call with only the newly appended events, because every derived
    value (turn counts, pressure, compactions, tool pairing, last kind) is a
    running aggregate over the file's event order.
    """
    for e in events:
        k = e.get("kind")
        if k == "llm_start":
            w.turn += 1
            w.cur_turn = e.get("turn", w.cur_turn + 1)
        elif k == "llm_end":
            w.context_pressure = e.get("input_context_pressure", 0.0)
        elif k == "scan_start":
            if not w.scan_start_seen:
                w.scan_start_seen = True
                w.max_turns = e.get("max_turns")
                w.scan_start_ts = e.get("ts")
        elif k == "context_compaction_skip" and e.get("reason") == "no_summary_room":
            w.compactions += 1
        elif k == "tool_start":
            w.pending_tool = {
                "turn": w.cur_turn,
                "tool": e.get("tool", "?"),
                "input": e.get("input_preview", {}).get("text", ""),
                "output": None,
                "duration_ms": None,
            }
        elif k == "tool_end" and w.pending_tool is not None:
            w.pending_tool["output"] = e.get("output_preview", {}).get("text", "")
            w.pending_tool["duration_ms"] = e.get("duration_ms")
            w.tool_calls.append(w.pending_tool)
            w.pending_tool = None
        w.last_kind = k


def _audit_full_parse(w: _AuditWatch, path: Path) -> None:
    """Reset the watch and consume the whole file from the start."""
    try:
        st = path.stat()
        with path.open("rb") as f:
            raw = f.read()
    except OSError:
        return
    w.inode, w.mtime_ns = st.st_ino, st.st_mtime_ns
    nl = raw.rfind(b"\n")
    complete = raw[: nl + 1] if nl >= 0 else b""
    w.offset = len(complete)
    w.turn = w.cur_turn = 0
    w.max_turns = None
    w.scan_start_ts = None
    w.scan_start_seen = False
    w.context_pressure = 0.0
    w.compactions = 0
    w.last_kind = None
    w.pending_tool = None
    w.tool_calls.clear()
    events: list[dict[str, Any]] = []
    last_line: bytes | None = None
    for line in complete.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        last_line = line
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    w.last_line_bytes = (
        last_line
        if (last_line is not None and len(last_line) <= _MAX_BOUNDARY_LINE)
        else None
    )
    _consume_events(w, events)


def _audit_boundary_matches(path: Path, offset: int, last_line: bytes) -> bool:
    """True when the last complete line is still where we left it.

    The consumed region always ends with a newline (the full parse and the
    tail parse both stop after the last newline), so the last line sits at
    ``offset - len - 1`` — not ``offset - len``. An in-place rewrite that
    keeps the inode but grows the file would otherwise be parsed as a
    spurious tail.
    """
    try:
        with path.open("rb") as f:
            f.seek(offset - len(last_line) - 1)
            return f.read(len(last_line)) == last_line
    except (OSError, ValueError):
        return False


def _audit_watch_refresh(w: _AuditWatch, path: Path) -> None:
    """Sync the watch with its file.

    Appended tail → parse only the new complete lines. Same size with a new
    mtime (in-place rewrite) or a shrunken/new inode → full re-parse. An
    incomplete trailing line is left unconsumed until the file grows past it.
    """
    if w.inode is None:
        _audit_full_parse(w, path)
        return
    try:
        st = path.stat()
    except OSError:
        return
    if (
        st.st_ino != w.inode
        or st.st_size < w.offset
        or (st.st_size == w.offset and st.st_mtime_ns != (w.mtime_ns or -1))
    ):
        _audit_full_parse(w, path)
        return
    if st.st_size == w.offset:
        return  # unchanged
    if w.last_line_bytes is not None and not _audit_boundary_matches(
        path, w.offset, w.last_line_bytes
    ):
        _audit_full_parse(w, path)
        return
    try:
        with path.open("rb") as f:
            f.seek(w.offset)
            chunk = f.read()
    except OSError:
        return
    nl = chunk.rfind(b"\n")
    if nl < 0:
        return  # only an incomplete trailing line so far
    complete = chunk[: nl + 1]
    events: list[dict[str, Any]] = []
    last_line: bytes | None = None
    for line in complete.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        last_line = line
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    w.offset += len(complete)
    w.mtime_ns = st.st_mtime_ns
    if last_line is not None:
        w.last_line_bytes = last_line if len(last_line) <= _MAX_BOUNDARY_LINE else None
    _consume_events(w, events)


def _log_consume_lines(w: _LogWatch, text: str) -> None:
    """Scan log lines for phase markers, keeping first occurrences only."""
    for line in text.splitlines():
        m = _LOG_TS_RE.match(line)
        if not m:
            continue
        try:
            ts = datetime.fromisoformat(m.group(1))
        except ValueError:
            continue
        for label, pattern in _PHASE_MARKERS:
            if re.search(pattern, line):
                w.hit_count += 1
                if w.t0 is None:
                    w.t0 = ts
                if label not in w.first_hits:
                    w.first_hits[label] = ts
                break


def _log_full_parse(w: _LogWatch, path: Path) -> None:
    """Reset the log watch and consume the whole file from the start."""
    try:
        st = path.stat()
        with path.open("rb") as f:
            raw = f.read()
    except OSError:
        return
    w.path, w.inode, w.offset = path, st.st_ino, len(raw)
    w.t0 = None
    w.hit_count = 0
    w.first_hits.clear()
    nl = raw.rfind(b"\n")
    complete = raw[: nl + 1] if nl >= 0 else b""
    _log_consume_lines(w, complete.decode("utf-8", errors="replace"))


def _log_watch_refresh(w: _LogWatch, path: Path) -> None:
    """Parse only the appended tail of strix.log (markers are first-occurrence)."""
    if w.inode is None:
        _log_full_parse(w, path)
        return
    try:
        st = path.stat()
    except OSError:
        return
    if st.st_ino != w.inode or st.st_size < w.offset:
        _log_full_parse(w, path)
        return
    if st.st_size == w.offset:
        return
    try:
        with path.open("rb") as f:
            f.seek(w.offset)
            chunk = f.read()
    except OSError:
        return
    nl = chunk.rfind(b"\n")
    if nl < 0:
        return  # only an incomplete trailing line so far
    complete = chunk[: nl + 1]
    w.offset += len(complete)
    _log_consume_lines(w, complete.decode("utf-8", errors="replace"))


def _extract_phase_timing(
    run_dir: Path, cache: _EngagementWatch | None = None
) -> list[tuple[str, float]]:
    """Extract per-run phase timings from strix.log as (label, seconds since first marker).

    This is what makes the dead time visible (§8.5): how long the container
    took to come up, how long Caido bootstrap ran, and when the first LLM
    turn actually started. Returns an empty list when the log is absent or
    carries fewer than two recognizable markers.

    With a cache, the log is parsed incrementally (appended tail only); a
    caller without one gets a one-shot full parse, as before.
    """
    candidates = sorted(
        (p for p in run_dir.glob("strix_runs/*/strix.log") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
    )
    if not candidates:
        return []
    current = candidates[-1]
    if cache is None:
        cache = _EngagementWatch()  # one-shot: no cross-call state
    w = cache.log_watch
    if w.path != current or w.inode is None:
        _log_full_parse(w, current)
    else:
        _log_watch_refresh(w, current)
    if w.hit_count < 2 or w.t0 is None:
        return []
    t0 = w.t0
    return [(label, (ts - t0).total_seconds()) for label, ts in w.first_hits.items()]


def collect_state(engagement_dir: Path) -> dict[str, Any]:
    state: dict[str, Any] = {
        "engagement_dir": engagement_dir,
        "chain_state": {},
        "turn": 0,
        "max_turns": None,
        "context_pressure": 0.0,
        "compactions": 0,
        "thinking": False,
        "all_tools": [],
        "findings": {"confirmed": 0, "anomaly": 0, "lead": 0},
        "elapsed": 0,
        "current_run": None,
        "active_profile": None,
        "current_phase": None,
        "specialist_round": None,
        "status": "idle",
        "phase_timing": [],
    }

    chain_state = _load_chain_state(engagement_dir)
    state["chain_state"] = chain_state

    started_at_str = chain_state.get("started_at")
    if started_at_str:
        try:
            start = datetime.fromisoformat(started_at_str.replace("Z", "+00:00"))
            state["elapsed"] = int((datetime.now(UTC) - start).total_seconds())
        except ValueError:
            pass

    cache = _get_watch(engagement_dir)

    # Re-discover files only when the tree structure changed; otherwise reuse
    # the cached lists and let the per-file watches detect growth. (The
    # fingerprint is cheap — a bounded three-level stat walk, not an rglob.)
    fingerprint = _tree_fingerprint(engagement_dir)
    if fingerprint != cache.fingerprint:
        cache.fingerprint = fingerprint
        cache.audit_files = _find_all_audit_jsonls(engagement_dir)
        cache.sarif_paths = _find_all_findings_sarifs(engagement_dir)
        live = set(cache.audit_files)
        cache.audits = {p: a for p, a in cache.audits.items() if p in live}
        live_sarif = set(cache.sarif_paths)
        cache.sarif_counts = {
            p: c for p, c in cache.sarif_counts.items() if p in live_sarif
        }
    audit_files = cache.audit_files

    # Findings: prefer the master report (cached by stat), else the sarifs
    # (cached per path, only re-read when the file actually changed).
    report = engagement_dir / "master-report.md"
    report_counts: dict[str, int] | None = None
    if report.is_file():
        rkey: tuple | None = None
        with contextlib.suppress(OSError):
            rst = report.stat()
            rkey = (rst.st_ino, rst.st_size, rst.st_mtime_ns)
        if (
            rkey is not None
            and cache.report_key == rkey
            and cache.report_counts is not None
        ):
            report_counts = cache.report_counts
        else:
            report_counts = _count_findings_from_report(engagement_dir)
            cache.report_key = rkey
            cache.report_counts = report_counts
    else:
        cache.report_key = None
        cache.report_counts = None

    if report_counts is not None:
        state["findings"] = report_counts
    else:
        findings = {"confirmed": 0, "anomaly": 0, "lead": 0}
        for p in cache.sarif_paths:
            pkey: tuple | None = None
            with contextlib.suppress(OSError):
                pst = p.stat()
                pkey = (pst.st_ino, pst.st_size, pst.st_mtime_ns)
            if pkey is None:
                continue
            cached = cache.sarif_counts.get(p)
            if cached is not None and cached[0] == pkey:
                counts = cached[1]
            else:
                counts = _count_findings([p])
                cache.sarif_counts[p] = (pkey, counts)
            for k in findings:
                findings[k] += counts.get(k, 0)
        state["findings"] = findings

    if not audit_files:
        return state

    current_audit = audit_files[-1]
    run_dir = current_audit.parent.parent.parent
    state["current_run"] = str(run_dir.name)
    state["phase_timing"] = _extract_phase_timing(run_dir, cache)

    profile_files = list(run_dir.glob("*-profile.md"))
    if profile_files:
        state["active_profile"] = profile_files[0].stem.replace("-profile", "")

    m = re.match(r"run-(\d+)-(explore|audit)$", run_dir.name)
    if m:
        state["current_phase"] = "specialist" if m.group(2) == "explore" else "auditor"
        rounds_by = chain_state.get("rounds_by_specialist", {})
        exhausted_list = chain_state.get("exhausted", [])
        # rounds_by stores the last run-number when each specialist exhausted,
        # not a round count — the current specialist started after the highest one.
        last_exhausted_run = max(
            (v for k, v in rounds_by.items() if k in exhausted_list),
            default=0,
        )
        explore_dirs = sum(
            1
            for d in engagement_dir.iterdir()
            if re.match(r"run-\d+-explore$", d.name) and d.is_dir()
        )
        state["specialist_round"] = max(1, explore_dirs - last_exhausted_run)

    # Parse only the appended tail of the audit log (full re-parse when the
    # file was replaced/rewritten — see _audit_watch_refresh).
    aw = cache.audits.get(current_audit)
    if aw is None:
        aw = cache.audits[current_audit] = _AuditWatch()
    _audit_watch_refresh(aw, current_audit)

    state["turn"] = aw.turn
    if aw.scan_start_seen:
        state["max_turns"] = aw.max_turns
        if not started_at_str and aw.scan_start_ts:
            try:
                start = datetime.fromisoformat(
                    str(aw.scan_start_ts).replace("Z", "+00:00")
                )
                state["elapsed"] = int((datetime.now(UTC) - start).total_seconds())
            except ValueError:
                pass
    state["context_pressure"] = aw.context_pressure
    state["compactions"] = aw.compactions
    if aw.last_kind == "llm_start":
        state["thinking"] = True
    elif aw.last_kind == "scan_end":
        state["status"] = "done"
    state["all_tools"] = aw.tool_calls
    return state


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _pressure_style(pct: float) -> str:
    if pct >= 0.80:
        return "bold red"
    if pct >= 0.60:
        return "bold yellow"
    return "bold green"


def _clean_tool_output(out: str) -> str:
    out = re.sub(
        r"^Chunk ID: \S+\nWall time: [^\n]+\nProcess [^\n]+\nOutput:\n?",
        "",
        out,
        flags=re.MULTILINE,
    )
    out = re.sub(r"(?m)^[ \t]*[=\-]{4,}[ \t]*$", "", out)
    out = re.sub(r"\x1b\[[0-9;]*[mGKHF]", "", out)
    out = re.sub(r"[^\x09\x0a\x20-\x7e]", " ", out)
    out = re.sub(r"\n{3,}", "\n\n", out)
    return out.strip()


def _fmt_duration(ms: int | None) -> str:
    if ms is None:
        return ""
    return f"{ms / 1000:.1f}s" if ms >= 1000 else f"{ms}ms"


def _clean_exec_input(inp: str) -> str:
    cleaned = re.sub(
        r"^(?:\s*\w[\w_]*\s*\(\s*\)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*)+",
        "",
        inp,
        flags=re.DOTALL,
    ).strip()
    return cleaned if cleaned else inp


def _append_output(text: Text, out: str, max_lines: int = 8) -> None:
    lines = [ln for ln in out.splitlines() if ln.strip()]
    for line in lines[:max_lines]:
        text.append("  ")
        for part in re.split(r"\b(PASS|FAIL|ERROR|WARN)\b", line):
            if part == "PASS":
                text.append("PASS", style="bold green")
            elif part == "FAIL":
                text.append("FAIL", style="bold red")
            elif part in ("ERROR", "WARN"):
                text.append(part, style="bold yellow")
            elif re.match(r"^={2,}", part.strip()):
                text.append(part, style="dim italic")
            else:
                text.append(part, style="dim")
        text.append("\n")
    if len(lines) > max_lines:
        text.append(f"  … +{len(lines) - max_lines} more lines\n", style="dim")


# ---------------------------------------------------------------------------
# Rich renderables
# ---------------------------------------------------------------------------


def _names_label(current: Any) -> str:
    """Render a coordinator 'current' value (name or parallel batch) as one label."""
    names = current if isinstance(current, list) else [current]
    return " ".join(str(n) for n in names)


def _render_status(state: dict[str, Any]) -> Any:
    chain_state = state.get("chain_state", {})
    exhausted = chain_state.get("exhausted", [])
    current = chain_state.get("current")
    rounds_by = chain_state.get("rounds_by_specialist", {})
    turn = state.get("turn", 0)
    max_turns = state.get("max_turns") or 120
    ctx_pct = float(state.get("context_pressure") or 0.0)
    findings = state.get("findings", {})
    elapsed = state.get("elapsed", 0)
    thinking = state.get("thinking", False)
    compactions = state.get("compactions", 0)
    active_profile = state.get("active_profile")
    is_done = state.get("status") == "done"

    status = Text()
    if chain_state:
        sp_count = len(exhausted) + (1 if current else 0)
        status.append(f"Specialist {sp_count}", style="dim")
        if current:
            status.append(": ")
            status.append(_names_label(current), style="bold cyan")
    else:
        status.append("Run  ", style="dim")
        if active_profile:
            status.append(active_profile, style="bold cyan")

    if compactions:
        status.append(f"  compact×{compactions}", style="bold yellow")

    status.append("  Turn ", style="dim")
    status.append(str(turn), style="bold white")
    status.append(f"/{max_turns}", style="dim")

    status.append("  Context ", style="dim")
    bar_style = _pressure_style(ctx_pct)
    filled = int(ctx_pct * 16)
    status.append("█" * filled, style=bar_style)
    status.append("░" * (16 - filled), style="dim")
    status.append(f" {int(ctx_pct * 100)}%", style=bar_style)

    if is_done:
        status.append("  ✓ DONE", style="bold bright_green")
    elif thinking:
        status.append("  ⟳", style="bold yellow")

    status.append(f"  {_fmt_elapsed(elapsed)}", style="dim")

    conf = findings.get("confirmed", 0)
    anom = findings.get("anomaly", 0)
    lead = findings.get("lead", 0)

    if chain_state:
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)

        coord = Text()
        coord.append("SPECIALISTS\n", style="bold white")
        for sp in exhausted:
            r = rounds_by.get(sp, "?")
            coord.append("✓ ", style="bold green")
            coord.append(f"{_truncate(sp, 22):<22} {r}r\n")
        if current:
            names = current if isinstance(current, list) else [current]
            for i, name in enumerate(names):
                coord.append("→ " if i == 0 else "  ", style="bold yellow")
                coord.append(_truncate(name, 22), style="bold white")
            phase = state.get("current_phase", "")
            rnd = state.get("specialist_round")
            if rnd and phase:
                coord.append(f"  r{rnd}·{phase}", style="dim")
            elif phase:
                coord.append(f"  {phase}", style="dim")
            coord.append(f"  {turn}t\n", style="dim")

        finds = Text()
        finds.append("FINDINGS\n", style="bold white")
        finds.append("● ", style="bold red")
        finds.append("Confirmed  ")
        finds.append(str(conf), style="bold red" if conf else "bold white")
        finds.append("\n○ ", style="bold yellow")
        finds.append("Anomalies  ")
        finds.append(str(anom), style="bold yellow" if anom else "bold white")
        finds.append("\n◌ ", style="dim")
        finds.append("Leads      ")
        finds.append(str(lead), style="bold white")

        grid.add_row(coord, finds)
        mid: Any = grid
    else:
        mid = Text()
        mid.append("  ● ", style="bold red")
        mid.append("Confirmed ")
        mid.append(str(conf), style="bold red" if conf else "bold white")
        mid.append("   ○ ", style="bold yellow")
        mid.append("Anomalies ")
        mid.append(str(anom), style="bold yellow" if anom else "bold white")
        mid.append("   ◌ ", style="dim")
        mid.append(f"Leads {lead}", style="bold white")

    # Phase-timing panel (§8.5): makes the per-run dead time visible —
    # container up, Caido ready, first turn — so the overhead is tunable.
    phase_line = None
    phases = state.get("phase_timing") or []
    if phases:
        phase_line = Text()
        phase_line.append("⏱ ", style="dim")
        parts = [f"{label} {off:.1f}s" for label, off in phases]
        phase_line.append(" · ".join(parts), style="dim")
        dead = phases[-1][1]
        if dead >= 2:
            phase_line.append(
                f"  (dead {dead:.0f}s before first turn)", style="bold yellow"
            )

    if phase_line is not None:
        return Group(status, phase_line, Rule(style="bright_black"), mid)
    return Group(status, Rule(style="bright_black"), mid)


def _render_tool_call(tc: dict[str, Any]) -> Text:
    t_num = tc.get("turn", "?")
    tool = tc.get("tool", "?")
    inp = (tc.get("input") or "").strip()
    out = (tc.get("output") or "").strip()
    dur_ms = tc.get("duration_ms")

    if tool == "exec_command":
        try:
            parsed = json.loads(inp)
            inp = parsed.get("cmd", inp)
        except Exception:
            m = re.search(r'"cmd"\s*:\s*"((?:[^"\\]|\\.)*)', inp)
            if m:
                inp = m.group(1).replace("\\n", "\n").replace('\\"', '"')
        inp = _clean_exec_input(inp)

    if tool == "think":
        out = ""
    elif tool in ("create_todo", "update_todo", "complete_todo"):
        # The tool emits JSON; anything unparseable just renders empty.
        try:
            data = json.loads(out)
        except (ValueError, TypeError):
            data = None
        todos = (
            (data.get("created") or data.get("updated") or [])
            if isinstance(data, dict)
            else []
        )
        if todos:
            first = (
                todos[0].get("title", "")
                if isinstance(todos[0], dict)
                else str(todos[0])
            )
            extra = f" (+{len(todos) - 1} more)" if len(todos) > 1 else ""
            out = f"{first}{extra}"
        else:
            out = ""
    elif out:
        out = _clean_tool_output(out)

    text = Text()
    text.append(f"T{t_num:<3} ", style="bold yellow")
    text.append(tool, style="bold cyan")
    if dur_ms is not None:
        text.append(f"  {_fmt_duration(dur_ms)}", style="dim")
    text.append("\n")

    if inp:
        inp_lines = inp.split("\n")
        text.append(f"  {inp_lines[0]}\n")
        for line in inp_lines[1:4]:
            if line.strip():
                text.append(f"  {line}\n", style="dim")

    if out:
        _append_output(text, out)

    text.append("\n")
    return text


# ---------------------------------------------------------------------------
# Textual app
# ---------------------------------------------------------------------------


class StatusPanel(Static):
    pass


class WatchApp(App):
    TITLE = "WOWBAGGER"

    CSS = """
    Screen {
        layout: vertical;
        background: $background;
    }
    StatusPanel {
        height: auto;
        padding: 0 1;
        background: $surface;
        border-bottom: heavy $primary-darken-3;
    }
    RichLog {
        height: 1fr;
        padding: 0 1;
        border: none;
        scrollbar-color: $primary-darken-2;
        scrollbar-color-hover: $primary;
    }
    Footer {
        background: $surface;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("f", "follow", "Follow↓"),
        Binding("G", "follow", "Follow↓", show=False),
    ]

    def __init__(self, engagement_dir: Path, interval: int = 2) -> None:
        super().__init__()
        self.engagement_dir = engagement_dir
        self.interval = interval
        self._rendered_count = 0
        self._thinking_shown = False

    def compose(self) -> ComposeResult:
        yield StatusPanel()
        yield RichLog(
            highlight=False, markup=False, auto_scroll=True, wrap=True, id="log"
        )
        yield Footer()

    def on_mount(self) -> None:
        self._tick()
        self.set_interval(self.interval, self._tick)

    def _tick(self) -> None:
        state = collect_state(self.engagement_dir)

        self.query_one(StatusPanel).update(_render_status(state))

        log = self.query_one(RichLog)
        all_tools = state.get("all_tools", [])
        new_count = len(all_tools)
        if new_count > self._rendered_count:
            for tc in all_tools[self._rendered_count :]:
                log.write(_render_tool_call(tc))
            self._rendered_count = new_count
            self._thinking_shown = False

        eng = self.engagement_dir.name
        run = state.get("current_run") or ""
        suffix = f" — {run}" if run and run != eng else ""
        self.title = f"WOWBAGGER  {eng}{suffix}"

        if state.get("thinking") and not self._thinking_shown:
            log.write(Text("⟳ Thinking…\n", style="bold yellow"))
            self._thinking_shown = True

    def action_follow(self) -> None:
        self.query_one(RichLog).scroll_end(animate=False)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _newest_run_dir(runs_root: Path) -> Path | None:
    """Newest directory under runs_root that contains a ``strix_runs/`` subdir.

    Every real run (single-image smoke, matrix image dirs, engagement chains)
    has one; aggregate/parent dirs do not. Returns None when runs_root is
    absent or holds no run dirs.
    """
    if not runs_root.is_dir():
        return None
    best: tuple[float, Path] | None = None
    for d in runs_root.rglob("*"):
        if d.is_dir() and (d / "strix_runs").is_dir():
            try:
                mtime = d.stat().st_mtime
            except OSError:
                continue
            if best is None or mtime > best[0]:
                best = (mtime, d)
    return best[1] if best else None


def run_watch(args: argparse.Namespace) -> int:
    if args.engagement:
        engagement_dir = Path(args.engagement).expanduser().resolve()
        if not engagement_dir.is_dir():
            print(f"engage watch: directory not found: {engagement_dir}")
            return 2
    else:
        engagement_dir = _newest_run_dir(_RUNS_DIR)
        if engagement_dir is None:
            print(
                f"engage watch: no run dirs found under {_RUNS_DIR}",
                file=sys.stderr,
            )
            return 2
        print(f"engage watch: following newest run: {engagement_dir}")

    interval = getattr(args, "interval", 2)
    WatchApp(engagement_dir, interval).run()
    return 0
