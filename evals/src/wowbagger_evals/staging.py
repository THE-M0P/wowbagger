"""Engagement staging: workspace copies, live-workspace prewarm, artifact collection.

Moved verbatim out of engage.py (refactor R-01) — log strings and behaviour are
byte-identical; the "[engage]" prefix is kept so captured output matches the
pre-move module. common.py holds EngageError/now_iso/count_llm_turns so this
module stays cycle-free.
"""

from __future__ import annotations

import contextlib
import difflib
import json
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from wowbagger_evals.common import EngageError
from wowbagger_evals.common import count_llm_turns as _count_llm_turns
from wowbagger_evals.common import now_iso


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


# NOTE (R-04): bountybench.py has a sibling stage_engagement — the divergence is
# intentional (bb stages bench-specific files and defaults the pack); do not blind-merge.
def _render_specialist_catalog(specialist_pack: Path) -> str | None:
    """Render a compact catalog of every specialist in the pack.

    Rendered fresh from the pack's ``specialists.json`` on every stage, so a newly
    added specialist appears automatically — the surface-triage specialist maps the
    observed surface onto whatever the manifest currently holds. Returns ``None``
    when the pack has no readable ``specialists.json``; the catalog is optional and
    staging simply skips it in that case (never a hard failure).
    """
    manifest_path = specialist_pack / "specialists.json"
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(manifest, dict):
        return None

    lines = [
        "# Specialist Catalog",
        "",
        "Every specialist in this pack, the domain it covers, and the surface signals",
        "it is dispatched on. Map the target's observed surface onto this list: record",
        "the signals that are present, and report which specialists they point to.",
        "",
    ]
    for key, entry in manifest.items():
        if not isinstance(entry, dict):
            continue
        desc = entry.get("description", "")
        spec = entry.get("trigger_spec")
        parts: list[str] = []
        if isinstance(spec, dict):
            if spec.get("always"):
                parts.append("always — runs first, no signal required")
            for field, label in (
                ("any", "any of"),
                ("all", "all of"),
                ("none", "excluded if any of"),
            ):
                sigs = spec.get(field) or []
                if sigs:
                    parts.append(f"{label}: {', '.join(sigs)}")
            dep = spec.get("depends_on") or []
            if dep:
                parts.append(f"after: {', '.join(dep)}")
        triggers = "; ".join(parts) if parts else (entry.get("triggers") or "manual")
        lines.append(f"- **{key}** — {desc}")
        lines.append(f"  - dispatched on: {triggers}")
    lines.append("")
    return "\n".join(lines)


def stage_engagement(
    source_dir: Path,
    staged: Path,
    *,
    audit_mode: bool = False,
    specialist_pack: Path,
) -> None:
    source_dir = source_dir.expanduser().resolve()
    staged.mkdir(parents=True, exist_ok=True)
    templates = specialist_pack / "templates"

    master = source_dir / "master-report.md"
    if master.is_file():
        shutil.copy2(master, staged / "master-report.md")
    else:
        t = templates / "master-report.md"
        if t.is_file():
            shutil.copy2(t, staged / "master-report.md")

    if audit_mode:
        additions = source_dir / "run-additions.md"
        if additions.is_file():
            shutil.copy2(additions, staged / "run-additions.md")
    else:
        t = templates / "run-additions.md"
        if t.is_file():
            shutil.copy2(t, staged / "run-additions.md")

    app_model = source_dir / "app-model.md"
    if app_model.is_file():
        shutil.copy2(app_model, staged / "app-model.md")

    # surface.json is the append-only signal log the orchestrator matches against.
    # Stage the existing log in so the specialist can read prior events and append
    # to it (never rewrite from scratch).
    surface = source_dir / "surface.json"
    if surface.is_file():
        shutil.copy2(surface, staged / "surface.json")

    # The specialist catalog is rendered fresh from the pack manifest on every
    # stage, so a newly added specialist appears automatically. surface-triage
    # reads it to map the observed surface onto specialist domains.
    catalog = _render_specialist_catalog(specialist_pack)
    if catalog is not None:
        (staged / "specialist-catalog.md").write_text(catalog, encoding="utf-8")

    staged.chmod(staged.stat().st_mode | 0o777)
    for f in staged.iterdir():
        if f.is_file():
            f.chmod(f.stat().st_mode | 0o666)


def _patch_turn_count(additions_path: Path, run_dir: Path) -> None:
    """Replace the 'Explorer turns used' placeholder with the real LLM turn count.

    ``run_dir`` is the run's own directory (where strix_runs/ lives) — in
    persistent-sandbox mode the staged workspace is NOT under it, so the
    caller must pass the run dir explicitly rather than deriving it from the
    staging path.
    """
    turn_count = _count_llm_turns(run_dir)
    if turn_count == 0:
        return
    text = additions_path.read_text(encoding="utf-8")
    patched = re.sub(
        r"(Explorer turns used:\s*).*",
        rf"\g<1>{turn_count} (adapter-counted)",
        text,
        count=1,
    )
    if patched != text:
        additions_path.write_text(patched, encoding="utf-8")


# NOTE (R-04): bountybench.py has a simpler sibling (no 3-way master-report merge —
# bench runs never have parallel chains); the divergence is intentional.
def collect_engagement_artifacts(plan: dict[str, Any]) -> None:
    engagement_dir = Path(str(plan["engagement_dir"]))
    staged = Path(str(plan["staged_engagement_dir"]))
    audit_mode = plan.get("audit_mode", False)
    engagement_dir.mkdir(parents=True, exist_ok=True)
    # surface.json (append-only signal log) rides back out regardless of mode. The
    # staged copy is the engagement log plus anything this run appended; sequential
    # dispatch guarantees no concurrent writer, so a copy-back is safe.
    surface = staged / "surface.json"
    if surface.is_file():
        shutil.copy2(surface, engagement_dir / "surface.json")
    if audit_mode:
        updated_master = staged / "master-report.md"
        if updated_master.is_file():
            dest = engagement_dir / "master-report.md"
            base_file = staged / ".merge-base-master.md"
            if not (base_file.is_file() and dest.is_file()):
                # No merge base (first round) or no on-disk report yet — plain copy.
                shutil.copy2(updated_master, dest)
            else:
                # Parallel chains may have modified the shared master report
                # since this one staged its copy — 3-way merge instead of
                # last-writer-wins. Sequential runs take the fast paths below
                # (their on-disk copy still equals the staging base).
                base_t = base_file.read_text(encoding="utf-8")
                ours_t = updated_master.read_text(encoding="utf-8")
                with _MASTER_MERGE_LOCK:
                    # Read + decide + write all under the lock so two parallel
                    # chains can't interleave read-merge-write and clobber each other.
                    theirs_now = dest.read_text(encoding="utf-8")
                    if ours_t == base_t:
                        # This run left the master report untouched — keep what's
                        # on disk (a concurrent chain's edits), don't copy base over it.
                        pass
                    elif theirs_now == base_t:
                        # Only we changed it — plain copy (sequential fast path).
                        shutil.copy2(updated_master, dest)
                    elif theirs_now != ours_t:
                        merged = _three_way_merge(base_t, ours_t, theirs_now)
                        if merged != theirs_now:
                            dest.write_text(merged, encoding="utf-8")
    else:
        additions = staged / "run-additions.md"
        if additions.is_file():
            dest = engagement_dir / "run-additions.md"
            shutil.copy2(additions, dest)
            if plan.get("manifest_file"):
                _patch_turn_count(dest, Path(str(plan["manifest_file"])).parent)
        app_model = staged / "app-model.md"
        if app_model.is_file():
            shutil.copy2(app_model, engagement_dir / "app-model.md")


def _prepare_live_workspace(staged: Path) -> None:
    """Reset the live staging dir in place, preserving the directory inode.

    The persistent container holds a bind mount on this directory, so the
    directory itself must not be replaced — only its contents cleared — or the
    mount would keep pointing at the old (unlinked) inode.
    """
    if staged.is_dir():
        for child in staged.iterdir():
            try:
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
            except OSError:
                _log(f"warning: could not clear {child.name} from live workspace")
    else:
        staged.mkdir(parents=True, exist_ok=True)


def _manifest_status(run_dir: Path) -> str | None:
    """Read the plan manifest's status ('planned'/'completed'/'failed'), if any."""
    manifest = run_dir / "manifest.json"
    if not manifest.is_file():
        return None
    try:
        return json.loads(manifest.read_text(encoding="utf-8")).get("status")
    except (OSError, json.JSONDecodeError):
        return None


# Guards concurrent master-report writes when parallel specialist chains copy
# their results back into the shared engagement dir.
_MASTER_MERGE_LOCK = threading.Lock()

# Guards the live workspace: the speculative pre-warm thread and a run's own
# inline staging must never wipe/copy at the same time.
_STAGING_LOCK = threading.Lock()


def _live_workspace_path(
    engagement_dir: Path, common_kwargs: dict[str, Any], leaf: str
) -> Path:
    """Stable bind-mounted staging dir for persistent-sandbox runs.

    ``<engagement>/<ns>/<leaf>`` where ``ns`` defaults to ``live`` and parallel
    specialist chains namespace it per specialist (each gets its own container +
    live dir). The named wrappers below pin ``leaf`` so the sandbox mount is
    canonical regardless of what the user named their source.
    """
    ns = common_kwargs.get("stage_namespace") or "live"
    return engagement_dir / ns / leaf


def _live_staged_path(engagement_dir: Path, common_kwargs: dict[str, Any]) -> Path:
    """Stable bind-mounted engagement-workspace staging dir.

    The final path element is always ``engagement`` so callers can treat the
    result as a workspace root regardless of namespace.
    """
    return _live_workspace_path(engagement_dir, common_kwargs, "engagement")


def _live_codebase_path(engagement_dir: Path, common_kwargs: dict[str, Any]) -> Path:
    """Stable bind-mounted codebase staging dir.

    The final path element is always ``codebase`` so the sandbox mount is
    canonically ``/workspace/codebase`` and every specialist profile can rely
    on it.
    """
    return _live_workspace_path(engagement_dir, common_kwargs, "codebase")


def _live_artifact_path(engagement_dir: Path, common_kwargs: dict[str, Any]) -> Path:
    """Stable bind-mounted artifact staging dir.

    The final path element is always ``artifact`` so the sandbox mount is
    canonically ``/workspace/artifact`` and the decompile-style specialists can
    rely on it.
    """
    return _live_workspace_path(engagement_dir, common_kwargs, "artifact")


def _stage_source(
    source: Path, staged: Path, *, as_file: bool = False, wipe: bool = True
) -> Path:
    """Copy ``source`` into ``staged`` and return ``staged``.

    The shared staging primitive behind :func:`_stage_codebase` (tree copy,
    ``as_file=False``) and :func:`_stage_artifact` (single file wrapped in the
    staged dir, ``as_file=True``).

    ``wipe=True`` (non-persistent runs) removes any stale copy first.
    ``wipe=False`` (persistent runs) copies in place so the adopted
    container's bind-mount inode survives across rounds.
    """
    source = source.expanduser().resolve()
    if as_file:
        if not source.is_file():
            raise EngageError(f"artifact file not found: {source}")
    elif not source.is_dir():
        raise EngageError(f"codebase directory not found: {source}")
    staged = staged.expanduser().resolve()
    staged.parent.mkdir(parents=True, exist_ok=True)
    if wipe and staged.exists():
        shutil.rmtree(staged)
    if as_file:
        staged.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, staged / source.name)
        return staged
    ignore = shutil.ignore_patterns(
        ".git", ".agents", ".codex", "__pycache__", ".pytest_cache"
    )
    shutil.copytree(source, staged, symlinks=True, ignore=ignore, dirs_exist_ok=True)
    return staged


def _stage_codebase(source: Path, staged: Path, *, wipe: bool) -> Path:
    """Copy ``source`` into a directory named ``codebase`` and return it.

    The sandbox mounts ``--target <dir>`` at ``/workspace/<basename(dir)>``, so
    staging into a directory literally named ``codebase`` is what makes the
    in-sandbox path canonically ``/workspace/codebase`` regardless of what the
    user named their codebase directory. Same ignore list as bountybench's
    ``stage_codebase`` (.git/.agents/.codex/__pycache__/.pytest_cache).

    ``wipe=True`` (non-persistent runs) removes any stale copy first. ``wipe
    =False`` (persistent runs) copies in place with ``dirs_exist_ok`` so the
    adopted container's bind-mount inode survives across rounds.
    """
    return _stage_source(source, staged, as_file=False, wipe=wipe)


def _stage_artifact(source: Path, staged: Path, *, wipe: bool) -> Path:
    """Wrap a single artifact file in a directory and return that directory.

    strix's ``--target`` only mounts directories — a bare file (``.apk``,
    firmware blob) raises "Path exists but is not a directory" — so the artifact
    is wrapped in a directory. The file lands at ``<staged>/<basename>``, which
    the sandbox sees as ``/workspace/artifact/<basename>``.

    ``wipe=True`` (non-persistent runs) removes any stale copy first.
    ``wipe=False`` (persistent runs) copies into the existing dir so the adopted
    container's bind-mount inode survives across rounds.
    """
    return _stage_source(source, staged, as_file=True, wipe=wipe)


def _stage_gen_path(staged: Path) -> Path:
    """Staging-generation counter, kept OUTSIDE the wiped live workspace.

    Lives in the parent of the live dir (which _prepare_live_workspace never
    touches) so it survives workspace resets. Used to tell the speculative
    pre-warm thread that a run already staged the workspace itself.
    """
    return staged.parent / ".stage-gen"


def _read_stage_gen(staged: Path) -> int:
    try:
        return int(_stage_gen_path(staged).read_text(encoding="utf-8").strip() or 0)
    except (OSError, ValueError):
        return 0


def _stage_live_workspace(
    engagement_dir: Path,
    staged: Path,
    specialist_pack: Path,
    *,
    audit_mode: bool,
    expected_gen: int | None = None,
) -> bool:
    """Wipe the live workspace in place and re-stage it (under the staging lock).

    Returns False without touching the workspace when ``expected_gen`` is given
    and the generation counter has moved past it — i.e. a run already staged
    this workspace, so wiping it would clobber the agent's in-flight work.
    """
    with _STAGING_LOCK:
        if expected_gen is not None and _read_stage_gen(staged) > expected_gen:
            return False
        _prepare_live_workspace(staged)
        stage_engagement(
            engagement_dir,
            staged,
            audit_mode=audit_mode,
            specialist_pack=specialist_pack,
        )
        # Snapshot of the master report as staged — the merge base for the
        # 3-way merge when this run's artifacts are collected back. Only when
        # the engagement already has a master report; a first-round dry chain
        # has nothing to merge against yet.
        src_master = engagement_dir / "master-report.md"
        if src_master.is_file():
            shutil.copy2(src_master, staged / ".merge-base-master.md")
        return True


def _prewarm_next_round(
    *,
    wait_dir: Path,
    engagement_dir: Path,
    staged: Path,
    specialist_pack: Path,
    done: threading.Event | None = None,
) -> None:
    """Speculative pre-warm (§8.5): stage the next round's workspace early.

    Runs in a daemon thread alongside the current round's tail end. Waits for
    the current round's manifest to reach a terminal status (which happens
    after its artifacts were collected back into the engagement dir), then
    wipes and re-stages the live workspace for the next explore. The next run
    sees the .staged-ahead marker and skips its own wipe+copy, hiding that
    work off the inter-round critical path. All failures are swallowed —
    worst case the next round stages inline as before.

    The staging-generation counter keeps a timed-out join from racing: if the
    run staged inline while this thread was away, the counter has moved past
    the value captured at start, so the wipe is skipped and no stale marker is
    left for the following round to consume.

    Sets ``done`` (when given) on exit — success, skip, or failure — so the
    chain loop can wait for completion deterministically instead of guessing
    with a fixed join timeout (see _join_prewarm).
    """
    try:
        my_gen = _read_stage_gen(staged)
        for _ in range(240):  # up to 2 minutes
            if _manifest_status(wait_dir) in ("completed", "failed"):
                break
            time.sleep(0.5)
        if not _stage_live_workspace(
            engagement_dir,
            staged,
            specialist_pack,
            audit_mode=False,
            expected_gen=my_gen,
        ):
            _log("pre-warm: run already staged this workspace — skipping wipe")
            return
        (staged / ".staged-ahead").write_text(now_iso(), encoding="utf-8")
        if _read_stage_gen(staged) > my_gen:
            # The run staged inline while we were finishing — drop our marker
            # so the next round doesn't consume a stale one.
            with contextlib.suppress(OSError):
                (staged / ".staged-ahead").unlink()
            _log("pre-warm: run staged meanwhile — marker dropped")
    except Exception as exc:  # noqa: BLE001 — best-effort pre-warm
        _log(f"pre-warm: staging failed ({exc}) — next round will stage inline")
    finally:
        if done is not None:
            done.set()


def _start_prewarm(
    *,
    wait_dir: Path,
    engagement_dir: Path,
    common_kwargs: dict[str, Any],
    specialist_pack: Path,
) -> threading.Thread | None:
    """Launch the speculative pre-warm thread (persistent-sandbox mode only).

    The thread exposes its completion via ``t.prewarm_done`` so the chain
    loop can wait for it deterministically instead of racing a fixed timeout
    (see _join_prewarm).
    """
    if not common_kwargs.get("session_key"):
        return None
    done = threading.Event()
    t = threading.Thread(
        target=_prewarm_next_round,
        kwargs={
            "wait_dir": wait_dir,
            "engagement_dir": engagement_dir,
            "staged": _live_staged_path(engagement_dir, common_kwargs),
            "specialist_pack": specialist_pack,
            "done": done,
        },
        daemon=True,
    )
    t.prewarm_done = done  # type: ignore[attr-defined]
    t.start()
    return t


def _join_prewarm(t: threading.Thread, budget: float = 60.0) -> bool:
    """Wait for a pre-warm thread — observably, not by a fixed guess.

    ``t.prewarm_done`` is set when the thread finishes (staged, skipped, or
    failed). It is already set in the common case — the pre-warm completes
    while the round's audit is still running, because its wait loop is keyed
    on the manifest going terminal — so this returns without waiting at all.
    Otherwise it blocks up to ``budget`` seconds; a straggler past the budget
    is safe to outlive the wait (the staging-generation token makes it skip
    the wipe and drop a stale marker), so the chain proceeds instead of
    blocking on a slow disk.

    Returns True when the thread had finished.
    """
    done: threading.Event | None = getattr(t, "prewarm_done", None)
    if done is not None:
        return done.wait(budget)
    t.join(budget)
    return not t.is_alive()


def _three_way_merge(base: str, ours: str, theirs: str) -> str:
    """Line-based 3-way merge of two edits made against a common base.

    Used when two parallel specialist chains both modified master-report.md
    from the same starting content. Edits to disjoint regions are kept as-is;
    identical edits collapse to one; genuinely conflicting edits (same region,
    different text) keep both blocks, ours first. Good enough for markdown
    reports where specialists mostly append to different sections.
    """
    b = base.splitlines()
    o = ours.splitlines()
    t = theirs.splitlines()

    def edits(lines: list[str]) -> list[tuple[int, int, list[str]]]:
        sm = difflib.SequenceMatcher(None, b, lines, autojunk=False)
        out: list[tuple[int, int, list[str]]] = []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag != "equal":
                out.append((i1, i2, lines[j1:j2]))
        return out

    events: list[tuple[int, int, list[str]]] = []
    for i1, i2, repl in edits(o):  # ours first on ties
        events.append((i1, i2, repl))
    for i1, i2, repl in edits(t):
        events.append((i1, i2, repl))
    events.sort(key=lambda e: (e[0], e[1]))

    result: list[str] = []
    pos = 0
    idx = 0
    group_start = 0
    while idx < len(events):
        start, end, repl = events[idx]
        if start < pos:
            # Starts inside a region already replaced by an earlier event —
            # treat as an additional block at that spot.
            if repl not in result[-len(repl) :] if repl else False:
                result.extend(repl)
            idx += 1
            continue
        result.extend(b[pos:start])
        # Conflict group: every event whose base range overlaps this one, plus
        # pure insertions sitting on the same boundary (zero-width ranges at
        # an identical position are a conflict, not a sequence).
        group_start = start
        group_end = end
        j = idx + 1
        while j < len(events):
            s2, e2, _ = events[j]
            if s2 < group_end or (s2 == group_end and group_end == group_start):
                group_end = max(group_end, e2)
                j += 1
            else:
                break
        seen: list[list[str]] = []
        for _, _, g_repl in events[idx:j]:
            if g_repl not in seen:  # identical edits collapse
                seen.append(g_repl)
        for g_repl in seen:
            result.extend(g_repl)
        pos = group_end
        idx = j
    result.extend(b[pos:])
    trailing = (
        "\n"
        if (base.endswith("\n") or ours.endswith("\n") or theirs.endswith("\n"))
        else ""
    )
    return "\n".join(result) + trailing


def _bump_stage_gen(staged: Path) -> None:
    """Record that a run staged/consumed the live workspace itself."""
    with contextlib.suppress(OSError):
        _stage_gen_path(staged).write_text(
            str(_read_stage_gen(staged) + 1), encoding="utf-8"
        )
