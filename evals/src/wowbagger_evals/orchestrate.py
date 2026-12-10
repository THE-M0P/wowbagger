"""Coordinator LLM calls, chain state, specialist-pack assembly, orchestration.

Moved verbatim out of engage.py (refactor R-01) — log strings and behaviour are
byte-identical; the "[engage]" prefix is kept so captured output matches the
pre-move module. The one semantic addition: run_orchestrate lazily imports
run_chain from engage.py (engage imports this module, so a top-level import
would cycle).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

from wowbagger_evals.common import EngageError
from wowbagger_evals.common import PAUSE_STOP_RC as _PAUSE_STOP_RC
from wowbagger_evals.common import default_engagement_dir as _default_engagement_dir
from wowbagger_evals.common import is_paused as _is_paused
from wowbagger_evals.common import notify as _notify
from wowbagger_evals.common import now_iso
from wowbagger_evals.common import pause_token_path as _pause_token_path
from wowbagger_evals.common import save_resume_recipe as _save_resume_recipe
from wowbagger_evals.config import RUNS_DIR as _RUNS_DIR
from wowbagger_evals.config import SPECIALIST_PACK as _DEFAULT_SPECIALIST_PACK
from wowbagger_evals.sandbox import _resolve_specialist_image
from wowbagger_evals.specialist_matching import (
    fold_surface_events,
    is_candidate,
    load_trigger_spec,
    rank_candidates,
)
from wowbagger_evals.staging import _manifest_status


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


def _chain_state_entry(state: dict[str, Any], chain_key: str) -> dict[str, Any]:
    chains = state.setdefault("run_chains", {})
    if not isinstance(chains, dict):
        state["run_chains"] = chains = {}
    entry = chains.get(chain_key)
    if not isinstance(entry, dict):
        chains[chain_key] = entry = {}
    return entry


def _save_run_chain_state(
    engagement_dir: Path,
    state: dict[str, Any],
    chain_key: str,
    *,
    completed_rounds: int,
    dry_streak: int,
    last_run_label: str | None,
    last_phase: str | None,
    timings: list[dict[str, Any]] | None = None,
) -> None:
    with _CHAIN_STATE_LOCK:
        entry = _chain_state_entry(state, chain_key)
        entry["completed_rounds"] = completed_rounds
        entry["dry_streak"] = dry_streak
        entry["last_run_label"] = last_run_label
        entry["last_phase"] = last_phase
        if timings is not None:
            entry["phase_timings"] = timings
        _save_chain_state(engagement_dir, state)


# Guards chain-state.json: parallel chains share one file in one process.
_CHAIN_STATE_LOCK = threading.Lock()

# Parallel chains share one process; allocate run numbers under a lock so two
# chains can't pick the same run-NNN label.
_RUN_NUMBER_LOCK = threading.Lock()


def _allocate_run_number(engagement_dir: Path, minimum: int = 1) -> int:
    """Next free run number (at least ``minimum``), allocated atomically across
    parallel chains.

    The explore dir is created inside the lock under the FINAL number, so the
    reservation matches the label the caller will use — a resumed chain whose
    recorded round count exceeds the dirs on disk gets a number that is both
    reserved and correct.
    """
    with _RUN_NUMBER_LOCK:
        n = max(_next_run_number(engagement_dir), minimum)
        (engagement_dir / f"run-{n:03d}-explore").mkdir(parents=True, exist_ok=True)
        return n


def _latest_incomplete_audit(engagement_dir: Path) -> str | None:
    """Return the run label to resume auditing for, or None.

    Scans run dirs newest-first for the latest round whose explore completed.
    If that round is also the latest one overall, its audit must be missing or
    failed for it to be a resume point — a fully-done latest round means the
    chain finished cleanly. If a *later* round's explore is incomplete/failed,
    the chain died mid-flight: the last completed explore is the resume point
    (its audit is re-run, idempotently), even if that audit had completed —
    the chain clearly didn't finish. Returns None when no explore ever
    completed (a fresh explore with the next run number is the right move).
    """
    if not engagement_dir.is_dir():
        return None
    max_n = 0
    for d in engagement_dir.iterdir():
        m = re.match(r"run-(\d+)-(explore|audit)$", d.name)
        if d.is_dir() and m:
            max_n = max(max_n, int(m.group(1)))
    for n in range(max_n, 0, -1):
        if _manifest_status(engagement_dir / f"run-{n:03d}-explore") != "completed":
            continue  # this round's explore never completed — chain died here or later
        label = f"run-{n:03d}"
        if (
            n == max_n
            and _manifest_status(engagement_dir / f"{label}-audit") == "completed"
        ):
            return None  # latest round fully done — nothing to resume
        return label
    return None


def _next_run_number(engagement_dir: Path) -> int:
    """Scan existing run-NNN-explore dirs to get the next run number."""
    max_n = 0
    if engagement_dir.is_dir():
        for d in engagement_dir.iterdir():
            if d.is_dir():
                m = re.match(r"run-(\d+)-explore$", d.name)
                if m:
                    try:
                        max_n = max(max_n, int(m.group(1)))
                    except ValueError:
                        max_n = max(max_n, 0)
    return max_n + 1


def _load_specialists_json(specialist_pack: Path) -> dict[str, Any]:
    path = specialist_pack / "specialists.json"
    if not path.is_file():
        raise EngageError(
            f"specialists.json not found in specialist pack: {specialist_pack}\n"
            f"  Create {path} — see ~/ai-lab/docs/runbooks/engage-pipeline-plan.md Phase 5."
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EngageError(f"could not read {path}: {exc}") from exc


# NOTE (R-04): watch.py has a lenient sibling (returns {} instead of raising on corrupt
# state — the TUI must not crash); the divergence is intentional.
def _load_chain_state(engagement_dir: Path) -> dict[str, Any]:
    path = engagement_dir / "chain-state.json"
    if path.is_file():
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise EngageError(
                f"corrupt chain state {path}: {exc} — delete the file to start fresh"
            ) from exc
        if not isinstance(state, dict):
            raise EngageError(
                f"corrupt chain state {path}: expected an object — delete the file to start fresh"
            )
        return state
    return {
        "exhausted": [],
        "current": None,
        "rounds_by_specialist": {},
        "started_at": now_iso(),
        "updated_at": now_iso(),
    }


def _save_chain_state(engagement_dir: Path, state: dict[str, Any]) -> None:
    # Merge over what's currently on disk: parallel chains each hold a private
    # state dict, and a plain overwrite would drop the other chain's keys.
    path = engagement_dir / "chain-state.json"
    if path.is_file():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(existing, dict):
                merged = {**existing, **state}
                for key in ("exhausted", "rounds_by_specialist", "run_chains"):
                    a, b = existing.get(key), state.get(key)
                    if isinstance(a, dict) and isinstance(b, dict):
                        merged[key] = {**a, **b}
                    elif isinstance(a, list) and isinstance(b, list):
                        # Union of exhausted-specialist lists: nothing is ever
                        # un-exhausted, so order-preserving dedupe is safe.
                        merged[key] = list(dict.fromkeys(a + b))
                state = merged
        except (OSError, json.JSONDecodeError):
            pass  # unreadable prior state — our write wins
    state["updated_at"] = now_iso()
    path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _make_specialist_pack(
    base_pack: Path, specialist_key: str, entry: dict, tmpdir: Path
) -> Path:
    """Create a temp pack with the specialist's profiles as the standard filenames.

    stage_engagement expects profiles/engagement-explore.md and profiles/audit-verify.md
    — this mapping lets run_chain work without modification.
    """
    pack_dir = tmpdir / specialist_key
    profiles_dir = pack_dir / "profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(base_pack / entry["explorer"], profiles_dir / "engagement-explore.md")
    shutil.copy2(base_pack / entry["auditor"], profiles_dir / "audit-verify.md")

    # Carry the manifest so stage_engagement can render the specialist catalog
    # (surface-triage maps the observed surface onto it). Without it the temp pack
    # has no specialists.json and the catalog is silently skipped.
    manifest_src = base_pack / "specialists.json"
    if manifest_src.is_file():
        shutil.copy2(manifest_src, pack_dir / "specialists.json")

    templates_src = base_pack / "templates"
    if templates_src.is_dir():
        shutil.copytree(templates_src, pack_dir / "templates", dirs_exist_ok=True)

    return pack_dir


def _extract_leads_section(report: str) -> str:
    """Return the content of the ## Leads section, or empty string if absent."""
    import re

    m = re.search(r"## Leads\n(.*?)(?=\n## |\Z)", report, re.DOTALL)
    return m.group(1).strip() if m else ""


def _compute_coverage_gaps(
    master_report: str,
    manifest: dict,
    available: list[str],
) -> dict[str, list[str]]:
    """Return untested covers items per available specialist.

    A covers item is considered tested only if its full phrase appears verbatim
    in the ruled-out section, or every significant word (>=5 chars) in it does.
    Everything else is untested — the specialist still has value on this target.
    """
    import re

    m = re.search(r"## Ruled Out\n(.*?)(?=\n## |\Z)", master_report, re.DOTALL)
    ruled_out = m.group(1).lower() if m else ""

    gaps: dict[str, list[str]] = {}
    for key in available:
        covers = manifest[key].get("covers", [])
        untested = []
        for cover in covers:
            cover_lower = cover.lower()
            if cover_lower in ruled_out:
                continue
            words = [w for w in re.split(r"\W+", cover_lower) if len(w) >= 5]
            if words and all(w in ruled_out for w in words):
                continue
            untested.append(cover)
        if untested:
            gaps[key] = untested
    return gaps


def _compute_candidates(
    manifest: dict,
    engagement_dir: Path,
    master_report: str,
    available: list[str],
    exhausted: list[str],
) -> tuple[list[tuple[str, list[str], str]], set[str]]:
    """Compute the candidate specialists for the next run.

    For each available, non-exhausted specialist:

    * if it carries a structured ``trigger_spec``, match it against the detected
      surface signals (``surface.json``) via :func:`is_candidate`;
    * otherwise (a legacy free-text specialist) fall back to the coverage-gap
      heuristic — include it only if it still has untested ``covers`` items.

    Returns ``(candidates, detected)``. Each candidate is a
    ``(specialist_key, matched_signals, source)`` triple where ``source`` is
    ``"structured"`` or ``"legacy"``. ``detected`` is the folded surface-signal set
    (empty when no surface.json exists yet).
    """
    surface_path = engagement_dir / "surface.json"
    detected: set[str] = set()
    if surface_path.is_file():
        try:
            detected = fold_surface_events(
                json.loads(surface_path.read_text(encoding="utf-8"))
            )
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            detected = set()

    # Legacy fallback: coverage-gap heuristic for specialists without a spec.
    legacy_gaps = _compute_coverage_gaps(master_report, manifest, available)

    candidates: list[tuple[str, list[str], str]] = []
    for key in available:
        if key in exhausted:
            continue
        entry = manifest.get(key, {})
        spec = None
        if entry.get("trigger_spec") is not None:
            try:
                spec = load_trigger_spec(entry)
            except ValueError:
                spec = None
        if spec is not None:
            relevant, matched = is_candidate(spec, detected)
            if relevant:
                candidates.append((key, matched, "structured"))
        elif legacy_gaps.get(key):
            candidates.append((key, [], "legacy"))
    return candidates, detected


def _build_coordinator_prompt(
    master_report: str,
    manifest: dict,
    available: list[str],
    exhausted: list[str],
    candidates: list[tuple[str, list[str], str]],
    detected: set[str],
    batch_limit: int = 1,
) -> str:
    leads = _extract_leads_section(master_report)
    leads_block = (
        (f"Open leads from last specialist:\n<leads>\n{leads}\n</leads>\n\n")
        if leads
        else ""
    )

    exhausted_str = ", ".join(exhausted) if exhausted else "none"
    available_str = ", ".join(available) if available else "none"
    detected_str = ", ".join(sorted(detected)) if detected else "(none detected yet)"

    # Candidate block: structure-matched specialists with their evidence, ranked
    # most-relevant first. The evidence is the audit trail for WHY each is a candidate.
    if candidates:
        ranked = rank_candidates([(k, e) for k, e, _ in candidates])
        source_of = {k: s for k, _, s in candidates}
        cand_lines = []
        for key, evidence in ranked:
            src = source_of.get(key, "structured")
            if evidence:
                cand_lines.append(
                    f"  {key} — matched signals: {', '.join(evidence)} [{src}]"
                )
            else:
                cand_lines.append(
                    f"  {key} — no structured match; evaluate manually [{src}]"
                )
        candidate_block = (
            "Candidate specialists — matched deterministically against the target's observed\n"
            "surface signals (the evidence is WHY each is a candidate):\n"
            + "\n".join(cand_lines)
            + "\n\n"
        )
    else:
        candidate_block = (
            "No specialist matched the observed surface signals. You may still add one with\n"
            "justification if the runbook or open leads point to a domain not yet covered.\n\n"
        )

    if batch_limit > 1:
        selection = (
            f"Pick up to {batch_limit} specialists whose domains are most relevant to this "
            f"target's observed surface and open leads, AND that can safely run IN PARALLEL: "
            f"disjoint surfaces, no shared test accounts, no interfering state-changing requests.\n\n"
            f"You may pick any specialist in the available list, not only the candidates, if you "
            f"can justify it — but never one already exhausted.\n\n"
            f"Return 'done' ONLY if no further specialist is warranted: every remaining "
            f"specialist's domain is already covered or clearly absent from this target.\n\n"
            f'Return at most {batch_limit} specialist keys (e.g. "authz"), one per line, '
            f'or the single word "done". No explanations, no punctuation.'
        )
    else:
        selection = (
            "Pick the single most relevant specialist to run next, based on the target's "
            "observed surface signals and the engagement's open leads. Prefer candidates whose "
            "matched signals overlap confirmed findings or open leads.\n\n"
            "You may instead name ANY specialist in the available list (even one not in the "
            "candidate list) if you can justify it — but never one already exhausted.\n\n"
            "Return 'done' ONLY if no further specialist is warranted: every remaining "
            "specialist's domain is already covered or clearly absent from this target.\n\n"
            'Return ONLY the specialist key (e.g. "authz") or "done". '
            "One word, no explanation, no punctuation."
        )

    return (
        f"You are a security research coordinator deciding which specialist(s) to run next "
        f"on a penetration testing engagement.\n\n"
        f"Specialists already exhausted (do NOT pick these): {exhausted_str}\n\n"
        f"All available specialists (you may pick any of these, or add one with justification): "
        f"{available_str}\n\n"
        f"Surface signals detected on the target so far:\n<signals>\n{detected_str}\n</signals>\n\n"
        f"{candidate_block}"
        f"{leads_block}"
        f"Full engagement report (findings, ruled-out surfaces, session history — for context):\n"
        f"<report>\n{master_report}\n</report>\n\n"
        f"{selection}"
    )


def _coordinator_llm_raw(prompt: str, args: argparse.Namespace) -> str:
    """Dispatch a coordinator prompt to the configured LLM and return raw text."""
    model = getattr(args, "coordinator_llm", None) or args.llm
    if not model:
        raise EngageError("coordinator needs a model: set --llm or --coordinator-llm")
    api_key = (
        args.llm_api_key
        or os.environ.get("LLM_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY")
    )
    api_base = args.llm_api_base or os.environ.get("LLM_API_BASE")
    if api_base:
        return _llm_openai_compat(model, prompt, api_base, api_key or "placeholder")
    # LiteLLM-style "provider/model" ids: the direct Anthropic API wants the
    # bare model name, and "anthropic/claude-..." is still a Claude model.
    bare_model = model.split("/", 1)[-1]
    if bare_model.startswith("claude-"):
        if not api_key:
            raise EngageError(
                "coordinator: set LLM_API_KEY or ANTHROPIC_API_KEY for direct Anthropic calls, "
                "or set --llm-api-base to route through a proxy"
            )
        return _llm_anthropic(bare_model, prompt, api_key)
    raise EngageError(f"coordinator: set --llm-api-base for non-Claude model {model!r}")


def _llm_post_json(url: str, body: bytes, headers: dict[str, str]) -> dict:
    """POST JSON to an http(s) endpoint and return the parsed response."""
    scheme = urlparse(url).scheme
    if scheme not in ("http", "https"):
        raise EngageError(f"unsupported URL scheme for LLM endpoint: {scheme!r}")
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=600) as resp:  # noqa: S310
        raw = resp.read()
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise EngageError(f"LLM endpoint returned invalid JSON: {exc}") from exc


def _llm_anthropic(model: str, prompt: str, api_key: str) -> str:
    body = json.dumps(
        {
            "model": model,
            "max_tokens": 2048,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode()
    data = _llm_post_json(
        "https://api.anthropic.com/v1/messages",
        body,
        {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    return data["content"][0]["text"]


def _llm_openai_compat(model: str, prompt: str, api_base: str, api_key: str) -> str:
    url = f"{api_base.rstrip('/')}/chat/completions"
    body = json.dumps(
        {
            "model": model,
            "max_tokens": 2048,
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode()
    data = _llm_post_json(
        url,
        body,
        {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    return data["choices"][0]["message"]["content"]


# Reasoning models wrap their scratchpad in a think block before the answer:
# Qwen3 emits “think” … /think” (curly quotes) while others emit <think>…</think>.
# Strip either flavor before parsing the specialist key — otherwise the first
# token is the tag itself, never a valid name, and the choice silently collapses
# to 'done'.
_THINK_BLOCK_RE = re.compile(
    r"[\u201c\u003c]think[\u201d\u003e]?.*?[\u201c\u003c]/think[\u201d\u003e]",
    re.DOTALL,
)


def _coordinator_call(
    master_report: str,
    manifest: dict,
    available: list[str],
    exhausted: list[str],
    args: argparse.Namespace,
    engagement_dir: Path,
) -> str:
    model = getattr(args, "coordinator_llm", None) or args.llm
    candidates, detected = _compute_candidates(
        manifest, engagement_dir, master_report, available, exhausted
    )
    prompt = _build_coordinator_prompt(
        master_report, manifest, available, exhausted, candidates, detected
    )
    _log(
        f"coordinator: calling {model} ({len(available)} available, "
        f"{len(candidates)} candidate(s) matched)"
    )
    try:
        raw = _coordinator_llm_raw(prompt, args)
    except EngageError:
        raise
    except Exception as exc:
        _log(f"coordinator LLM call failed: {exc} — treating as 'done'")
        return "done"

    # Strip think blocks emitted by reasoning models (see _THINK_BLOCK_RE).
    clean = _THINK_BLOCK_RE.sub("", raw).strip()
    key = clean.lower().split()[0].strip(".,;\"'") if clean else "done"
    if key not in available and key != "done":
        _log(
            f"coordinator returned unknown key {key!r} (raw: {str(raw)[:80]!r}) — treating as 'done'"
        )
        return "done"
    _log(f"coordinator chose: {key}")
    return key


def _coordinator_batch_call(
    master_report: str,
    manifest: dict,
    available: list[str],
    exhausted: list[str],
    args: argparse.Namespace,
    limit: int,
    engagement_dir: Path,
) -> list[str]:
    """Ask the coordinator for up to ``limit`` non-conflicting specialists.

    Returns the batch as a list of specialist keys (possibly shorter than
    ``limit``), or ["done"] when the coordinator says no further specialists
    are warranted.
    """
    model = getattr(args, "coordinator_llm", None) or args.llm
    candidates, detected = _compute_candidates(
        manifest, engagement_dir, master_report, available, exhausted
    )
    prompt = _build_coordinator_prompt(
        master_report,
        manifest,
        available,
        exhausted,
        candidates,
        detected,
        batch_limit=limit,
    )
    _log(
        f"coordinator: calling {model} for up to {limit} parallel specialists "
        f"({len(available)} available)"
    )
    try:
        raw = _coordinator_llm_raw(prompt, args)
    except EngageError:
        raise
    except Exception as exc:
        _log(f"coordinator LLM call failed: {exc} — treating as 'done'")
        return ["done"]

    clean = _THINK_BLOCK_RE.sub("", raw).strip()
    keys: list[str] = []
    for line in clean.splitlines():
        tok = line.strip().lstrip("-* ").lower()
        tok = tok.split()[0].strip(".,;\"'") if tok else ""
        if not tok:
            continue
        if tok in ("done", "none"):
            break
        if tok in available and tok not in keys:
            keys.append(tok)
        if len(keys) >= limit:
            break
    if not keys:
        _log(
            f"coordinator returned no usable specialist (raw: {str(raw)[:80]!r}) — treating as 'done'"
        )
        return ["done"]
    _log(f"coordinator chose batch: {keys}")
    return keys


def run_orchestrate(args: argparse.Namespace) -> int:
    # engage.py owns run_chain; imported lazily to keep the module cycle-free
    # (engage imports this module for chain-state helpers and main() dispatch).
    from wowbagger_evals.engage import run_chain

    if getattr(args, "engagement", None) is not None:
        engagement_dir = args.engagement.expanduser().resolve()
    else:
        engagement_dir = _default_engagement_dir(args, _RUNS_DIR)
    if args.strix is None:
        print(
            "engage: strix not found — install strix-agent or set STRIX_BIN / config strix",
            file=sys.stderr,
        )
        return 2
    notify = not args.no_notify

    if args.specialist_pack is not None:
        specialist_pack = args.specialist_pack.expanduser().resolve()
    else:
        specialist_pack = _DEFAULT_SPECIALIST_PACK

    if specialist_pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2

    try:
        manifest = _load_specialists_json(specialist_pack)
    except EngageError as exc:
        print(f"engage: {exc}", file=sys.stderr)
        return 2

    engagement_dir.mkdir(parents=True, exist_ok=True)
    # Persist the invocation recipe (sanitized argv) so `engage resume` can
    # re-run this exact orchestration. Idempotent; best-effort.
    try:
        _save_resume_recipe(engagement_dir, list(sys.argv[1:]))
    except OSError:
        pass
    # `--resume` clears any pause token so the chain picks back up.
    if getattr(args, "resume", False):
        _token = _pause_token_path(engagement_dir)
        if _token.exists():
            _token.unlink()
            _log("cleared pause token — resuming")
    state = _load_chain_state(engagement_dir)
    # Parallel chains share one process and one state file; serialize saves so
    # two threads can't interleave writes or drop each other's keys.
    with _CHAIN_STATE_LOCK:
        # Restored state (e.g. via --reset or other tools) may hold non-list /
        # non-dict values where a list/dict is expected; coerce those to the
        # empty container instead of dict("…") raising a ValueError.
        exhausted = state.get("exhausted")
        state["exhausted"] = list(exhausted) if isinstance(exhausted, list) else []
        state.setdefault("current", None)
        rbs = state.get("rounds_by_specialist")
        state["rounds_by_specialist"] = dict(rbs) if isinstance(rbs, dict) else {}
        chains = state.get("run_chains")
        if not isinstance(chains, dict):
            chains = {}
        state["run_chains"] = chains
        for k, v in list(chains.items()):
            if not isinstance(v, dict):
                chains[k] = {}
        state.setdefault("started_at", now_iso())

    # Parallel specialist batches (§8.5): opt-in, capped at 3. Each specialist
    # in a batch gets its own container (session-key suffix) and its own
    # namespaced live workspace, so they don't fight over the bind mount.
    parallel = max(1, min(3, int(getattr(args, "parallel", 1) or 1)))

    # Resume: if a specialist was interrupted mid-chain, re-offer it
    current = state.get("current")
    if current and current not in state["exhausted"]:
        _log(f"resuming interrupted specialist: {current}")

    _log(
        f"orchestrate start — dir={engagement_dir.name}  "
        f"rounds_per_specialist={args.rounds_per_specialist}  "
        f"already exhausted: {state['exhausted'] or 'none'}"
    )

    with tempfile.TemporaryDirectory(prefix="engage-pack-") as tmpdir:
        tmp = Path(tmpdir)
        # Specialists after the first in this invocation (and any resumed chain
        # that already completed specialists) skip the model preflight: the
        # route was proven by an earlier run.
        specialists_run_this_invocation = 0

        while True:
            # Clean pause between specialists: a PAUSE token stops the loop
            # before the coordinator dispatches the next specialist.
            if _is_paused(engagement_dir):
                msg = (
                    f"pause requested — stopped between specialists  "
                    f"dir={engagement_dir.name}  resume with `engage resume`"
                )
                _log(msg)
                _notify("Engage — paused", msg, notify)
                return 0
            available = [s for s in manifest if s not in state["exhausted"]]
            if not available:
                msg = f"all specialists exhausted — engagement complete  dir={engagement_dir.name}"
                _log(msg)
                _notify("Engage — orchestration complete", msg, notify)
                return 0

            # First iteration of this invocation: --start-with overrides coordinator
            start_with = getattr(args, "start_with", None)
            if start_with and start_with not in state["exhausted"]:
                if start_with not in manifest:
                    print(f"engage: unknown specialist {start_with!r}", file=sys.stderr)
                    return 2
                batch = [start_with]
                _log(f"using --start-with: {batch[0]}")
            else:
                master_path = engagement_dir / "master-report.md"
                master_report = (
                    master_path.read_text(encoding="utf-8")
                    if master_path.is_file()
                    else "(no findings yet)"
                )
                try:
                    if parallel > 1:
                        batch = _coordinator_batch_call(
                            master_report,
                            manifest,
                            available,
                            state["exhausted"],
                            args,
                            limit=parallel,
                            engagement_dir=engagement_dir,
                        )
                    else:
                        next_sp = _coordinator_call(
                            master_report,
                            manifest,
                            available,
                            state["exhausted"],
                            args,
                            engagement_dir,
                        )
                        batch = (
                            ["done"] if next_sp in ("done", "none", "") else [next_sp]
                        )
                except EngageError as exc:
                    _log(f"coordinator error: {exc} — aborting")
                    _notify("Engage — orchestration aborted", str(exc), notify)
                    return 1

            # Defensive: the coordinator may offer exhausted or unknown keys;
            # keep only specialists that are actually still available.
            batch = [s for s in batch if s in available]
            if not batch:
                msg = f"coordinator: no further specialists warranted  dir={engagement_dir.name}"
                _log(msg)
                _notify("Engage — orchestration complete", msg, notify)
                return 0

            for sp in batch:
                _log(f"=== Specialist: {sp} ({manifest[sp]['description']}) ===")
            state["current"] = batch if parallel > 1 else batch[0]
            _save_chain_state(engagement_dir, state)

            # Run the batch: each specialist gets its own chain. With
            # --parallel > 1 the chains run concurrently, each with its own
            # container and live workspace; with 1 this is the classic
            # sequential flow (same session key / live dir as before).
            threads: dict[str, threading.Thread] = {}
            results: dict[str, int] = {}
            errors: dict[str, str] = {}
            for sp in batch:
                temp_pack = _make_specialist_pack(
                    specialist_pack, sp, manifest[sp], tmp
                )

                # Build args namespace for the inner run_chain call
                chain_ns = argparse.Namespace(**vars(args))
                chain_ns.specialist_pack = temp_pack
                # Resolve the layered image for this specialist (containers/variants/*).
                chain_ns.sandbox_image = _resolve_specialist_image(
                    sp, manifest[sp], chain_ns.sandbox_image
                )
                chain_ns.no_notify = True  # outer loop handles notifications
                chain_ns.rounds = args.rounds_per_specialist or 999
                chain_ns.skip_model_preflight = (
                    specialists_run_this_invocation > 0 or len(state["exhausted"]) > 0
                )
                chain_ns.chain_state_key = sp
                if parallel > 1:
                    chain_ns.session_key_suffix = sp
                    chain_ns.stage_namespace = f"live/{sp}"

                def _worker(s=sp, ns=chain_ns, _results=results, _errors=errors):
                    try:
                        _results[s] = run_chain(ns)
                    except Exception as exc:
                        _errors[s] = str(exc)
                        _results[s] = 1

                threads[sp] = threading.Thread(target=_worker, daemon=True)
                specialists_run_this_invocation += 1
            for t in threads.values():
                t.start()
            for t in threads.values():
                t.join()

            paused = [sp for sp in batch if results.get(sp) == _PAUSE_STOP_RC]
            failed = [
                sp for sp in batch if results.get(sp, 1) not in (0, _PAUSE_STOP_RC)
            ]
            with _CHAIN_STATE_LOCK:
                for sp in batch:
                    if sp not in failed and sp not in paused:
                        state["exhausted"].append(sp)
                        state["rounds_by_specialist"][sp] = (
                            _next_run_number(engagement_dir) - 1
                        )
                # Paused specialists are interrupted — not exhausted (so
                # --resume re-offers them) and not failed (so no abort).
                state["current"] = (failed + paused) if (failed or paused) else None
                _save_chain_state(engagement_dir, state)

            if failed:
                parts = []
                for sp in failed:
                    err = errors.get(sp) or f"rc={results[sp]}"
                    parts.append(f"{sp}: {err}")
                detail = "; ".join(parts)
                _log(f"specialist chain(s) failed — {detail} — aborting")
                _notify("Engage — orchestration aborted", detail, notify)
                return 1
            if paused:
                msg = (
                    f"pause requested — {', '.join(paused)} stopped mid-chain  "
                    f"resume with `engage resume`"
                )
                _log(msg)
                _notify("Engage — paused", msg, notify)
                return 0
            _log(
                f"{' + '.join(batch)} exhausted — "
                f"{len(available) - len(batch)} remaining"
            )
