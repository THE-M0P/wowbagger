"""engage.py — Automated multi-round security testing chain runner.

Runs explore→audit rounds sequentially, stopping on consecutive dry runs
or when the round limit is reached. Notifies on completion.

Modes (derived from the inputs — at least one of target/codebase/artifact is required;
--instructions always is):
  whitebox  Source code + running container (--codebase + --target)
  target    Black-box URL target: live app, H1 program, CTF box, lab VM (--target)
  artifact  APK/firmware/binary blob, no running app (--artifact)

Usage:
  engage run \\
      --codebase ~/src/myapp \\
      --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \\
      --rounds 5 --stop-on-dry-runs 2

  engage run --target https://app.example.com \\
      --instructions ~/programs/example/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/example/chain-001 \\
      --max-rounds 10 --stop-on-dry-runs 2

  engage run --artifact ~/samples/app.apk \\
      --instructions ~/engagements/samples/instructions.md

See ~/ai-lab/docs/runbooks/engage-pipeline-plan.md for the design.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from wowbagger_evals.config import AUDIT_TURNS as _AUDIT_TURNS_DEFAULT
from wowbagger_evals.config import CONTEXT_WINDOW as _CONTEXT_WINDOW_DEFAULT
from wowbagger_evals.config import DISABLE_STREAMING as _DISABLE_STREAMING_DEFAULT
from wowbagger_evals.config import EXPLORE_TURNS as _EXPLORE_TURNS_DEFAULT
from wowbagger_evals.config import LLM as _LLM_DEFAULT
from wowbagger_evals.config import LLM_API_BASE as _LLM_API_BASE_DEFAULT
from wowbagger_evals.config import LLM_API_KEY as _LLM_API_KEY_DEFAULT
from wowbagger_evals.config import NUCLEI_TEMPLATES_DIR as _NUCLEI_TEMPLATES_DIR
from wowbagger_evals.config import RUNS_DIR as _RUNS_DIR
from wowbagger_evals.config import SANDBOX_IMAGE as _SANDBOX_IMAGE_DEFAULT
from wowbagger_evals.config import SMOKE_SPECIALIST_PACK as _SMOKE_SPECIALIST_PACK
from wowbagger_evals.config import SPECIALIST_PACK as _DEFAULT_SPECIALIST_PACK
from wowbagger_evals.config import STRIX_BIN as _STRIX_DEFAULT
from wowbagger_evals.config import STRIX_HOME as _STRIX_HOME
from wowbagger_evals.config import WRAP_UP_AT_PRESSURE as _WRAP_UP_AT_PRESSURE_DEFAULT
from wowbagger_evals.specialist_matching import (
    fold_surface_events,
    is_candidate,
    load_trigger_spec,
    rank_candidates,
)
from wowbagger_evals.watch import run_watch


class EngageError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Engagement staging helpers
# ---------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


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

    staged.chmod(staged.stat().st_mode | 0o777)
    for f in staged.iterdir():
        if f.is_file():
            f.chmod(f.stat().st_mode | 0o666)


def _count_llm_turns(run_dir: Path) -> int:
    """Count llm_start events in the most recent audit.jsonl under run_dir/strix_runs/."""
    jsonl_files = sorted(
        run_dir.glob("strix_runs/*/audit.jsonl"),
        key=lambda p: p.stat().st_mtime if p.exists() else 0,
    )
    if not jsonl_files:
        return 0
    turn_count = 0
    try:
        with open(jsonl_files[-1], encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    if json.loads(line).get("kind") == "llm_start":
                        turn_count += 1
                except (json.JSONDecodeError, AttributeError):
                    continue
    except OSError:
        pass
    return turn_count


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


def _write_manifest(path: Path, plan: dict[str, Any]) -> None:
    """Write a run manifest, keeping it private — strix_env carries the LLM API key."""
    path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        path.chmod(0o600)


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


def write_audit_profile(output_path: Path, sources: list[Path]) -> None:
    if not sources:
        raise EngageError("audit profile requested but no source files were configured")
    parts = ["# DeepThought Audit Verify Profile", ""]
    for source in sources:
        if not source.is_file():
            raise EngageError(f"audit profile source does not exist: {source}")
        parts.extend(
            [
                f"## Source: {source.name}",
                "",
                source.read_text(encoding="utf-8").strip(),
                "",
            ]
        )
    output_path.write_text("\n".join(parts).rstrip() + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


def _notify(title: str, body: str, enabled: bool) -> None:
    if not enabled:
        return
    subprocess.run(
        ["notify-send", "-a", "engage", "-t", "15000", title, body],
        check=False,
    )


def _fixup_strix_runs_permissions(strix_runs_dir: Path) -> None:
    """Make strix_runs readable by the host user.

    On Linux the sandbox remaps the in-container user to this process's UID
    (STRIX_HOST_UID), so bind-mounted artifacts are already owned by us — or we
    are root, which reads anything — and the recursive chmod is a no-op. Without
    the remap (other platforms) the container writes as a foreign uid.
    """
    if not strix_runs_dir.is_dir():
        return
    if sys.platform == "linux":
        return
    subprocess.run(["sudo", "chmod", "-R", "a+rX", str(strix_runs_dir)], check=False)


# ---------------------------------------------------------------------------
# Persistent sandbox lifecycle (one long-lived container per engagement chain)
#
# Every run of a chain sets STRIX_SESSION_KEY to a stable value derived from
# the engagement dir. The runtime persists the sandbox session state under
# STRIX_HOME and adopts the previous run's still-running container instead of
# paying a fresh create + entrypoint + Caido bootstrap. The container is torn
# down when the chain finishes cleanly; if the chain dies mid-run, the TTL
# reaper below collects the orphan at the start of the next chain.
# ---------------------------------------------------------------------------

_SANDBOX_TTL_HOURS_DEFAULT = 24.0


def _session_key_for(engagement_dir: Path, suffix: str | None = None) -> str:
    """Stable sandbox session key for an engagement dir.

    ``suffix`` namespaces the key (used by parallel specialists, which each
    get their own container). Without a suffix the key is byte-identical to
    the pre-suffix scheme, so existing chains keep adopting their containers.
    """
    basis = str(engagement_dir) + (f"::{suffix}" if suffix else "")
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
    return f"wb-{digest}"


def _docker_session_containers(session_key: str) -> list[str]:
    """Container ids carrying this session's strix-session-key label."""
    try:
        out = subprocess.run(
            [
                "docker",
                "ps",
                "-aq",
                "--filter",
                f"label=strix-session-key={session_key}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return []
    if out.returncode != 0:
        return []
    return [line.strip() for line in out.stdout.splitlines() if line.strip()]


def _container_age_hours(container_id: str) -> float | None:
    try:
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{.Created}}", container_id],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if out.returncode != 0:
        return None
    try:
        created = datetime.fromisoformat(out.stdout.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(UTC) - created).total_seconds() / 3600


def _reap_stale_sandbox(
    session_key: str,
    ttl_hours: float,
    engagement_dir: Path | None = None,
) -> None:
    """Kill containers left by a previous chain of this engagement past the TTL."""
    for cid in _docker_session_containers(session_key):
        age = _container_age_hours(cid)
        if age is None or age <= ttl_hours:
            continue
        if engagement_dir is not None:
            _export_caido_logs(session_key, engagement_dir, containers=[cid])
        subprocess.run(["docker", "rm", "-f", cid], check=False, capture_output=True)
        _log(f"reaped stale sandbox {cid[:12]} (age {age:.1f}h > ttl {ttl_hours:g}h)")


def _teardown_sandbox(session_key: str, engagement_dir: Path | None = None) -> None:
    """End-of-chain teardown: export Caido logs, kill the container, drop state."""
    cids = _docker_session_containers(session_key)
    if engagement_dir is not None and cids:
        _export_caido_logs(session_key, engagement_dir, containers=cids)
    for cid in cids:
        subprocess.run(["docker", "rm", "-f", cid], check=False, capture_output=True)
        _log(f"teardown: removed sandbox {cid[:12]}")
    state_file = _STRIX_HOME / "sandbox-sessions" / f"{session_key}.json"
    with contextlib.suppress(OSError):
        state_file.unlink()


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


# ---------------------------------------------------------------------------
# Caido request-log export (§8.5)
#
# A persistent sandbox keeps its Caido daemon (and full request history) alive
# across runs, but the project lives inside the container. At teardown we pull
# the request log out as a HAR file into the engagement dir so humans — and
# runs on other machines — can see what traffic was captured.
# ---------------------------------------------------------------------------

_CAIDO_EXPORT_MAX_PAGES = 50  # 100 requests/page → up to 5000 requests per export


def _caido_exec(container_id: str, body: dict | str, token: str | None) -> dict | None:
    """POST a GraphQL body to the in-container Caido endpoint via docker exec.

    The JSON body is piped through stdin (`docker exec -i ... curl -d @-`) so
    no temp files or shell-quoting gymnastics are needed inside the container.
    Returns the parsed JSON response, or None on any failure.
    """
    payload = body if isinstance(body, str) else json.dumps(body)
    cmd = ["docker", "exec", "-i", container_id, "curl", "-fsS", "-X", "POST"]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token}"]
    cmd += [
        "-H",
        "Content-Type: application/json",
        "-d",
        "@-",
        "http://127.0.0.1:48080/graphql",
    ]
    try:
        out = subprocess.run(
            cmd,
            input=payload.encode("utf-8"),
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    raw = out.stdout
    text = (
        raw.decode("utf-8", errors="replace")
        if isinstance(raw, (bytes, bytearray))
        else str(raw)
    )
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _caido_login(container_id: str) -> str | None:
    """Fetch a guest token from the in-container Caido instance."""
    resp = _caido_exec(
        container_id,
        {"query": "mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"},
        None,
    )
    if not resp:
        return None
    try:
        return resp["data"]["loginAsGuest"]["token"]["accessToken"]
    except (KeyError, TypeError):
        return None


def _caido_pick_project(container_id: str, token: str) -> tuple[str, str] | None:
    """Pick the project to export: 'sandbox' if present, else most recent."""
    resp = _caido_exec(
        container_id,
        {"query": "query { projects { id name createdAt } }"},
        token,
    )
    if not resp:
        return None
    try:
        projects = resp["data"]["projects"]
    except (KeyError, TypeError):
        return None
    if not projects:
        return None
    named = [p for p in projects if p.get("name") == "sandbox"]
    chosen = max(named or projects, key=lambda p: p.get("createdAt") or "")
    return chosen["id"], chosen.get("name") or "project"


def _caido_fetch_requests(container_id: str, token: str, project_id: str) -> list[dict]:
    """Page through the project's request log (raw request + response included)."""
    nodes: list[dict] = []
    after: str | None = None
    for _ in range(_CAIDO_EXPORT_MAX_PAGES):
        variables: dict = {
            "first": 100,
            "includeRequestRaw": True,
            "includeResponseRaw": True,
            "projectId": project_id,
        }
        if after:
            variables["after"] = after
        query = (
            "query Q($first: Int, $after: String, $includeRequestRaw: Boolean!, "
            "$includeResponseRaw: Boolean!, $projectId: ID) { "
            "requests(first: $first, after: $after, "
            "includeRequestRaw: $includeRequestRaw, includeResponseRaw: $includeResponseRaw, "
            "projectId: $projectId) { "
            "edges { cursor node { id host port method path query isTls createdAt raw "
            "response { statusCode roundtripTime length createdAt raw } } } "
            "pageInfo { hasNextPage endCursor } } }"
        )
        resp = _caido_exec(
            container_id, {"query": query, "variables": variables}, token
        )
        if not resp:
            break
        try:
            page = resp["data"]["requests"]
        except (KeyError, TypeError):
            break
        for edge in page.get("edges", []):
            nodes.append(edge.get("node", {}))
        info = page.get("pageInfo", {})
        if not info.get("hasNextPage"):
            break
        after = info.get("endCursor")
        if not after:
            break
    return nodes


def _parse_raw_http(raw: str | bytes | None) -> tuple[list[tuple[str, str]], str]:
    """Split a raw HTTP message into (headers, body). Tolerates missing/odd input."""
    if not raw:
        return [], ""
    text = (
        raw.decode("utf-8", errors="replace")
        if isinstance(raw, (bytes, bytearray))
        else str(raw)
    )
    sep = "\r\n\r\n" if "\r\n\r\n" in text else "\n\n" if "\n\n" in text else None
    if sep is None:
        return [], text
    head, _, body = text.partition(sep)
    headers: list[tuple[str, str]] = []
    for line in head.splitlines()[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
    return headers, body


def _caido_node_to_har(node: dict) -> dict | None:
    """Convert one Caido request node into a HAR 1.2 entry."""
    host = node.get("host")
    if not host:
        return None
    port = node.get("port") or 0
    scheme = "https" if node.get("isTls") else "http"
    default_port = 443 if scheme == "https" else 80
    netloc = host if (not port or port == default_port) else f"{host}:{port}"
    path = node.get("path") or "/"
    query = node.get("query") or ""
    url = f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")

    req_headers, req_body = _parse_raw_http(node.get("raw"))
    resp = node.get("response") or {}
    resp_headers, resp_body = _parse_raw_http(resp.get("raw"))
    # _parse_raw_http returns str, but normalize defensively so the HAR stays
    # JSON-serializable no matter what the API handed back.
    req_body = (
        req_body.decode("utf-8", errors="replace")
        if isinstance(req_body, (bytes, bytearray))
        else str(req_body or "")
    )
    resp_body = (
        resp_body.decode("utf-8", errors="replace")
        if isinstance(resp_body, (bytes, bytearray))
        else str(resp_body or "")
    )

    def har_headers(pairs: list[tuple[str, str]]) -> list[dict]:
        return [{"name": n, "value": v} for n, v in pairs]

    status = resp.get("statusCode") or 0
    entry: dict[str, Any] = {
        "startedDateTime": node.get("createdAt") or "",
        "time": float(resp.get("roundtripTime") or 0),
        "request": {
            "method": node.get("method") or "",
            "url": url,
            "httpVersion": "HTTP/1.1",
            "headers": har_headers(req_headers),
            "queryString": [
                {"name": kv.split("=", 1)[0], "value": kv.split("=", 1)[1]}
                for kv in query.split("&")
                if "=" in kv
            ],
            "cookies": [],
            "bodySize": len(req_body.encode("utf-8", errors="replace")),
            "postData": {"text": req_body} if req_body else {},
        },
        "response": {
            "status": status,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "headers": har_headers(resp_headers),
            "content": {
                "size": len(resp_body.encode("utf-8", errors="replace")),
                "mimeType": "",
                "text": resp_body,
            },
            "redirectURL": "",
        },
        "timings": {
            "send": 0,
            "wait": float(resp.get("roundtripTime") or 0),
            "receive": 0,
        },
    }
    return entry


def _export_caido_logs(
    session_key: str,
    engagement_dir: Path,
    containers: list[str] | None = None,
) -> None:
    """Export the session's Caido request log(s) to <engagement>/caido/*.har.

    Runs while the container is still up (call before killing it). Best-effort:
    every failure is logged and swallowed — an export hiccup never blocks a
    teardown. No-op when the session has no running containers.
    """
    if os.environ.get("STRIX_CAIDO_EXPORT", "").strip().lower() in ("0", "false", "no"):
        return
    cids = (
        containers
        if containers is not None
        else _docker_session_containers(session_key)
    )
    for cid in cids:
        try:
            token = _caido_login(cid)
            if not token:
                _log(f"caido export: no guest token from {cid[:12]} — skipping")
                continue
            picked = _caido_pick_project(cid, token)
            if not picked:
                _log(f"caido export: no projects in {cid[:12]} — skipping")
                continue
            project_id, project_name = picked
            nodes = _caido_fetch_requests(cid, token, project_id)
            entries = [e for e in (_caido_node_to_har(n) for n in nodes) if e]
            out_dir = engagement_dir / "caido"
            out_dir.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", project_name)[:40] or "project"
            out_path = out_dir / f"{ts}-{safe_name}.har"
            har = {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "wowbagger engage", "version": "1.0"},
                    "entries": entries,
                }
            }
            out_path.write_text(json.dumps(har, indent=1), encoding="utf-8")
            _log(f"caido export: {len(entries)} requests → {out_path}")
        except Exception as exc:  # noqa: BLE001 — best-effort export
            _log(f"caido export: failed for {cid[:12]}: {exc}")


# ---------------------------------------------------------------------------
# Chain round-state (for `engage run --resume`)
#
# Plain `run` persists per-round progress into the same chain-state.json that
# orchestrate uses (extra keys under "run_chains", namespaced per specialist so
# parallel/sequential chains on one engagement don't collide). A failed or
# interrupted chain can then pick up where it left off instead of restarting
# at round 1.
# ---------------------------------------------------------------------------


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
) -> None:
    with _CHAIN_STATE_LOCK:
        entry = _chain_state_entry(state, chain_key)
        entry["completed_rounds"] = completed_rounds
        entry["dry_streak"] = dry_streak
        entry["last_run_label"] = last_run_label
        entry["last_phase"] = last_phase
        _save_chain_state(engagement_dir, state)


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


def _bump_stage_gen(staged: Path) -> None:
    """Record that a run staged/consumed the live workspace itself."""
    with contextlib.suppress(OSError):
        _stage_gen_path(staged).write_text(
            str(_read_stage_gen(staged) + 1), encoding="utf-8"
        )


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


def _is_dry_run(engagement_dir: Path) -> bool:
    """True if the latest explore produced no [pending-audit] findings or anomalies."""
    additions = engagement_dir / "run-additions.md"
    if not additions.is_file():
        return False
    text = additions.read_text(encoding="utf-8")
    # Ignore unfilled template placeholder headings — only real entries count.
    real_entries = [
        line
        for line in text.splitlines()
        if "[pending-audit]" in line
        and "Finding Title Here" not in line
        and "Anomaly Title Here" not in line
    ]
    return len(real_entries) == 0


def _record_dry_round(
    engagement_dir: Path,
    run_label: str,
    explore_dir: Path,
    streak: int,
    template_master: Path | None = None,
) -> None:
    """Record a dry explore round in the master report's Session History table.

    A skipped audit leaves no auditor-written history entry, so engage writes
    the row itself. If the engagement has no master report yet (first round
    dry, no audit ever ran), the pack's template is seeded first so there is
    something to record into. No-op when neither exists.
    """
    master = engagement_dir / "master-report.md"
    if not master.is_file():
        if template_master is not None and template_master.is_file():
            shutil.copy2(template_master, master)
        else:
            return
    lines = master.read_text(encoding="utf-8").splitlines()

    section_start = None
    for i, line in enumerate(lines):
        if line.strip() == "## Session History":
            section_start = i
            break
    if section_start is None:
        return

    section_end = len(lines)
    for j in range(section_start + 1, len(lines)):
        if lines[j].startswith("## "):
            section_end = j
            break

    last_row = None
    for j in range(section_start + 1, section_end):
        if lines[j].lstrip().startswith("|"):
            last_row = j

    turns = _count_llm_turns(explore_dir)
    row = (
        f"| {run_label} | {now_iso()[:10]} | {turns} | — | 0 | 0 | "
        f"dry run ({streak} consecutive) — audit skipped, no [pending-audit] items |"
    )
    if last_row is not None:
        lines.insert(last_row + 1, row)
    else:
        insert_at = section_end
        while insert_at > section_start + 1 and not lines[insert_at - 1].strip():
            insert_at -= 1
        lines[insert_at:insert_at] = [
            "",
            "| Run | Date | Exp turns | Aud turns | New confirmed | New anomalies | Notes |",
            "|-----|------|-----------|-----------|---------------|---------------|-------|",
            row,
        ]
    master.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# Run execution (shared by whitebox and target mode)
# ---------------------------------------------------------------------------


def _run_strix(
    run_dir: Path,
    *,
    mode: str,
    target_url: str | None,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
    codebase_dir: Path | None = None,
    artifact_dir: Path | None = None,
) -> dict[str, Any]:
    """Stage workspace, run strix, and collect artifacts for one engage run.

    The single implementation shared by whitebox (source code + running
    container) and target (URL-only) modes — they differ only in the
    codebase target in argv and the adapter/mode labels (plus the
    codebase_dir field) in the plan. One copy means a fix (staging, pre-warm
    marker handling, soft-exit logic, artifact collection) lands in both
    modes instead of drifting between the two.
    """
    if run_dir.exists() and any(run_dir.iterdir()):
        kind = "audit" if audit_mode else "explore"
        raise EngageError(
            f"{kind} dir already exists: {run_dir} — delete it or resume from a later round"
        )

    run_dir.mkdir(parents=True, exist_ok=True)
    if common_kwargs.get("session_key"):
        # Persistent mode: stable staging path so the adopted container's bind
        # mount keeps pointing at the live engagement copy across rounds.
        # Parallel chains namespace the live dir per specialist.
        staged_engagement = _live_staged_path(engagement_dir, common_kwargs)
        staged_engagement.mkdir(parents=True, exist_ok=True)
    else:
        staged_engagement = run_dir / "workspace" / "engagement"
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    # Speculative pre-warm (§8.5): if the previous round's pre-warm thread
    # already staged this workspace while its audit was finishing, consume the
    # marker instead of paying the wipe+copy again. Otherwise stage inline.
    # Bumping the staging generation tells any straggler pre-warm thread the
    # workspace is ours now, so it won't wipe it mid-run or leave a stale marker.
    prewarmed_marker = staged_engagement / ".staged-ahead"
    if prewarmed_marker.is_file():
        prewarmed_marker.unlink()
        if common_kwargs.get("session_key"):
            _bump_stage_gen(staged_engagement)
    elif common_kwargs.get("session_key"):
        _stage_live_workspace(
            engagement_dir, staged_engagement, specialist_pack, audit_mode=audit_mode
        )
        _bump_stage_gen(staged_engagement)
    else:
        stage_engagement(
            engagement_dir,
            staged_engagement,
            audit_mode=audit_mode,
            specialist_pack=specialist_pack,
        )

    staged_instructions = run_dir / "instructions.md"
    shutil.copy2(instructions_file, staged_instructions)
    shutil.copy2(instructions_file, staged_engagement / "instructions.md")

    if audit_mode:
        profile_file = run_dir / "audit-verify-profile.md"
        profile_sources = [specialist_pack / "profiles" / "audit-verify.md"]
    else:
        profile_file = run_dir / "engagement-explorer-profile.md"
        profile_sources = [specialist_pack / "profiles" / "engagement-explore.md"]
    write_audit_profile(profile_file, profile_sources)

    # Stage the codebase into a dir named `codebase` so the sandbox mount is
    # canonically /workspace/codebase — the one path every specialist profile
    # references — regardless of what the user named their codebase directory.
    # Persistent chains stage to a stable path and copy in place (dirs_exist_ok)
    # so the adopted container's bind-mount inode survives across rounds; single
    # runs stage fresh under the run dir.
    codebase_target = codebase_dir
    if codebase_dir is not None:
        if common_kwargs.get("session_key"):
            codebase_target = _stage_codebase(
                codebase_dir,
                _live_codebase_path(engagement_dir, common_kwargs),
                wipe=False,
            )
        else:
            codebase_target = _stage_codebase(
                codebase_dir, run_dir / "workspace" / "codebase", wipe=True
            )

    # Stage the artifact (if any) into a dir named `artifact` so the sandbox
    # mount is canonically /workspace/artifact — strix only mounts directories,
    # so the bare file is wrapped. Same persistent-vs-fresh split as the codebase.
    artifact_target = artifact_dir
    if artifact_dir is not None:
        if common_kwargs.get("session_key"):
            artifact_target = _stage_artifact(
                artifact_dir,
                _live_artifact_path(engagement_dir, common_kwargs),
                wipe=False,
            )
        else:
            artifact_target = _stage_artifact(
                artifact_dir, run_dir / "workspace" / "artifact", wipe=True
            )

    # strix argv: URL (if any), the codebase target (whitebox only), the
    # artifact target (artifact mode), then the staged engagement workspace.
    argv: list[str] = [str(strix), "-n"]
    if target_url is not None:
        argv.extend(["--target", target_url])
    if codebase_target is not None:
        argv.extend(["--target", str(codebase_target)])
    if artifact_target is not None:
        argv.extend(["--target", str(artifact_target)])
    argv.extend(
        [
            "--target",
            str(staged_engagement),
            "--instruction-file",
            str(staged_instructions),
            "--scan-mode",
            common_kwargs.get("scan_mode") or "standard",
            "--max-turns",
            str(max_turns),
        ]
    )

    strix_env: dict[str, str] = {
        "STRIX_TELEMETRY": "0",
        "SCARF_NO_ANALYTICS": "true",
        "DO_NOT_TRACK": "1",
        "OPENAI_AGENTS_DISABLE_TRACING": "1",
        "OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA": "0",
        "STRIX_COMPACT_ROOT_PROMPT_FILE": str(profile_file),
        "STRIX_HOME": str(_STRIX_HOME),
    }
    if v := common_kwargs.get("session_key"):
        strix_env["STRIX_SESSION_KEY"] = v
    if common_kwargs.get("reuse_caido_project"):
        strix_env["STRIX_CAIDO_REUSE_PROJECT"] = "1"
    if v := common_kwargs.get("sandbox_network"):
        strix_env["STRIX_DOCKER_SANDBOX_NETWORK"] = v
        if target_hostname := urlparse(target_url).hostname:
            strix_env["STRIX_SANDBOX_NO_PROXY_EXTRA"] = target_hostname
    if v := common_kwargs.get("sandbox_image"):
        strix_env["STRIX_IMAGE"] = v
    if v := common_kwargs.get("llm"):
        strix_env["STRIX_LLM"] = v
    if v := common_kwargs.get("llm_api_base"):
        strix_env["LLM_API_BASE"] = v
    if v := common_kwargs.get("llm_api_key"):
        strix_env["LLM_API_KEY"] = v
    if v := common_kwargs.get("context_window"):
        strix_env["STRIX_CONTEXT_WINDOW_TOKENS"] = str(v)
    if v := common_kwargs.get("wrap_up_at_pressure"):
        strix_env["STRIX_CONTEXT_WRAP_UP_PRESSURE"] = str(v)
    if common_kwargs.get("skip_model_preflight"):
        strix_env["STRIX_SKIP_MODEL_PREFLIGHT"] = "1"
    if common_kwargs.get("disable_streaming"):
        strix_env["LLM_DISABLE_STREAMING"] = "1"
    if inject_headers := common_kwargs.get("inject_headers"):
        strix_env["STRIX_INJECT_HEADERS"] = ",".join(inject_headers)
    if block_hosts := common_kwargs.get("block_hosts"):
        strix_env["STRIX_BLOCK_HOSTS"] = ",".join(block_hosts)
    if _NUCLEI_TEMPLATES_DIR.is_dir():
        strix_env["STRIX_NUCLEI_TEMPLATES_HOST_PATH"] = str(_NUCLEI_TEMPLATES_DIR)
    if v := os.environ.get("TAVILY_API_KEY"):
        strix_env["TAVILY_API_KEY"] = v
    if v := os.environ.get("SEARXNG_URL"):
        strix_env["SEARXNG_URL"] = v

    plan: dict[str, Any] = {
        "adapter": f"{mode}-engage",
        "mode": mode,
        "audit_mode": audit_mode,
    }
    if codebase_dir is not None:
        plan["codebase_dir"] = str(codebase_dir)
        if codebase_target is not None and codebase_target != codebase_dir:
            plan["codebase_staged"] = str(codebase_target)
    if artifact_dir is not None:
        plan["artifact_dir"] = str(artifact_dir)
        if artifact_target is not None and artifact_target != artifact_dir:
            plan["artifact_staged"] = str(artifact_target)
    plan.update(
        {
            "target_url": target_url,
            "engagement_dir": str(engagement_dir),
            "staged_engagement_dir": str(staged_engagement),
            "instruction_file": str(staged_instructions),
            "manifest_file": str(run_dir / "manifest.json"),
            "artifacts_dir": str(artifacts_dir),
            "strix": str(strix),
            "strix_argv": argv,
            "strix_env": strix_env,
            "strix_run_dir_hint": str(run_dir / "strix_runs"),
            "max_turns": max_turns,
            "specialist_pack": str(specialist_pack),
            "status": "planned",
            "created_at": now_iso(),
        }
    )
    _write_manifest(run_dir / "manifest.json", plan)

    env = os.environ.copy()
    env.update(strix_env)
    stdout_log = run_dir / "strix.stdout.log"
    stderr_log = run_dir / "strix.stderr.log"
    started = now_iso()
    try:
        with (
            open(stdout_log, "w", encoding="utf-8") as out_f,
            open(stderr_log, "w", encoding="utf-8") as err_f,
        ):
            result = subprocess.run(
                argv, cwd=run_dir, env=env, stdout=out_f, stderr=err_f, check=False
            )
    except OSError as exc:
        raise EngageError(f"could not open strix logs in {run_dir}: {exc}") from exc
    completed = now_iso()

    strix_runs_dir = run_dir / "strix_runs"
    _fixup_strix_runs_permissions(strix_runs_dir)

    stdout_text = stdout_log.read_text(encoding="utf-8", errors="replace")
    soft_exit = result.returncode in {0, 2} or (
        result.returncode == 1 and "Max turns" in stdout_text
    )
    plan.update(
        {
            "status": "completed" if soft_exit else "failed",
            "strix_returncode": result.returncode,
            "started_at": started,
            "completed_at": completed,
        }
    )
    collect_engagement_artifacts(plan)
    _write_manifest(run_dir / "manifest.json", plan)
    return plan


def _build_and_run_whitebox(
    run_dir: Path,
    *,
    codebase_dir: Path,
    target_url: str,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix with source+target, and collect artifacts for one whitebox run."""
    return _run_strix(
        run_dir,
        mode="whitebox",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
        codebase_dir=codebase_dir,
    )


# ---------------------------------------------------------------------------
# Target mode: black-box, URL-only, no codebase
# ---------------------------------------------------------------------------


def _build_and_run_target(
    run_dir: Path,
    *,
    target_url: str,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix, and collect artifacts for one target run."""

    return _run_strix(
        run_dir,
        mode="target",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
    )


# ---------------------------------------------------------------------------
# Artifact mode: a file (APK/firmware/blob), no running app required
# ---------------------------------------------------------------------------


def _build_and_run_artifact(
    run_dir: Path,
    *,
    artifact_file: Path,
    target_url: str | None,
    instructions_file: Path,
    engagement_dir: Path,
    specialist_pack: Path,
    strix: Path,
    max_turns: int,
    audit_mode: bool,
    common_kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Stage workspace, run strix with the artifact, and collect artifacts.

    Artifact mode wraps the single file in a directory so strix can mount it at
    /workspace/artifact. A target URL is optional (artifact-only runs have none).
    """
    return _run_strix(
        run_dir,
        mode="artifact",
        target_url=target_url,
        instructions_file=instructions_file,
        engagement_dir=engagement_dir,
        specialist_pack=specialist_pack,
        strix=strix,
        max_turns=max_turns,
        audit_mode=audit_mode,
        common_kwargs=common_kwargs,
        artifact_dir=artifact_file,
    )


# ---------------------------------------------------------------------------
# Chain loop (mode-agnostic)
# ---------------------------------------------------------------------------


def run_chain(args: argparse.Namespace) -> int:
    # Mode is derived from the input flags: --codebase → whitebox (source tree),
    # --artifact → artifact (a file, no running app), else target (URL-only
    # black-box). There is no explicit --mode flag.
    if args.codebase is not None:
        mode = "whitebox"
    elif getattr(args, "artifact", None) is not None:
        mode = "artifact"
    else:
        mode = "target"
    engagement_dir = args.engagement.expanduser().resolve()
    if args.strix is None:
        print(
            "engage: strix not found — install strix-agent or set STRIX_BIN / config strix",
            file=sys.stderr,
        )
        return 2
    strix = args.strix.expanduser()
    notify = not args.no_notify
    max_rounds = args.rounds
    stop_threshold = args.stop_on_dry_runs
    explore_turns = args.explore_turns
    audit_turns = args.audit_turns

    # Resolve specialist pack: explicit arg wins; otherwise the configured
    # default pack (multi-specialist). Whitebox and black-box share one pack.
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

    # Args forwarded unchanged to every build call
    common_kwargs: dict[str, Any] = {
        "scan_mode": args.scan_mode,
        "sandbox_network": args.sandbox_network,
        "sandbox_image": args.sandbox_image,
        "llm": args.llm,
        "llm_api_base": args.llm_api_base,
        "llm_api_key": args.llm_api_key,
        "context_window": args.context_window,
        "wrap_up_at_pressure": args.wrap_up_at_pressure,
        "disable_streaming": args.disable_streaming,
        "inject_headers": args.inject_headers,
        "block_hosts": args.block_hosts,
    }
    # Parallel specialist chains namespace their live workspace; a plain run
    # leaves it unset and uses the default live/engagement path.
    if getattr(args, "stage_namespace", None):
        common_kwargs["stage_namespace"] = args.stage_namespace

    # Mode-specific setup and validation
    if mode == "whitebox":
        codebase_dir = args.codebase.expanduser().resolve()
        if not codebase_dir.is_dir():
            print(
                f"engage: codebase directory not found: {codebase_dir}", file=sys.stderr
            )
            return 2
        instructions_file = args.instructions.expanduser().resolve()
        if not instructions_file.is_file():
            print(
                f"engage: instructions file not found: {instructions_file}\n"
                f"  Copy specialists/multi-specialist/templates/instructions.md to that path "
                f"and fill it in before running.",
                file=sys.stderr,
            )
            return 2
        target_url = args.target

        def run_one(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_whitebox(
                run_dir,
                codebase_dir=codebase_dir,
                target_url=target_url,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )

    elif mode == "artifact":
        artifact_file = args.artifact.expanduser().resolve()
        if not artifact_file.is_file():
            print(f"engage: artifact file not found: {artifact_file}", file=sys.stderr)
            return 2
        instructions_file = args.instructions.expanduser().resolve()
        if not instructions_file.is_file():
            print(
                f"engage: instructions file not found: {instructions_file}\n"
                f"  Copy specialists/multi-specialist/templates/instructions.md to that path "
                f"and fill it in before running.",
                file=sys.stderr,
            )
            return 2
        target_url = args.target

        def run_one(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_artifact(
                run_dir,
                artifact_file=artifact_file,
                target_url=target_url,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )
    elif mode == "target":
        instructions_file = args.instructions.expanduser().resolve()
        if not instructions_file.is_file():
            print(
                f"engage: instructions file not found: {instructions_file}\n"
                f"  Copy specialists/multi-specialist/templates/instructions.md to that path "
                f"and fill it in before running.",
                file=sys.stderr,
            )
            return 2
        target_url = args.target

        def run_one(
            run_dir: Path, *, audit_mode: bool, max_turns: int
        ) -> dict[str, Any]:
            return _build_and_run_target(
                run_dir,
                target_url=target_url,
                instructions_file=instructions_file,
                engagement_dir=engagement_dir,
                specialist_pack=specialist_pack,
                strix=strix,
                max_turns=max_turns,
                audit_mode=audit_mode,
                common_kwargs=common_kwargs,
            )
    else:
        print(f"engage: unknown mode {mode!r}", file=sys.stderr)
        return 2

    engagement_dir.mkdir(parents=True, exist_ok=True)

    # Persistent sandbox: one long-lived container for the whole chain — each
    # run adopts the previous run's container instead of paying a fresh create
    # + entrypoint + Caido bootstrap. A mid-chain abort leaves the container
    # running (useful for post-mortem); the TTL reaper collects it before the
    # next chain starts. Parallel specialist chains pass a suffix so each gets
    # its own container.
    session_key = _session_key_for(
        engagement_dir, getattr(args, "session_key_suffix", None)
    )
    common_kwargs["session_key"] = session_key
    common_kwargs["reuse_caido_project"] = True
    try:
        ttl_hours = float(
            os.environ.get("STRIX_SANDBOX_TTL_HOURS", "") or _SANDBOX_TTL_HOURS_DEFAULT
        )
    except ValueError:
        ttl_hours = _SANDBOX_TTL_HOURS_DEFAULT
    _reap_stale_sandbox(session_key, ttl_hours, engagement_dir)

    _log(
        f"chain start — dir={engagement_dir.name}  mode={mode}  "
        f"max_rounds={max_rounds}  stop_on_dry_runs={stop_threshold}  "
        f"explore_turns={explore_turns}  audit_turns={audit_turns}"
    )

    # Per-round chain state (for --resume): same chain-state.json orchestrate
    # uses, namespaced per specialist so parallel chains don't collide. A
    # corrupt file blocks a resume (the error says what to do) but only warns
    # for a fresh chain, which doesn't depend on it.
    chain_key = getattr(args, "chain_state_key", None) or "default"
    resume = bool(getattr(args, "resume", False))
    if resume:
        state = _load_chain_state(engagement_dir)
    else:
        try:
            state = _load_chain_state(engagement_dir)
        except EngageError as exc:
            _log(f"warning: {exc} — starting fresh chain state")
            state = {
                "exhausted": [],
                "current": None,
                "rounds_by_specialist": {},
                "started_at": now_iso(),
                "updated_at": now_iso(),
            }

    dry_run_streak = 0
    completed_rounds = 0
    pending_audit: str | None = None
    if resume:
        entry = state.get("run_chains")
        if isinstance(entry, dict):
            entry = entry.get(chain_key)
            if isinstance(entry, dict):
                dry_run_streak = int(entry.get("dry_streak") or 0)
                completed_rounds = int(entry.get("completed_rounds") or 0)
        pending_audit = _latest_incomplete_audit(engagement_dir)
        if pending_audit is not None:
            _log(
                f"resume: {pending_audit} explore completed but its audit did not "
                f"— retrying the audit"
            )
        elif completed_rounds >= max_rounds:
            _log(
                f"resume: all {completed_rounds} recorded round(s) already complete "
                f"— nothing to do"
            )
            return 0
        else:
            _log(
                f"resume: continuing from round {completed_rounds + 1}/{max_rounds} "
                f"(dry streak {dry_run_streak})"
            )

    # Orchestrate sets this for every specialist after the first; plain `run`
    # leaves it unset, so only rounds ≥ 2 skip the model preflight.
    skip_preflight_from_start = bool(getattr(args, "skip_model_preflight", False))

    prewarm_thread: threading.Thread | None = None
    for round_num in range(completed_rounds + 1, max_rounds + 1):
        # The model route was already proven by an earlier run of this chain —
        # don't pay another LLM round trip just to re-verify it.
        common_kwargs["skip_model_preflight"] = (
            skip_preflight_from_start or round_num > 1
        )

        # Collect the previous iteration's pre-warm (it stages the live
        # workspace for this round; the run below consumes the marker).
        # Completion is observable via the thread's event, so we only wait
        # when the pre-warm actually still has work left to do.
        if prewarm_thread is not None:
            _join_prewarm(prewarm_thread)
            prewarm_thread = None

        # ── Resume: retry the interrupted round's audit ─────────────────────
        # Its explore already completed (findings are in run-additions.md);
        # only the verification audit is missing. Wipe the stale failed audit
        # dir and run the audit for the same run label.
        if pending_audit is not None:
            run_label = pending_audit
            pending_audit = None
            audit_dir = engagement_dir / f"{run_label}-audit"
            if audit_dir.is_dir():
                try:
                    shutil.rmtree(audit_dir)
                except OSError:
                    _log(f"warning: could not fully clear stale {audit_dir.name}")
            _log(
                f"=== Round {round_num}/{max_rounds} ({run_label}) — resuming audit ==="
            )
            _log(f"audit:   {run_label}-audit ({audit_turns} turns max)")
            try:
                audit_result = run_one(
                    audit_dir, audit_mode=True, max_turns=audit_turns
                )
            except Exception as exc:
                _log(f"audit {run_label} ERROR: {exc}")
                _notify(
                    "Engage — chain aborted", f"Audit {run_label} error:\n{exc}", notify
                )
                return 1
            if audit_result.get("status") != "completed":
                rc = audit_result.get("strix_returncode", "?")
                _log(
                    f"audit {run_label} FAILED (strix_returncode={rc}) — aborting chain"
                )
                _notify(
                    "Engage — chain aborted",
                    f"Audit {run_label} failed (rc={rc})",
                    notify,
                )
                return 1
            _log(f"audit {run_label} done")
            completed_rounds += 1
            _save_run_chain_state(
                engagement_dir,
                state,
                chain_key,
                completed_rounds=completed_rounds,
                dry_streak=dry_run_streak,
                last_run_label=run_label,
                last_phase="audit",
            )
            continue

        # A resumed chain may have recorded more completed rounds than the run
        # dirs on disk show (dirs cleaned up, state restored elsewhere) — never
        # reuse a number the previous chain already used. The final number is
        # what gets reserved under the lock, so no orphan dirs are left behind.
        run_n = _allocate_run_number(engagement_dir, completed_rounds + 1)
        run_label = f"run-{run_n:03d}"
        _log(f"=== Round {round_num}/{max_rounds} ({run_label}) ===")

        # ── Explore ──────────────────────────────────────────────────────────
        explore_dir = engagement_dir / f"{run_label}-explore"
        _log(f"explore: {run_label}-explore ({explore_turns} turns max)")
        try:
            explore_result = run_one(
                explore_dir, audit_mode=False, max_turns=explore_turns
            )
        except Exception as exc:
            _log(f"explore {run_label} ERROR: {exc}")
            _notify(
                "Engage — chain aborted", f"Explore {run_label} error:\n{exc}", notify
            )
            return 1

        if explore_result.get("status") != "completed":
            rc = explore_result.get("strix_returncode", "?")
            _log(f"explore {run_label} FAILED (strix_returncode={rc}) — aborting chain")
            _notify(
                "Engage — chain aborted",
                f"Explore {run_label} failed (rc={rc})",
                notify,
            )
            return 1

        _log(f"explore {run_label} done")

        # ── Dry-run detection ─────────────────────────────────────────────────
        saturating = False
        if _is_dry_run(engagement_dir):
            dry_run_streak += 1
            _log(
                f"dry run — no [pending-audit] items  "
                f"(streak {dry_run_streak}/{stop_threshold})"
            )
            if dry_run_streak < stop_threshold:
                # Auditing a dry explore is a near-no-op that still pays the full
                # container cycle; record the round in the session history and
                # move on. The round that trips the threshold still gets the
                # final confirmation audit below.
                _record_dry_round(
                    engagement_dir,
                    run_label,
                    explore_dir,
                    dry_run_streak,
                    template_master=specialist_pack / "templates" / "master-report.md",
                )
                _log(f"audit skipped for dry {run_label} — recorded in session history")
                completed_rounds += 1
                _save_run_chain_state(
                    engagement_dir,
                    state,
                    chain_key,
                    completed_rounds=completed_rounds,
                    dry_streak=dry_run_streak,
                    last_run_label=run_label,
                    last_phase="explore-dry",
                )
                if round_num < max_rounds:
                    prewarm_thread = _start_prewarm(
                        wait_dir=explore_dir,
                        engagement_dir=engagement_dir,
                        common_kwargs=common_kwargs,
                        specialist_pack=specialist_pack,
                    )
                continue
            saturating = True
        else:
            if dry_run_streak:
                _log(f"findings present — dry-run streak reset (was {dry_run_streak})")
            dry_run_streak = 0

        # ── Audit ─────────────────────────────────────────────────────────────
        audit_dir = engagement_dir / f"{run_label}-audit"
        _log(f"audit:   {run_label}-audit ({audit_turns} turns max)")
        # Speculative pre-warm (§8.5): stage the next round's workspace while
        # this audit is still running — hides the wipe+copy off the
        # inter-round critical path.
        if (not saturating) and round_num < max_rounds:
            prewarm_thread = _start_prewarm(
                wait_dir=audit_dir,
                engagement_dir=engagement_dir,
                common_kwargs=common_kwargs,
                specialist_pack=specialist_pack,
            )
        try:
            audit_result = run_one(audit_dir, audit_mode=True, max_turns=audit_turns)
        except Exception as exc:
            _log(f"audit {run_label} ERROR: {exc}")
            _notify(
                "Engage — chain aborted", f"Audit {run_label} error:\n{exc}", notify
            )
            return 1

        if audit_result.get("status") != "completed":
            rc = audit_result.get("strix_returncode", "?")
            _log(f"audit {run_label} FAILED (strix_returncode={rc}) — aborting chain")
            _notify(
                "Engage — chain aborted", f"Audit {run_label} failed (rc={rc})", notify
            )
            return 1

        _log(f"audit {run_label} done")
        completed_rounds += 1
        _save_run_chain_state(
            engagement_dir,
            state,
            chain_key,
            completed_rounds=completed_rounds,
            dry_streak=dry_run_streak,
            last_run_label=run_label,
            last_phase="audit",
        )

        if saturating:
            msg = (
                f"chain saturated after round {round_num} "
                f"({dry_run_streak} consecutive dry run(s))"
            )
            _log(msg)
            _notify("Engage — chain saturated", msg, notify)
            if prewarm_thread is not None:
                _join_prewarm(prewarm_thread)
            _teardown_sandbox(session_key, engagement_dir)
            return 0

    if prewarm_thread is not None:
        _join_prewarm(prewarm_thread)
    msg = (
        f"chain complete — {max_rounds} round(s) finished  "
        f"engagement: {engagement_dir.name}"
    )
    _log(msg)
    _notify("Engage — chain complete", msg, notify)
    _teardown_sandbox(session_key, engagement_dir)
    return 0


# ---------------------------------------------------------------------------
# Smoke test — image verification with optional looping
# ---------------------------------------------------------------------------


def _latest_strix_rundir(run_dir: Path) -> Path | None:
    """Return the most recently modified run subdir inside strix_runs/."""
    strix_runs = run_dir / "strix_runs"
    if not strix_runs.is_dir():
        return None
    subdirs = [
        p for p in strix_runs.iterdir() if p.is_dir() and not p.name.startswith(".")
    ]
    return max(subdirs, key=lambda p: p.stat().st_mtime) if subdirs else None


def _smoke_passed(strix_rundir: Path) -> bool | None:
    """Parse the native penetration_test_report.md for a PASS/FAIL verdict.

    Returns True (pass), False (fail), or None (report absent / verdict unclear).
    """
    report = strix_rundir / "penetration_test_report.md"
    if not report.is_file():
        return None
    text = report.read_text(encoding="utf-8", errors="replace")[:3000].lower()
    if "overall **pass**" in text or "result: pass" in text or ", 0 fail" in text:
        return True
    if "overall **fail**" in text or "result: fail" in text:
        return False
    m = re.search(r"(\d+)\s+fail", text)
    if m:
        try:
            fails = int(m.group(1))
        except ValueError:
            fails = 0
        if fails > 0:
            return False
    return None


def _context_exhausted(strix_rundir: Path) -> bool:
    """Return True if this run hit a no_summary_room compaction skip."""
    audit = strix_rundir / "audit.jsonl"
    if not audit.is_file():
        return False
    try:
        for line in audit.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                if (
                    e.get("kind") == "context_compaction_skip"
                    and e.get("reason") == "no_summary_room"
                ):
                    return True
            except json.JSONDecodeError:
                pass
    except OSError:
        pass
    return False


# Known image set for matrix smoke runs: base + five variants, local tags.
_SMOKE_KNOWN_IMAGES = [
    "wowbagger-sandbox:local",
    "wowbagger-re:local",
    "wowbagger-browser:local",
    "wowbagger-cloud:local",
    "wowbagger-protocol:local",
    "wowbagger-static:local",
]


def _image_exists(image: str) -> bool:
    """True if the image is present in the local Docker daemon."""
    try:
        probe = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return probe.returncode == 0
    except OSError:
        return False


def _discover_smoke_images() -> list[str]:
    """Candidate smoke images: the known set plus any local ``wowbagger*``
    images found in the daemon (any tag except ``<none>``).

    Known images first (deterministic report layout), discovered extras
    alphabetical. A new variant image is picked up automatically — the
    matrix scales with the image set instead of a hard-coded list.
    """
    images = list(_SMOKE_KNOWN_IMAGES)
    try:
        out = subprocess.run(
            ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return images
    if out.returncode != 0:
        return images
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line or line.endswith(":<none>"):
            continue
        repo, _, tag = line.rpartition(":")
        if not tag:
            continue
        if (
            repo == "wowbagger" or repo.startswith("wowbagger-")
        ) and line not in images:
            images.append(line)
    known = [i for i in images if i in _SMOKE_KNOWN_IMAGES]
    extras = sorted(i for i in images if i not in _SMOKE_KNOWN_IMAGES)
    return known + extras


def _smoke_report_verdict(report_path: Path) -> bool | None:
    """Parse the smoke-report.md TALLY line for a definitive verdict.

    The profile appends one PASS/FAIL/SKIP line per test unit and finishes
    with ``TALLY total=N pass=P fail=F skip=S``. Returns True (pass), False
    (fail), or None (file absent / no TALLY — caller falls back to the
    narrative report verdict).
    """
    if not report_path.is_file():
        return None
    try:
        text = report_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(
        r"^TALLY\s+total=(\d+)\s+pass=(\d+)\s+fail=(\d+)\s+skip=(\d+)",
        text,
        re.MULTILINE,
    )
    if not m:
        return None
    total, fails = int(m.group(1)), int(m.group(3))
    if total == 0:
        return None
    return fails == 0


def _smoke_run_image(
    args: argparse.Namespace, image: str, run_dir: Path, final_notify: bool = True
) -> bool | None:
    """Run the smoke profile against one image; returns True/False/None.

    Creates the run dir, runs the smoke-test.md profile with loop
    continuation on context exhaustion, writes the master report, tears down
    the sandbox. Verdict comes from the parsed smoke-report.md TALLY when
    available, else from the narrative report.

    ``final_notify=False`` (matrix mode) suppresses the per-image PASS toast
    — the orchestrator sends one summary at the end. FAIL toasts always fire:
    a failing image is worth knowing about immediately.
    """
    strix = args.strix.expanduser()
    specialist_pack = args._smoke_specialist_pack
    notify = not args.no_notify

    run_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir = run_dir / "workspace"
    workspace_dir.mkdir(exist_ok=True)
    workspace_dir.chmod(workspace_dir.stat().st_mode | 0o777)

    profile_file = run_dir / "smoke-test-profile.md"
    shutil.copy2(specialist_pack / "profiles" / "smoke-test.md", profile_file)

    strix_env: dict[str, str] = {
        "STRIX_TELEMETRY": "0",
        "SCARF_NO_ANALYTICS": "true",
        "DO_NOT_TRACK": "1",
        "OPENAI_AGENTS_DISABLE_TRACING": "1",
        "OPENAI_AGENTS_TRACE_INCLUDE_SENSITIVE_DATA": "0",
        "STRIX_COMPACT_ROOT_PROMPT_FILE": str(profile_file),
        "STRIX_HOME": str(_STRIX_HOME),
        "STRIX_IMAGE": image,
    }
    if args.sandbox_network:
        strix_env["STRIX_DOCKER_SANDBOX_NETWORK"] = args.sandbox_network
    if args.llm:
        strix_env["STRIX_LLM"] = args.llm
    if args.llm_api_base:
        strix_env["LLM_API_BASE"] = args.llm_api_base
    if args.llm_api_key:
        strix_env["LLM_API_KEY"] = args.llm_api_key
    if args.context_window:
        strix_env["STRIX_CONTEXT_WINDOW_TOKENS"] = str(args.context_window)
    if args.wrap_up_at_pressure:
        strix_env["STRIX_CONTEXT_WRAP_UP_PRESSURE"] = str(args.wrap_up_at_pressure)
    if args.disable_streaming:
        strix_env["LLM_DISABLE_STREAMING"] = "1"
    # One persistent sandbox for all loops of this invocation: continuation
    # loops adopt loop 1's container instead of paying another cold start. A
    # fresh key per invocation keeps separate smoke runs isolated. No Caido
    # project reuse — each loop still gets a fresh project, so the bootstrap
    # path stays exercised.
    smoke_session_key = _session_key_for(run_dir)
    strix_env["STRIX_SESSION_KEY"] = smoke_session_key

    instruction_file = run_dir / "instructions.md"
    argv = [
        str(strix),
        "-n",
        "--target",
        str(workspace_dir),
        "--instruction-file",
        str(instruction_file),
        "--scan-mode",
        "standard",
        "--max-turns",
        str(args.max_turns),
    ]

    max_loops = getattr(args, "max_smoke_loops", 5)
    master_sections: list[str] = []
    passed: bool | None = None
    loop_num = 0

    for loop_num in range(1, max_loops + 1):
        if loop_num == 1:
            instruction_file.write_text(
                "# Smoke Test\n\n"
                "Execute the full smoke test procedure defined in your root prompt.\n",
                encoding="utf-8",
            )
        else:
            instruction_file.write_text(
                "# Smoke Test (continued)\n\n"
                "The previous run ran out of context before completing all phases.\n"
                "The previous run's report is at `/workspace/workspace/prev-smoke-report.md`\n"
                "and the per-tool progress file is already at `/workspace/workspace/smoke-report.md`\n"
                "— read both to see what was already covered. Do NOT re-initialize\n"
                "smoke-report.md; keep appending to it, then continue from where it\n"
                "left off.\n",
                encoding="utf-8",
            )

        _log(
            f"smoke test loop {loop_num}/{max_loops} — "
            f"image={image}  turns={args.max_turns}  output={run_dir}"
        )

        stdout_log = run_dir / f"strix-loop-{loop_num:03d}.stdout.log"
        stderr_log = run_dir / f"strix-loop-{loop_num:03d}.stderr.log"
        env = os.environ.copy()
        env.update(strix_env)
        # The model route was already proven by loop 1; continuation loops skip the preflight.
        if loop_num > 1:
            env["STRIX_SKIP_MODEL_PREFLIGHT"] = "1"
        try:
            with (
                open(stdout_log, "w", encoding="utf-8") as out_f,
                open(stderr_log, "w", encoding="utf-8") as err_f,
            ):
                subprocess.run(
                    argv, cwd=run_dir, env=env, stdout=out_f, stderr=err_f, check=False
                )
        except OSError as exc:
            raise EngageError(
                f"smoke loop {loop_num}: could not open strix logs in {run_dir}: {exc}"
            ) from exc

        _fixup_strix_runs_permissions(run_dir / "strix_runs")

        strix_rundir = _latest_strix_rundir(run_dir)
        if strix_rundir is None:
            _log(f"FAIL — strix produced no run dir (loop {loop_num})")
            _notify(
                "Engage — smoke FAIL",
                f"{image}: strix produced no run dir (loop {loop_num})",
                notify,
            )
            _teardown_sandbox(smoke_session_key, run_dir)
            return False

        native_report = strix_rundir / "penetration_test_report.md"
        if not native_report.is_file():
            _log(f"FAIL — penetration_test_report.md not found (loop {loop_num})")
            _notify(
                "Engage — smoke FAIL",
                f"{image}: strix report not written (loop {loop_num})",
                notify,
            )
            _teardown_sandbox(smoke_session_key, run_dir)
            return False

        report_text = native_report.read_text(encoding="utf-8", errors="replace")
        # Verdict: the parsed per-tool file is the evidence of record; the
        # narrative report is the fallback for older profiles that never
        # wrote smoke-report.md.
        passed = _smoke_report_verdict(workspace_dir / "smoke-report.md")
        if passed is None:
            passed = _smoke_passed(strix_rundir)
        exhausted = _context_exhausted(strix_rundir)

        master_sections.append(f"\n## Loop {loop_num}\n\n{report_text}")
        _log(
            f"loop {loop_num} — verdict={'PASS' if passed else 'FAIL' if passed is False else 'unclear'}"
            f"  context_exhausted={exhausted}"
        )

        if not exhausted or passed is False:
            break

        # Context ran out — stage report for next loop and continue.
        # smoke-report.md itself persists (bind-mounted workspace, same
        # container) — only the narrative needs staging.
        _log(
            f"context exhausted — staging report and continuing to loop {loop_num + 1}/{max_loops}"
        )
        (workspace_dir / "prev-smoke-report.md").write_text(
            report_text, encoding="utf-8"
        )

    master_path = run_dir / "smoke-master-report.md"
    master_path.write_text(
        f"# Smoke Master Report\n\nRun: {run_dir.name}  Image: {image}  Loops: {loop_num}\n"
        + "".join(master_sections)
        + "\n",
        encoding="utf-8",
    )

    if passed:
        _log(f"PASS — smoke complete for {image}  report={master_path}")
        _notify(
            "Engage — smoke PASS",
            f"{image}: all tools verified — {master_path}",
            notify and final_notify,
        )
        _teardown_sandbox(smoke_session_key, run_dir)
        return True

    _log(f"FAIL — smoke failed for {image}  report={master_path}")
    _notify(
        "Engage — smoke FAIL", f"{image}: failures detected — {master_path}", notify
    )
    _teardown_sandbox(smoke_session_key, run_dir)
    return False


def run_smoke(args: argparse.Namespace) -> int:
    """Launch the smoke-test specialist.

    Without ``--sandbox-image`` this is a matrix run: every known image that
    is built locally gets a smoke pass, unbuilt images are reported
    ``SKIPPED (not built)``, and an aggregate matrix report is written. With
    ``--sandbox-image``, a single image is smoked (previous behaviour).
    """
    if args.strix is None:
        print(
            "engage: strix not found — install strix-agent or set STRIX_BIN / config strix",
            file=sys.stderr,
        )
        return 2
    specialist_pack_arg = args.specialist_pack or _SMOKE_SPECIALIST_PACK
    if specialist_pack_arg is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    specialist_pack = specialist_pack_arg.expanduser().resolve()
    if not (specialist_pack / "profiles" / "smoke-test.md").is_file():
        print(
            f"engage smoke: smoke-test.md not found in {specialist_pack}",
            file=sys.stderr,
        )
        return 2
    # Stash for _smoke_run_image (argparse Namespace is shared).
    args._smoke_specialist_pack = specialist_pack

    matrix = args.sandbox_image is None
    images = [args.sandbox_image] if matrix is False else _discover_smoke_images()

    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    top_dir = (
        args.output.expanduser().resolve()
        if args.output
        else _RUNS_DIR / "smoke" / f"smoke-{ts}"
    )

    results: list[tuple[str, str, Path | None]] = []
    for image in images:
        if not _image_exists(image):
            _log(f"smoke — {image}: SKIPPED (not built locally)")
            results.append((image, "SKIPPED (not built)", None))
            continue
        image_run_dir = (
            top_dir / image.split(":")[0].replace("wowbagger-", "")
            if matrix
            else top_dir
        )
        _log(f"smoke — {image}: starting  output={image_run_dir}")
        try:
            verdict = _smoke_run_image(
                args, image, image_run_dir, final_notify=not matrix
            )
        except EngageError as exc:
            if not matrix:
                raise  # single-image mode: propagate (existing contract)
            _log(f"smoke — {image}: error: {exc}")
            verdict = None
        results.append(
            (
                image,
                "PASS" if verdict else "FAIL" if verdict is False else "UNCLEAR",
                image_run_dir,
            )
        )

    top_dir.mkdir(parents=True, exist_ok=True)
    if matrix:
        rows = [
            f"| {image} | {verdict} | {d.name if d else '—'} |"
            for image, verdict, d in results
        ]
        green = sum(1 for _, v, _ in results if v == "PASS")
        built = sum(1 for _, v, _ in results if v != "SKIPPED (not built)")
        matrix_path = top_dir / "smoke-matrix-report.md"
        matrix_path.write_text(
            "# Smoke Matrix Report\n\n"
            f"Run: {top_dir.name}  Date: {datetime.now(UTC).isoformat()}\n\n"
            "| Image | Verdict | Run dir |\n"
            "|-------|---------|---------|\n"
            + "\n".join(rows)
            + f"\n\n**Overall:** {green}/{built} built images green, "
            f"{len(results) - built} skipped (not built)\n",
            encoding="utf-8",
        )
        _log(f"matrix report: {matrix_path}")
        # One summary toast for the whole matrix (per-image PASS toasts are
        # suppressed; FAIL toasts already fired per image).
        failed = [img for img, v, _ in results if v in ("FAIL", "UNCLEAR")]
        _notify(
            "Engage — smoke " + ("PASS" if not failed else "FAIL"),
            f"{green}/{built} images green"
            + (f"; failed: {', '.join(failed)}" if failed else "")
            + f" — {matrix_path}",
            not args.no_notify,
        )

    ran = [r for r in results if r[1] != "SKIPPED (not built)"]
    if not ran:
        _log("smoke — no images built locally; nothing to do")
        return 2
    if any(r[1] in ("FAIL", "UNCLEAR") for r in ran):
        return 1
    return 0


# ---------------------------------------------------------------------------
# Orchestrate — multi-specialist outer loop
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Layered sandbox images (§8.4)
#
# The monolithic image is split into a base image plus thin per-domain variant
# layers (containers/base + containers/variants/*). Web-generalist specialists
# get the browser variant (base + chromium/agent-browser); domain specialists
# get their own thin layer. An explicit "image" field in specialists.json
# always wins over the defaults below.
# ---------------------------------------------------------------------------

_VARIANT_IMAGES: dict[str, str] = {
    "engagement-explore": "browser",
    "recon": "browser",
    "auth": "browser",
    "authz": "browser",
    "injection": "browser",
    "llm": "browser",
    "static": "static",
    "binary": "re",
    "cloud": "cloud",
    "protocol": "protocol",
}

_ALL_VARIANTS = ("re", "cloud", "browser", "protocol", "static")


def _docker_image_exists(image: str) -> bool:
    try:
        out = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            check=False,
        )
    except OSError:
        return False
    return out.returncode == 0


def _variant_image_ref(base_image: str, variant: str) -> str:
    """Derive a variant image ref from the configured base image ref.

    The tag/digest is dropped: variants are published as untagged
    ``wowbagger-<variant>`` refs alongside the base.
    """
    if "@" in base_image:
        prefix = base_image.partition("@")[0]
    elif ":" in base_image.rsplit("/", 1)[-1]:
        prefix = base_image.rsplit(":", 1)[0]
    else:
        prefix = base_image
    name = prefix.rsplit("/", 1)[-1]
    if not name.startswith("wowbagger"):
        # A custom image — don't assume our naming scheme.
        return base_image
    stem = prefix[: len(prefix) - len(name)]
    return f"{stem}wowbagger-{variant}"


def _resolve_specialist_image(
    specialist_key: str,
    entry: dict,
    base_image: str | None,
) -> str | None:
    """Pick the sandbox image for a specialist run.

    Precedence: an explicit ``image`` field in specialists.json (a bare variant
    name like ``"re"`` or a full image ref) > the default variant mapping >
    the configured base image. When a resolved variant image is missing locally
    but the base is present, fall back to the base — the agent can install
    what it needs and the base covers the common path.
    """
    if not base_image:
        return None
    requested = entry.get("image")
    if isinstance(requested, str) and requested.strip():
        req = requested.strip()
        if "/" not in req and "@" not in req:
            image = _variant_image_ref(base_image, req)
        else:
            image = req
    elif specialist_key in _VARIANT_IMAGES:
        image = _variant_image_ref(base_image, _VARIANT_IMAGES[specialist_key])
    else:
        image = base_image
    if (
        image != base_image
        and not _docker_image_exists(image)
        and _docker_image_exists(base_image)
    ):
        _log(
            f"{specialist_key}: image {image} not found locally — falling back to {base_image}"
        )
        return base_image
    return image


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

    templates_src = base_pack / "templates"
    if templates_src.is_dir():
        shutil.copytree(templates_src, pack_dir / "templates", dirs_exist_ok=True)

    return pack_dir


def _run_with_specialist(args: argparse.Namespace) -> int:
    """Run one specialist's explorer+auditor chain directly (``--specialist``).

    Mirrors what :func:`run_orchestrate` does per dispatch — a temp pack that
    maps the specialist's profiles onto the standard ``engagement-explore`` /
    ``audit-verify`` filenames, plus its resolved layered image — but skips the
    coordinator entirely: the chain runs until it saturates or hits --rounds.
    """
    if args.specialist_pack is not None:
        base_pack = args.specialist_pack.expanduser().resolve()
    else:
        base_pack = _DEFAULT_SPECIALIST_PACK
    if base_pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    manifest = _load_specialists_json(base_pack)
    key = args.specialist
    if key not in manifest:
        available = ", ".join(sorted(manifest)) or "(none)"
        print(
            f"engage: unknown specialist {key!r} — available: {available}",
            file=sys.stderr,
        )
        return 2
    entry = manifest[key]
    with tempfile.TemporaryDirectory(prefix="engage-run-pack-") as tmpdir:
        temp_pack = _make_specialist_pack(base_pack, key, entry, Path(tmpdir))
        ns = argparse.Namespace(**vars(args))
        ns.specialist_pack = temp_pack
        image = _resolve_specialist_image(key, entry, ns.sandbox_image)
        if image is not None:
            ns.sandbox_image = image
        _log(
            f"specialist: {key} ({entry.get('description', 'no description')})  "
            f"image={ns.sandbox_image}"
        )
        return run_chain(ns)


def _describe_trigger(entry: dict[str, Any]) -> str:
    """Human-readable one-liner for a manifest entry's dispatch rule."""
    spec = entry.get("trigger_spec")
    if not isinstance(spec, dict):
        return "legacy coverage-gap heuristic"
    parts: list[str] = []
    if spec.get("always"):
        parts.append("always")
    for key in ("any", "all", "none"):
        signals = spec.get(key) or []
        if signals:
            parts.append(f"{key}: {', '.join(str(s) for s in signals)}")
    depends = spec.get("depends_on") or []
    if depends:
        parts.append(f"after: {', '.join(str(d) for d in depends)}")
    return "; ".join(parts) if parts else "(no constraints)"


def _describe_image(key: str, entry: dict[str, Any]) -> str:
    """The sandbox image an entry resolves to (without touching docker)."""
    requested = entry.get("image")
    if isinstance(requested, str) and requested.strip():
        return requested.strip()
    variant = _VARIANT_IMAGES.get(key)
    return f"{variant} (default)" if variant else "base"


def run_list_specialists(args: argparse.Namespace) -> int:
    """``engage specialists`` — list a pack's specialists with image + trigger info."""
    if args.specialist_pack is not None:
        pack = args.specialist_pack.expanduser().resolve()
    else:
        pack = _DEFAULT_SPECIALIST_PACK
    if pack is None:
        print(
            "engage: specialist_pack not configured — set specialist_pack in "
            "~/.config/wowbagger-evals/config.toml or pass --specialist-pack",
            file=sys.stderr,
        )
        return 2
    manifest = _load_specialists_json(pack)
    rows: list[dict[str, Any]] = []
    for key, entry in manifest.items():
        explorer = str(entry.get("explorer", ""))
        auditor = str(entry.get("auditor", ""))
        profiles_ok = bool(explorer) and (pack / explorer).is_file()
        profiles_ok = profiles_ok and bool(auditor) and (pack / auditor).is_file()
        rows.append(
            {
                "key": key,
                "description": entry.get("description", ""),
                "image": _describe_image(key, entry),
                "trigger": _describe_trigger(entry),
                "explorer": explorer,
                "auditor": auditor,
                "profiles_ok": profiles_ok,
            }
        )
    if args.as_json:
        print(json.dumps({"pack": str(pack), "specialists": rows}, indent=2))
        return 0
    print(f"Pack: {pack}")
    print(f"{len(rows)} specialist(s)\n")
    key_w = max([len("SPECIALIST")] + [len(r["key"]) for r in rows]) + 2
    desc_w = max([len("DESCRIPTION")] + [len(r["description"]) for r in rows]) + 2
    img_w = max([len("IMAGE")] + [len(r["image"]) for r in rows]) + 2
    print(
        f"{'SPECIALIST':<{key_w}}{'DESCRIPTION':<{desc_w}}"
        f"{'IMAGE':<{img_w}}TRIGGER / PROFILES"
    )
    for r in rows:
        profiles = "profiles ok" if r["profiles_ok"] else "MISSING profile file(s)"
        print(
            f"{r['key']:<{key_w}}{r['description']:<{desc_w}}"
            f"{r['image']:<{img_w}}{r['trigger']}  [{profiles}]"
        )
    return 0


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
    engagement_dir = args.engagement.expanduser().resolve()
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

            failed = [sp for sp in batch if results.get(sp, 1) != 0]
            with _CHAIN_STATE_LOCK:
                for sp in batch:
                    if sp not in failed:
                        state["exhausted"].append(sp)
                        state["rounds_by_specialist"][sp] = (
                            _next_run_number(engagement_dir) - 1
                        )
                state["current"] = failed if failed else None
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
            _log(
                f"{' + '.join(batch)} exhausted — "
                f"{len(available) - len(batch)} remaining"
            )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_run_args(p: argparse.ArgumentParser) -> None:
    # Chain config
    p.add_argument(
        "--engagement",
        required=True,
        type=Path,
        metavar="CHAIN_DIR",
        help="engagement chain directory (created if absent)",
    )
    p.add_argument(
        "--rounds",
        "--max-rounds",
        type=int,
        default=5,
        metavar="N",
        dest="rounds",
        help="maximum explore+audit rounds to run (default: 5)",
    )
    p.add_argument(
        "--explore-turns",
        type=int,
        default=_EXPLORE_TURNS_DEFAULT,
        metavar="N",
        help=f"max LLM turns per explore run (default: {_EXPLORE_TURNS_DEFAULT}, config: explore_turns)",
    )
    p.add_argument(
        "--audit-turns",
        type=int,
        default=_AUDIT_TURNS_DEFAULT,
        metavar="N",
        help=f"max LLM turns per audit run (default: {_AUDIT_TURNS_DEFAULT}, config: audit_turns)",
    )
    p.add_argument(
        "--stop-on-dry-runs",
        type=int,
        default=2,
        metavar="N",
        help="stop early after N consecutive explore runs with no new findings (default: 2)",
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help=(
            "resume this engagement's chain from the last completed round instead of "
            "starting over: restores the dry-run streak and round count, and retries "
            "a pending audit when the previous run's explore completed but its audit "
            "did not. Without this, a failed chain restarts at round 1."
        ),
    )
    p.add_argument(
        "--no-notify",
        action="store_true",
        help="suppress desktop notifications on completion / abort",
    )

    # Input source: at least one of --target / --codebase / --artifact is required.
    p.add_argument(
        "--target",
        metavar="URL",
        help=(
            "target URL — running app to test (e.g. http://localhost:3000 or "
            "https://app.example.com). Optional when --codebase or --artifact is given."
        ),
    )
    p.add_argument(
        "--instructions",
        type=Path,
        metavar="FILE",
        help="path to the per-engagement instructions.md (required)",
    )

    # Source / artifact inputs (optional; at least one input required)
    src = p.add_argument_group("Source / artifact (at least one input required)")
    src.add_argument(
        "--codebase",
        type=Path,
        metavar="DIR",
        help=(
            "path to the target's source code directory; mounted at "
            "/workspace/codebase (whitebox). Omit for black-box."
        ),
    )
    src.add_argument(
        "--artifact",
        type=Path,
        metavar="FILE",
        help=(
            "path to an artifact file (APK, firmware, binary blob) to analyze; "
            "wrapped in a directory and mounted at /workspace/artifact/<name>. "
            "For decompile-style analysis with no running app."
        ),
    )

    # Strix + model
    p.add_argument(
        "--strix",
        type=Path,
        default=_STRIX_DEFAULT,
        help=f"path to strix binary (default: {_STRIX_DEFAULT})",
    )
    p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack directory (defaults to the configured pack)",
    )
    p.add_argument(
        "--specialist",
        metavar="SPECIALIST",
        default=None,
        help=(
            "run this specialist's explorer+auditor chain directly, skipping the "
            "coordinator (see 'engage specialists' for available keys)"
        ),
    )
    p.add_argument(
        "--llm",
        metavar="MODEL_ID",
        default=_LLM_DEFAULT,
        help="LiteLLM model id override",
    )
    p.add_argument(
        "--llm-api-base",
        metavar="URL",
        default=_LLM_API_BASE_DEFAULT,
        help="LLM API base URL",
    )
    p.add_argument(
        "--llm-api-key",
        metavar="KEY",
        default=_LLM_API_KEY_DEFAULT,
        help="LLM API key or local placeholder",
    )
    p.add_argument(
        "--context-window",
        type=int,
        metavar="TOKENS",
        default=_CONTEXT_WINDOW_DEFAULT,
        help="explicit provider context window token count",
    )
    p.add_argument(
        "--wrap-up-at-pressure",
        dest="wrap_up_at_pressure",
        type=float,
        metavar="FRACTION",
        default=_WRAP_UP_AT_PRESSURE_DEFAULT,
        help=(
            "Inject a wrap-up directive when context pressure reaches this fraction "
            "(e.g. 0.85). Passed to strix as STRIX_CONTEXT_WRAP_UP_PRESSURE. "
            "Config: wrap_up_at_pressure."
        ),
    )
    p.add_argument(
        "--scan-mode",
        default="standard",
        choices=["quick", "standard", "deep"],
        help="strix scan depth (default: standard)",
    )
    p.add_argument(
        "--sandbox-network", metavar="NETWORK", help="Docker network for strix sandbox"
    )
    p.add_argument(
        "--sandbox-image",
        metavar="IMAGE",
        default=None,
        help=(
            "Docker image for strix sandbox "
            "(default: ENGAGE_SANDBOX_IMAGE env / config sandbox_image"
            + (f" / {_SANDBOX_IMAGE_DEFAULT}" if _SANDBOX_IMAGE_DEFAULT else "")
            + ")"
        ),
    )
    p.add_argument(
        "--disable-streaming",
        action="store_true",
        default=_DISABLE_STREAMING_DEFAULT,
        help="disable streamed LLM responses",
    )
    p.add_argument(
        "--inject-header",
        metavar="NAME:VALUE",
        action="append",
        dest="inject_headers",
        default=[],
        help="inject a request header into every proxied request (repeatable, e.g. --inject-header 'X-hackerone:your-username')",
    )
    p.add_argument(
        "--block-host",
        metavar="DOMAIN",
        action="append",
        dest="block_hosts",
        default=[],
        help="null-route a domain inside the sandbox so it is unreachable (repeatable, use for out-of-scope domains)",
    )


def _add_smoke_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="DIR",
        help="directory for this run (default: <runs dir>/smoke/smoke-<timestamp>; ENGAGE_RUNS_DIR / config runs_dir)",
    )
    p.add_argument(
        "--max-turns",
        type=int,
        default=120,
        metavar="N",
        help="max LLM turns for the smoke run (default: 120)",
    )
    p.add_argument(
        "--no-notify", action="store_true", help="suppress desktop notifications"
    )
    p.add_argument(
        "--strix",
        type=Path,
        default=_STRIX_DEFAULT,
        help=f"path to strix binary (default: {_STRIX_DEFAULT})",
    )
    p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack containing smoke-test.md (default: multi-specialist pack)",
    )
    p.add_argument(
        "--sandbox-network", metavar="NETWORK", help="Docker network for strix sandbox"
    )
    p.add_argument(
        "--sandbox-image",
        metavar="IMAGE",
        default=None,
        help=(
            "Docker image to smoke-test "
            "(default: ENGAGE_SANDBOX_IMAGE env / config sandbox_image"
            + (f" / {_SANDBOX_IMAGE_DEFAULT}" if _SANDBOX_IMAGE_DEFAULT else "")
            + ")"
        ),
    )
    p.add_argument(
        "--llm", metavar="MODEL_ID", default=_LLM_DEFAULT, help="LiteLLM model id"
    )
    p.add_argument(
        "--llm-api-base",
        metavar="URL",
        default=_LLM_API_BASE_DEFAULT,
        help="LLM API base URL",
    )
    p.add_argument(
        "--llm-api-key", metavar="KEY", default=_LLM_API_KEY_DEFAULT, help="LLM API key"
    )
    p.add_argument(
        "--context-window", type=int, metavar="TOKENS", default=_CONTEXT_WINDOW_DEFAULT
    )
    p.add_argument(
        "--wrap-up-at-pressure",
        dest="wrap_up_at_pressure",
        type=float,
        metavar="FRACTION",
        default=None,
    )
    p.add_argument(
        "--disable-streaming", action="store_true", default=_DISABLE_STREAMING_DEFAULT
    )
    p.add_argument(
        "--max-smoke-loops",
        dest="max_smoke_loops",
        type=int,
        default=5,
        metavar="N",
        help=(
            "run the smoke test up to N times, skipping already-tested tools each loop "
            "(default: 5). Stops early once no new tools are tested. "
            "Results accumulate in smoke-master-report.md."
        ),
    )


def _add_orchestrate_args(p: argparse.ArgumentParser) -> None:
    """Add arguments for the orchestrate subcommand.

    Shares most flags with 'run' (all the strix/model/sandbox flags), but replaces
    --rounds with --rounds-per-specialist and adds coordinator-specific options.
    """
    _add_run_args(p)
    # Replace --rounds semantics for orchestrate
    p.set_defaults(rounds=999)  # fallback if rounds_per_specialist not used directly

    orch = p.add_argument_group("Orchestrate options")
    orch.add_argument(
        "--rounds-per-specialist",
        type=int,
        default=None,
        metavar="N",
        help="hard cap on rounds per specialist (default: unlimited — actual termination is --stop-on-dry-runs)",
    )
    orch.add_argument(
        "--parallel",
        type=int,
        default=1,
        metavar="N",
        help=(
            "run up to N non-conflicting specialists in parallel per batch (1-3, opt-in; "
            "default 1). Each specialist in a batch gets its own container and live "
            "workspace; keep it low — shared targets can contend on test accounts, "
            "rate limits, and state-changing requests."
        ),
    )
    orch.add_argument(
        "--start-with",
        metavar="SPECIALIST",
        default=None,
        help="run this specialist first instead of letting the coordinator choose",
    )
    orch.add_argument(
        "--coordinator-llm",
        metavar="MODEL_ID",
        default=None,
        help="model for coordinator calls (default: same as --llm)",
    )


def _add_watch_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "engagement",
        type=Path,
        nargs="?",
        default=None,
        metavar="ENGAGEMENT_DIR",
        help=(
            "engagement directory to watch (the dir passed to --engagement). "
            "Omit to auto-follow the newest run under the runs dir."
        ),
    )
    p.add_argument(
        "--interval",
        type=float,
        default=2.0,
        metavar="SECONDS",
        help="polling interval in seconds (default: 2)",
    )


def _add_build_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--for",
        dest="specialists",
        nargs="*",
        metavar="SPECIALIST",
        help="build images for these specialists (default: all known specialists)",
    )
    p.add_argument(
        "--all",
        action="store_true",
        help="build the base image plus every variant",
    )
    p.add_argument(
        "--base-only",
        action="store_true",
        help="build only the base image",
    )
    p.add_argument(
        "--registry",
        default=None,
        metavar="REGISTRY/ORG",
        help="image prefix (default: ghcr.io/<owner from git remote, else THE-M0P>)",
    )
    p.add_argument(
        "--pull-base",
        action="store_true",
        help="pull the published base image instead of building it locally",
    )
    p.add_argument(
        "--no-cache",
        action="store_true",
        help="pass --no-cache to docker build",
    )


def _repo_root() -> Path:
    # evals/src/wowbagger_evals/engage.py → up three levels is the repo root.
    return Path(__file__).resolve().parents[3]


def _default_registry() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(_repo_root()), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            check=False,
        )
        url = out.stdout.strip()
        if url.startswith("git@"):
            # git@host:owner/repo.git
            owner = url.split(":", 1)[-1].rsplit("/", 1)[0]
        elif "/" in url:
            # https://host/owner/repo(.git)
            parts = [p for p in url.split("/") if p]
            owner = parts[-2] if len(parts) >= 2 else ""
        else:
            owner = ""
        owner = owner.removesuffix(".git")
        if owner:
            return f"ghcr.io/{owner}"
    except OSError:
        pass
    return "ghcr.io/THE-M0P"


def run_build(args: argparse.Namespace) -> int:
    """Build the layered sandbox images (base + needed variants)."""
    registry = args.registry or _default_registry()
    base_ref = f"{registry}/wowbagger-base"
    root = _repo_root()
    containers = root / "containers"

    if args.base_only:
        variants: list[str] = []
    elif args.all or not args.specialists:
        variants = list(_ALL_VARIANTS)
    else:
        wanted = set()
        for key in args.specialists:
            if key in _VARIANT_IMAGES:
                wanted.add(_VARIANT_IMAGES[key])
            else:
                _log(f"warning: unknown specialist {key!r} — using base image only")
        variants = sorted(wanted)

    cache_flags = ["--no-cache"] if args.no_cache else []

    def _docker_build(dockerfile: Path, ref: str, extra_args: list[str]) -> None:
        cmd = [
            "docker",
            "build",
            "--progress",
            "plain",
            *cache_flags,
            *extra_args,
            "-f",
            str(dockerfile),
            "-t",
            ref,
            str(root),
        ]
        _log(f"building {ref} ({dockerfile.relative_to(root)})")
        result = subprocess.run(cmd, check=False)
        if result.returncode != 0:
            raise EngageError(f"docker build failed for {ref} (rc={result.returncode})")

    if args.pull_base:
        _log(f"pulling {base_ref}")
        result = subprocess.run(["docker", "pull", base_ref], check=False)
        if result.returncode != 0:
            raise EngageError(
                f"docker pull failed for {base_ref} (rc={result.returncode})"
            )
    else:
        _docker_build(containers / "base" / "Dockerfile", base_ref, [])

    for variant in variants:
        ref = f"{registry}/wowbagger-{variant}"
        if _docker_image_exists(ref) and not args.no_cache:
            _log(f"{ref} already present — skipping (use --no-cache to force)")
            continue
        _docker_build(
            containers / "variants" / variant / "Dockerfile",
            ref,
            ["--build-arg", f"BASE_IMAGE={base_ref}"],
        )

    built = [base_ref] + [f"{registry}/wowbagger-{v}" for v in variants]
    _log(f"done — images: {', '.join(built)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="engage",
        description="Automated multi-round bug bounty chain runner (explore→audit×N)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # The mode is derived from the inputs — at least one of --target / --codebase /
  # --artifact is required; --instructions always is.

  # Whitebox (source code + running container):
  engage run \\
      --codebase ~/src/myapp \\
      --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001 \\
      --rounds 5 --stop-on-dry-runs 2

  # Black-box target (H1, CTF, lab):
  engage run --target https://app.example.com \\
      --instructions ~/programs/example/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/example/chain-001

  # Artifact-only (APK / firmware — no running app):
  engage run --artifact ~/samples/app.apk \\
      --instructions ~/engagements/samples/instructions.md

  # Multi-specialist orchestration (coordinator picks specialists):
  engage orchestrate \\
      --codebase ~/src/myapp --target http://localhost:3000 \\
      --instructions ~/engagements/myapp/instructions.md \\
      --engagement ~/wowbagger-runs/engagements/myapp/chain-001

  # One specialist directly, no coordinator (see 'engage specialists' for keys):
  engage run --specialist decompile --artifact ~/samples/firmware.bin \\
      --instructions ~/engagements/samples/instructions.md
""",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser(
        "run",
        help="run a single explore→audit chain (one specialist)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_run_args(run_p)
    orch_p = sub.add_parser(
        "orchestrate",
        help="run all specialists sequentially, coordinator-driven",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_orchestrate_args(orch_p)
    smoke_p = sub.add_parser(
        "smoke",
        help=(
            "verify every tool in the sandbox image(s) (one-shot, no engagement "
            "needed). Without --sandbox-image this smokes every known image that "
            "is built locally (matrix) and skips unbuilt ones."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_smoke_args(smoke_p)
    watch_p = sub.add_parser(
        "watch",
        help="live terminal dashboard for a running engage orchestrate/run",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_watch_args(watch_p)
    build_p = sub.add_parser(
        "build",
        help="build the layered sandbox images (base + per-specialist variants)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_build_args(build_p)
    spec_p = sub.add_parser(
        "specialists",
        help=(
            "list a pack's specialists — keys, images, trigger rules, and "
            "profile-file checks"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    spec_p.add_argument(
        "--specialist-pack",
        type=Path,
        default=None,
        metavar="DIR",
        help="specialist pack directory (defaults to the configured pack)",
    )
    spec_p.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="machine-readable JSON output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if not (args.target or args.codebase or args.artifact):
            parser.error(
                "at least one of --target, --codebase, or --artifact is required"
            )
        if not args.instructions:
            parser.error("--instructions is required")
        try:
            if getattr(args, "specialist", None):
                return _run_with_specialist(args)
            return run_chain(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "orchestrate":
        if not (args.target or args.codebase or args.artifact):
            parser.error(
                "at least one of --target, --codebase, or --artifact is required"
            )
        if not args.instructions:
            parser.error("--instructions is required")
        try:
            return run_orchestrate(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "smoke":
        try:
            return run_smoke(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "watch":
        return run_watch(args)

    if args.command == "build":
        try:
            return run_build(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    if args.command == "specialists":
        try:
            return run_list_specialists(args)
        except EngageError as exc:
            print(f"engage: {exc}", file=sys.stderr)
            return 2

    parser.error(f"unknown command: {args.command}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
