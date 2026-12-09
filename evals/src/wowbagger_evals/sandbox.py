"""Persistent sandbox lifecycle, Caido request-log export, image resolution.

Moved out of engage.py verbatim (refactor R-01) — log strings and behaviour are
byte-identical; the "[engage]" prefix is kept so captured output matches the
pre-move module. common.py holds EngageError/notify/docker_image_exists so this
module stays cycle-free.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from wowbagger_evals.common import docker_image_exists as _docker_image_exists
from wowbagger_evals.config import STRIX_HOME as _STRIX_HOME


def _log(msg: str) -> None:
    print(f"[engage] {msg}", flush=True)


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
