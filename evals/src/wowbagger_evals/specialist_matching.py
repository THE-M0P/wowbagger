"""Structured specialist matching for the engage orchestrator.

This module replaces the old free-text coordinator heuristic with a deterministic,
auditable candidate computation. Three pieces:

* :data:`SIGNAL_REGISTRY` — a curated vocabulary of surface signals (``category:name``).
  It is a *registry*, not a gatekeeper: unknown signals are still valid (treated as a
  literal match) so a new specialist can ship without editing a central file.
* :func:`load_trigger_spec` — reads the optional structured ``trigger_spec`` off a
  ``specialists.json`` entry. Absent spec => the caller falls back to the legacy
  free-text heuristic.
* :func:`is_candidate` — the pure matching function. Given a trigger_spec and the set of
  signals currently detected on the target, returns ``(relevant, matched_signals)``.
  Deterministic and auditable: the matched list is *why* the specialist is in/out.

Matching semantics (see docs/runbooks/orchestrator-redesign.md):

* ``any``   — candidate if **>= 1** of these signals is detected.
* ``all``   — candidate only if **every** listed signal is detected.
* ``none``  — **excluded** if any of these signals is detected.
* ``always``— always a candidate (short-circuits any/all/none).
* ``depends_on`` — a soft ordering hint consumed by the orchestrator/LLM, *not* by
  :func:`is_candidate` (relevance is independent of ordering).

The target side is an append-only ``surface.json`` event log; :func:`fold_surface_events`
reduces it to the current detected-signal set.
"""

from __future__ import annotations

from typing import Any

# ---------------------------------------------------------------------------
# Signal registry — curated vocabulary of surface signals.
#
# Unknown signals (anything not listed here) remain valid; this registry exists to
# keep specialists consistent and to give a warning surface for typos, not to gate.
# Adding a specialist must never require editing this.
# ---------------------------------------------------------------------------
SIGNAL_REGISTRY: dict[str, list[str]] = {
    "auth": [
        "jwt",
        "oauth2",
        "oidc",
        "saml",
        "session_cookie",
        "mfa",
        "sso",
        "password_reset",
        "api_key",
        "webauthn",
        "basic_auth",
    ],
    "data": [
        "object_ids",
        "uuid_ids",
        "sequential_ids",
        "multi_user",
        "multi_tenant",
        "file_upload",
        "file_download",
        "template_input",
        "json_api",
        "xml_api",
    ],
    "route": [
        "login",
        "admin",
        "api",
        "graphql",
        "webhook",
        "upload",
        "download",
        "reset",
        "integration",
        "callback",
    ],
    "exposed": [
        "git",
        "env",
        "openapi",
        "swagger",
        "debug",
        "directory_listing",
        "backup",
    ],
    "service": [
        "grpc",
        "websocket",
        "redis",
        "postgres",
        "mysql",
        "mongodb",
        "smtp",
        "ldap",
        "mqtt",
        "ssh",
        "non_http_port",
    ],
    "cloud": [
        "aws",
        "gcp",
        "azure",
        "s3",
        "iam",
        "metadata",
        "kubernetes",
        "container",
        "ssrf_surface",
        "internal_network",
    ],
    "binary": [
        "elf",
        "apk",
        "dex",
        "firmware",
        "dll",
        "c_component",
        "memory_corruption",
    ],
    "ai": ["chat", "tool_calling", "rag", "model_api", "prompt_handling"],
    "source": ["available", "repo_url"],
    "surface": [
        "large",
        "unclear",
        "wildcard",
        "stale_endpoints",
        "incomplete_coverage",
        # Surface-type classification recorded by the surface-triage specialist.
        # `surface:web` is engagement-explore's dispatch trigger; the other two
        # headline the classification for the coordinator's context.
        "web",
        "artifact",
        "source",
    ],
}

# Categories whose signals are narrow (a match is strong evidence) vs. broad
# (a match is weak evidence). Used only to break ranking ties, never to filter.
_SPECIFICITY: dict[str, int] = {
    "binary": 0,
    "service": 0,
    "ai": 0,
    "cloud": 0,
    "auth": 1,
    "data": 1,
    "exposed": 1,
    "source": 1,
    "route": 2,
    "surface": 2,
}


def is_known_signal(signal: str) -> bool:
    """True if ``signal`` is a well-formed ``category:name`` in the registry."""
    if not isinstance(signal, str) or ":" not in signal:
        return False
    category, _, name = signal.partition(":")
    return category in SIGNAL_REGISTRY and name in SIGNAL_REGISTRY[category]


def normalize_signal(signal: Any) -> str | None:
    """Coerce a raw trigger token to ``category:name``.

    Accepts ``category:name`` verbatim. Returns ``None`` for anything that is not a
    non-empty string. Unknown (but well-formed) signals are returned as-is — the
    registry does not gate them.
    """
    if not isinstance(signal, str):
        return None
    signal = signal.strip().lower()
    if not signal or ":" not in signal:
        return None
    return signal


def load_trigger_spec(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Extract and validate the structured ``trigger_spec`` from a manifest entry.

    Returns ``None`` when the entry has no ``trigger_spec`` (caller falls back to the
    legacy free-text heuristic). Normalizes signal lists and coerces flags; raises
    :class:`ValueError` only on a structurally broken spec (e.g. ``any`` not a list).
    """
    raw = entry.get("trigger_spec")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError(f"trigger_spec must be an object, got {type(raw).__name__}")

    def _sig_list(key: str) -> list[str]:
        val = raw.get(key, [])
        if val is None:
            return []
        if not isinstance(val, list):
            raise ValueError(f"trigger_spec.{key} must be a list")
        out: list[str] = []
        for token in val:
            norm = normalize_signal(token)
            if norm is not None:
                out.append(norm)
        return out

    depends = raw.get("depends_on", [])
    if depends is None:
        depends = []
    if not isinstance(depends, list):
        raise ValueError("trigger_spec.depends_on must be a list")

    return {
        "any": _sig_list("any"),
        "all": _sig_list("all"),
        "none": _sig_list("none"),
        "always": bool(raw.get("always", False)),
        "depends_on": [str(d) for d in depends],
    }


def is_candidate(spec: dict[str, Any], detected: set[str]) -> tuple[bool, list[str]]:
    """Pure matching: is this specialist relevant given the detected signals?

    ``spec`` is a normalized trigger_spec (from :func:`load_trigger_spec`).
    ``detected`` is the current set of signals observed on the target.

    Returns ``(relevant, matched_signals)`` where ``matched_signals`` is the audit
    trail — the signals that caused the decision. Deterministic; no side effects.
    """
    if spec.get("always"):
        return True, ["always"]

    any_s: list[str] = spec.get("any", [])
    all_s: list[str] = spec.get("all", [])
    none_s: list[str] = spec.get("none", [])

    hit_any = [s for s in any_s if s in detected]
    hit_all = [s for s in all_s if s in detected]
    hit_none = [s for s in none_s if s in detected]

    relevant = (
        (not any_s or bool(hit_any))
        and (not all_s or len(hit_all) == len(all_s))
        and (not none_s or not hit_none)
    )
    if not relevant:
        return False, []
    # Audit trail: every signal that contributed to relevance (any- and all-hits),
    # de-duplicated, order preserved. A "none" exclusion never contributes evidence.
    evidence: list[str] = []
    for s in [*hit_any, *hit_all]:
        if s not in evidence:
            evidence.append(s)
    return True, evidence


def fold_surface_events(surface: Any) -> set[str]:
    """Reduce a ``surface.json`` payload to the current detected-signal set.

    Accepts the parsed surface.json (a dict with an ``events`` list, each event having
    a ``signal``), or a bare list of event dicts, or a list of plain signal strings.
    Defensive against malformed/missing fields — bad events are skipped, not fatal.
    """
    detected: set[str] = set()
    events: Any = surface
    if isinstance(surface, dict):
        events = surface.get("events", [])
    if not isinstance(events, list):
        return detected
    for event in events:
        if isinstance(event, str):
            norm = normalize_signal(event)
            if norm:
                detected.add(norm)
        elif isinstance(event, dict):
            norm = normalize_signal(event.get("signal"))
            if norm:
                detected.add(norm)
    return detected


def _specificity_rank(signal: str) -> int:
    category = signal.partition(":")[0]
    return _SPECIFICITY.get(category, 1)


def rank_candidates(
    candidates: list[tuple[str, list[str]]],
) -> list[tuple[str, list[str]]]:
    """Order ``(specialist, matched_signals)`` pairs most-relevant first.

    Sorts by number of matched signals (desc), then by signal specificity (narrower
    categories first), then alphabetically for determinism. This is a *pruning and
    prioritization* aid for the coordinator LLM, not the final decision — the LLM may
    reorder or add with justification.
    """

    def sort_key(item: tuple[str, list[str]]):
        key, matched = item
        n = len(matched)
        # Lower specificity rank == narrower/more specific == better.
        spec_rank = min((_specificity_rank(s) for s in matched), default=1)
        return (-n, spec_rank, key)

    return sorted(candidates, key=sort_key)
