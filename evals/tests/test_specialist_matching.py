"""Tests for specialist_matching: the structured trigger-matching core.

Covers the signal registry helpers, trigger_spec loading, the pure is_candidate
matching function (any/all/none/always semantics), surface.json event folding,
and candidate ranking.
"""

from __future__ import annotations

import pytest

from wowbagger_evals.specialist_matching import (
    SIGNAL_REGISTRY,
    fold_surface_events,
    is_candidate,
    is_known_signal,
    load_trigger_spec,
    normalize_signal,
    rank_candidates,
)


# ---------------------------------------------------------------------------
# Signal registry helpers
# ---------------------------------------------------------------------------
class TestSignalHelpers:
    def test_known_signal_true(self):
        assert is_known_signal("auth:jwt") is True
        assert is_known_signal("binary:apk") is True

    def test_known_signal_false_unknown_name(self):
        assert is_known_signal("auth:quantum") is False

    def test_known_signal_false_unknown_category(self):
        assert is_known_signal("quantum:jwt") is False

    def test_known_signal_false_malformed(self):
        assert is_known_signal("no-colon") is False
        assert is_known_signal("") is False
        assert is_known_signal(None) is False  # type: ignore[arg-type]

    def test_normalize_signal_valid(self):
        assert normalize_signal("auth:jwt") == "auth:jwt"
        assert normalize_signal("  Auth:JWT  ") == "auth:jwt"

    def test_normalize_signal_invalid(self):
        assert normalize_signal("no-colon") is None
        assert normalize_signal("") is None
        assert normalize_signal(None) is None  # type: ignore[arg-type]
        assert normalize_signal(42) is None  # type: ignore[arg-type]

    def test_normalize_signal_allows_unknown(self):
        # Well-formed but unregistered signals pass through (registry is not a gate).
        assert normalize_signal("quantum:entanglement") == "quantum:entanglement"

    def test_registry_categories_are_lists(self):
        for cat, signals in SIGNAL_REGISTRY.items():
            assert isinstance(signals, list), cat
            assert all(isinstance(s, str) for s in signals), cat


# ---------------------------------------------------------------------------
# trigger_spec loading
# ---------------------------------------------------------------------------
class TestLoadTriggerSpec:
    def test_absent_spec_returns_none(self):
        assert load_trigger_spec({"description": "x"}) is None

    def test_full_spec(self):
        entry = {
            "trigger_spec": {
                "any": ["auth:jwt", "auth:oauth2"],
                "all": ["data:object_ids"],
                "none": ["binary:elf"],
                "always": False,
                "depends_on": ["auth"],
            }
        }
        spec = load_trigger_spec(entry)
        assert spec == {
            "any": ["auth:jwt", "auth:oauth2"],
            "all": ["data:object_ids"],
            "none": ["binary:elf"],
            "always": False,
            "depends_on": ["auth"],
        }

    def test_empty_spec_defaults(self):
        spec = load_trigger_spec({"trigger_spec": {}})
        assert spec == {
            "any": [],
            "all": [],
            "none": [],
            "always": False,
            "depends_on": [],
        }

    def test_normalizes_and_lowercases_signals(self):
        spec = load_trigger_spec({"trigger_spec": {"any": [" Auth:JWT "]}})
        assert spec["any"] == ["auth:jwt"]

    def test_drops_malformed_signal_tokens(self):
        spec = load_trigger_spec(
            {"trigger_spec": {"any": ["auth:jwt", "bad", 42, None]}}
        )
        assert spec["any"] == ["auth:jwt"]

    def test_always_coerced_to_bool(self):
        spec = load_trigger_spec({"trigger_spec": {"always": True}})
        assert spec["always"] is True

    def test_non_dict_spec_raises(self):
        with pytest.raises(ValueError):
            load_trigger_spec({"trigger_spec": "not-a-dict"})

    def test_non_list_any_raises(self):
        with pytest.raises(ValueError):
            load_trigger_spec({"trigger_spec": {"any": "auth:jwt"}})

    def test_none_depends_on_becomes_empty(self):
        spec = load_trigger_spec({"trigger_spec": {"depends_on": None}})
        assert spec["depends_on"] == []


# ---------------------------------------------------------------------------
# is_candidate — the core matching semantics
# ---------------------------------------------------------------------------
class TestIsCandidate:
    def test_always_short_circuits(self):
        ok, matched = is_candidate(
            {"always": True, "any": [], "all": [], "none": []}, set()
        )
        assert ok is True
        assert matched == ["always"]

    def test_always_wins_over_none(self):
        # always short-circuits even if a none-signal is present.
        ok, _ = is_candidate(
            {"always": True, "none": ["binary:elf"], "any": [], "all": []},
            {"binary:elf"},
        )
        assert ok is True

    def test_any_matches(self):
        spec = {"any": ["auth:jwt", "auth:oauth2"], "all": [], "none": []}
        ok, matched = is_candidate(spec, {"auth:jwt"})
        assert ok is True
        assert matched == ["auth:jwt"]

    def test_any_no_match(self):
        spec = {"any": ["auth:jwt", "auth:oauth2"], "all": [], "none": []}
        ok, matched = is_candidate(spec, {"cloud:s3"})
        assert ok is False
        assert matched == []

    def test_any_empty_list_is_not_a_filter(self):
        # any=[] means "no positive requirement" -> relevant unless all/none block it.
        spec = {"any": [], "all": [], "none": []}
        ok, _ = is_candidate(spec, {"cloud:s3"})
        assert ok is True

    def test_all_requires_every(self):
        spec = {"any": [], "all": ["data:object_ids", "data:multi_user"], "none": []}
        # Only one of two -> not a candidate.
        ok, _ = is_candidate(spec, {"data:object_ids"})
        assert ok is False
        # Both -> candidate.
        ok, matched = is_candidate(spec, {"data:object_ids", "data:multi_user"})
        assert ok is True
        assert set(matched) == {"data:object_ids", "data:multi_user"}

    def test_none_excludes(self):
        spec = {"any": ["binary:elf"], "all": [], "none": ["binary:apk"]}
        # Has the any-signal BUT also a none-signal -> excluded.
        ok, _ = is_candidate(spec, {"binary:elf", "binary:apk"})
        assert ok is False

    def test_none_absent_allows(self):
        spec = {"any": ["binary:elf"], "all": [], "none": ["binary:apk"]}
        ok, matched = is_candidate(spec, {"binary:elf"})
        assert ok is True
        assert matched == ["binary:elf"]

    def test_combined_any_all_none(self):
        spec = {
            "any": ["auth:jwt", "auth:sso"],
            "all": ["data:object_ids"],
            "none": ["service:grpc"],
        }
        # any hit + all hit + none absent -> relevant
        ok, matched = is_candidate(spec, {"auth:jwt", "data:object_ids"})
        assert ok is True
        assert "auth:jwt" in matched and "data:object_ids" in matched
        # any hit + all MISSING -> not relevant
        ok, _ = is_candidate(spec, {"auth:jwt"})
        assert ok is False
        # any hit + all hit + none PRESENT -> excluded
        ok, _ = is_candidate(spec, {"auth:jwt", "data:object_ids", "service:grpc"})
        assert ok is False


# ---------------------------------------------------------------------------
# surface.json event folding
# ---------------------------------------------------------------------------
class TestFoldSurfaceEvents:
    def test_dict_with_events(self):
        surface = {
            "schema_version": 1,
            "events": [
                {"signal": "auth:jwt", "evidence": "JWT header", "found_by": "explore"},
                {"signal": "data:object_ids", "found_by": "explore"},
            ],
        }
        assert fold_surface_events(surface) == {"auth:jwt", "data:object_ids"}

    def test_bare_list_of_event_dicts(self):
        events = [{"signal": "auth:jwt"}, {"signal": "cloud:s3"}]
        assert fold_surface_events(events) == {"auth:jwt", "cloud:s3"}

    def test_list_of_plain_strings(self):
        assert fold_surface_events(["auth:jwt", "route:login"]) == {
            "auth:jwt",
            "route:login",
        }

    def test_normalizes_case(self):
        surface = {"events": [{"signal": " Auth:JWT "}]}
        assert fold_surface_events(surface) == {"auth:jwt"}

    def test_skips_malformed_events(self):
        surface = {
            "events": [
                {"signal": "auth:jwt"},
                {"signal": "bad"},  # no colon -> skipped
                {"no_signal_key": True},
                "route:login",
                42,
            ]
        }
        assert fold_surface_events(surface) == {"auth:jwt", "route:login"}

    def test_empty_and_missing(self):
        assert fold_surface_events({}) == set()
        assert fold_surface_events({"events": []}) == set()
        assert fold_surface_events([]) == set()
        assert fold_surface_events(None) == set()  # type: ignore[arg-type]

    def test_deduplicates(self):
        surface = {"events": [{"signal": "auth:jwt"}, {"signal": "auth:jwt"}]}
        assert fold_surface_events(surface) == {"auth:jwt"}


# ---------------------------------------------------------------------------
# Candidate ranking
# ---------------------------------------------------------------------------
class TestRankCandidates:
    def test_more_matches_first(self):
        cands = [
            ("auth", ["auth:jwt"]),
            ("injection", ["route:webhook", "data:file_upload"]),
        ]
        ranked = rank_candidates(cands)
        assert ranked[0][0] == "injection"  # 2 matches beats 1

    def test_specificity_breaks_ties(self):
        # Equal match counts; binary (specific) should rank above route (broad).
        cands = [("generic", ["route:api"]), ("binary", ["binary:elf"])]
        ranked = rank_candidates(cands)
        assert ranked[0][0] == "binary"

    def test_deterministic_alphabetical_final_tiebreak(self):
        cands = [("zeta", ["auth:jwt"]), ("alpha", ["auth:sso"])]
        ranked = rank_candidates(cands)
        assert ranked[0][0] == "alpha"
        # Same input -> same output.
        assert rank_candidates(cands) == ranked

    def test_empty(self):
        assert rank_candidates([]) == []
