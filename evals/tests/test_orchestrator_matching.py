"""Tests for the orchestrator's structured candidate computation and the
surface.json signal-log staging/collection flow.

These cover the wiring added for the structured-trigger redesign:
``_compute_candidates`` (structured matching + legacy fallback) and the
``surface.json`` round-trip through ``stage_engagement`` /
``collect_engagement_artifacts``.
"""

from __future__ import annotations

import json
from pathlib import Path

from wowbagger_evals import engage


def _spec(any_=None, all_=None, none_=None, always=False, depends_on=None):
    return {
        "any": any_ or [],
        "all": all_ or [],
        "none": none_ or [],
        "always": always,
        "depends_on": depends_on or [],
    }


def _write_surface(path: Path, signals: list[str]) -> None:
    path.write_text(
        json.dumps({"schema_version": 1, "events": [{"signal": s} for s in signals]}),
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# _compute_candidates
# ---------------------------------------------------------------------------
class TestComputeCandidates:
    def test_structured_match_from_surface_json(self, tmp_path):
        manifest = {
            "auth": {"trigger_spec": _spec(any_=["auth:jwt"])},
            "binary": {"trigger_spec": _spec(any_=["binary:elf"])},
        }
        _write_surface(tmp_path / "surface.json", ["auth:jwt"])
        candidates, detected = engage._compute_candidates(
            manifest, tmp_path, "report", ["auth", "binary"], []
        )
        assert detected == {"auth:jwt"}
        keys = [k for k, _, _ in candidates]
        assert "auth" in keys
        assert "binary" not in keys
        auth_cand = next(c for c in candidates if c[0] == "auth")
        assert auth_cand[1] == ["auth:jwt"]  # evidence
        assert auth_cand[2] == "structured"  # source

    def test_no_surface_json_only_always_candidates(self, tmp_path):
        manifest = {
            "auth": {"trigger_spec": _spec(any_=["auth:jwt"])},
            "explore": {"trigger_spec": _spec(always=True)},
        }
        candidates, detected = engage._compute_candidates(
            manifest, tmp_path, "report", ["auth", "explore"], []
        )
        assert detected == set()
        keys = [k for k, _, _ in candidates]
        assert "explore" in keys  # always
        assert "auth" not in keys  # no signals detected yet

    def test_exhausted_skipped(self, tmp_path):
        manifest = {"auth": {"trigger_spec": _spec(always=True)}}
        candidates, _ = engage._compute_candidates(
            manifest, tmp_path, "r", ["auth"], ["auth"]
        )
        assert candidates == []

    def test_legacy_fallback_uses_coverage_gaps(self, tmp_path):
        # No trigger_spec -> falls back to the coverage-gap heuristic. With no
        # "## Ruled Out" section, the covers are untested -> candidate.
        manifest = {"legacy": {"covers": ["JWT tokens"], "triggers": "x"}}
        candidates, detected = engage._compute_candidates(
            manifest, tmp_path, "(no findings yet)", ["legacy"], []
        )
        keys = [k for k, _, _ in candidates]
        assert "legacy" in keys
        legacy = next(c for c in candidates if c[0] == "legacy")
        assert legacy[2] == "legacy"

    def test_legacy_ruled_out_not_candidate(self, tmp_path):
        manifest = {"legacy": {"covers": ["JWT tokens"], "triggers": "x"}}
        report = "## Ruled Out\n- JWT tokens\n## Leads\n"
        candidates, _ = engage._compute_candidates(
            manifest, tmp_path, report, ["legacy"], []
        )
        keys = [k for k, _, _ in candidates]
        assert "legacy" not in keys

    def test_malformed_surface_json_is_tolerated(self, tmp_path):
        manifest = {"auth": {"trigger_spec": _spec(any_=["auth:jwt"])}}
        (tmp_path / "surface.json").write_text("{not valid json", encoding="utf-8")
        candidates, detected = engage._compute_candidates(
            manifest, tmp_path, "r", ["auth"], []
        )
        assert detected == set()  # malformed -> empty, no crash
        keys = [k for k, _, _ in candidates]
        assert "auth" not in keys

    def test_none_signal_excludes(self, tmp_path):
        manifest = {
            "binary": {
                "trigger_spec": _spec(any_=["binary:elf"], none_=["binary:apk"])
            },
        }
        _write_surface(tmp_path / "surface.json", ["binary:apk"])
        candidates, _ = engage._compute_candidates(
            manifest, tmp_path, "r", ["binary"], []
        )
        keys = [k for k, _, _ in candidates]
        assert "binary" not in keys  # none-signal present -> excluded

    def test_all_requires_every_signal(self, tmp_path):
        manifest = {
            "authz": {
                "trigger_spec": _spec(all_=["data:object_ids", "data:multi_user"])
            },
        }
        _write_surface(tmp_path / "surface.json", ["data:object_ids"])  # only one
        candidates, _ = engage._compute_candidates(
            manifest, tmp_path, "r", ["authz"], []
        )
        assert [k for k, _, _ in candidates] == []
        # Both present -> candidate.
        _write_surface(
            tmp_path / "surface.json", ["data:object_ids", "data:multi_user"]
        )
        candidates, _ = engage._compute_candidates(
            manifest, tmp_path, "r", ["authz"], []
        )
        assert [k for k, _, _ in candidates] == ["authz"]


# ---------------------------------------------------------------------------
# surface.json staging / collection round-trip
# ---------------------------------------------------------------------------
class TestSurfaceJsonFlow:
    def _pack(self, tmp_path: Path) -> Path:
        p = tmp_path / "pack"
        (p / "templates").mkdir(parents=True)
        (p / "templates" / "master-report.md").write_text(
            "# Master\n", encoding="utf-8"
        )
        (p / "templates" / "run-additions.md").write_text(
            "# Additions\n", encoding="utf-8"
        )
        return p

    def test_stage_copies_surface_json(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        _write_surface(src / "surface.json", ["auth:jwt"])
        staged = tmp_path / "staged"
        engage.stage_engagement(
            src, staged, audit_mode=False, specialist_pack=self._pack(tmp_path)
        )
        assert (staged / "surface.json").is_file()
        assert (
            json.loads((staged / "surface.json").read_text())["events"][0]["signal"]
            == "auth:jwt"
        )

    def test_stage_without_surface_json_is_fine(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        staged = tmp_path / "staged"
        engage.stage_engagement(
            src, staged, audit_mode=False, specialist_pack=self._pack(tmp_path)
        )
        assert not (staged / "surface.json").exists()

    def test_collect_copies_surface_json_back_explore_mode(self, tmp_path):
        eng = tmp_path / "eng"
        eng.mkdir()
        staged = tmp_path / "run" / "workspace" / "engagement"
        staged.mkdir(parents=True)
        _write_surface(staged / "surface.json", ["auth:jwt"])
        plan = {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": False,
        }
        engage.collect_engagement_artifacts(plan)
        assert (eng / "surface.json").is_file()
        assert (
            json.loads((eng / "surface.json").read_text())["events"][0]["signal"]
            == "auth:jwt"
        )

    def test_collect_copies_surface_json_back_audit_mode(self, tmp_path):
        eng = tmp_path / "eng"
        eng.mkdir()
        staged = tmp_path / "run" / "workspace" / "engagement"
        staged.mkdir(parents=True)
        _write_surface(staged / "surface.json", ["cloud:s3"])
        (staged / "master-report.md").write_text("# Audited\n", encoding="utf-8")
        plan = {
            "engagement_dir": str(eng),
            "staged_engagement_dir": str(staged),
            "audit_mode": True,
        }
        engage.collect_engagement_artifacts(plan)
        assert (eng / "surface.json").is_file()
        assert (
            json.loads((eng / "surface.json").read_text())["events"][0]["signal"]
            == "cloud:s3"
        )


# ---------------------------------------------------------------------------
# surface-triage bootstrap — the sole always-first specialist
# ---------------------------------------------------------------------------
class TestSurfaceTriageBootstrap:
    def test_fresh_run_only_triage_is_candidate(self, tmp_path):
        # Mirrors the shipped pack: triage always=true, explore needs surface:web,
        # decompile needs binary:*. On a fresh run with no signals the only
        # candidate is the bootstrap.
        manifest = {
            "surface-triage": {"trigger_spec": _spec(always=True)},
            "engagement-explore": {"trigger_spec": _spec(any_=["surface:web"])},
            "decompile": {"trigger_spec": _spec(any_=["binary:firmware"])},
        }
        candidates, detected = engage._compute_candidates(
            manifest,
            tmp_path,
            "report",
            ["surface-triage", "engagement-explore", "decompile"],
            [],
        )
        assert detected == set()
        assert [k for k, _, _ in candidates] == ["surface-triage"]

    def test_explore_dispatched_once_surface_web_recorded(self, tmp_path):
        manifest = {
            "surface-triage": {"trigger_spec": _spec(always=True)},
            "engagement-explore": {"trigger_spec": _spec(any_=["surface:web"])},
        }
        _write_surface(tmp_path / "surface.json", ["surface:web"])
        candidates, detected = engage._compute_candidates(
            manifest,
            tmp_path,
            "report",
            ["surface-triage", "engagement-explore"],
            [],
        )
        assert detected == {"surface:web"}
        explore = next(c for c in candidates if c[0] == "engagement-explore")
        assert explore[1] == ["surface:web"]  # evidence
        assert explore[2] == "structured"

    def test_shipped_pack_has_triage_as_sole_bootstrap(self):
        # The shipped pack must keep surface-triage as the ONLY always-first
        # specialist, with engagement-explore dispatched on surface:web.
        pack = Path(__file__).resolve().parents[2] / "specialists" / "multi-specialist"
        manifest = json.loads((pack / "specialists.json").read_text(encoding="utf-8"))
        always = [
            k
            for k, v in manifest.items()
            if (v.get("trigger_spec") or {}).get("always")
        ]
        assert always == ["surface-triage"]
        assert manifest["engagement-explore"]["trigger_spec"]["any"] == ["surface:web"]
        assert not manifest["engagement-explore"]["trigger_spec"]["always"]
