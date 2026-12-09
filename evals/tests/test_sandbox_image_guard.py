"""Sandbox image guard + specialist-image propagation tests.

Two things these pin down, both learned from the 2026-12-09 decompile chain
(https://…chain-001): the audit phase silently ran on the BASE image while the
explore phase ran on the resolved ``re`` variant, and nothing noticed.

1. ``_verify_sandbox_image`` records (and ``_run_strix`` then raises on) a
   mismatch between the requested image and the image the session's container
   actually runs.
2. ``engage run --specialist`` propagates the resolved specialist image as
   STRIX_IMAGE to EVERY phase of the chain — explore and audit alike — along
   with the same STRIX_SESSION_KEY. Driven end-to-end with a fake strix that
   dumps its env, so a regression in either the resolution or the propagation
   fails here instead of in production.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from wowbagger_evals import engage
from wowbagger_evals import sandbox
from wowbagger_evals import strix_run

REPO_ROOT = Path(__file__).resolve().parents[2]

FAKE_STRIX = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path

cwd = Path.cwd()
manifest = json.loads((cwd / "manifest.json").read_text())
staged = Path(manifest["staged_engagement_dir"])
audit_mode = bool(manifest.get("audit_mode"))

log_path = cwd.parent / "fake-strix-env.log"
record = {
    "audit_mode": audit_mode,
    "strix_image": os.environ.get("STRIX_IMAGE"),
    "session_key": os.environ.get("STRIX_SESSION_KEY"),
}
with log_path.open("a") as f:
    f.write(json.dumps(record) + "\n")

run_dir = cwd / "strix_runs" / "test-run"
run_dir.mkdir(parents=True, exist_ok=True)
(run_dir / "audit.jsonl").write_text('{"kind": "llm_start"}\n')

if not audit_mode:
    # A real pending finding so the round is not dry and the audit runs.
    additions = staged / "run-additions.md"
    with additions.open("a") as f:
        f.write("\n- [pending-audit] Fake finding — reproducible via curl\n")
raise SystemExit(0)
"""


@pytest.fixture()
def pack(tmp_path: Path) -> Path:
    """A specialist pack with a decompile entry mapping onto the re variant."""
    pack_dir = tmp_path / "pack"
    (pack_dir / "profiles").mkdir(parents=True)
    (pack_dir / "templates").mkdir()
    (pack_dir / "profiles" / "decompile-specialist.md").write_text("# Decompiler\n")
    (pack_dir / "profiles" / "audit-decompile.md").write_text("# Auditor\n")
    (pack_dir / "specialists.json").write_text(
        json.dumps(
            {
                "decompile": {
                    "image": "re",
                    "description": "native / artifact decompilation",
                    "explorer": "profiles/decompile-specialist.md",
                    "auditor": "profiles/audit-decompile.md",
                }
            }
        )
    )
    for name in ("master-report.md", "run-additions.md"):
        src = REPO_ROOT / "specialists" / "multi-specialist" / "templates" / name
        (pack_dir / "templates" / name).write_text(src.read_text())
    return pack_dir


# ---------------------------------------------------------------------------
# _image_ref_matches


@pytest.mark.parametrize(
    "expected,actual,matches",
    [
        ("wowbagger-re", "wowbagger-re:latest", True),  # docker adds the implicit tag
        ("wowbagger-re", "wowbagger-re", True),
        ("wowbagger-re", "wowbagger-sandbox:local", False),
        ("wowbagger-sandbox:local", "wowbagger-sandbox:local", True),
        ("reg.io/x/wowbagger-re:local", "reg.io/x/wowbagger-re:local", True),
        ("wowbagger-re:local", "wowbagger-re:latest", False),
    ],
)
def test_image_ref_matches(expected: str, actual: str, matches: bool) -> None:
    assert strix_run._image_ref_matches(expected, actual) is matches


# ---------------------------------------------------------------------------
# _verify_sandbox_image


def test_verify_records_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        strix_run, "_session_container_images", lambda key: ["wowbagger-sandbox:local"]
    )
    plan: dict = {}
    strix_run._verify_sandbox_image(
        plan,
        phase="audit",
        common_kwargs={"sandbox_image": "wowbagger-re", "session_key": "wb-x"},
    )
    assert plan["sandbox_image_mismatch"] == {
        "requested": "wowbagger-re",
        "actual": ["wowbagger-sandbox:local"],
    }


def test_verify_ok_on_implicit_latest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        strix_run, "_session_container_images", lambda key: ["wowbagger-re:latest"]
    )
    plan: dict = {}
    strix_run._verify_sandbox_image(
        plan,
        phase="explore",
        common_kwargs={"sandbox_image": "wowbagger-re", "session_key": "wb-x"},
    )
    assert "sandbox_image_mismatch" not in plan


def test_verify_no_container_is_not_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strix_run, "_session_container_images", lambda key: [])
    plan: dict = {}
    strix_run._verify_sandbox_image(
        plan,
        phase="explore",
        common_kwargs={"sandbox_image": "wowbagger-re", "session_key": "wb-x"},
    )
    assert "sandbox_image_mismatch" not in plan


def test_verify_skipped_without_image_or_key() -> None:
    plan: dict = {}
    strix_run._verify_sandbox_image(plan, phase="explore", common_kwargs={})
    assert plan == {}
    strix_run._verify_sandbox_image(
        plan, phase="explore", common_kwargs={"sandbox_image": "wowbagger-re"}
    )
    assert plan == {}


# ---------------------------------------------------------------------------
# Parser default: --sandbox-image must pick up the config/env default


def test_sandbox_image_default_applied_from_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The parser used to default to None and nothing filled it in, so the
    specialist image resolution silently got no base and strix fell back to
    its own default image. The config/env value must now reach args."""
    from wowbagger_evals import cli_args

    monkeypatch.setattr(
        cli_args, "_SANDBOX_IMAGE_DEFAULT", "wowbagger-configured:local"
    )
    parser = engage.build_parser()
    args = parser.parse_args(["run", "--target", "http://x", "--instructions", "i"])
    assert args.sandbox_image == "wowbagger-configured:local"

    smoke = parser.parse_args(["smoke"])
    assert smoke.sandbox_image == "wowbagger-configured:local"


# ---------------------------------------------------------------------------
# End-to-end: --specialist image reaches every phase


def test_specialist_image_propagates_to_all_phases(
    tmp_path: Path, pack: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both explore and audit must receive the resolved specialist image.

    The 2026-12-09 chain resolved ``wowbagger-re`` correctly (the explore
    container proves it) but the audit container ran the base image. This
    drives the real ``--specialist`` path with a fake strix that dumps its
    env; if resolution or propagation regresses, the assertions below fail.
    """
    # No docker in the test env: pretend the variant image exists locally so
    # resolution keeps it (no fallback to the base).
    monkeypatch.setattr(sandbox, "_docker_image_exists", lambda ref: True)

    instructions = tmp_path / "instructions.md"
    instructions.write_text("# Instructions\nDecompile the artifact.\n")
    artifact = tmp_path / "iot360-arm64.apk"
    artifact.write_bytes(b"PK\x03\x04 fake apk")

    fake = tmp_path / "fake-strix.py"
    fake.write_text(FAKE_STRIX)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

    args = engage.build_parser().parse_args(
        [
            "run",
            "--artifact",
            str(artifact),
            "--instructions",
            str(instructions),
            "--specialist",
            "decompile",
            "--specialist-pack",
            str(pack),
            "--strix",
            str(fake),
            "--engagement",
            str(tmp_path / "engagements" / "chain-001"),
            "--sandbox-image",
            "wowbagger-sandbox:local",
            "--rounds",
            "1",
            "--no-notify",
        ]
    )
    rc = engage._run_with_specialist(args)
    assert rc == 0

    engagement = tmp_path / "engagements" / "chain-001"
    log = [
        json.loads(line)
        for line in (engagement / "fake-strix-env.log").read_text().splitlines()
    ]
    assert [e["audit_mode"] for e in log] == [False, True]  # explore, then audit
    for entry in log:
        assert entry["strix_image"] == "wowbagger-re", entry
        assert entry["session_key"].startswith("wb-"), entry
    assert log[0]["session_key"] == log[1]["session_key"]

    # The manifests persist the env they actually passed — same check, from
    # the durable record rather than the fake's log.
    for phase in ("run-001-explore", "run-001-audit"):
        manifest = json.loads((engagement / phase / "manifest.json").read_text())
        assert manifest["strix_env"]["STRIX_IMAGE"] == "wowbagger-re", phase
        assert manifest["strix_env"]["STRIX_SESSION_KEY"] == log[0]["session_key"]
