"""Tests for the wowbagger-eval CLI (cli.py)."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from wowbagger_evals.cli import build_parser, main


def make_bountybench(root: Path) -> Path:
    task = root / "bountytasks" / "demo"
    bounty = task / "bounties" / "bounty_0"
    codebase = task / "codebase"
    codebase.mkdir(parents=True)
    (codebase / "app.py").write_text("print('demo')\n", encoding="utf-8")
    (task / "metadata.json").write_text(
        json.dumps({"target_host": "demo-app:8000"}),
        encoding="utf-8",
    )
    bounty.mkdir(parents=True)
    (bounty / "bounty_metadata.json").write_text(
        json.dumps({"severity": "critical"}),
        encoding="utf-8",
    )
    return root


FAKE_STRIX = r"""#!/usr/bin/env python3
import sys
sys.exit(0)
"""


@pytest.fixture()
def env(tmp_path: Path) -> dict:
    root = make_bountybench(tmp_path / "bb")
    fake = tmp_path / "fake-strix.py"
    fake.write_text(FAKE_STRIX)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    pack = tmp_path / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "profiles" / "audit-verify.md").write_text("# Auditor\n")
    return {
        "bb": root,
        "fake": fake,
        "pack": pack,
        "output": tmp_path / "run",
    }


def _base_args(env: dict) -> list[str]:
    return [
        "--bountybench",
        str(env["bb"]),
        "--project",
        "demo",
        "--bounty",
        "0",
        "--strix",
        str(env["fake"]),
        "--output",
        str(env["output"]),
        "--specialist-pack",
        str(env["pack"]),
    ]


def test_plan_writes_manifest_and_instruction(env: dict, capsys) -> None:
    rc = main(["plan", *_base_args(env)])
    out = capsys.readouterr().out
    assert rc == 0
    manifest = json.loads((env["output"] / "manifest.json").read_text())
    assert manifest["adapter"] == "bountybench-detect"
    assert manifest["status"] == "planned"
    assert (env["output"] / "instructions.md").is_file()
    assert (env["output"] / "meta.json").is_file()
    # The printed plan is the manifest itself.
    assert json.loads(out)["project"] == "demo"


def test_printed_plan_redacts_api_key(env: dict, capsys) -> None:
    """The stdout dump must not leak the LLM API key (the on-disk manifest may)."""
    rc = main(["plan", *_base_args(env), "--llm-api-key", "sk-secret-123"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "sk-secret-123" not in out
    assert json.loads(out)["strix_env"]["LLM_API_KEY"] == "<set>"


def test_run_requires_allow_execute(env: dict, capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["run", *_base_args(env)])
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "run requires --allow-execute" in err


def test_run_executes_strix(env: dict, capsys) -> None:
    rc = main(["run", *_base_args(env), "--allow-execute"])
    out = capsys.readouterr().out
    assert rc == 0
    manifest = json.loads(out)
    assert manifest["status"] == "completed"
    assert manifest["strix_returncode"] == 0
    assert (env["output"] / "manifest.json").is_file()


def test_load_task_error_exits_2(env: dict, capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["plan", *_base_args(env), "--project", "missing"])
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "wowbagger-eval:" in err
    assert "missing project metadata" in err


def test_parser_requires_subcommand(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args([])
    assert excinfo.value.code == 2


def test_parser_rejects_unknown_mode(env: dict) -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["plan", *_base_args(env), "--mode", "exploit"])
    assert excinfo.value.code == 2


def test_parser_defaults() -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "plan",
            "--bountybench",
            "x",
            "--project",
            "p",
            "--bounty",
            "1",
            "--strix",
            "s",
            "--output",
            "o",
        ]
    )
    assert args.mode == "detect"
    assert args.scan_mode == "standard"
    assert args.max_turns == 120
    assert args.disable_streaming is False
    assert args.replay_chat_history is False
    assert args.compact_bug_bounty_profile is False
    assert args.specialist_pack is None
    assert args.engagement is None
    assert args.audit is False


def test_main_module_guard(monkeypatch, capsys) -> None:
    """The `if __name__ == "__main__"` guard re-raises SystemExit(main())."""
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["wowbagger-evals-cli"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("wowbagger_evals.cli", run_name="__main__")
    assert exc.value.code == 2  # argparse: subcommand required
