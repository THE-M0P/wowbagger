"""persist_current() must merge into the existing config file, not clobber it.

The 2026-12-09 decompile chain: cli-config.json held STRIX_IMAGE=wowbagger-re
(put there by an earlier process), the explore strix read it and ran on the
re image, then a strix process whose env did NOT contain STRIX_IMAGE called
persist_current() at startup and rewrote the file from its own env alone —
dropping STRIX_IMAGE. The audit strix then resolved the settings default
(wowbagger-sandbox:local) and ran the audit without the specialist's tools.

persist_current() now keeps keys that are not set in the current process.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from strix.config import loader


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_loader():
    yield
    loader._override = None
    loader._cached = None


def test_persist_current_preserves_unset_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cli-config.json"
    cfg.write_text(
        json.dumps({"env": {"STRIX_IMAGE": "wowbagger-re:latest", "STRIX_LLM": "old-model"}}),
        encoding="utf-8",
    )
    loader.apply_config_override(cfg)
    monkeypatch.setenv("STRIX_LLM", "new-model")
    monkeypatch.delenv("STRIX_IMAGE", raising=False)

    loader.persist_current()

    env_block = json.loads(cfg.read_text(encoding="utf-8"))["env"]
    assert env_block["STRIX_IMAGE"] == "wowbagger-re:latest"  # preserved
    assert env_block["STRIX_LLM"] == "new-model"  # updated from env


def test_persist_current_overwrites_keys_set_in_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cli-config.json"
    cfg.write_text(json.dumps({"env": {"STRIX_IMAGE": "stale:tag"}}), encoding="utf-8")
    loader.apply_config_override(cfg)
    monkeypatch.setenv("STRIX_IMAGE", "fresh:tag")

    loader.persist_current()

    env_block = json.loads(cfg.read_text(encoding="utf-8"))["env"]
    assert env_block["STRIX_IMAGE"] == "fresh:tag"


def test_persist_current_on_missing_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "cli-config.json"
    loader.apply_config_override(cfg)
    monkeypatch.setenv("STRIX_LLM", "model-x")

    loader.persist_current()

    env_block = json.loads(cfg.read_text(encoding="utf-8"))["env"]
    assert env_block["STRIX_LLM"] == "model-x"


def test_persist_current_tolerates_corrupt_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cli-config.json"
    cfg.write_text("{not json", encoding="utf-8")
    loader.apply_config_override(cfg)
    monkeypatch.setenv("STRIX_LLM", "model-y")

    loader.persist_current()

    env_block = json.loads(cfg.read_text(encoding="utf-8"))["env"]
    assert env_block["STRIX_LLM"] == "model-y"
