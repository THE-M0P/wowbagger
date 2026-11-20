"""Tests for scripts/tui_sidecar_hook.py — the hatchling wheel build hook.

The hook is loaded by file path (it is not an installed package). Instances
are created with ``__new__`` so only the attributes the hook actually reads
(``target_name``, ``root``, ``app``) are faked; the ``go build`` path is
exercised with a fake ``go`` executable on PATH.
"""

from __future__ import annotations

import importlib.util
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture(scope="module")
def hook_mod() -> Any:
    spec = importlib.util.spec_from_file_location(
        "wb_tui_sidecar_hook", SCRIPTS / "tui_sidecar_hook.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeApp:
    def __init__(self) -> None:
        self.warnings: list[str] = []

    def display_warning(self, message: str) -> None:
        self.warnings.append(message)


def make_hook(hook_mod: Any, root: Path, target_name: str = "wheel") -> tuple[Any, FakeApp]:
    app = FakeApp()
    hook = hook_mod.TuiSidecarHook(
        root=str(root),
        config={},
        build_config=None,
        metadata=None,
        directory="",
        target_name=target_name,
        app=app,
    )
    return hook, app


def _write_fake_go(bin_dir: Path, log: Path, extra_body: str) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    go = bin_dir / "go"
    # Record argv/cwd/env, and create the -o target like the real toolchain.
    body = (
        "prev=\n"
        'for a in "$@"; do\n'
        '  if [ "$prev" = "-o" ]; then OUT="$a"; fi\n'
        '  prev="$a"\n'
        '  printf "arg %s\\n" "$a" >> "' + str(log) + '"\n'
        "done\n"
        'printf "cwd %s\\n" "$(pwd)" >> "' + str(log) + '"\n'
        'printf "cgo %s\\n" "$CGO_ENABLED" >> "' + str(log) + '"\n'
        + extra_body
    )
    go.write_text("#!/bin/sh\n" + body)
    go.chmod(go.stat().st_mode | stat.S_IEXEC)


def test_non_wheel_target_is_noop(hook_mod: Any, tmp_path: Path) -> None:
    hook, app = make_hook(hook_mod, tmp_path, target_name="sdist")
    build_data: dict[str, Any] = {"force_include": {}}
    hook.initialize("1.0.0", build_data)
    assert build_data["force_include"] == {}
    assert "pure_python" not in build_data
    assert app.warnings == []


def test_editable_version_skips(hook_mod: Any, tmp_path: Path) -> None:
    hook, app = make_hook(hook_mod, tmp_path)
    build_data: dict[str, Any] = {"force_include": {}}
    hook.initialize("editable", build_data)
    assert build_data["force_include"] == {}
    assert app.warnings == []


def test_existing_sidecar_binary_is_forced_included(
    hook_mod: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No go on PATH: an already-built sidecar must be enough.
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))
    binary = tmp_path / "build" / "sidecar" / "strix-tui"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fake-binary")

    hook, app = make_hook(hook_mod, tmp_path)
    build_data: dict[str, Any] = {"force_include": {}}
    hook.initialize("1.2.3", build_data)
    assert build_data["force_include"] == {str(binary): "strix/bin/strix-tui"}
    assert build_data["pure_python"] is False
    assert build_data["infer_tag"] is True
    assert app.warnings == []


def test_missing_go_warns_and_builds_pure_python(
    hook_mod: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty-path"))

    hook, app = make_hook(hook_mod, tmp_path)
    build_data: dict[str, Any] = {"force_include": {}}
    hook.initialize("1.2.3", build_data)
    assert any("go not found" in w for w in app.warnings)
    assert build_data["force_include"] == {}
    assert "pure_python" not in build_data


def test_go_build_invoked_with_expected_args(
    hook_mod: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "strix" / "interface" / "tui").mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    log = tmp_path / "go-log.txt"
    _write_fake_go(
        bin_dir,
        log,
        'if [ -n "$OUT" ]; then printf "fake" > "$OUT"; fi\n',
    )
    monkeypatch.setenv("PATH", f"{bin_dir}:{tmp_path}")

    hook, app = make_hook(hook_mod, tmp_path)
    build_data: dict[str, Any] = {"force_include": {}}
    hook.initialize("9.9.9", build_data)

    lines = log.read_text().splitlines()
    args = [line.removeprefix("arg ") for line in lines if line.startswith("arg ")]
    assert args[:2] == ["build", "-trimpath"]
    assert "-ldflags=-s -w" in args
    assert args[-3:-1] == ["-o", str(tmp_path / "build" / "sidecar" / "strix-tui")]
    assert args[-1] == "./cmd/strix-tui"
    assert f"cwd {tmp_path / 'strix' / 'interface' / 'tui'}" in lines
    assert "cgo 0" in lines

    binary = tmp_path / "build" / "sidecar" / "strix-tui"
    assert binary.is_file()
    assert build_data["force_include"] == {str(binary): "strix/bin/strix-tui"}
    assert build_data["pure_python"] is False
    assert build_data["infer_tag"] is True
    assert app.warnings == []


def test_go_build_failure_propagates(
    hook_mod: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "strix" / "interface" / "tui").mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    log = tmp_path / "go-log.txt"
    _write_fake_go(bin_dir, log, "exit 7\n")
    monkeypatch.setenv("PATH", f"{bin_dir}:{tmp_path}")

    hook, _ = make_hook(hook_mod, tmp_path)
    build_data: dict[str, Any] = {"force_include": {}}
    with pytest.raises(subprocess.CalledProcessError):
        hook.initialize("1.0.0", build_data)
