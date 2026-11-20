from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_wheel_build_without_go_warns_and_succeeds(tmp_path: Path) -> None:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is required for the packaging smoke test")

    env = os.environ.copy()
    env["PATH"] = str(tmp_path / "path-without-go")
    result = subprocess.run(  # noqa: S603
        [uv, "build", "--wheel", "--out-dir", str(tmp_path / "dist")],
        cwd=PROJECT_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )

    # The sidecar hook warns and falls back to a pure-Python wheel when go
    # is missing; the build itself must still succeed.
    assert result.returncode == 0
    assert "go not found" in result.stdout + result.stderr
    wheels = list((tmp_path / "dist").glob("*.whl"))
    assert len(wheels) == 1
