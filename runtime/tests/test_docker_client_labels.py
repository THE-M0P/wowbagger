"""_apply_run_labels must label containers with the session key even when
STRIX_RUN_ID is unset.

wowbagger's engage sets only STRIX_SESSION_KEY (never STRIX_RUN_ID), and
teardown / the TTL reaper find containers by the ``strix-session-key`` label.
When labeling was gated on RUN_ID, no container was ever labeled, so none was
ever found and removed — every sandbox container leaked.
"""

from __future__ import annotations

import pytest

from strix.runtime.docker_client import _apply_run_labels


_RUN_VARS = ("STRIX_RUN_ID", "STRIX_RUN_TYPE", "STRIX_SESSION_KEY")


@pytest.fixture(autouse=True)
def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _RUN_VARS:
        monkeypatch.delenv(var, raising=False)


def test_session_key_labeled_without_run_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """The engage case: session key only — the label must still be applied."""
    monkeypatch.setenv("STRIX_SESSION_KEY", "wb-2c3834bc73798d16")
    kwargs: dict = {}
    _apply_run_labels(kwargs)
    assert kwargs["labels"]["strix-session-key"] == "wb-2c3834bc73798d16"
    assert "strix-run-id" not in kwargs["labels"]


def test_run_id_and_session_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_RUN_ID", "run-1")
    monkeypatch.setenv("STRIX_RUN_TYPE", "scan")
    monkeypatch.setenv("STRIX_SESSION_KEY", "wb-abc123")
    kwargs: dict = {}
    _apply_run_labels(kwargs)
    assert kwargs["labels"] == {
        "strix-run-id": "run-1",
        "strix-run-type": "scan",
        "strix-session-key": "wb-abc123",
    }


def test_blank_session_key_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_SESSION_KEY", "   ")
    kwargs: dict = {}
    _apply_run_labels(kwargs)
    assert kwargs == {}


def test_no_env_no_labels() -> None:
    kwargs: dict = {}
    _apply_run_labels(kwargs)
    assert kwargs == {}


def test_existing_labels_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_SESSION_KEY", "wb-abc123")
    kwargs: dict = {"labels": {"keep": "me"}}
    _apply_run_labels(kwargs)
    assert kwargs["labels"] == {"keep": "me", "strix-session-key": "wb-abc123"}


def test_non_dict_labels_left_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_SESSION_KEY", "wb-abc123")
    kwargs: dict = {"labels": "not-a-dict"}
    _apply_run_labels(kwargs)
    assert kwargs["labels"] == "not-a-dict"
