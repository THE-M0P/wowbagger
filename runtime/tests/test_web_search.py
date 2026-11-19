from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import requests

from strix.tools.web_search import tool as web_search_tool


if TYPE_CHECKING:
    import pytest


class _Response:
    def __init__(self, payload: dict[str, Any], status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


def _settings(**overrides: Any) -> Any:
    integrations = {
        "searxng_url": "http://searxng.test:8080",
        "searxng_timeout": 7,
        "searxng_max_results": 1,
        "tavily_api_key": None,
        "perplexity_api_key": None,
    }
    integrations.update(overrides)
    return SimpleNamespace(integrations=SimpleNamespace(**integrations))


def test_web_search_uses_searxng(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_get(
        url: str, *, params: dict[str, Any], headers: dict[str, str], timeout: float
    ) -> _Response:
        captured.update(url=url, params=params, headers=headers, timeout=timeout)
        return _Response(
            {
                "results": [
                    {
                        "title": "FastAPI docs",
                        "url": "https://fastapi.tiangolo.com/",
                        "content": "FastAPI content",
                        "engine": "duckduckgo",
                        "score": 1.0,
                    },
                    {"title": "Skipped"},
                ]
            }
        )

    monkeypatch.setattr(web_search_tool, "load_settings", _settings)
    monkeypatch.setattr(requests, "get", fake_get)

    result = web_search_tool._do_search("fastapi security")

    assert result["success"] is True
    assert result["provider"] == "searxng"
    assert result["results"] == [
        {
            "title": "FastAPI docs",
            "url": "https://fastapi.tiangolo.com/",
            "content": "FastAPI content",
            "engine": "duckduckgo",
            "score": 1.0,
        }
    ]
    assert captured["url"] == "http://searxng.test:8080/search"
    assert captured["params"]["format"] == "json"
    assert captured["timeout"] == 7


def test_web_search_falls_back_to_perplexity(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, Any, Any]] = []

    def fake_get(*args: Any, **kwargs: Any) -> None:
        calls.append(("searxng", args, kwargs))
        raise requests.exceptions.ConnectionError("offline")

    def fake_perplexity(query: str, api_key: str) -> dict[str, Any]:
        calls.append(("perplexity", query, api_key))
        return {"success": True, "provider": "perplexity", "query": query, "content": "answer"}

    monkeypatch.setattr(
        web_search_tool,
        "load_settings",
        lambda: _settings(perplexity_api_key="pk-test"),
    )
    monkeypatch.setattr(
        web_search_tool,
        "load_settings",
        lambda: _settings(perplexity_api_key="pk-test"),
    )
    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(web_search_tool, "_do_perplexity_search", fake_perplexity)

    result = web_search_tool._do_search("openssl cve")

    assert result["provider"] == "perplexity"
    assert [call[0] for call in calls] == ["searxng", "perplexity"]


def test_web_search_reports_unconfigured() -> None:
    result = web_search_tool._do_search("   ")

    assert result == {"success": False, "error": "Query cannot be empty"}
