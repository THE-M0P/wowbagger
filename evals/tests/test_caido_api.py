"""Tests for containers/caido_api.py — the sandbox-importable Caido helpers.

The module is loaded by file path (it is not a package). Client-dependent
functions are exercised with fake clients; the SDK's real pydantic option
types are used where they are cheap, so the wiring stays honest.
"""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def caido():
    spec = importlib.util.spec_from_file_location(
        "wb_containers_caido_api", REPO_ROOT / "containers" / "caido_api.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(autouse=True)
def _clear_client_cache(caido):
    caido._CLIENT_CACHE.clear()
    yield


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


def test_caido_url_default_and_env(caido, monkeypatch) -> None:
    monkeypatch.delenv("STRIX_CAIDO_URL", raising=False)
    assert caido.caido_url() == "http://127.0.0.1:48080"
    monkeypatch.setenv("STRIX_CAIDO_URL", "http://proxy:1234/")
    assert caido.caido_url() == "http://proxy:1234"


def test_graphql_url(caido, monkeypatch) -> None:
    monkeypatch.setenv("STRIX_CAIDO_URL", "http://x:1")
    assert caido._graphql_url() == "http://x:1/graphql"
    monkeypatch.setenv("STRIX_CAIDO_URL", "not-a-url")
    with pytest.raises(ValueError, match="Invalid Caido URL"):
        caido._graphql_url()
    monkeypatch.setenv("STRIX_CAIDO_URL", "ftp://x:1")
    with pytest.raises(ValueError, match="Invalid Caido URL"):
        caido._graphql_url()


# ---------------------------------------------------------------------------
# build_raw_request
# ---------------------------------------------------------------------------


def test_build_raw_request_http_defaults(caido) -> None:
    conn, raw = caido.build_raw_request(
        method="get", url="http://app.example.com/api", headers={}, body=""
    )
    assert conn.host == "app.example.com"
    assert conn.port == 80
    assert conn.is_tls is False
    text = raw.decode()
    assert text.startswith("GET /api HTTP/1.1\r\n")
    assert "Host: app.example.com" in text
    assert "User-Agent:" in text
    assert "Content-Length" not in text
    assert text.endswith("\r\n\r\n")


def test_build_raw_request_https_and_port(caido) -> None:
    conn, raw = caido.build_raw_request(
        method="POST",
        url="https://app.example.com:8443/x?q=1",
        headers={"A": "b"},
        body="payload",
    )
    assert conn.is_tls is True
    assert conn.port == 8443
    text = raw.decode()
    assert text.startswith("POST /x?q=1 HTTP/1.1\r\n")
    assert "A: b" in text
    # Body present → explicit Content-Length, framing headers recomputed.
    assert "Content-Length: 7" in text
    assert "Transfer-Encoding" not in text


def test_build_raw_request_drops_stale_framing_headers(caido) -> None:
    conn, raw = caido.build_raw_request(
        method="POST",
        url="http://h/p",
        headers={"Content-Length": "999", "transfer-encoding": "chunked"},
        body="abc",
    )
    text = raw.decode()
    assert "Content-Length: 3" in text
    assert "999" not in text
    assert "chunked" not in text


def test_build_raw_request_invalid_url(caido) -> None:
    with pytest.raises(ValueError, match="Invalid URL"):
        caido.build_raw_request(method="GET", url="no-scheme", headers={}, body="")


# ---------------------------------------------------------------------------
# parse_raw_response
# ---------------------------------------------------------------------------


def test_parse_raw_response_valid(caido) -> None:
    raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-A: b\r\n\r\nhello body"
    out = caido.parse_raw_response(raw)
    assert out is not None
    assert out["status_code"] == 200
    assert out["headers"] == {"Content-Type": "text/plain", "X-A": "b"}
    assert out["body"] == "hello body"
    assert out["length"] == len(b"hello body")
    assert out["body_truncated"] is False


def test_parse_raw_response_invalid(caido) -> None:
    assert caido.parse_raw_response(None) is None
    assert caido.parse_raw_response(b"") is None
    assert caido.parse_raw_response(b"no separator at all") is None
    assert caido.parse_raw_response(b"HTTP/1.1 NOTANUMBER X\r\n\r\nbody") is None


def test_parse_raw_response_truncates_large_bodies(caido) -> None:
    big = b"x" * (caido._RESPONSE_BODY_MAX_CHARS + 100)
    raw = b"HTTP/1.1 200 OK\r\n\r\n" + big
    out = caido.parse_raw_response(raw)
    assert out is not None
    assert out["body_truncated"] is True
    assert len(out["body"]) == caido._RESPONSE_BODY_MAX_CHARS
    # Full byte length is still reported.
    assert out["length"] == len(big)


# ---------------------------------------------------------------------------
# parse_raw_request
# ---------------------------------------------------------------------------


def test_parse_raw_request(caido) -> None:
    content = 'POST /api/login?a=1 HTTP/1.1\nHost: app.example.com\nContent-Type: application/json\n\n{"user": "x"}'
    out = caido.parse_raw_request(content)
    assert out["method"] == "POST"
    assert out["url_path"] == "/api/login?a=1"
    assert out["headers"] == {
        "Host": "app.example.com",
        "Content-Type": "application/json",
    }
    assert out["body"] == '{"user": "x"}'


def test_parse_raw_request_no_body(caido) -> None:
    out = caido.parse_raw_request("GET /x HTTP/1.1\nHost: h\n\n")
    assert out["body"] == ""


def test_parse_raw_request_bad_request_line(caido) -> None:
    with pytest.raises(ValueError, match="Invalid request line"):
        caido.parse_raw_request("singleword\n\nbody")


# ---------------------------------------------------------------------------
# full_url_from_components / apply_modifications
# ---------------------------------------------------------------------------


class _Original:
    def __init__(self, host: str, is_tls: bool) -> None:
        self.host = host
        self.is_tls = is_tls


def test_full_url_from_components(caido) -> None:
    components = {"url_path": "/a/b", "headers": {}}
    orig = _Original("orig.example.com", False)
    assert (
        caido.full_url_from_components(orig, components, {})
        == "http://orig.example.com/a/b"
    )
    # Host header wins over the connection host.
    components2 = {"url_path": "/a/b", "headers": {"Host": "override.example.com"}}
    assert (
        caido.full_url_from_components(_Original("o", True), components2, {})
        == "https://override.example.com/a/b"
    )
    # Explicit url modification wins over everything.
    assert (
        caido.full_url_from_components(orig, components, {"url": "http://elsewhere/z"})
        == "http://elsewhere/z"
    )


def test_apply_modifications_params(caido) -> None:
    from urllib.parse import parse_qs, urlparse

    components = {
        "method": "GET",
        "url_path": "/search",
        "headers": {},
        "body": "",
    }
    out = caido.apply_modifications(
        components,
        {"params": {"q": "new", "existing": "changed"}},
        "http://h/search?existing=old&keep=1",
    )
    q = parse_qs(urlparse(out["url"]).query)
    assert q == {"existing": ["changed"], "keep": ["1"], "q": ["new"]}
    assert out["method"] == "GET"
    assert out["body"] == ""


def test_apply_modifications_headers_body_cookies(caido) -> None:
    components = {
        "method": "POST",
        "url_path": "/p",
        "headers": {"Cookie": "a=1; b=2", "X-Old": "v"},
        "body": "old-body",
    }
    out = caido.apply_modifications(
        components,
        {
            "headers": {"X-New": "n"},
            "body": "new-body",
            "cookies": {"b": "3", "c": "4"},
        },
        "http://h/p",
    )
    assert out["headers"]["X-Old"] == "v"
    assert out["headers"]["X-New"] == "n"
    assert out["body"] == "new-body"
    parsed = dict(pair.split("=", 1) for pair in out["headers"]["Cookie"].split("; "))
    assert parsed == {"a": "1", "b": "3", "c": "4"}


def test_apply_modifications_none(caido) -> None:
    components = {"method": "GET", "url_path": "/x", "headers": {"H": "1"}, "body": "b"}
    out = caido.apply_modifications(components, {}, "http://h/x")
    assert out == {
        "method": "GET",
        "url": "http://h/x",
        "headers": {"H": "1"},
        "body": "b",
    }


# ---------------------------------------------------------------------------
# Client cache / serialization
# ---------------------------------------------------------------------------


class FakeClient:
    def __init__(self) -> None:
        self.aclosed = False
        self.active = 0
        self.max_active = 0

    async def aclose(self) -> None:
        self.aclosed = True


def test_get_client_creates_once(caido, monkeypatch) -> None:
    created: list[FakeClient] = []

    async def fake_new() -> FakeClient:
        c = FakeClient()
        created.append(c)
        return c

    monkeypatch.setattr(caido, "_new_client", fake_new)
    c1 = _run(caido.get_client())
    c2 = _run(caido.get_client())
    assert c1 is c2
    assert len(created) == 1


def test_close_client_acloses_and_clears(caido, monkeypatch) -> None:
    async def fake_new() -> FakeClient:
        return FakeClient()

    monkeypatch.setattr(caido, "_new_client", fake_new)
    client = _run(caido.get_client())
    _run(caido.close_client())
    assert client.aclosed is True
    assert caido._CLIENT_CACHE == {}
    # Closing with no client is a no-op.
    _run(caido.close_client())


def test_call_with_client_serializes_concurrency(caido, monkeypatch) -> None:
    async def fake_new() -> FakeClient:
        return FakeClient()

    monkeypatch.setattr(caido, "_new_client", fake_new)

    async def work(client: FakeClient) -> int:
        client.active += 1
        client.max_active = max(client.max_active, client.active)
        await asyncio.sleep(0.01)
        client.active -= 1
        return client.max_active

    async def main() -> list[int]:
        return list(
            await asyncio.gather(
                caido.call_with_client(work),
                caido.call_with_client(work),
                caido.call_with_client(work),
            )
        )

    results = _run(main())
    assert all(r == 1 for r in results)


# ---------------------------------------------------------------------------
# Request listing / fetching
# ---------------------------------------------------------------------------


class FakeRequestBuilder:
    def __init__(self, result: Any) -> None:
        self.result = result
        self.calls: list[str] = []

    def first(self, n: int) -> FakeRequestBuilder:
        self.calls.append(f"first({n})")
        return self

    def filter(self, f: str) -> FakeRequestBuilder:
        self.calls.append(f"filter({f})")
        return self

    def after(self, a: str) -> FakeRequestBuilder:
        self.calls.append(f"after({a})")
        return self

    def scope(self, s: str) -> FakeRequestBuilder:
        self.calls.append(f"scope({s})")
        return self

    def ascending(self, target: str, field: str) -> FakeRequestBuilder:
        self.calls.append(f"ascending({target},{field})")
        return self

    def descending(self, target: str, field: str) -> FakeRequestBuilder:
        self.calls.append(f"descending({target},{field})")
        return self

    async def execute(self) -> Any:
        return self.result


class _RequestListNS:
    def __init__(self, result: Any) -> None:
        self._result = result

    def list(self) -> FakeRequestBuilder:
        return FakeRequestBuilder(self._result)


class FakeListClient:
    def __init__(self, result: Any = "RESULT") -> None:
        self.request = _RequestListNS(result)


def test_list_requests_with_client(caido) -> None:
    result = _run(
        caido.list_requests_with_client(
            FakeListClient("R"),
            httpql_filter="host: x",
            first=5,
            after="cur",
            sort_by="status_code",
            sort_order="asc",
            scope_id="s1",
        )
    )
    assert result == "R"


class _GetResult:
    def __init__(self) -> None:
        self.request = _RequestView()


class _RequestView:
    host = "app.example.com"
    is_tls = False
    raw = b"GET /orig HTTP/1.1\r\nHost: app.example.com\r\n\r\n"


class _RequestGetNS:
    def __init__(self, seen: dict[str, Any]) -> None:
        self._seen = seen

    async def get(self, request_id: str, opts: Any) -> Any:
        self._seen["id"] = request_id
        self._seen["req_raw"] = opts.request_raw
        self._seen["resp_raw"] = opts.response_raw
        return _GetResult()


class FakeGetClient:
    def __init__(self, seen: dict[str, Any]) -> None:
        self.request = _RequestGetNS(seen)


def test_get_request_with_client_requests_both_raws(caido) -> None:
    seen: dict[str, Any] = {}
    out = _run(caido.get_request_with_client(FakeGetClient(seen), "r-1"))
    assert isinstance(out, _GetResult)
    assert seen == {"id": "r-1", "req_raw": True, "resp_raw": True}


# ---------------------------------------------------------------------------
# repeat_request / replay_send_raw
# ---------------------------------------------------------------------------


class _ReplaySessionsNS:
    def __init__(self) -> None:
        pass

    async def create(self, options: Any) -> Any:
        return type("S", (), {"id": "sess-1"})()


class _ReplayNS:
    def __init__(self, outer: FakeReplayClient) -> None:
        self._outer = outer
        self.sessions = _ReplaySessionsNS()

    async def send(self, session_id: str, options: Any) -> Any:
        if self._outer.sleep:
            await asyncio.sleep(self._outer.sleep)
        self._outer.sent.append(options)
        resp = (
            type("R", (), {"raw": self._outer.response_raw})()
            if self._outer.response_raw is not None
            else None
        )
        return type(
            "Res",
            (),
            {
                "entry": type("E", (), {"response": resp})(),
                "status": "OK",
                "error": None,
            },
        )()


class FakeReplayClient:
    """Mimics the SDK surface repeat_request/replay_send_raw rely on."""

    def __init__(
        self,
        response_raw: bytes | None = b"HTTP/1.1 200 OK\r\n\r\nok",
        sleep: float = 0.0,
    ) -> None:
        self.response_raw = response_raw
        self.sleep = sleep
        self.sent: list[Any] = []
        self.request = _RequestGetNS({})
        self.replay = _ReplayNS(self)


def test_repeat_request_end_to_end(caido) -> None:
    client = FakeReplayClient()
    caido._CLIENT_CACHE["default"] = client
    out = _run(
        caido.repeat_request("r-1", modifications={"body": "x", "headers": {"H": "v"}})
    )
    assert out["session_id"] == "sess-1"
    assert out["status"] == "OK"
    assert out["response_raw"] == b"HTTP/1.1 200 OK\r\n\r\nok"
    # The replayed request carried the modifications.
    sent_raw = client.sent[0].raw.decode()
    assert "Content-Length: 1" in sent_raw
    assert "H: v" in sent_raw


class _RequestGetMissingNS:
    async def get(self, request_id: str, opts: Any) -> None:
        return None


class FakeMissingClient:
    def __init__(self) -> None:
        self.request = _RequestGetMissingNS()


def test_repeat_request_missing_request(caido) -> None:
    caido._CLIENT_CACHE["default"] = FakeMissingClient()
    with pytest.raises(ValueError, match="not found"):
        _run(caido.repeat_request("nope", modifications={}))


def test_replay_send_raw_timeout(caido, monkeypatch) -> None:
    monkeypatch.setattr(caido, "_REPLAY_SEND_TIMEOUT_SECONDS", 0.05)
    client = FakeReplayClient(sleep=0.2)
    conn, raw = caido.build_raw_request(
        method="GET", url="http://h/p", headers={}, body=""
    )
    out = _run(caido.replay_send_raw(client, raw=raw, connection=conn))
    assert out["status"] == "ERROR"
    assert "did not complete within" in out["error"]
    assert out["response_raw"] is None
    assert out["elapsed_ms"] >= 50


# ---------------------------------------------------------------------------
# scope_rules dispatch
# ---------------------------------------------------------------------------


class _ScopeNS:
    def __init__(self, calls: list[tuple]) -> None:
        self._calls = calls

    async def list(self) -> Any:
        self._calls.append(("list",))
        return {"scopes": []}

    async def get(self, scope_id: str) -> Any:
        self._calls.append(("get", scope_id))
        return {"id": scope_id}

    async def create(self, options: Any) -> Any:
        self._calls.append(
            ("create", options.name, options.allowlist, options.denylist)
        )
        return {"id": "new"}

    async def update(self, scope_id: str, options: Any) -> Any:
        self._calls.append(("update", scope_id, options.name))
        return {"id": scope_id}

    async def delete(self, scope_id: str) -> None:
        self._calls.append(("delete", scope_id))


class FakeScopeClient:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.scope = _ScopeNS(self.calls)


def test_scope_rules_dispatch(caido) -> None:
    client = FakeScopeClient()
    caido._CLIENT_CACHE["default"] = client
    assert _run(caido.scope_rules("list", scope_id=None, scope_name=None)) == {
        "scopes": []
    }
    assert _run(caido.scope_rules("get", scope_id="s1")) == {"id": "s1"}
    assert _run(
        caido.scope_rules("create", scope_name="n", allowlist=["a"], denylist=None)
    ) == {"id": "new"}
    assert _run(caido.scope_rules("update", scope_id="s1", scope_name="n2")) == {
        "id": "s1"
    }
    assert _run(caido.scope_rules("delete", scope_id="s1")) == {"deleted": "s1"}
    assert client.calls[2] == ("create", "n", ["a"], [])


def test_scope_rules_validation(caido) -> None:
    caido._CLIENT_CACHE["default"] = FakeScopeClient()
    with pytest.raises(ValueError, match="scope_id required"):
        _run(caido.scope_rules("get"))
    with pytest.raises(ValueError, match="scope_name required"):
        _run(caido.scope_rules("create"))
    with pytest.raises(ValueError, match="scope_id and scope_name required"):
        _run(caido.scope_rules("update", scope_id="s1"))
    with pytest.raises(ValueError, match="scope_id required"):
        _run(caido.scope_rules("delete"))
    with pytest.raises(ValueError, match="Unknown action"):
        _run(caido.scope_rules("explode", scope_id="s"))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Sitemap
# ---------------------------------------------------------------------------


class _GraphqlNS:
    def __init__(self, responses: dict[str, dict]) -> None:
        self._responses = responses

    async def query(self, q: str, variables: dict | None = None) -> dict:
        for key, resp in self._responses.items():
            if key in q:
                return resp
        raise AssertionError(f"unmatched query: {q[:60]}")


class FakeGraphqlClient:
    def __init__(self, responses: dict[str, dict]) -> None:
        self.graphql = _GraphqlNS(responses)


def test_list_sitemap_roots_and_pagination(caido) -> None:
    nodes = [
        {
            "id": f"n{i}",
            "kind": "DOMAIN",
            "label": f"host{i}.example.com",
            "hasDescendants": i % 2 == 0,
            "metadata": {"isTls": True, "port": 443},
            "request": {
                "method": "GET",
                "path": f"/{i}",
                "response": {"statusCode": 200},
            },
        }
        for i in range(5)
    ]
    client = FakeGraphqlClient(
        {
            "GetSitemapRoots": {
                "sitemapRootEntries": {
                    "edges": [{"node": n} for n in nodes],
                    "count": {"value": 5},
                }
            }
        }
    )
    out = _run(caido.list_sitemap_with_client(client, page=1, page_size=3))
    assert out["total_count"] == 5
    assert out["total_pages"] == 2
    assert out["has_more"] is True
    assert len(out["entries"]) == 3
    entry = out["entries"][0]
    assert entry["label"] == "host0.example.com"
    assert entry["has_descendants"] is True
    assert entry["metadata"] == {"is_tls": True, "port": 443}
    assert entry["request"] == {"method": "GET", "path": "/0", "status_code": 200}
    # Page 2 gets the remainder.
    out2 = _run(caido.list_sitemap_with_client(client, page=2, page_size=3))
    assert [e["id"] for e in out2["entries"]] == ["n3", "n4"]
    assert out2["has_more"] is False


def test_list_sitemap_descendants(caido) -> None:
    client = FakeGraphqlClient(
        {
            "GetSitemapDescendants": {
                "sitemapDescendantEntries": {
                    "edges": [
                        {
                            "node": {
                                "id": "c1",
                                "kind": "PATH",
                                "label": "/a",
                                "hasDescendants": False,
                            }
                        }
                    ],
                    "count": {"value": 1},
                }
            }
        }
    )
    out = _run(caido.list_sitemap_with_client(client, parent_id="p1", depth="ALL"))
    assert out["entries"][0]["label"] == "/a"
    assert "request" not in out["entries"][0]  # no request data → omitted


def test_view_sitemap_entry(caido) -> None:
    entry = {
        "id": "e1",
        "kind": "PATH",
        "label": "/admin",
        "hasDescendants": True,
        "metadata": {"isTls": False, "port": 80},
        "request": {
            "method": "GET",
            "path": "/admin",
            "response": {"statusCode": 403, "length": 12, "roundtripTime": 33},
        },
        "requests": {
            "edges": [
                {
                    "node": {
                        "method": "POST",
                        "path": "/admin",
                        "response": {"statusCode": 200},
                    }
                },
                {"node": {"method": None, "path": None, "response": {}}},
            ],
            "count": {"value": 2},
        },
    }
    client = FakeGraphqlClient({"GetSitemapEntry": {"sitemapEntry": entry}})
    out = _run(caido.view_sitemap_entry_with_client(client, "e1"))
    assert out["success"] is True
    cleaned = out["entry"]
    assert cleaned["request"]["response"] == {
        "status_code": 403,
        "length": 12,
        "roundtrip_ms": 33,
    }
    related = cleaned["related_requests"]
    assert related["total_count"] == 2
    # The empty node produced no summary and was filtered out.
    assert related["requests"] == [
        {"method": "POST", "path": "/admin", "status_code": 200}
    ]

    missing = FakeGraphqlClient({"GetSitemapEntry": {"sitemapEntry": None}})
    out2 = _run(caido.view_sitemap_entry_with_client(missing, "gone"))
    assert out2 == {"success": False, "error": "Sitemap entry gone not found"}


# ---------------------------------------------------------------------------
# Public API surface
# ---------------------------------------------------------------------------


def test_public_api_surface(caido) -> None:
    expected = {
        # Callables.
        "close_client",
        "get_client",
        "list_requests",
        "list_sitemap",
        "repeat_request",
        "scope_rules",
        "view_request",
        "view_sitemap_entry",
        # Type aliases.
        "RequestPart",
        "ScopeAction",
        "SitemapDepth",
        "SortBy",
        "SortOrder",
    }
    assert set(caido.__all__) == expected
    for name in expected - {
        "RequestPart",
        "ScopeAction",
        "SitemapDepth",
        "SortBy",
        "SortOrder",
    }:
        assert callable(getattr(caido, name)), name
