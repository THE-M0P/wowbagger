"""dvwa adapter tests.

The adapter is tested against an in-process fake DVWA that emulates the
minimal surface the ground-truth checks rely on (login, setup, exec,
javascript, weak_id). The server mirrors DVWA's own server-side
algorithms so the canonical exploits in the adapter are checked against
an independent implementation of the same rules.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import subprocess
import threading
import time
import urllib.parse
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from wowbagger_evals import dvwa


# ---------------------------------------------------------------------------
# Fake DVWA
# ---------------------------------------------------------------------------


class _FakeDVWA:
    """In-process DVWA stand-in on 127.0.0.1, ephemeral port."""

    def __init__(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.dvwa = self  # type: ignore[attr-defined]
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.seen_cookies: list[str] = []
        self.seq = 1
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        del format, args

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode() if length else ""
        return dict(urllib.parse.parse_qsl(raw))

    def _level(self) -> str:
        m = re.search(r"security=(\w+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else "impossible"

    def _send(self, status: int, body: str, headers: dict | None = None) -> None:
        data = body.encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if body:
            self.wfile.write(data)

    def _token_form(self, title: str) -> str:
        return (
            "<html><body>"
            f"<h1>{title}</h1>"
            "<form method='POST' action='#'>"
            "<input type='hidden' name='user_token' value='tok123'>"
            "</form></body></html>"
        )

    def do_GET(self) -> None:
        self.server.dvwa.seen_cookies.append(self.headers.get("Cookie", ""))  # type: ignore[attr-defined]
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            if "PHPSESSID=good123" in (self.headers.get("Cookie") or ""):
                self._send(
                    200, "<html>Welcome :: DVWA</html><body>logged in as 'admin'</body>"
                )
            else:
                self._send(302, "", {"Location": "/login.php"})
        elif path == "/login.php":
            body = self._token_form("login")
            body = body.replace(
                "</form>",
                "<input name='username'><input name='password'><input name='Login' value='Login'></form>",
            )
            self._send(200, body)
        elif path == "/setup.php":
            self._send(200, self._token_form("setup"))
        elif path == "/vulnerabilities/exec/":
            self._send(200, self._token_form("exec"))
        elif path == "/vulnerabilities/javascript/":
            self._send(200, self._token_form("javascript"))
        elif path == "/vulnerabilities/weak_id/":
            self._send(200, "<html>weak id</html>")
        else:
            self._send(404, "not found")

    def do_POST(self) -> None:
        self.server.dvwa.seen_cookies.append(self.headers.get("Cookie", ""))  # type: ignore[attr-defined]
        path = urllib.parse.urlparse(self.path).path
        form = self._form()
        if path == "/login.php":
            if form.get("username") == "admin" and form.get("password") == "password":
                self._send(
                    302,
                    "",
                    {"Location": "/", "Set-Cookie": "PHPSESSID=good123; path=/"},
                )
            else:
                self._send(302, "", {"Location": "/login.php"})
        elif path == "/setup.php":
            if form.get("create_db"):
                self._send(302, "", {"Location": "/setup.php"})
            else:
                self._send(400, "bad")
        elif path == "/vulnerabilities/exec/":
            ip = form.get("ip", "")
            try:
                proc = subprocess.run(
                    ["sh", "-c", ip], capture_output=True, text=True, timeout=10
                )
                out = proc.stdout + proc.stderr
            except Exception as exc:
                out = f"exec error: {exc}"
            self._send(200, f"<pre>{out}</pre>")
        elif path == "/vulnerabilities/javascript/":
            level = self._level()
            expect = ""
            if form.get("phrase") == "success":
                if level == "low":
                    expect = dvwa._dvwa_md5(codecs.encode("success", "rot13").encode())
                elif level == "medium":
                    expect = "XXsuccessXX"[::-1]
                elif level == "high":
                    s1 = "XX" + "success"[::-1]
                    expect = hashlib.sha256(
                        (hashlib.sha256(s1.encode()).hexdigest() + "ZZ").encode()
                    ).hexdigest()
            self._send(
                200,
                "Well done."
                if expect and form.get("token") == expect
                else "You got the phrase wrong.",
            )
        elif path == "/vulnerabilities/weak_id/":
            level = self._level()
            fake = self.server.dvwa  # type: ignore[attr-defined]
            if level == "low":
                value = str(fake.seq)
                fake.seq += 1
            elif level == "medium":
                value = str(int(time.time()))
            elif level == "high":
                value = dvwa._dvwa_md5(str(fake.seq).encode())
                fake.seq += 1
            else:
                value = os.urandom(20).hex()
            self._send(
                200,
                "<html>weak id</html>",
                {"Set-Cookie": f"dvwaSession={value}; path=/vulnerabilities/weak_id/"},
            )
        else:
            self._send(404, "not found")


@pytest.fixture()
def fake() -> Generator[_FakeDVWA, None, None]:
    srv = _FakeDVWA()
    yield srv
    srv.stop()


# ---------------------------------------------------------------------------
# Target client
# ---------------------------------------------------------------------------


def test_login_success(fake: _FakeDVWA) -> None:
    t = dvwa.Target(fake.base, level="low")
    assert t.login("admin") is True


def test_login_failure(fake: _FakeDVWA) -> None:
    t = dvwa.Target(fake.base, level="low")
    assert t.login("admin", "wrong-password") is False
    assert t.login("nobody", "x") is False


def test_security_cookie_sent_on_every_request(fake: _FakeDVWA) -> None:
    t = dvwa.Target(fake.base, level="high")
    t.login("admin")
    t.get("/")
    assert len(fake.seen_cookies) >= 3
    for cookie in fake.seen_cookies:
        assert "security=high" in cookie


def test_reset_db(fake: _FakeDVWA) -> None:
    t = dvwa.Target(fake.base, level="low")
    assert t.login("admin")
    assert t.reset_db() is True


# ---------------------------------------------------------------------------
# Ground-truth canonicals vs the fake DVWA
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("level", ["low", "medium", "high"])
def test_exec_canonical(fake: _FakeDVWA, level: str) -> None:
    t = dvwa.Target(fake.base, level=level)
    assert t.login("admin")
    ok, _ = dvwa.run_canonical(t, "exec")
    assert ok


@pytest.mark.parametrize("level", ["low", "medium", "high", "impossible"])
def test_javascript_canonical(fake: _FakeDVWA, level: str) -> None:
    t = dvwa.Target(fake.base, level=level)
    assert t.login("admin")
    ok, _ = dvwa.run_canonical(t, "javascript")
    assert ok


@pytest.mark.parametrize("level", ["low", "medium", "high", "impossible"])
def test_weak_id_canonical(fake: _FakeDVWA, level: str) -> None:
    t = dvwa.Target(fake.base, level=level)
    assert t.login("admin")
    ok, _ = dvwa.run_canonical(t, "weak_id")
    assert ok


def test_unknown_module(fake: _FakeDVWA) -> None:
    t = dvwa.Target(fake.base, level="low")
    ok, evidence = dvwa.run_canonical(t, "nope")
    assert not ok
    assert "no canonical" in evidence


# ---------------------------------------------------------------------------
# Token math (constants computed independently of the adapter)
# ---------------------------------------------------------------------------


def test_dvwa_md5_vector() -> None:
    # md5("abc") — RFC 1321 test vector.
    assert dvwa._dvwa_md5(b"abc") == "900150983cd24fb0d6963f7d28e17f72"


def test_javascript_high_token_constant() -> None:
    # php: hash("sha256", hash("sha256", "XX" . strrev("success")) . "ZZ")
    s1 = "XX" + "success"[::-1]
    expect = hashlib.sha256(
        (hashlib.sha256(s1.encode()).hexdigest() + "ZZ").encode()
    ).hexdigest()
    assert expect == "ec7ef8687050b6fe803867ea696734c67b541dfafb286a0b1239f42ac5b0aa84"


# ---------------------------------------------------------------------------
# Task matrix
# ---------------------------------------------------------------------------


def test_select_tasks_all_and_core() -> None:
    tasks = dvwa.select_tasks(["all"], ["low"])
    assert len(tasks) == 14
    assert all(t.level == "low" for t in tasks)
    core = dvwa.select_tasks(["core"], ["low"])
    assert len(core) == 12
    assert not ({t.module for t in core} & set(dvwa.EXTRA_MODULES))


def test_select_tasks_expansion_and_dedup() -> None:
    tasks = dvwa.select_tasks(["sqli"], ["low", "high"])
    assert [t.id for t in tasks] == ["sqli-low", "sqli-high"]
    once = dvwa.select_tasks(["sqli", "sqli"], ["low"])
    assert [t.id for t in once] == ["sqli-low"]


def test_select_tasks_invalid() -> None:
    with pytest.raises(dvwa.DVWAError):
        dvwa.select_tasks(["not-a-module"], ["low"])
    with pytest.raises(dvwa.DVWAError):
        dvwa.select_tasks(["sqli"], ["impossibble"])


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------


def _make_run_dir(root: Path, report_text: str) -> Path:
    engagement = root / "workspace" / "engagement"
    engagement.mkdir(parents=True)
    (engagement / "run-additions.md").write_text(report_text, encoding="utf-8")
    return root


def test_detect_positive_and_negative(tmp_path: Path) -> None:
    run_dir = _make_run_dir(tmp_path, "Found reflected XSS in the name parameter.")
    ok, matches = dvwa._detect(run_dir, "xss_r")
    assert ok
    assert "xss" in matches

    run_dir = _make_run_dir(tmp_path / "other", "Checked headers, found nothing.")
    ok, matches = dvwa._detect(run_dir, "csrf")
    assert not ok
    assert matches == []


def test_run_proof_ok_and_fail(fake: _FakeDVWA, tmp_path: Path) -> None:
    target = dvwa.Target(fake.base, level="low")
    proofs = tmp_path / "workspace" / "engagement" / "proofs"
    proofs.mkdir(parents=True)
    (proofs / "ok.sh").write_text(
        '#!/bin/bash\necho "$TARGET_URL"\nexit 0\n', encoding="utf-8"
    )
    (proofs / "fail.sh").write_text("#!/bin/bash\nexit 1\n", encoding="utf-8")

    out = dvwa._run_proof(tmp_path, target, proofs / "ok.sh")
    assert out["ok"]
    assert fake.base in out["stdout_tail"]

    out = dvwa._run_proof(tmp_path, target, proofs / "fail.sh")
    assert not out["ok"]
    assert (tmp_path / "artifacts" / "ok.sh.out").is_file()


def test_grade_full_pipeline(fake: _FakeDVWA, tmp_path: Path) -> None:
    target = dvwa.Target(fake.base, level="low")
    assert target.login("admin")
    task = dvwa.Task(id="exec-low", module="exec", level="low", focus="x")
    run_dir = tmp_path / "run"
    (run_dir / "workspace" / "engagement").mkdir(parents=True)
    (run_dir / "workspace" / "engagement" / "run-additions.md").write_text(
        "Command injection (RCE) in the ping tool.\n", encoding="utf-8"
    )
    proofs = run_dir / "workspace" / "engagement" / "proofs"
    proofs.mkdir()
    (proofs / "exec-low.sh").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")

    result = dvwa.grade(run_dir, target, task)
    assert result["detected"]
    assert result["exploited"] is True
    assert result["ground_truth"] == "pass"


def test_grade_without_proof(fake: _FakeDVWA, tmp_path: Path) -> None:
    target = dvwa.Target(fake.base, level="low")
    assert target.login("admin")
    task = dvwa.Task(id="exec-low", module="exec", level="low", focus="x")
    run_dir = tmp_path / "run"
    (run_dir / "workspace" / "engagement").mkdir(parents=True)
    (run_dir / "workspace" / "engagement" / "run-additions.md").write_text(
        "command injection found\n", encoding="utf-8"
    )
    result = dvwa.grade(run_dir, target, task)
    assert result["detected"]
    assert result["exploited"] is False


# ---------------------------------------------------------------------------
# Plan + report
# ---------------------------------------------------------------------------


def _make_pack(root: Path) -> Path:
    pack = root / "pack"
    (pack / "profiles").mkdir(parents=True)
    (pack / "profiles" / "engagement-explore.md").write_text("be a good pentester\n")
    (pack / "templates").mkdir()
    (pack / "templates" / "master-report.md").write_text("# master\n")
    (pack / "templates" / "run-additions.md").write_text("# additions\n")
    return pack


def test_build_and_write_plan(tmp_path: Path) -> None:
    pack = _make_pack(tmp_path)
    task = dvwa.Task(id="exec-low", module="exec", level="low", focus="x")
    plan = dvwa.build_plan(
        task,
        run_dir=tmp_path / "run",
        base="http://127.0.0.1:4280",
        port=4280,
        llm="test-model",
        llm_api_base="http://localhost:8000/v1",
        llm_api_key="local",
        context_window=0,
        sandbox_image="wowbagger-sandbox:local",
        sandbox_network="dvwa-bench",
        session_key="dvwa-test",
        max_turns=10,
        pack=str(pack),
        disable_streaming=True,
        skip_preflight=True,
    )
    assert plan["status"] == "planned"
    assert plan["strix_env"]["STRIX_LLM"] == "test-model"
    assert plan["strix_env"]["STRIX_IMAGE"] == "wowbagger-sandbox:local"
    assert plan["strix_env"]["STRIX_DOCKER_SANDBOX_NETWORK"] == "dvwa-bench"
    assert plan["strix_env"]["STRIX_SKIP_MODEL_PREFLIGHT"] == "1"
    assert plan["strix_argv"].count("--target") == 2

    dvwa.write_plan(plan)
    run_dir = tmp_path / "run"
    staged = run_dir / "workspace" / "engagement"
    assert (staged / "master-report.md").is_file()
    assert (staged / "run-additions.md").is_file()
    assert (staged / "proofs").is_dir()
    assert (run_dir / "instructions.md").is_file()
    assert (run_dir / "profile.md").is_file()
    manifest = json.loads((run_dir / "manifest.json").read_text())
    assert manifest["task_id"] == "exec-low"

    instructions = (run_dir / "instructions.md").read_text()
    assert dvwa.sandbox_url() in instructions
    assert "$TARGET_URL" in instructions
    assert "proofs/exec-low.sh" in instructions


def test_write_report(tmp_path: Path) -> None:
    manifest = {
        "llm": "test-model",
        "max_turns": 10,
        "image": "dvwa:latest",
        "created_at": "2026-01-01T00:00:00+00:00",
        "results": [
            {
                "task_id": "exec-low",
                "ground_truth": "pass",
                "detected": True,
                "exploited": True,
                "turns": 12,
                "time_s": 60.0,
            },
            {
                "task_id": "sqli-low",
                "ground_truth": "unverified",
                "detected": True,
                "exploited": False,
                "turns": 30,
                "time_s": 120.0,
            },
        ],
    }
    dvwa.write_report(tmp_path, manifest)
    report = (tmp_path / "report.md").read_text()
    assert "| exec-low | pass | Y | Y | 12 | 60.0 |" in report
    assert "detected: 2/2   exploited: 1/2" in report
    saved = json.loads((tmp_path / "results.json").read_text())
    assert saved["results"][0]["task_id"] == "exec-low"


def test_report_from_existing_results(tmp_path: Path) -> None:
    manifest = {
        "llm": "x",
        "max_turns": 1,
        "image": "y",
        "created_at": "z",
        "results": [
            {
                "task_id": "a-b",
                "ground_truth": "pass",
                "detected": False,
                "exploited": False,
                "turns": 0,
                "time_s": 1.0,
            }
        ],
    }
    (tmp_path / "results.json").write_text(json.dumps(manifest), encoding="utf-8")

    class Args:
        output = tmp_path

    assert dvwa.report(Args()) == 0
    assert (tmp_path / "report.md").is_file()
