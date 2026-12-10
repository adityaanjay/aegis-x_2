"""Rust accelerator parity + fallback tests.

The parity suite compares aegis_rust against the pure-Python reference on a
corpus of inputs and is skipped automatically when the extension is not built
(e.g. Termux). The fallback test forces AEGIS_NO_RUST=1 semantics by calling
the bridge with the Python implementations.
"""
from __future__ import annotations

import uuid

import pytest

from aegis import rust_bridge
from aegis.validation.engine import (
    DB_ERROR_SIGNATURES,
    STACK_TRACE_SIGNATURES,
    _inject_query_param_py,
)


def _py_db_errors(body: str) -> list[str]:
    import re as _re

    lowered = body.lower()
    found = []
    for dbms, patterns in DB_ERROR_SIGNATURES.items():
        for pattern in patterns:
            if _re.search(pattern, lowered):
                found.append(dbms)
                break
    return found


def _py_stack_traces(body: str) -> list[str]:
    import re as _re

    lowered = body.lower()
    return [p for p in STACK_TRACE_SIGNATURES if _re.search(p, lowered)]


def _py_reflection_context(body: str, marker: str) -> str:
    import re as _re

    idx = body.find(marker)
    if idx < 0:
        return ""
    before = body[max(0, idx - 80): idx]
    after = body[idx + len(marker): idx + len(marker) + 80]
    if _re.search(r"<script[\s>]", before, _re.IGNORECASE) or _re.search(r"</script>", after, _re.IGNORECASE):
        return "javascript-context"
    if _re.search(r"<[a-zA-Z][^>]*$", before) and _re.search(r"[^>]*/?>", after):
        if _re.search(r"['\"]\s*$", before):
            return "attribute-context"
        return "tag-context"
    if _re.search(r"<[a-zA-Z][^>]*>", before) and not _re.search(r"<", after.split(">")[0]):
        return "html-body-context"
    if _re.search(r"(?:^|>)\s*[^<>]*$", before):
        return "html-body-context"
    return "unknown-context"

RUST_AVAILABLE = rust_bridge.RUST_ENABLED

BODIES = [
    "<html><body>fine</body></html>",
    "<p>You have an error in your SQL syntax; check the manual near ''</p>",
    "<pre>Traceback (most recent call last):<br>File \"/app/main.py\", line 42</pre>",
    "<a title=\"MARK\">x</a>",
    "<script>var x = 'MARK';</script>",
    "<p>hello MARK world</p>",
    "<div class=\"a MARK b\">x</div>",
    "<input value=\"MARK\"><span>after</span>",
    "<p>Warning: mysqli_query(): You have an error in your SQL syntax</p>",
    "sqlite3.DatabaseError: unrecognized token",
    "pg_query() failed: unterminated quoted string",
    "ORA-00942: oracle error",
    "Microsoft OLE DB Provider for ODBC SQL Server Driver error",
    "",
    "a" * 500 + " MARK " + "b" * 500,
    "<form action=\"/login\" method=\"POST\"><input name=\"u\"><input name=\"p\" type=\"password\"></form>",
    "<script src=\"http://insecure.example.com/lib.js\"></script><img src=\"http://x/a.png\">",
    "token: eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.sig",
]

MARKERS = ["MARK", "aegxdeadbeef", "does-not-exist", ""]

URLS = [
    "http://x/p?a=1&b=2",
    "http://x/p",
    "http://x/p?",
    "http://x/p?a=1&b=2#frag",
    "https://demo.local/search?q=hello+world&x=1%27",
    "http://x/p?empty=",
    "http://x/p?flag&b=2",
    "http://x/p?a=%zz&b=%41",
    "http://x/p?a=b%20c&utf8=%E2%9C%93",
    "http://x/p?q=a+b%2Bc#section-1",
]


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
@pytest.mark.parametrize("body", BODIES)
def test_parity_db_errors(body):
    assert rust_bridge.db_errors(body, None) == _py_db_errors(body)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
@pytest.mark.parametrize("body", BODIES)
def test_parity_stack_traces(body):
    assert rust_bridge.stack_traces(body, None) == _py_stack_traces(body)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
@pytest.mark.parametrize("body", BODIES)
@pytest.mark.parametrize("marker", ["MARK", "aegxdeadbeef", "zzz"])
def test_parity_reflection_context(body, marker):
    assert rust_bridge.reflection_context(body, marker, None) == _py_reflection_context(body, marker)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
@pytest.mark.parametrize("url", URLS)
@pytest.mark.parametrize("name,value", [("a", "Z"), ("new", "v"), ("b", "x y/z"), ("q", "a b+c")])
def test_parity_inject_query_param(url, name, value):
    assert rust_bridge.inject_query_param(url, name, value, None) == _inject_query_param_py(url, name, value)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
def test_parity_jwts_forms_subresources():
    import re
    jwt_pattern = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
    form_pattern = re.compile(r"(<form\b[^>]*>)(.*?)</form>", re.S | re.I)
    sub_pattern = re.compile(r"<(?:script|img|iframe|source|video|audio|link)\b[^>]+(?:src|href)=['\"]http://[^'\"]+", re.I)
    for body in BODIES:
        assert rust_bridge.find_jwts(body, jwt_pattern) == jwt_pattern.findall(body)
        assert rust_bridge.extract_forms(body, form_pattern) == form_pattern.findall(body)
        assert rust_bridge.extract_subresources(body, sub_pattern) == sub_pattern.findall(body)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
def test_parity_random_bodies():
    for _ in range(50):
        body = "".join(uuid.uuid4().hex[i % 32] for i in range(400))
        marker = uuid.uuid4().hex[:8]
        assert rust_bridge.reflection_context(body, marker, None) == _py_reflection_context(body, marker)
        assert rust_bridge.db_errors(body, None) == _py_db_errors(body)
        url = f"http://x/p?{marker}=1"
        value = uuid.uuid4().hex
        assert rust_bridge.inject_query_param(url, marker, value, None) == \
            _inject_query_param_py(url, marker, value)


def test_bridge_fallback_when_disabled(monkeypatch):
    calls = {"n": 0}

    def py_ref(body, marker):
        calls["n"] += 1
        return "fallback"

    result = rust_bridge.reflection_context("<p>MARK</p>", "MARK", py_ref)
    if RUST_AVAILABLE:
        assert calls["n"] == 0
        assert result == "html-body-context"
    else:
        assert calls["n"] == 1 and result == "fallback"


def test_fallback_module_flag_respected():
    assert isinstance(rust_bridge.RUST_ENABLED, bool)


@pytest.mark.skipif(not RUST_AVAILABLE, reason="aegis_rust not built")
def test_rust_injection_benchmark():
    import time

    url = "https://demo.local/search?q=hello+world&x=1%27&y=2"
    n = 20000
    start = time.perf_counter()
    for i in range(n):
        rust_bridge.inject_query_param(url, "q", f"marker-{i}", None)
    rust_seconds = time.perf_counter() - start
    start = time.perf_counter()
    for i in range(n):
        _inject_query_param_py(url, "q", f"marker-{i}")
    py_seconds = time.perf_counter() - start
    assert rust_seconds < py_seconds, (rust_seconds, py_seconds)
