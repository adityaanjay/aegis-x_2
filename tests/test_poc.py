"""PoC engine tests: payload harmlessness, package building, safe execution
verdicts against an offline mock app, and export formats."""
from __future__ import annotations

import json

import httpx
import pytest

from aegis.core.config import load_config
from aegis.core.http import HttpClient
from aegis.core.models import Finding, FindingStatus, Severity
from aegis.core.scope import ScopeEnforcer
from aegis.database.store import DatabaseStore
from aegis.poc.engine import PoCEngine
from aegis.poc.export import export_json, export_markdown
from aegis.poc.payloads import (
    RECIPE_SSTI,
    RECIPE_XSS,
    BLOCKED_PATTERNS,
    PayloadLab,
    assert_harmless,
    inject_query_param,
)

BASE = "http://demo.local"

SQLI_PAGE = "<html><body>Item 1</body></html>"
SQLI_TRUE = "<html><body>Item 1 Item 2 Item 3</body></html>"
SQLI_FALSE = "<html><body>No results</body></html>"
SQLI_ERROR = "<html><body>You have an error in your SQL syntax near ''</body></html>"


def local_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    headers = {"content-type": "text/html; charset=utf-8"}
    if path == "/prod":
        v = request.url.params.get("id", "")
        if "'" in v:
            if "'1'='2" in v:
                return httpx.Response(200, text=SQLI_FALSE, headers=headers)
            if "'1'='1" in v:
                return httpx.Response(200, text=SQLI_TRUE, headers=headers)
            return httpx.Response(200, text=SQLI_ERROR, headers=headers)
        return httpx.Response(200, text=SQLI_PAGE, headers=headers)
    if path == "/search":
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f"<html><body>Results for <div>{q}</div></body></html>", headers=headers)
    if path == "/redirect":
        return httpx.Response(302, headers={**headers, "location": request.url.params.get("next", "/")})
    if path == "/page":
        v = request.url.params.get("tpl", "")
        if v in ("{{7*7}}", "<%= 7*7 %>"):
            return httpx.Response(200, text="<html><body>template 49</body></html>", headers=headers)
        return httpx.Response(200, text=f"<html><body>template {v}</body></html>", headers=headers)
    return httpx.Response(404, text="not found", headers=headers)


@pytest.fixture()
def local_transport() -> httpx.MockTransport:
    return httpx.MockTransport(local_handler)


@pytest.fixture()
def local_http(local_transport):
    cfg = load_config(BASE, overrides={"rate_limit_rps": 500, "test_mode": True})
    scope = ScopeEnforcer(cfg.target, cfg.scope)
    client = HttpClient(cfg, scope, transport=local_transport)
    yield client
    import asyncio
    asyncio.run(client.aclose())


def xss_finding() -> Finding:
    return Finding(
        detector_id="xss-reflected-marker", title="Reflected input in parameter 'q'",
        category="xss", severity=Severity.MEDIUM, status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
        confidence=0.6, endpoint_url=f"{BASE}/search?q=hello", method="GET", parameter="q",
    )


def sqli_finding() -> Finding:
    return Finding(
        detector_id="sqli-error-based", title="Possible error-based SQL injection in parameter 'id'",
        category="sql-injection", severity=Severity.HIGH, status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
        confidence=0.7, endpoint_url=f"{BASE}/prod?id=7", method="GET", parameter="id",
    )


def redirect_finding() -> Finding:
    return Finding(
        detector_id="http-open-redirect", title="Open redirect via 'next'",
        category="http-security", severity=Severity.MEDIUM, status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
        confidence=0.6, endpoint_url=f"{BASE}/redirect?next=/dashboard", method="GET", parameter="next",
    )


def ssti_finding() -> Finding:
    return Finding(
        detector_id="ssrf-template-injection-indicator", title="Template syntax reflection",
        category="server-side", severity=Severity.HIGH, status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
        confidence=0.5, endpoint_url=f"{BASE}/page?tpl=x", method="GET", parameter="tpl",
    )


def test_payload_harmlessness_contract():
    lab = PayloadLab()
    for finding in (xss_finding(), sqli_finding(), redirect_finding(), ssti_finding()):
        for _name, payload, _expected, _proof in lab.probes(finding):
            lowered = payload.lower()
            for blocked in BLOCKED_PATTERNS:
                assert blocked not in lowered, f"dangerous token '{blocked}' in payload '{payload}'"


def test_assert_harmless_rejects_destructive_payloads():
    with pytest.raises(ValueError):
        assert_harmless("x'; DROP TABLE users;--")
    with pytest.raises(ValueError):
        assert_harmless("<script>alert(1)</script>")
    with pytest.raises(ValueError):
        assert_harmless("../../etc/passwd")


def test_recipe_mapping_and_fallback():
    lab = PayloadLab()
    assert lab.recipe_for(xss_finding()) == RECIPE_XSS
    unknown = Finding(detector_id="http-clickjacking", title="t", category="http-security", endpoint_url=f"{BASE}/")
    assert lab.recipe_for(unknown) is None
    category_hit = Finding(detector_id="custom-x", title="t", category="xss", endpoint_url=f"{BASE}/search?q=1", parameter="q")
    assert lab.recipe_for(category_hit) == RECIPE_XSS
    assert lab.recipe_for(ssti_finding()) == RECIPE_SSTI


def test_build_xss_package(local_http):
    engine = PoCEngine()
    pkg = engine.build(xss_finding())
    assert pkg.recipe == RECIPE_XSS and len(pkg.probes) == 3 and pkg.can_confirm
    names = [p.name for p in pkg.probes]
    assert names == ["tag-context", "attribute-breakout", "js-string-probe"]
    assert pkg.probes[1].safe_proof
    assert "q=" in pkg.probes[0].request.url and pkg.probes[0].request.url != f"{BASE}/search?q=hello"
    assert pkg.safety_statement


async def test_execute_xss_confirms_breakout(local_http):
    engine = PoCEngine(http=local_http)
    run = await engine.execute(xss_finding())
    assert run.verdict is FindingStatus.CONFIRMED
    assert run.proof and run.confidence >= 0.85
    assert any("verbatim" in r.observed for r in run.results)


async def test_execute_sqli_error_and_boolean_confirms(local_http):
    engine = PoCEngine(http=local_http)
    run = await engine.execute(sqli_finding())
    assert run.verdict is FindingStatus.CONFIRMED, run.notes
    assert run.proof
    assert any("database error" in n.lower() for n in run.notes)


async def test_execute_sqli_without_signals_stays_manual(local_http):
    finding = sqli_finding()
    finding.endpoint_url = f"{BASE}/search?q=hello"
    finding.parameter = "q"
    engine = PoCEngine(http=local_http)
    run = await engine.execute(finding)
    assert run.verdict is FindingStatus.NEEDS_MANUAL_VERIFICATION
    assert not run.proof


async def test_execute_open_redirect_confirms(local_http):
    engine = PoCEngine(http=local_http)
    run = await engine.execute(redirect_finding())
    assert run.verdict is FindingStatus.CONFIRMED
    assert run.proof
    assert any("example.org" in r.observed for r in run.results)


async def test_execute_ssti_confirms_computed_value(local_http):
    engine = PoCEngine(http=local_http)
    run = await engine.execute(ssti_finding())
    assert run.verdict is FindingStatus.CONFIRMED
    assert any("49" in r.observed for r in run.results)


def test_execute_requires_http_client():
    engine = PoCEngine()
    import asyncio
    with pytest.raises(ValueError):
        asyncio.run(engine.execute(xss_finding()))


async def test_manual_only_package(local_http):
    engine = PoCEngine(http=local_http)
    unknown = Finding(detector_id="http-clickjacking", title="t", category="http-security", endpoint_url=f"{BASE}/")
    pkg = engine.build(unknown)
    assert pkg.recipe == "manual-only" and not pkg.probes and not pkg.can_confirm
    run = await engine.execute(unknown)
    assert run.verdict is FindingStatus.NEEDS_MANUAL_VERIFICATION
    assert not run.results


def test_inject_query_param_utility():
    assert inject_query_param("http://x/p?a=1&b=2", "a", "Z") == "http://x/p?a=Z&b=2"


def test_export_formats():
    engine = PoCEngine()
    pkg = engine.build(sqli_finding())
    data = json.loads(export_json([pkg]))
    assert data["packages"][0]["finding_id"] == pkg.finding_id
    md = export_markdown([pkg])
    assert "AEGIS-X Proof-of-Concept" in md and pkg.detector_id in md


def test_store_update_finding_status(tmp_path):
    db = DatabaseStore(tmp_path / "t.db")
    finding = sqli_finding()
    scan_id = "SCAN-POC-TEST"
    from aegis.core.models import ScanConfig, ScopeConfig, ScanSummary
    summary = ScanSummary(scan_id=scan_id, target=BASE, config=ScanConfig(target=BASE, scope=ScopeConfig(allowed_hosts=["demo.local"])))
    db.save_scan(summary)
    db.save_findings(scan_id, [finding])
    assert db.update_finding_status(finding.id, FindingStatus.CONFIRMED, 0.9)
    row = db.finding_by_id(finding.id)
    assert row["status"] == "CONFIRMED" and abs(row["confidence"] - 0.9) < 0.01
    db.close()
