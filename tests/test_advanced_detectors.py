"""Advanced detector tests: boolean SQLi differential, JWT weakness, host
header injection, .git/HEAD exposure, mixed content, CSRF indicator, GraphQL
batching and cache deception indicator."""
from __future__ import annotations

import base64
import json

import httpx

import pytest

from aegis.core.http import HttpClient
from aegis.core.registry import DetectionContext, DetectorRegistry
from aegis.core.scope import ScopeEnforcer
from aegis.crawler.crawler import Crawler
from aegis.discovery.endpoints import EndpointDiscoveryEngine
from aegis.evidence.collector import EvidenceCollector
from aegis.javascript.analyzer import JavaScriptAnalyzer
from aegis.parameters.collector import ParameterCollector


async def build_context(config, transport):
    scope = ScopeEnforcer(config.target, config.scope)
    http = HttpClient(config, scope, transport=transport)
    crawler = Crawler(config, scope, http)
    pages = await crawler.crawl()
    endpoints = EndpointDiscoveryEngine(config).from_pages(pages)
    js_intel = [JavaScriptAnalyzer().analyze(p, p.body_excerpt) for p in pages if p.is_javascript]
    parameters = ParameterCollector().collect(pages, endpoints, js_intel)
    registry = DetectorRegistry()
    registry.load_builtin()
    ctx = DetectionContext(
        config=config, http=http, pages=pages, endpoints=endpoints, parameters=parameters,
        js_intel=js_intel, technologies=[], findings=[], evidence_store=EvidenceCollector(config),
        scan_id="SCAN-ADV-TEST", response_headers={},
    )
    return ctx, registry, http


async def run_detector(registry, ctx, detector_id):
    detector = registry.get(detector_id)
    assert detector is not None, f"detector {detector_id} missing"
    findings, errors = await detector.run(ctx)
    assert not errors, f"detector {detector_id} errored: {errors}"
    return findings

BASE = "http://demo.local"

def make_jwt(header: dict, payload: dict, signature: str = "") -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}.{signature}"


def advanced_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    method = request.method
    headers = {"content-type": "text/html; charset=utf-8"}

    def jwt_page(alg_header: dict, sig: str = "") -> str:
        token = make_jwt(alg_header, {"sub": "1", "role": "user"}, sig)
        return f"<html><body>token: {token}</body></html>"

    if path == "/":
        body = f"""
        <html><head><title>Adv</title>
        <script src="http://insecure.example.com/lib.js"></script>
        </head><body>
        {jwt_page({"alg": "none", "typ": "JWT"})}
        <a href="/profile">Profile</a>
        <a href="/query?id=5">Query</a>
        <a href="/graphql">GraphQL</a>
        <a href="/account">Account</a>
        </body></html>"""
        return httpx.Response(200, text=body, headers=headers)
    if path == "/profile":
        return httpx.Response(200, text="<html><body>profile of user</body></html>", headers=headers)
    if path == "/query":
        v = request.url.params.get("id", "")
        if "'" in v:
            if "'1'='2" in v:
                return httpx.Response(200, text="<html>No results</html>", headers=headers)
            if "'1'='1" in v:
                return httpx.Response(200, text="<html>Rows: A B C</html>", headers=headers)
            return httpx.Response(200, text="<html>sqlite3 error near ''</html>", headers=headers)
        return httpx.Response(200, text="<html>Rows: A</html>", headers=headers)
    if path == "/graphql" and method == "POST":
        body = request.content.decode() if request.content else ""
        if body.strip().startswith("["):
            return httpx.Response(200, text='[{"data":{"__schema":{"queryType":{"name":"Query"}}}},{"data":{"__schema":{"queryType":{"name":"Query"}}}}]', headers={**headers, "content-type": "application/json"})
        return httpx.Response(200, text="<html>GraphiQL</html>", headers=headers)
    if path == "/.git/HEAD":
        return httpx.Response(200, text="ref: refs/heads/main\n", headers=headers)
    if path == "/account" and method == "GET":
        return httpx.Response(200, text=(
            '<html><body><form action="/account/update" method="POST">'
            '<input name="email"><input name="password" type="password"></form></body></html>'
        ), headers=headers)
    return httpx.Response(404, text="not found", headers=headers)


@pytest.fixture()
def adv_transport() -> httpx.MockTransport:
    return httpx.MockTransport(advanced_handler)


@pytest.fixture()
def adv_config(adv_transport) -> object:
    from aegis.core.config import load_config
    return load_config(BASE, overrides={"depth": 2, "max_pages": 25, "rate_limit_rps": 500, "test_mode": True})


async def test_boolean_differential_detector(adv_config, adv_transport, tmp_path):
    ctx, registry, http = await build_context(adv_config, adv_transport)
    findings = await run_detector(registry, ctx, "sqli-boolean-differential")
    await http.aclose()
    assert any(f.parameter == "id" and f.endpoint_url.endswith("id=5") for f in findings), findings
    assert all(f.status.value == "NEEDS_MANUAL_VERIFICATION" for f in findings)


async def test_jwt_weakness_detector(adv_config, adv_transport, tmp_path):
    ctx, registry, http = await build_context(adv_config, adv_transport)
    findings = await run_detector(registry, ctx, "auth-jwt-weakness")
    await http.aclose()
    assert findings, "alg=none token should be flagged"
    f = findings[0]
    assert f.metadata["alg"] == "none" and f.severity.value == "HIGH"


async def test_git_head_detector(adv_config, adv_transport, tmp_path):
    ctx, registry, http = await build_context(adv_config, adv_transport)
    findings = await run_detector(registry, ctx, "file-git-head")
    await http.aclose()
    assert findings, "/.git/HEAD should be flagged"
    assert findings[0].status.value == "CONFIRMED"
    assert findings[0].endpoint_url.endswith("/.git/HEAD")


async def test_mixed_content_detector(adv_transport, tmp_path):
    from aegis.core.config import load_config
    https_config = load_config("https://demo.local", overrides={"depth": 2, "max_pages": 25, "rate_limit_rps": 500})
    ctx, registry, http = await build_context(https_config, adv_transport)
    findings = await run_detector(registry, ctx, "http-mixed-content")
    await http.aclose()
    assert findings, "plain-HTTP script on HTTPS page should be flagged"
    assert findings[0].metadata["count"] >= 1


async def test_csrf_missing_detector(adv_config, adv_transport, tmp_path):
    ctx, registry, http = await build_context(adv_config, adv_transport)
    findings = await run_detector(registry, ctx, "business-logic-csrf-missing-forms")
    await http.aclose()
    assert findings, "POST /account/update form lacks a CSRF field"


async def test_graphql_batching_detector(adv_config, adv_transport, tmp_path):
    ctx, registry, http = await build_context(adv_config, adv_transport)
    findings = await run_detector(registry, ctx, "api-graphql-batching")
    await http.aclose()
    assert findings, "batched GraphQL request should be flagged"
    assert findings[0].method == "POST"


async def test_host_header_injection_detector(adv_config, adv_transport, tmp_path):
    def reflecting_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/profile" and (request.headers.get("host") or "").startswith("example.org"):
            return httpx.Response(302, headers={"location": "https://example.org/account"})
        if request.url.path == "/profile":
            return httpx.Response(200, text="<html>profile</html>")
        return advanced_handler(request)

    ctx, registry, http = await build_context(adv_config, httpx.MockTransport(reflecting_handler))
    findings = await run_detector(registry, ctx, "http-host-header-injection")
    await http.aclose()
    assert any(f.status.value == "CONFIRMED" for f in findings), findings
