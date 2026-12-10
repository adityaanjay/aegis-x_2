"""Detector tests: registry integrity + real detections against the demo app."""


from aegis.core.http import HttpClient
from aegis.core.registry import DetectionContext, DetectorRegistry
from aegis.crawler.crawler import Crawler
from aegis.discovery.endpoints import EndpointDiscoveryEngine
from aegis.evidence.collector import EvidenceCollector
from aegis.javascript.analyzer import JavaScriptAnalyzer
from aegis.parameters.collector import ParameterCollector


async def build_context(config, transport, run_js=True):
    http = HttpClient(config, __import__("aegis.core.scope", fromlist=["ScopeEnforcer"]).ScopeEnforcer(config.target, config.scope), transport=transport)
    crawler = Crawler(config, __import__("aegis.core.scope", fromlist=["ScopeEnforcer"]).ScopeEnforcer(config.target, config.scope), http)
    pages = await crawler.crawl()
    endpoints = EndpointDiscoveryEngine(config).from_pages(pages)
    probe_eps = await EndpointDiscoveryEngine(config).active_probes(http, config.target)
    endpoints.extend(probe_eps)
    js_intel = [JavaScriptAnalyzer().analyze(p, p.body_excerpt) for p in pages if p.is_javascript]
    parameters = ParameterCollector().collect(pages, endpoints, js_intel)
    registry = DetectorRegistry()
    registry.load_builtin()
    response_headers = {}
    for req, resp in http.log:
        if resp.status and req.url not in response_headers:
            response_headers[req.url] = resp.headers
    ctx = DetectionContext(
        config=config, http=http, pages=pages, endpoints=endpoints, parameters=parameters,
        js_intel=js_intel, technologies=[], findings=[], evidence_store=EvidenceCollector(config),
        scan_id="SCAN-TEST", response_headers=response_headers,
    )
    return ctx, registry, http


async def run_detector(registry, ctx, detector_id):
    detector = registry.get(detector_id)
    assert detector is not None, f"detector {detector_id} missing"
    findings, errors = await detector.run(ctx)
    assert not errors, f"detector {detector_id} errored: {errors}"
    return findings


async def test_registry_loads_and_validates(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    assert len(registry) >= 70
    for detector in registry.all():
        assert not detector.validate_contract(), f"contract violated by {detector.id}"
    await http.aclose()


async def test_sql_error_disclosure_passive(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "sqli-error-disclosure")
    await http.aclose()
    assert findings, "MySQL error page should be flagged"
    assert any("MySQL" in f.title for f in findings)
    assert all(f.evidence_ids for f in findings)


async def test_active_sql_probe_finds_injectable_param(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "sqli-error-based")
    await http.aclose()
    assert findings, "quote probe on /item?id= should introduce a DB error"
    f = findings[0]
    assert f.parameter == "id"
    assert f.status.value == "NEEDS_MANUAL_VERIFICATION"
    assert len(f.evidence_ids) == 2  # baseline + probe


async def test_xss_reflected_marker(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "xss-reflected-marker")
    await http.aclose()
    assert any(f.parameter == "q" for f in findings)
    q_finding = next(f for f in findings if f.parameter == "q")
    assert q_finding.metadata["reflection_context"] in ("html-body-context", "unknown-context", "tag-context")


async def test_dom_sinks_detector(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "xss-dom-sinks")
    await http.aclose()
    assert any("app.js" in f.endpoint_url for f in findings)


async def test_session_cookie_flags(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "auth-session-cookie-flags")
    await http.aclose()
    assert findings and any("sessid" in f.title for f in findings)


async def test_security_headers_missing(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "http-security-headers")
    await http.aclose()
    assert findings and any("csp" in f.title.lower() or "missing" in f.title.lower() for f in findings)


async def test_directory_listing_confirmed(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "http-directory-listing")
    await http.aclose()
    assert findings and all(f.status.value == "CONFIRMED" for f in findings)
    assert any("/docs/" in f.endpoint_url for f in findings)


async def test_exposed_env_file(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "file-exposed-config")
    await http.aclose()
    assert any("/.env" in f.endpoint_url for f in findings)
    assert all(f.severity.value in ("CRITICAL", "HIGH") for f in findings)


async def test_debug_endpoints(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "http-debug-endpoint-exposure")
    await http.aclose()
    assert any("actuator" in f.endpoint_url or "debug" in f.endpoint_url for f in findings)


async def test_graphql_introspection(test_config, transport, tmp_path):
    ctx, registry, http = await build_context(test_config, transport)
    findings = await run_detector(registry, ctx, "api-graphql-introspection")
    await http.aclose()
    assert any("introspection" in f.title.lower() for f in findings)
    assert all(f.status.value == "CONFIRMED" for f in findings)


async def test_active_detectors_skipped_without_test_mode(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "xss-reflected-marker")
    await http.aclose()
    assert findings == []


async def test_admin_exposure_and_excessive_data(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    admin = await run_detector(registry, ctx, "authorization-admin-exposure")
    data = await run_detector(registry, ctx, "authorization-excessive-data-exposure")
    await http.aclose()
    assert any("/admin" in f.endpoint_url for f in admin)
    assert any("password" in (f.metadata.get("fields") or [""])[0] if f.metadata.get("fields") else False for f in data) or data


async def test_frontend_secret_candidates(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "frontend-secret-candidates")
    await http.aclose()
    assert findings
    serialized = "\n".join(f.model_dump_json() for f in findings)
    assert "AIzaSyD-demo-placeholder-1234567890123" not in serialized  # masked only


async def test_outdated_jquery_detector(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    findings = await run_detector(registry, ctx, "dependency-outdated-frontend")
    await http.aclose()
    assert any("jquery" in f.title.lower() for f in findings)


async def test_ws_and_email_detectors(scan_config, transport, tmp_path):
    ctx, registry, http = await build_context(scan_config, transport)
    email = await run_detector(registry, ctx, "additional-email-exposure")
    await http.aclose()
    assert any("admin@demo.local" in f.description for f in email)
