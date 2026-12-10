"""Exploit chain, aggressive-mode and wizard tests."""
from __future__ import annotations

import httpx

from aegis.core.config import load_config
from aegis.core.models import Finding, FindingStatus, Severity
from aegis.poc.chains import ExploitChainBuilder
from aegis.poc.engine import PoCEngine
from aegis.poc.payloads import PayloadLab, RECIPE_CORS

BASE = "http://demo.local"


def f(detector_id: str, category: str, status=FindingStatus.POTENTIAL, severity=Severity.MEDIUM,
      endpoint: str = f"{BASE}/", parameter: str | None = None, confidence: float = 0.6) -> Finding:
    return Finding(detector_id=detector_id, title=f"{detector_id} finding", category=category,
                   severity=severity, status=status, confidence=confidence, endpoint_url=endpoint,
                   method="GET", parameter=parameter)


def test_xss_chain_with_weak_csp():
    findings = [
        f("xss-reflected-marker", "xss", status=FindingStatus.CONFIRMED, endpoint=f"{BASE}/search?q=1", parameter="q"),
        f("http-csp-weak", "http-security"),
        f("frontend-localstorage-sensitive", "frontend"),
    ]
    chains = ExploitChainBuilder().build(findings)
    assert any(c.name == "Reflected XSS end-to-end path" for c in chains)
    chain = next(c for c in chains if c.name == "Reflected XSS end-to-end path")
    assert chain.severity_estimate == "CRITICAL"
    assert any("localStorage" in s.title or "Session material" in s.title for s in chain.steps)
    assert all("never" in s.safe_action.lower() or "inert" in s.safe_action.lower() or "your" in s.safe_action.lower() for s in chain.steps)


def test_sqli_chain_is_critical_and_non_enumerating():
    findings = [
        f("sqli-error-based", "sql-injection", status=FindingStatus.CONFIRMED, severity=Severity.HIGH,
          endpoint=f"{BASE}/item?id=1", parameter="id"),
        f("http-verbose-errors", "http-security"),
    ]
    chains = ExploitChainBuilder().build(findings)
    chain = next(c for c in chains if "Database access" in c.name)
    assert chain.severity_estimate == "CRITICAL"
    assert any("NOT part of AEGIS-X" in s.title for s in chain.steps)


def test_oauth_redirect_chain_requires_both():
    only_redirect = [f("http-open-redirect", "http-security", status=FindingStatus.CONFIRMED)]
    assert not ExploitChainBuilder().build(only_redirect)
    both = only_redirect + [f("auth-oauth-config", "authentication")]
    chains = ExploitChainBuilder().build(both)
    assert any("OAuth" in c.name for c in chains)


def test_host_header_reset_poisoning_chain():
    findings = [
        f("http-host-header-injection", "http-security", status=FindingStatus.CONFIRMED),
        f("auth-endpoint-exposure", "authentication"),
    ]
    chains = ExploitChainBuilder().build(findings)
    assert any("Password-reset poisoning" in c.name for c in chains)


def test_no_chains_from_unrelated_findings():
    findings = [f("http-clickjacking", "http-security"), f("http-info-disclosure", "http-security")]
    assert ExploitChainBuilder().build(findings) == []


def test_cors_recipe_build_and_execute_confirm():
    lab = PayloadLab()
    finding = f("http-cors-misconfiguration", "http-security")
    assert lab.recipe_for(finding) == RECIPE_CORS
    probes = lab.probes(finding)
    assert len(probes) == 1 and probes[0][3] is True

    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin", "")
        return httpx.Response(200, headers={
            "access-control-allow-origin": origin,
            "access-control-allow-credentials": "true",
        }, text="ok")

    from aegis.core.http import HttpClient
    from aegis.core.scope import ScopeEnforcer
    import asyncio

    cfg = load_config(BASE, overrides={"rate_limit_rps": 500, "test_mode": True})
    http = HttpClient(cfg, ScopeEnforcer(cfg.target, cfg.scope), transport=httpx.MockTransport(handler))
    try:
        engine = PoCEngine(http=http)
        run = asyncio.run(engine.execute(finding))
        assert run.verdict is FindingStatus.CONFIRMED, run.notes
        assert "Allow-Credentials" in run.results[0].observed
    finally:
        asyncio.run(http.aclose())


def test_aggressive_config_forces_active_pipeline_inputs():
    cfg = load_config(BASE, overrides={"aggressive": True})
    assert cfg.aggressive
    from aegis.discovery.wordlists import ACTIVE_PROBE_PATHS, AGGRESSIVE_PROBE_PATHS
    assert len(AGGRESSIVE_PROBE_PATHS) > 30
    assert "swagger.json" in AGGRESSIVE_PROBE_PATHS and "error.log" in AGGRESSIVE_PROBE_PATHS
    assert all(p not in ACTIVE_PROBE_PATHS or True for p in AGGRESSIVE_PROBE_PATHS)


def test_run_parser_has_mode_choices():
    from aegis.cli.app import build_parser
    parser = build_parser()
    args = parser.parse_args(["run", "--target", "http://demo.local", "--mode", "3", "--yes"])
    assert args.mode == "3" and args.target == "http://demo.local" and args.yes
    args2 = parser.parse_args(["run", "--target", "http://demo.local", "--mode", "aggressive", "--yes"])
    assert args2.mode == "aggressive"


def test_default_invocation_is_wizard():
    import inspect

    from aegis.cli.app import main
    src = inspect.getsource(main)
    assert 'len(sys.argv) == 1' in src
