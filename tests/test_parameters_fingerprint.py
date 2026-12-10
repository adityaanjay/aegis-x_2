"""Fingerprint, parameter and correlation tests."""
from aegis.core.models import CrawlPage, Parameter, ParamSource
from aegis.fingerprint.engine import FingerprintEngine
from aegis.parameters.collector import ParameterCollector
from aegis.parameters.correlation import ParameterCorrelationEngine


def make_page(body: str, headers: dict | None = None) -> CrawlPage:
    return CrawlPage(url="http://demo.local/", status=200, content_type="text/html", body_excerpt=body)


def test_fingerprint_from_headers():
    page = make_page("<html>hi</html>")
    engine = FingerprintEngine()
    techs = engine.fingerprint([page], [type("R", (), {"headers": {"server": "nginx/1.18", "x-powered-by": "PHP/7.4.3"}, "body": "<html>hi</html>", "redirects": []})()])  # type: ignore
    names = {t.name for t in techs}
    assert "nginx" in names and "PHP" in names


def test_fingerprint_from_body():
    page = make_page('<html><script src="/wp-content/themes/x.js"></script><div data-reactroot></div></html>')
    techs = FingerprintEngine().fingerprint([page], [])
    names = {t.name for t in techs}
    assert "WordPress" in names and "React" in names


def test_fingerprint_confidence_grows_with_evidence():
    page = make_page('<html><meta name="generator" content="WordPress 6.2"><script src="/wp-includes/js/x.js"></script></html>')
    techs = {t.name: t for t in FingerprintEngine().fingerprint([page], [])}
    assert "WordPress" in techs
    assert techs["WordPress"].confidence > 0.5
    assert techs["WordPress"].version == "6.2"


def test_parameter_collector_query_and_forms():
    page = CrawlPage(url="http://demo.local/search?q=test&page=2", status=200, content_type="text/html")
    html_page = CrawlPage(
        url="http://demo.local/form",
        status=200,
        content_type="text/html",
        forms=[{"action": "http://demo.local/submit", "method": "POST", "content_type": "application/x-www-form-urlencoded", "fields": [{"name": "email", "type": "text"}, {"name": "token", "type": "hidden", "hidden": True}]}],
    )
    params = ParameterCollector().collect([page, html_page], [], [])
    by_name = {p.name: p for p in params}
    assert "q" in by_name and "page" in by_name
    assert by_name["q"].source == ParamSource.QUERY
    assert by_name["email"].method == "POST"
    assert by_name["token"].source == ParamSource.HIDDEN
    assert any("IDOR" in note or "injection" in note for note in by_name["q"].risk_notes + by_name["email"].risk_notes) or by_name["q"].risk_notes


def test_risk_profiles_mapped_to_detectors():
    param = CrawlPage(url="http://demo.local/item?id=5", status=200, content_type="text/html")
    params = ParameterCollector().collect([param], [], [])
    id_param = next(p for p in params if p.name == "id")
    assert any("idor" in d for d in id_param.relevant_detectors)


def test_parameter_correlation_groups():
    params = [
        Parameter(name="id", source=ParamSource.QUERY, endpoint_url="http://x/a", risk_notes=["IDOR/BOLA risk"], relevant_detectors=["idor"]),
        Parameter(name="q", source=ParamSource.QUERY, endpoint_url="http://x/a", risk_notes=["XSS risk"]),
        Parameter(name="sort", source=ParamSource.QUERY, endpoint_url="http://x/a", risk_notes=["generic"]),
        Parameter(name="id", source=ParamSource.QUERY, endpoint_url="http://x/b", risk_notes=["IDOR/BOLA risk"]),
        Parameter(name="id", source=ParamSource.QUERY, endpoint_url="http://x/c", risk_notes=["IDOR/BOLA risk"]),
    ]
    groups = ParameterCorrelationEngine().correlate(params)
    kinds = {g.kind for g in groups}
    assert "same-endpoint" in kinds and "same-name" in kinds
    endpoint_group = next(g for g in groups if g.kind == "same-endpoint")
    assert len(endpoint_group.parameters) == 3
