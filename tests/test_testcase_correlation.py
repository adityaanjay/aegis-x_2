"""Test-case generator, correlation engine, database and CLI tests."""
import json



from aegis.core.models import Finding, Severity
from aegis.correlation.engine import FindingCorrelationEngine
from aegis.database.store import DatabaseStore
from aegis.evidence.collector import EvidenceCollector
from aegis.testcase.generator import TestCaseGenerator


def make_finding(**kwargs) -> Finding:
    defaults = dict(
        detector_id="xss-reflected-marker",
        title="Reflected input in parameter 'q'",
        category="xss",
        severity=Severity.MEDIUM,
        confidence=0.6,
        endpoint_url="http://demo.local/search",
        parameter="q",
        description="Marker reflected in HTML body context.",
        remediation="Encode output.",
        fp_possibilities=["Output encoded elsewhere"],
        metadata={"reflection_context": "html-body-context"},
    )
    defaults.update(kwargs)
    return Finding(**defaults)


def test_testcase_generation_json_and_markdown(tmp_path):
    from aegis.core.models import ScanConfig

    collector = EvidenceCollector(ScanConfig(target="http://demo.local"))
    finding = make_finding()
    collector.finding_id = finding.id
    from aegis.core.models import HTTPRequestRecord, HTTPResponseRecord

    evidence = collector.add(
        finding_id=finding.id,
        description="reflected marker",
        location="http://demo.local/search",
        request=HTTPRequestRecord(method="GET", url="http://demo.local/search?q=MARKER"),
        response=HTTPResponseRecord(status=200, headers={"content-type": "text/html"}, body="<div>MARKER</div>"),
        raw_excerpt="<div>MARKER</div>",
    )
    finding.evidence_ids.append(evidence.id)
    generator = TestCaseGenerator(collector)
    case = generator.generate(finding)
    assert case.finding_id == finding.id
    assert case.parameter == "q"
    assert case.manual_instructions
    assert "non-destructive" in case.harmless_marker.lower() or "alphanumeric" in case.harmless_marker.lower()

    md = generator.export_markdown([case])
    assert f"## {case.name}" in md
    assert "Manual testing instructions" in md
    assert "Baseline request structure" in md or "Baseline response" in md
    js = json.loads(generator.export_json([case]))
    assert js[0]["finding_id"] == finding.id


def test_testcase_playbooks_by_category():
    from aegis.core.models import ScanConfig

    generator = TestCaseGenerator(EvidenceCollector(ScanConfig(target="http://demo.local")))
    case_sqli = generator.generate(make_finding(category="sql-injection", detector_id="sqli-error-based", title="SQLi"))
    assert any("sqlmap" in step for step in case_sqli.manual_instructions)
    case_authz = generator.generate(make_finding(category="authorization", title="IDOR"))
    assert any("accounts you own" in step for step in case_authz.manual_instructions)


def test_correlation_chains_and_priority():
    findings = [
        make_finding(id="FND-1"),
        make_finding(id="FND-2", detector_id="http-csp-weak", title="Weak CSP", category="http-security"),
        make_finding(id="FND-3", detector_id="xss-dom-sinks", title="DOM sinks", category="xss"),
        make_finding(id="FND-4", detector_id="sqli-error-disclosure", title="DB errors", category="sql-injection"),
        make_finding(id="FND-5", detector_id="http-verbose-errors", title="Verbose errors", category="http-security"),
    ]
    chains = FindingCorrelationEngine().correlate(findings)
    assert chains, "chains should be produced"
    all_ids = {fid for chain in chains for fid in chain.finding_ids}
    assert {"FND-1", "FND-2"} <= all_ids or {"FND-4", "FND-5"} <= all_ids
    priorities = [c.review_priority for c in chains]
    assert priorities == sorted(priorities, reverse=True)
    # A single finding produces no chain (needs >= 2).
    assert FindingCorrelationEngine().correlate([make_finding(id="FND-9")]) == []


def test_correlation_requires_two_findings():
    engine = FindingCorrelationEngine()
    assert engine.correlate([]) == []


def test_database_roundtrip(tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    from aegis.core.models import ScanConfig, ScanSummary

    summary = ScanSummary(target="http://demo.local", config=ScanConfig(target="http://demo.local"))
    db.save_scan(summary)
    db.finish_scan(summary.scan_id, summary.model_copy(update={"finished_at": "now", "findings_count": 1}))
    row = db.scan_row(summary.scan_id)
    assert row and row["findings_count"] == 1
    assert db.list_scans()
    assert db.latest_scan_id() == summary.scan_id
    db.close()
