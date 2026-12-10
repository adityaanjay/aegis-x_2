"""End-to-end engine integration: passive full scan against the demo app,
persistence, reporting and history comparison."""
import json



from aegis.core.engine import AegisEngine
from aegis.database.store import DatabaseStore
from aegis.reporting.renderers import ReportBuilder, write_report


async def test_full_passive_scan(scan_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    engine = AegisEngine(scan_config, console=None, db=db, transport=transport)
    summary = await engine.run()
    assert summary.pages_crawled >= 5
    assert summary.endpoints_found >= 5
    assert summary.parameters_found >= 5
    assert summary.findings_count >= 10
    assert summary.finished_at
    assert any(k in summary.severity_distribution for k in ("LOW", "MEDIUM", "HIGH", "INFO"))

    rows = db.findings_for_scan(summary.scan_id)
    assert len(rows) == summary.findings_count
    detector_ids = {r["detector_id"] for r in rows}
    assert "http-security-headers" in detector_ids
    assert "sqli-error-disclosure" in detector_ids
    assert "xss-dom-sinks" in detector_ids
    assert "auth-session-cookie-flags" in detector_ids
    db.close()


async def test_scan_persists_evidence_and_tech(scan_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    engine = AegisEngine(scan_config, console=None, db=db, transport=transport)
    summary = await engine.run()
    evidence = db.evidence_for_scan(summary.scan_id)
    assert evidence, "evidence should be persisted"
    techs = db.technologies_for_scan(summary.scan_id)
    assert any("WordPress" in t["name"] for t in techs)
    db.close()


async def test_active_scan_gated_by_test_mode(test_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    engine = AegisEngine(test_config, console=None, db=db, transport=transport)
    summary = await engine.run()
    rows = db.findings_for_scan(summary.scan_id)
    active_ids = {"sqli-error-based", "xss-reflected-marker", "api-graphql-introspection", "file-exposed-config"}
    found_active = {r["detector_id"] for r in rows} & active_ids
    assert found_active, "active detectors should run in test mode"
    for row in rows:
        assert row["status"] in ("INFO", "POTENTIAL", "NEEDS_MANUAL_VERIFICATION", "CONFIRMED")
    db.close()


async def test_passive_scan_runs_no_active_detectors(scan_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    engine = AegisEngine(scan_config, console=None, db=db, transport=transport)
    summary = await engine.run()
    rows = db.findings_for_scan(summary.scan_id)
    active_only = {"sqli-error-based", "xss-reflected-marker", "api-graphql-introspection", "http-cors-misconfiguration"}
    assert not ({r["detector_id"] for r in rows} & active_only)
    db.close()


async def test_reports_all_formats(scan_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    engine = AegisEngine(scan_config, console=None, db=db, transport=transport)
    summary = await engine.run()
    data = ReportBuilder(db).from_db(summary.scan_id)
    for fmt in ("html", "json", "markdown", "csv"):
        path = write_report(data, fmt, out_dir=tmp_path / "reports", db=db)
        content = path.read_text(encoding="utf-8")
        assert len(content) > 500
        if fmt == "json":
            payload = json.loads(content)
            assert payload["executive_summary"]["total_findings"] == summary.findings_count
            assert payload["scan"]["scan_id"] == summary.scan_id
        if fmt == "html":
            assert "AEGIS-X" in content and "Severity" in content
        if fmt == "csv":
            assert "finding_id" in content.splitlines()[0]
    db.close()


async def test_history_comparison(scan_config, transport, tmp_path):
    db = DatabaseStore(tmp_path / "aegis.db")
    first = await AegisEngine(scan_config, console=None, db=db, transport=transport).run()
    second = await AegisEngine(scan_config, console=None, db=db, transport=transport).run()
    comparison = db.compare_scans(first.scan_id, second.scan_id)
    assert comparison["persistent_count"] >= 5
    assert comparison["severity_distribution"]["current"]
    db.close()
