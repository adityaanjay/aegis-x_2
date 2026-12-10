"""CLI tests: modules listing, findings, report generation, scope refusal."""
import json

import pytest

from aegis.cli.app import main as cli_main
from aegis.core.engine import AegisEngine
from aegis.database.store import DatabaseStore


@pytest.fixture()
def scanned_db(scan_config, transport, tmp_path):
    db_path = tmp_path / "cli.db"
    db = DatabaseStore(db_path)

    import asyncio

    async def run():
        engine = AegisEngine(scan_config, console=None, db=db, transport=transport)
        return await engine.run()

    summary = asyncio.run(run())
    yield str(db_path), summary
    db.close()


def test_modules_list(capsys):
    assert cli_main(["modules", "list"]) == 0
    out = capsys.readouterr().out
    assert "sql-injection" in out
    assert "Total:" in out


def test_modules_info(capsys):
    assert cli_main(["modules", "info", "sqli-error-based"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{"):])
    assert data["id"] == "sqli-error-based"
    assert data["active"] is True
    assert data["input_requirements"]


def test_findings_and_report(scanned_db, tmp_path, capsys):
    db_path, summary = scanned_db
    assert cli_main(["findings", "--scan-id", summary.scan_id, "--db", db_path]) == 0
    out = capsys.readouterr().out
    assert summary.scan_id in out
    reports_dir = tmp_path / "cli-reports"
    assert cli_main(["report", "--scan-id", summary.scan_id, "--format", "html", "--db", db_path, "--out", str(reports_dir)]) == 0
    reports = list(reports_dir.glob("*.html"))
    assert reports and reports[0].stat().st_size > 500


def test_endpoints_from_stored_scan(scanned_db, capsys):
    db_path, summary = scanned_db
    assert cli_main(["endpoints", "--scan-id", summary.scan_id, "--db", db_path]) == 0
    out = capsys.readouterr().out
    assert "demo.local" in out


def test_parameters_from_stored_scan(scanned_db, capsys):
    db_path, summary = scanned_db
    assert cli_main(["parameters", "--scan-id", summary.scan_id, "--db", db_path]) == 0
    assert "Parameter inventory" in capsys.readouterr().out


def test_history(scanned_db, capsys, monkeypatch):
    import aegis.cli.app as app_module
    from rich.console import Console

    monkeypatch.setattr(app_module, "console", Console(width=250, force_terminal=False))
    db_path, summary = scanned_db
    assert cli_main(["history", "--db", db_path]) == 0
    out = capsys.readouterr().out
    assert "Scan history" in out and summary.target[:20] in out


def test_scope_refused_for_unknown_target(scan_config, tmp_path, capsys):
    config_path = tmp_path / "restricted.json"
    config_path.write_text(json.dumps({"scope": {"allowed_hosts": ["demo.local"], "allow_subdomains": False}}))
    code = cli_main(["scan", "--target", "http://not-authorized.local/", "--config", str(config_path), "--db", str(tmp_path / "t.db")])
    assert code == 3
    assert "SCOPE VIOLATION" in capsys.readouterr().out


def test_testcase_command(scanned_db, tmp_path, capsys):
    db_path, summary = scanned_db
    db = DatabaseStore(db_path)
    finding_row = db.findings_for_scan(summary.scan_id)[0]
    db.close()
    out_dir = tmp_path / "tc"
    assert cli_main(["testcase", finding_row["id"], "--db", db_path, "--out", str(out_dir)]) == 0
    assert (out_dir / "testcase.json").exists()
    assert (out_dir / "testcase.md").exists()
    payload = json.loads((out_dir / "testcase.json").read_text())
    assert payload[0]["finding_id"] == finding_row["id"]
