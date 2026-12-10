"""SQLite persistence: scans, pages, endpoints, parameters, fingerprints,
findings, evidence, test cases, reports and history comparison."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..core.models import (
    CrawlPage,
    Endpoint,
    Evidence,
    Finding,
    Parameter,
    ScanSummary,
    Technology,
    TestCase,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    config_json TEXT NOT NULL,
    pages_crawled INTEGER DEFAULT 0,
    requests_sent INTEGER DEFAULT 0,
    endpoints_found INTEGER DEFAULT 0,
    parameters_found INTEGER DEFAULT 0,
    findings_count INTEGER DEFAULT 0,
    severity_distribution TEXT DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    url TEXT NOT NULL,
    method TEXT,
    content_type TEXT,
    discovered_via TEXT,
    status_code INTEGER,
    is_api INTEGER DEFAULT 0,
    is_graphql INTEGER DEFAULT 0,
    is_auth_page INTEGER DEFAULT 0,
    is_admin INTEGER DEFAULT 0,
    depth INTEGER DEFAULT 0,
    parameters TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS parameters (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source TEXT,
    endpoint_url TEXT,
    method TEXT,
    content_type TEXT,
    initial_value TEXT,
    location TEXT,
    risk_notes TEXT,
    relevant_detectors TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    detector_id TEXT,
    title TEXT,
    category TEXT,
    severity TEXT,
    status TEXT,
    confidence REAL,
    endpoint_url TEXT,
    method TEXT,
    parameter TEXT,
    description TEXT,
    remediation TEXT,
    references_json TEXT,
    fp_possibilities TEXT,
    evidence_ids TEXT,
    metadata_json TEXT,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    finding_id TEXT,
    kind TEXT,
    description TEXT,
    location TEXT,
    request_json TEXT,
    response_json TEXT,
    raw_excerpt TEXT,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS test_cases (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    finding_id TEXT,
    name TEXT,
    category TEXT,
    endpoint_url TEXT,
    method TEXT,
    parameter TEXT,
    content_type TEXT,
    payload_json TEXT NOT NULL,
    created_at TEXT
);
CREATE TABLE IF NOT EXISTS technologies (
    scan_id TEXT NOT NULL,
    name TEXT,
    category TEXT,
    version TEXT,
    confidence REAL,
    evidence_json TEXT
);
CREATE TABLE IF NOT EXISTS crawl_pages (
    scan_id TEXT NOT NULL,
    url TEXT,
    status INTEGER,
    depth INTEGER,
    content_type TEXT,
    title TEXT,
    discovered_via TEXT
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    generated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);
"""


class DatabaseStore:
    def __init__(self, db_path: str | Path = "reports/aegis-x.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ---- writes ----------------------------------------------------------
    def save_scan(self, summary: ScanSummary) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                summary.scan_id,
                summary.target,
                summary.started_at,
                summary.finished_at,
                summary.config.model_dump_json(),
                summary.pages_crawled,
                summary.requests_sent,
                summary.endpoints_found,
                summary.parameters_found,
                summary.findings_count,
                json.dumps(summary.severity_distribution),
            ),
        )
        self._conn.commit()

    def finish_scan(self, scan_id: str, summary: ScanSummary) -> None:
        self._conn.execute(
            "UPDATE scans SET finished_at=?, pages_crawled=?, requests_sent=?, endpoints_found=?, parameters_found=?, findings_count=?, severity_distribution=? WHERE scan_id=?",
            (
                summary.finished_at,
                summary.pages_crawled,
                summary.requests_sent,
                summary.endpoints_found,
                summary.parameters_found,
                summary.findings_count,
                json.dumps(summary.severity_distribution),
                scan_id,
            ),
        )
        self._conn.commit()

    def save_endpoints(self, scan_id: str, endpoints: list[Endpoint]) -> None:
        self._conn.executemany(
            "INSERT OR REPLACE INTO endpoints VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    e.id, scan_id, e.url, e.method, e.content_type, e.discovered_via,
                    e.status_code, int(e.is_api), int(e.is_graphql), int(e.is_auth_page),
                    int(e.is_admin), e.depth, ",".join(e.parameters),
                )

                for e in endpoints
            ],
        )
        self._conn.commit()

    def save_parameters(self, scan_id: str, parameters: list[Parameter]) -> None:
        self._conn.executemany(
            "INSERT OR REPLACE INTO parameters VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    p.id, scan_id, p.name, p.source.value, p.endpoint_url, p.method,
                    p.content_type, p.initial_value, p.location,
                    json.dumps(p.risk_notes), json.dumps(p.relevant_detectors),
                )
                for p in parameters
            ],
        )
        self._conn.commit()

    def save_findings(self, scan_id: str, findings: list[Finding]) -> None:
        self._conn.executemany(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    f.id, scan_id, f.detector_id, f.title, f.category, f.severity.value,
                    f.status.value, f.confidence, f.endpoint_url, f.method, f.parameter,
                    f.description, f.remediation, json.dumps(f.references),
                    json.dumps(f.fp_possibilities), json.dumps(f.evidence_ids),
                    json.dumps(f.metadata, default=str), f.created_at,
                )
                for f in findings
            ],
        )
        self._conn.commit()

    def save_evidence(self, scan_id: str, items: list[Evidence]) -> None:
        self._conn.executemany(
            "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    e.id, scan_id, e.finding_id, e.kind, e.description, e.location,
                    e.request.model_dump_json() if e.request else None,
                    e.response.model_dump_json() if e.response else None,
                    e.raw_excerpt[:20000], e.created_at,
                )
                for e in items
            ],
        )
        self._conn.commit()

    def save_test_cases(self, scan_id: str, cases: list[TestCase]) -> None:
        self._conn.executemany(
            "INSERT OR REPLACE INTO test_cases VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    c.id, scan_id, c.finding_id, c.name, c.category, c.endpoint_url,
                    c.method, c.parameter, c.content_type,
                    c.model_dump_json(), c.created_at,
                )
                for c in cases
            ],
        )
        self._conn.commit()

    def save_technologies(self, scan_id: str, technologies: list[Technology]) -> None:
        self._conn.execute("DELETE FROM technologies WHERE scan_id=?", (scan_id,))
        self._conn.executemany(
            "INSERT INTO technologies VALUES (?,?,?,?,?,?)",
            [
                (scan_id, t.name, t.category, t.version, t.confidence, json.dumps(t.evidence))
                for t in technologies
            ],
        )
        self._conn.commit()

    def save_pages(self, scan_id: str, pages: list[CrawlPage]) -> None:
        self._conn.executemany(
            "INSERT INTO crawl_pages VALUES (?,?,?,?,?,?,?)",
            [(scan_id, p.url, p.status, p.depth, p.content_type, p.title, p.discovered_via) for p in pages],
        )
        self._conn.commit()

    def save_report(self, scan_id: str, fmt: str, path: str) -> None:
        self._conn.execute(
            "INSERT INTO reports (scan_id, format, path, generated_at) VALUES (?,?,?,?)",
            (scan_id, fmt, path, datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    # ---- reads -----------------------------------------------------------
    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def latest_scan_id(self) -> Optional[str]:
        row = self._conn.execute("SELECT scan_id FROM scans ORDER BY started_at DESC LIMIT 1").fetchone()
        return row["scan_id"] if row else None

    def findings_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM findings WHERE scan_id=? ORDER BY confidence DESC", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def evidence_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM evidence WHERE scan_id=?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def endpoints_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM endpoints WHERE scan_id=?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def parameters_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM parameters WHERE scan_id=?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def test_cases_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM test_cases WHERE scan_id=?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def test_case_for_finding(self, finding_id: str) -> Optional[dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM test_cases WHERE finding_id=? ORDER BY created_at DESC LIMIT 1", (finding_id,)
        ).fetchone()
        return dict(row) if row else None

    def finding_by_id(self, finding_id: str) -> Optional[dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return dict(row) if row else None

    def update_finding_status(self, finding_id: str, status, confidence: Optional[float] = None) -> bool:
        """Persist a PoC/validation verdict back onto the finding row."""
        from ..core.models import FindingStatus as FS

        value = status.value if isinstance(status, FS) else str(status)
        if confidence is not None:
            cur = self._conn.execute(
                "UPDATE findings SET status=?, confidence=? WHERE id=?",
                (value, round(min(max(confidence, 0.0), 0.99), 2), finding_id),
            )
        else:
            cur = self._conn.execute("UPDATE findings SET status=? WHERE id=?", (value, finding_id))
        self._conn.commit()
        return cur.rowcount > 0

    def scan_row(self, scan_id: str) -> Optional[dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def technologies_for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM technologies WHERE scan_id=?", (scan_id,)).fetchall()
        return [dict(r) for r in rows]

    def compare_scans(self, scan_id_a: str, scan_id_b: str) -> dict[str, Any]:
        """Historical comparison: findings by id, severity distribution delta."""
        def findings_set(scan_id: str) -> tuple[dict[str, dict], dict[str, int]]:
            rows = self.findings_for_scan(scan_id)
            by_key = {f"{r['detector_id']}|{r['endpoint_url']}|{r['parameter']}": r for r in rows}
            dist: dict[str, int] = {}
            for r in rows:
                dist[r["severity"]] = dist.get(r["severity"], 0) + 1
            return by_key, dist

        old, old_dist = findings_set(scan_id_a)
        new, new_dist = findings_set(scan_id_b)
        new_keys, old_keys = set(new), set(old)
        return {
            "scan_a": scan_id_a,
            "scan_b": scan_id_b,
            "new_findings": [new[k] for k in sorted(new_keys - old_keys)],
            "resolved_findings": [old[k] for k in sorted(old_keys - new_keys)],
            "persistent_count": len(new_keys & old_keys),
            "severity_distribution": {"previous": old_dist, "current": new_dist},
        }
