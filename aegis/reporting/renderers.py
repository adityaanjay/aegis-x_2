"""Reporting engine: professional HTML, JSON, Markdown and CSV reports."""
from __future__ import annotations

import csv
import html
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..database.store import DatabaseStore


@dataclass
class ReportData:
    scan_id: str
    target: str
    started_at: str = ""
    finished_at: Optional[str] = None
    config: dict[str, Any] = field(default_factory=dict)
    technologies: list[dict] = field(default_factory=list)
    pages: list[dict] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)
    parameters: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    test_cases: list[dict] = field(default_factory=list)
    chains: list[dict] = field(default_factory=list)
    comparison: Optional[dict] = None


class ReportBuilder:
    """Assembles ReportData from a DatabaseStore (or in-memory objects)."""

    def __init__(self, db: DatabaseStore | None = None):
        self.db = db

    def from_db(self, scan_id: str, comparison_scan_id: str | None = None) -> ReportData:
        if self.db is None:
            raise ValueError("ReportBuilder.from_db requires a database")
        scan = self.db.scan_row(scan_id)
        if scan is None:
            raise LookupError(f"scan {scan_id} not found")
        config = json.loads(scan["config_json"])
        data = ReportData(
            scan_id=scan_id,
            target=scan["target"],
            started_at=scan["started_at"],
            finished_at=scan["finished_at"],
            config=config,
            technologies=self.db.technologies_for_scan(scan_id),
            pages=[],  # pages kept light in reports
            endpoints=self.db.endpoints_for_scan(scan_id),
            parameters=self.db.parameters_for_scan(scan_id),
            findings=self.db.findings_for_scan(scan_id),
            evidence=self.db.evidence_for_scan(scan_id),
            test_cases=self.db.test_cases_for_scan(scan_id),
        )
        if comparison_scan_id:
            data.comparison = self.db.compare_scans(comparison_scan_id, scan_id)
        return data


SEVERITY_COLORS = {
    "CRITICAL": "#7f1d1d", "HIGH": "#b91c1c", "MEDIUM": "#b45309", "LOW": "#1d4ed8", "INFO": "#374151",
}


def _severity_distribution(findings: list[dict]) -> dict[str, int]:
    dist: dict[str, int] = {}
    for f in findings:
        dist[f["severity"]] = dist.get(f["severity"], 0) + 1
    return dist


def _confidence_distribution(findings: list[dict]) -> dict[str, int]:
    buckets = {"0.0-0.3": 0, "0.3-0.6": 0, "0.6-0.85": 0, "0.85-1.0": 0}
    for f in findings:
        c = float(f["confidence"])
        if c < 0.3:
            buckets["0.0-0.3"] += 1
        elif c < 0.6:
            buckets["0.3-0.6"] += 1
        elif c < 0.85:
            buckets["0.6-0.85"] += 1
        else:
            buckets["0.85-1.0"] += 1
    return buckets


class ReportRenderer:
    @staticmethod
    def to_json(data: ReportData) -> str:
        payload = {
            "report": "AEGIS-X",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan": {
                "scan_id": data.scan_id,
                "target": data.target,
                "started_at": data.started_at,
                "finished_at": data.finished_at,
                "config": data.config,
            },
            "executive_summary": ReportRenderer._executive_summary(data),
            "technology_fingerprint": data.technologies,
            "crawled_pages": data.pages,
            "discovered_endpoints": data.endpoints,
            "parameter_inventory": data.parameters,
            "findings": data.findings,
            "severity_distribution": _severity_distribution(data.findings),
            "confidence_distribution": _confidence_distribution(data.findings),
            "evidence": [
                {k: v for k, v in e.items() if k not in ("request_json", "response_json", "raw_excerpt") or not e.get("redacted")}
                for e in data.evidence
            ],
            "manual_test_cases": data.test_cases,
            "correlation_chains": data.chains,
            "historical_comparison": data.comparison,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False, default=str)

    @staticmethod
    def _executive_summary(data: ReportData) -> dict:
        dist = _severity_distribution(data.findings)
        statuses: dict[str, int] = {}
        for f in data.findings:
            statuses[f["status"]] = statuses.get(f["status"], 0) + 1
        return {
            "target": data.target,
            "total_findings": len(data.findings),
            "severity_distribution": dist,
            "status_distribution": statuses,
            "endpoints": len(data.endpoints),
            "parameters": len(data.parameters),
            "technologies": len(data.technologies),
            "needs_manual_verification": statuses.get("NEEDS_MANUAL_VERIFICATION", 0),
            "note": "All findings are indicators unless marked CONFIRMED; active checks were non-destructive and scope-gated.",
        }

    @staticmethod
    def to_markdown(data: ReportData) -> str:
        dist = _severity_distribution(data.findings)
        lines = [
            "# AEGIS-X Security Assessment Report",
            "",
            f"**Target:** `{data.target}`  ",
            f"**Scan:** `{data.scan_id}`  ",
            f"**Started:** {data.started_at}  ",
            f"**Finished:** {data.finished_at or 'in progress'}",
            "",
            "## Executive Summary",
            "",
            f"- Total findings: **{len(data.findings)}**",
            f"- Severity distribution: {', '.join(f'{k}: {v}' for k, v in sorted(dist.items(), key=lambda kv: -kv[1])) or 'none'}",
            f"- Endpoints discovered: **{len(data.endpoints)}**, parameters profiled: **{len(data.parameters)}**",
            f"- Technologies fingerprinted: **{len(data.technologies)}**",
            "",
            "All findings carry confidence scores and statuses. Active probing was "
            "non-destructive and limited to the authorized scope.",
            "",
        ]
        if data.comparison:
            lines += [
                "## Historical Comparison",
                "",
                f"- New findings vs previous scan: **{len(data.comparison['new_findings'])}**",
                f"- Resolved findings: **{len(data.comparison['resolved_findings'])}**",
                f"- Persistent findings: **{data.comparison['persistent_count']}**",
                "",
            ]
        if data.technologies:
            lines += ["## Technology Fingerprint", "", "| Technology | Category | Version | Confidence |", "|---|---|---|---|"]
            for t in data.technologies[:25]:
                lines.append(f"| {t['name']} | {t['category']} | {t.get('version') or '-'} | {t['confidence']} |")
            lines.append("")
        lines += ["## Findings", ""]
        if not data.findings:
            lines.append("_No findings recorded._")
        for f in data.findings:
            lines += [
                f"### [{f['severity']}] {f['title']} ({f['id']})",
                "",
                f"- **Detector:** `{f['detector_id']}` — category `{f['category']}`",
                f"- **Status:** {f['status']} — **Confidence:** {f['confidence']}",
                f"- **Endpoint:** `{f['method']} {f['endpoint_url']}`" + (f" — parameter `{f['parameter']}`" if f.get("parameter") else ""),
                "",
                f"{f['description']}",
                "",
            ]
            if f.get("remediation"):
                lines += [f"**Remediation:** {f['remediation']}", ""]
            if f.get("fp_possibilities"):
                lines += ["**False-positive possibilities:**"] + [f"- {fp}" for fp in json.loads(f["fp_possibilities"])] + [""]
            if f.get("evidence_ids") and f["evidence_ids"] not in ("[]", ""):
                lines += [f"**Evidence:** {f['evidence_ids']}", ""]
        lines += ["## Manual Test Cases", ""]
        if not data.test_cases:
            lines.append("_No test cases generated._")
        for tc in data.test_cases:
            payload = json.loads(tc["payload_json"])
            lines += [
                f"### {tc['name']} ({tc['id']})",
                "",
                f"- **Finding:** {tc['finding_id']}",
                f"- **Endpoint:** `{tc['method']} {tc['endpoint_url']}`",
                f"- **Harmless marker:** {payload.get('harmless_marker', '-')}",
                f"- **Confidence:** {tc.get('confidence', payload.get('confidence'))}",
                "",
            ]
        return "\n".join(lines)

    @staticmethod
    def to_csv(data: ReportData) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["finding_id", "severity", "status", "confidence", "category", "detector", "endpoint", "method", "parameter", "title"])
        for f in data.findings:
            writer.writerow([
                f["id"], f["severity"], f["status"], f["confidence"], f["category"],
                f["detector_id"], f["endpoint_url"], f["method"], f.get("parameter") or "", f["title"],
            ])
        return buffer.getvalue()

    @staticmethod
    def to_html(data: ReportData) -> str:
        esc = html.escape
        dist = _severity_distribution(data.findings)
        summary = ReportRenderer._executive_summary(data)
        rows = []
        for f in data.findings:
            color = SEVERITY_COLORS.get(f["severity"], "#374151")
            rows.append(
                f"<tr><td><span class='sev' style='background:{color}'>{esc(f['severity'])}</span></td>"
                f"<td>{esc(f['title'])}<br><small>{esc(f['id'])} · {esc(f['detector_id'])} · {esc(f['status'])} · conf {f['confidence']}</small></td>"
                f"<td><code>{esc(f['method'])} {esc(f['endpoint_url'])}</code>"
                + (f"<br><small>param: {esc(f['parameter'])}</small>" if f.get("parameter") else "")
                + "</td><td>{}</td></tr>".format(esc(f["description"][:300]))
            )
        tech_rows = "\n".join(
            f"<tr><td>{esc(t['name'])}</td><td>{esc(t['category'])}</td><td>{esc(t.get('version') or '-')}</td><td>{t['confidence']}</td></tr>"
            for t in data.technologies[:30]
        )
        severity_bars = "".join(
            f"<div class='bar'><span style='width:{100 * count // max(1, len(data.findings))}%' class='fill' ></span>{sev}: {count}</div>"
            for sev, count in sorted(dist.items(), key=lambda kv: -kv[1])
        ) or "<p>No findings.</p>"
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>AEGIS-X Report — {esc(data.target)}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#111}}
h1{{border-bottom:3px solid #0ea5e9;padding-bottom:.3rem}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
td,th{{border:1px solid #ddd;padding:.5rem;text-align:left;vertical-align:top}}
tr:nth-child(even){{background:#f8fafc}}
.sev{{color:#fff;padding:.15rem .5rem;border-radius:.3rem;font-size:.75rem;font-weight:700}}
.bar{{background:#e2e8f0;margin:.25rem 0;padding:.2rem .5rem;border-radius:.3rem;position:relative}}
code{{background:#f1f5f9;padding:.05rem .3rem;border-radius:.2rem;font-size:.85em}}
small{{color:#555}}
.meta{{color:#555;font-size:.9rem}}
</style></head><body>
<h1>AEGIS-X Security Report</h1>
<p class="meta">Target <strong>{esc(data.target)}</strong> · Scan <code>{esc(data.scan_id)}</code> · Generated {datetime.now(timezone.utc).isoformat()}</p>
<h2>Executive Summary</h2>
<ul>
<li>Total findings: <strong>{summary['total_findings']}</strong></li>
<li>Endpoints: <strong>{summary['endpoints']}</strong> · Parameters: <strong>{summary['parameters']}</strong> · Technologies: <strong>{summary['technologies']}</strong></li>
<li>Needs manual verification: <strong>{summary['needs_manual_verification']}</strong></li>
</ul>
<h3>Severity distribution</h3>
{severity_bars}
<h3>Technology fingerprint</h3>
<table><tr><th>Technology</th><th>Category</th><th>Version</th><th>Confidence</th></tr>{tech_rows}</table>
<h2>Findings ({len(data.findings)})</h2>
<table><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Description</th></tr>
{''.join(rows)}
</table>
<p class="meta">Findings marked POTENTIAL or NEEDS_MANUAL_VERIFICATION are indicators, not confirmed vulnerabilities.
All active checks were non-destructive and enforced by the scope allowlist.</p>
</body></html>"""


def write_report(data: ReportData, fmt: str, out_dir: str | Path = "reports", db: DatabaseStore | None = None) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower()
    renderer = ReportRenderer()
    if fmt == "json":
        content, suffix = renderer.to_json(data), "json"
    elif fmt == "markdown" or fmt == "md":
        content, suffix = renderer.to_markdown(data), "md"
    elif fmt == "csv":
        content, suffix = renderer.to_csv(data), "csv"
    elif fmt == "html":
        content, suffix = renderer.to_html(data), "html"
    else:
        raise ValueError(f"unsupported report format '{fmt}'")
    path = out_dir / f"aegis-report-{data.scan_id}.{suffix}"
    path.write_text(content, encoding="utf-8")
    if db is not None:
        db.save_report(data.scan_id, fmt, str(path))
    return path
