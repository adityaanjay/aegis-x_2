"""Rich terminal UI. Every network command validates target scope/authorization
before any request is sent."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from ..core.config import load_config
from ..core.engine import AegisEngine
from ..core.models import Finding, HTTPRequestRecord, HTTPResponseRecord, Severity
from ..core.registry import DetectorRegistry
from ..core.scope import ScopeEnforcer
from ..database.store import DatabaseStore
from ..evidence.collector import EvidenceCollector
from ..reporting.renderers import ReportBuilder, write_report
from ..testcase.generator import TestCaseGenerator

console = Console()
DB_PATH = "reports/aegis-x.db"


def _authorize_or_die(target: str, config_path: str | None) -> None:
    cfg = load_config(target, config_path)
    scope = ScopeEnforcer(target, cfg.scope)
    scope.authorize_target()


def cmd_scan(args: argparse.Namespace) -> int:
    target = args.target
    _authorize_or_die(target, args.config)
    overrides = {
        "depth": args.depth,
        "max_pages": args.max_pages,
        "rate_limit_rps": args.rate_limit,
        "test_mode": args.i_am_authorized,
    }
    cfg = load_config(target, args.config, overrides)
    if args.i_am_authorized:
        console.print("[bold yellow]Active test mode enabled — you confirmed authorization to test this target.[/]")
        console.print("  Active checks remain non-destructive; no data extraction, takeover or destructive payloads.")
    db = DatabaseStore(args.db)
    engine = AegisEngine(cfg, console=console, db=db)
    summary = asyncio.run(engine.run())
    db.close()
    console.print(f"Scan ID: [bold]{summary.scan_id}[/] — run `python main.py report --latest --format html` for a full report.")
    return 0


def cmd_crawl(args: argparse.Namespace) -> int:
    _authorize_or_die(args.target, args.config)
    cfg = load_config(args.target, args.config, {"depth": args.depth, "max_pages": args.max_pages})
    engine = AegisEngine(cfg, console=console)
    pages = asyncio.run(engine.crawl_only())
    table = Table(title=f"Crawled pages ({len(pages)})")
    table.add_column("Status")
    table.add_column("Depth")
    table.add_column("Type")
    table.add_column("URL", overflow="fold")
    for page in sorted(pages, key=lambda p: (p.depth, p.url))[:80]:
        table.add_row(str(page.status), str(page.depth), page.content_type or "?", page.url)
    console.print(table)
    return 0


def cmd_endpoints(args: argparse.Namespace) -> int:
    if args.scan_id or args.latest:
        db = DatabaseStore(args.db)
        scan_id = args.scan_id or db.latest_scan_id()
        if not scan_id:
            console.print("[red]No scans recorded.[/]")
            return 1
        rows = db.endpoints_for_scan(scan_id)
        table = Table(title=f"Endpoints for {scan_id} ({len(rows)})")
        for col in ("Method", "Status", "Kind", "URL"):
            table.add_column(col, overflow="fold")
        for r in rows[:100]:
            kind = "api" if r["is_api"] else ("graphql" if r["is_graphql"] else ("admin" if r["is_admin"] else ("auth" if r["is_auth_page"] else "page")))
            table.add_row(r["method"], str(r["status_code"] or "-"), kind, r["url"])
        console.print(table)
        db.close()
        return 0
    if not args.target:
        console.print("[red]Provide --target or --latest/--scan-id.[/]")
        return 2
    _authorize_or_die(args.target, args.config)
    cfg = load_config(args.target, args.config)
    engine = AegisEngine(cfg, console=console)
    pages = asyncio.run(engine.crawl_only())
    from ..discovery.endpoints import EndpointDiscoveryEngine

    endpoints = EndpointDiscoveryEngine(cfg).from_pages(pages)
    table = Table(title=f"Discovered endpoints ({len(endpoints)})")
    for col in ("Method", "Kind", "Via", "URL"):
        table.add_column(col, overflow="fold")
    for endpoint in sorted(endpoints, key=lambda e: e.url)[:100]:
        kind = "api" if endpoint.is_api else ("graphql" if endpoint.is_graphql else ("admin" if endpoint.is_admin else ("auth" if endpoint.is_auth_page else "page")))
        table.add_row(endpoint.method, kind, endpoint.discovered_via, endpoint.url)
    console.print(table)
    return 0


def cmd_fingerprint(args: argparse.Namespace) -> int:
    if args.scan_id or args.latest:
        db = DatabaseStore(args.db)
        scan_id = args.scan_id or db.latest_scan_id()
        rows = db.technologies_for_scan(scan_id) if scan_id else []
        _print_technologies(rows, f"{scan_id} (stored)")
        db.close()
        return 0
    _authorize_or_die(args.target, args.config)
    cfg = load_config(args.target, args.config)
    engine = AegisEngine(cfg, console=console)
    technologies = asyncio.run(engine.fingerprint_only())
    _print_technologies([t.model_dump() for t in technologies], args.target)
    return 0


def _print_technologies(rows, title: str) -> None:
    table = Table(title=f"Technology fingerprint — {title}")
    for col in ("Technology", "Category", "Version", "Confidence", "Evidence"):
        table.add_column(col, overflow="fold")
    for t in rows[:40]:
        evidence = ", ".join(json.loads(t["evidence_json"])[:2]) if isinstance(t.get("evidence_json"), str) else "; ".join(t.get("evidence", [])[:2])
        table.add_row(t["name"], t["category"], t.get("version") or "-", str(t["confidence"]), evidence[:80])
    console.print(table)


def cmd_parameters(args: argparse.Namespace) -> int:
    if args.target:
        _authorize_or_die(args.target, args.config)
        cfg = load_config(args.target, args.config)
        engine = AegisEngine(cfg, console=console)
        parameters, _pages = asyncio.run(engine.parameters_only())
        rows = [p.model_dump() for p in parameters]
    else:
        db = DatabaseStore(args.db)
        scan_id = args.scan_id or db.latest_scan_id()
        if not scan_id:
            console.print("[red]No scans recorded.[/]")
            return 1
        rows = db.parameters_for_scan(scan_id)
        db.close()
    table = Table(title=f"Parameter inventory ({len(rows)})")
    for col in ("Name", "Source", "Method", "Endpoint", "Risks"):
        table.add_column(col, overflow="fold")
    for r in rows[:100]:
        source = r["source"] if isinstance(r["source"], str) else r["source"]["value"] if isinstance(r["source"], dict) else str(r["source"])
        risks = r["risk_notes"] if isinstance(r["risk_notes"], str) else "; ".join(r["risk_notes"][:2])
        table.add_row(r["name"], source, r.get("method", "GET"), (r["endpoint_url"] or "")[:60], (risks or "")[:80])
    console.print(table)
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    db = DatabaseStore(args.db)
    scan_id = args.scan_id or (db.latest_scan_id() if args.latest else None)
    if not scan_id:
        console.print("[red]No scan specified: use --latest or --scan-id.[/]")
        return 2
    scan = db.scan_row(scan_id)
    rows = db.findings_for_scan(scan_id)
    order = {s.value: i for i, s in enumerate([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}
    rows.sort(key=lambda r: (order.get(r["severity"], 9), -r["confidence"]))
    table = Table(title=f"Findings for {scan['target']} — {scan_id} ({len(rows)})")
    for col in ("Severity", "Status", "Conf", "Category", "Finding", "Endpoint"):
        table.add_column(col, overflow="fold")
    for r in rows[:100]:
        color = {"CRITICAL": "red bold", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}.get(r["severity"], "")
        table.add_row(
            f"[{color}]{r['severity']}[/]",
            r["status"],
            f"{r['confidence']:.2f}",
            r["category"],
            r["title"][:70],
            (r["endpoint_url"] or "")[:50],
        )
    console.print(table)
    db.close()
    return 0


def cmd_testcase(args: argparse.Namespace) -> int:
    db = DatabaseStore(args.db)
    finding_row = db.finding_by_id(args.finding)
    if not finding_row:
        console.print(f"[red]Finding '{args.finding}' not found.[/]")
        db.close()
        return 1
    cfg = load_config(finding_row["endpoint_url"] or "http://localhost")
    collector = EvidenceCollector(cfg)
    for row in db.evidence_for_scan(finding_row["scan_id"]):
        if row["finding_id"] != finding_row["id"]:
            continue
        collector.add(
            finding_id=row["finding_id"],
            kind=row["kind"] or "http",
            description=row["description"] or "",
            location=row["location"] or "",
            request=HTTPRequestRecord.model_validate_json(row["request_json"]) if row["request_json"] else None,
            response=HTTPResponseRecord.model_validate_json(row["response_json"]) if row["response_json"] else None,
            raw_excerpt=row["raw_excerpt"] or "",
        )
    finding_model = Finding(
        id=finding_row["id"], detector_id=finding_row["detector_id"], title=finding_row["title"],
        category=finding_row["category"], severity=finding_row["severity"], status=finding_row["status"],
        confidence=finding_row["confidence"], endpoint_url=finding_row["endpoint_url"], method=finding_row["method"],
        parameter=finding_row["parameter"], description=finding_row["description"], remediation=finding_row["remediation"],
        fp_possibilities=json.loads(finding_row["fp_possibilities"]), evidence_ids=json.loads(finding_row["evidence_ids"]),
    )
    generator = TestCaseGenerator(collector)
    case = generator.generate(finding_model)
    out = Path(args.out) if args.out else Path("reports") / f"testcase-{finding_row['id']}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "testcase.json").write_text(generator.export_json([case]), encoding="utf-8")
    (out / "testcase.md").write_text(generator.export_markdown([case]), encoding="utf-8")
    console.print(f"[green]Test case package written:[/] {out / 'testcase.json'} and {out / 'testcase.md'}")
    db.close()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    db = DatabaseStore(args.db)
    scan_id = args.scan_id or (db.latest_scan_id() if args.latest else None)
    if not scan_id:
        console.print("[red]No scan specified: use --latest or --scan-id.[/]")
        db.close()
        return 2
    data = ReportBuilder(db).from_db(scan_id, comparison_scan_id=args.compare)
    path = write_report(data, args.format, out_dir=Path(args.out) if args.out else Path("reports"), db=db)
    console.print(f"[green]Report written:[/] {path}")
    db.close()
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    db = DatabaseStore(args.db)
    scans = db.list_scans()
    if args.compare and len(scans) >= 2:
        scan_ids = [s["scan_id"] for s in scans[:2]]
        comparison = db.compare_scans(scan_ids[1], scan_ids[0])
        console.print(f"[bold]Comparison[/] {scan_ids[1]} (current) vs {scan_ids[0]} (previous)")
        console.print(f"  new findings: {len(comparison['new_findings'])}, resolved: {len(comparison['resolved_findings'])}, persistent: {comparison['persistent_count']}")
        for f in comparison["new_findings"][:10]:
            console.print(f"  [red]+[/] [{f['severity']}] {f['title'][:80]}")
        for f in comparison["resolved_findings"][:10]:
            console.print(f"  [green]-[/] [{f['severity']}] {f['title'][:80]}")
    table = Table(title="Scan history")
    for col in ("Scan ID", "Target", "Started", "Pages", "Endpoints", "Params", "Findings"):
        table.add_column(col, overflow="fold")
    for s in scans:
        table.add_row(s["scan_id"], s["target"][:40], s["started_at"][:19], str(s["pages_crawled"]), str(s["endpoints_found"]), str(s["parameters_found"]), str(s["findings_count"]))
    console.print(table)
    db.close()
    return 0


def cmd_modules(args: argparse.Namespace) -> int:
    registry = DetectorRegistry()
    registry.load_builtin()
    registry.load_plugins("plugins")
    if args.module_command == "list":
        for category, detectors in sorted(registry.by_category().items()):
            console.print(f"[bold cyan]{category}[/] ({len(detectors)})")
            for detector in sorted(detectors, key=lambda d: d.id):
                mode = "[yellow]active[/]" if detector.requires_test_mode else "[dim]passive[/]"
                console.print(f"  {detector.id:45s} {mode:14s} {detector.name}")
        console.print(f"\nTotal: [bold]{len(registry)}[/] detectors in {len(registry.by_category())} categories.")
        return 0
    detector = registry.get(args.module_id)
    if detector is None:
        console.print(f"[red]Detector '{args.module_id}' not found.[/]")
        return 1
    info = detector.describe()
    console.print_json(json.dumps(info))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegis", description="AEGIS-X ULTIMATE — authorized web reconnaissance & vulnerability assessment")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser, target_required: bool = True):
        p.add_argument("--target", required=target_required, help="target URL (must be within your authorized scope)")
        p.add_argument("--config", default=None, help="path to JSON config file")
        p.add_argument("--db", default=DB_PATH, help="SQLite database path")

    p = sub.add_parser("scan", help="full scan: crawl, fingerprint, discover, detect")
    add_common(p)
    p.add_argument("--depth", type=int, default=None)
    p.add_argument("--max-pages", type=int, default=None)
    p.add_argument("--rate-limit", type=float, default=None, help="requests per second")
    p.add_argument("--i-am-authorized", action="store_true", help="enable non-destructive active checks (you confirm authorization)")

    p = sub.add_parser("crawl", help="crawl only")
    add_common(p)
    p.add_argument("--depth", type=int, default=None)
    p.add_argument("--max-pages", type=int, default=None)

    p = sub.add_parser("endpoints", help="endpoint inventory")
    add_common(p, target_required=False)
    p.add_argument("--latest", action="store_true")
    p.add_argument("--scan-id", default=None)

    p = sub.add_parser("fingerprint", help="technology fingerprint")
    add_common(p, target_required=False)
    p.add_argument("--latest", action="store_true")
    p.add_argument("--scan-id", default=None)

    p = sub.add_parser("parameters", help="parameter inventory")
    add_common(p, target_required=False)
    p.add_argument("--scan-id", default=None)

    p = sub.add_parser("findings", help="list findings for a scan")
    p.add_argument("--latest", action="store_true")
    p.add_argument("--scan-id", default=None)
    p.add_argument("--db", default=DB_PATH)

    p = sub.add_parser("testcase", help="generate a manual test-case package for a finding")
    p.add_argument("finding", help="finding ID (FND-...)")
    p.add_argument("--out", default=None)
    p.add_argument("--db", default=DB_PATH)

    p = sub.add_parser("report", help="generate a report")
    p.add_argument("--latest", action="store_true")
    p.add_argument("--scan-id", default=None)
    p.add_argument("--format", default="html", choices=["html", "json", "markdown", "md", "csv"])
    p.add_argument("--compare", default=None, help="previous scan ID for historical comparison")
    p.add_argument("--out", default=None)
    p.add_argument("--db", default=DB_PATH)

    p = sub.add_parser("history", help="scan history and comparison")
    p.add_argument("--compare", action="store_true", help="compare two most recent scans")
    p.add_argument("--db", default=DB_PATH)

    p = sub.add_parser("modules", help="detector registry utilities")
    p.add_argument("module_command", choices=["list", "info"])
    p.add_argument("module_id", nargs="?", default=None)

    return parser


HANDLERS = {
    "scan": cmd_scan,
    "crawl": cmd_crawl,
    "endpoints": cmd_endpoints,
    "fingerprint": cmd_fingerprint,
    "parameters": cmd_parameters,
    "findings": cmd_findings,
    "testcase": cmd_testcase,
    "report": cmd_report,
    "history": cmd_history,
    "modules": cmd_modules,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = HANDLERS[args.command]
    try:
        return handler(args)
    except PermissionError as exc:
        console.print(f"[bold red]SCOPE VIOLATION:[/] {exc}")
        return 3
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted — graceful shutdown.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
