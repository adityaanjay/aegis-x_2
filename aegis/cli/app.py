"""Rich terminal UI. Every network command validates target scope/authorization
before any request is sent."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ..correlation.engine import FindingCorrelationEngine
from ..core.config import load_config
from ..core.engine import AegisEngine
from ..core.http import HttpClient
from ..core.models import Finding, HTTPRequestRecord, HTTPResponseRecord
from ..core.registry import DetectorRegistry
from ..core.scope import ScopeEnforcer
from ..database.store import DatabaseStore
from ..evidence.collector import EvidenceCollector
from ..poc.engine import PoCEngine
from ..poc.export import export_json, export_markdown
from ..poc.payloads import PayloadLab
from ..reporting.renderers import ReportBuilder, write_report
from ..testcase.generator import TestCaseGenerator

console = Console()
DB_PATH = "reports/aegis-x.db"


def _authorize_or_die(target: str, config_path: str | None) -> None:
    cfg = load_config(target, config_path)
    scope = ScopeEnforcer(target, cfg.scope)
    scope.authorize_target()


SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "bright_black",
}

AEGIS_ART = """
 █████╗ ███████╗ ██████╗ ██╗███████╗    ██╗  ██╗
██╔══██╗██╔════╝██╔════╝ ██║██╔════╝    ╚██╗██╔╝
███████║█████╗  ██║  ███╗██║███████╗     ╚███╔╝
██╔══██║██╔══╝  ██║   ██║██║╚════██║     ██╔██╗
██║  ██║███████╗╚██████╔╝██║███████║██╗ ██╔╝ ██╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝╚═╝ ╚═╝  ╚═╝
"""


def _print_banner(console: Console, target: str, test_mode: bool) -> None:
    art = Text(AEGIS_ART.rstrip("\n"), style="bold cyan")
    mode = Text.assemble(
        ("⚡ TEST MODE", "bold yellow"),
        (" — active non-destructive checks enabled\n", "yellow"),
        ("You confirmed authorization to test this target. No data extraction, takeover or destructive payloads.", "dim"),
    ) if test_mode else Text.assemble(
        ("● PASSIVE", "bold green"),
        (" — reconnaissance & detection only, no active probing\n", "green"),
        ("Add --i-am-authorized to enable non-destructive active checks.", "dim"),
    )
    header = Table.grid(padding=(0, 2))
    header.add_column(justify="left")
    header.add_row(art)
    header.add_row(Text.assemble(("TARGET  ", "dim"), (target, "bold")))
    header.add_row(mode)
    console.print(Panel(header, border_style="cyan", box=box.HEAVY, padding=(0, 2)))


def _rows_to_findings(rows) -> list[Finding]:
    findings = []
    for r in rows:
        findings.append(
            Finding(
                id=r["id"],
                detector_id=r["detector_id"],
                title=r["title"],
                category=r["category"],
                severity=r["severity"],
                status=r["status"],
                confidence=r["confidence"],
                endpoint_url=r["endpoint_url"],
                method=r["method"],
                parameter=r["parameter"],
                description=r["description"],
                remediation=r["remediation"],
                fp_possibilities=json.loads(r["fp_possibilities"]) if r.get("fp_possibilities") else [],
                evidence_ids=json.loads(r["evidence_ids"]) if r.get("evidence_ids") else [],
            )
        )
    return findings


def _sorted_findings(findings: list[Finding]) -> list[Finding]:
    order = {sev: i for i, sev in enumerate(SEV_ORDER)}
    return sorted(findings, key=lambda f: (order.get(f.severity.value, 9), -f.confidence))


def _severity_panel(console: Console, findings: list[Finding]) -> None:
    dist: dict[str, int] = {}
    for f in findings:
        dist[f.severity.value] = dist.get(f.severity.value, 0) + 1
    body = Table.grid(padding=(0, 1))
    body.add_column()
    body.add_column(style="bold", justify="right")
    max_count = max(dist.values(), default=1)
    for sev in SEV_ORDER:
        n = dist.get(sev, 0)
        bar = "█" * max(n and 1, round(24 * n / max_count)) if n else ""
        body.add_row(
            Text.assemble((bar, SEV_STYLE[sev]), (f" {sev}", SEV_STYLE[sev])),
            str(n),
        )
    statuses: dict[str, int] = {}
    for f in findings:
        statuses[f.status.value] = statuses.get(f.status.value, 0) + 1
    body.add_row(
        Text.assemble(("status: ", "dim"), (" · ".join(f"{k}={v}" for k, v in sorted(statuses.items())), "dim")),
        "",
    )
    console.print(Panel(body, title="[bold]Severity distribution", box=box.ROUNDED, border_style="dim"))


def _findings_table(findings: list[Finding], total: int, limit: int = 25) -> Table:
    shown = findings[:limit]
    table = Table(
        title=f"Findings — showing {len(shown)} of {total}",
        box=box.ROUNDED,
        title_style="bold",
        row_styles=["", "dim"],
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Conf", justify="right", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Finding", overflow="fold")
    table.add_column("Location", overflow="fold")
    for f in shown:
        style = SEV_STYLE.get(f.severity.value, "")
        loc = f"{f.method} {f.endpoint_url}" if f.endpoint_url else "-"
        if f.parameter:
            loc += f"  · {f.parameter}"
        table.add_row(
            f"[{style}]{f.severity.value}[/]",
            f.status.value.replace("_", " ").title(),
            f"{f.confidence:.2f}",
            f.category,
            f.title,
            loc,
        )
    return table


def _print_scan_results(console: Console, db: DatabaseStore, summary) -> None:
    rows = db.findings_for_scan(summary.scan_id)
    findings = _sorted_findings(_rows_to_findings(rows))

    console.print(Rule(style="cyan"))
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", justify="right")
    grid.add_column(style="bold")
    grid.add_row("Target", summary.target)
    grid.add_row("Scan ID", summary.scan_id)
    grid.add_row("Started", summary.started_at[:19].replace("T", " ") + " UTC")
    grid.add_row("Pages / Requests", f"{summary.pages_crawled} / {summary.requests_sent}")
    grid.add_row("Endpoints / Parameters", f"{summary.endpoints_found} / {summary.parameters_found}")
    grid.add_row("Findings", f"[bold]{summary.findings_count}[/]")
    grid.add_row("Duration", f"{summary.started_at[:19]} → {(summary.finished_at or '')[:19]}" if summary.finished_at else "-")
    console.print(Panel(grid, title="[bold cyan]Scan summary", box=box.ROUNDED, border_style="cyan"))

    if not findings:
        console.print(Panel("No findings recorded — target looks clean for the enabled detectors.", border_style="green"))
        return

    _severity_panel(console, findings)
    console.print(_findings_table(findings, len(findings)))

    chains = FindingCorrelationEngine().correlate(findings)
    if chains:
        console.print(Rule("[bold]Correlation — prioritized review chains", style="dim"))
        for chain in chains[:3]:
            console.print(
                f"  [bold cyan]{chain.id}[/] [bold]{chain.title}[/]  "
                f"[dim]({len(chain.finding_ids)} findings · priority {chain.review_priority})[/]"
            )
            console.print(f"    [dim]{chain.rationale}[/]")

    top = findings[0]
    hints = Table.grid(padding=(0, 2))
    hints.add_column(style="bold cyan", justify="right")
    hints.add_column()
    hints.add_row("findings", "python main.py findings --latest")
    hints.add_row("report", "python main.py report --latest --format html")
    hints.add_row("testcase", f"python main.py testcase --finding {top.id}")
    console.print(Panel(hints, title="[bold]Next steps", box=box.ROUNDED, border_style="cyan"))


MODE_LABELS = {
    "passive": "PASSIVE — reconnaissance & detection only, zero active probing",
    "active": "ACTIVE — non-destructive active checks (test mode), no auto-exploit",
    "aggressive": "AGGRESSIVE — active checks + auto-PoC proof on all findings + exploit chains (still non-destructive)",
}
MODES = {
    "1": ("passive", MODE_LABELS["passive"]),
    "2": ("active", MODE_LABELS["active"]),
    "3": ("aggressive", MODE_LABELS["aggressive"]),
    "passive": ("passive", MODE_LABELS["passive"]),
    "active": ("active", MODE_LABELS["active"]),
    "aggressive": ("aggressive", MODE_LABELS["aggressive"]),
}


def _print_mode_menu() -> None:
    table = Table(box=box.ROUNDED, title="[bold cyan]Select scan method", title_justify="left")
    table.add_column("#", justify="right", style="bold cyan", width=3)
    table.add_column("Method", style="bold", no_wrap=True)
    table.add_column("What it does", overflow="fold")
    table.add_row("1", "Passive", "Crawl, fingerprint, JS intel, passive detectors. Zero active probing. Safe for any target you can view.")
    table.add_row("2", "Active", "Passive + gated non-destructive active checks (marker reflection, quote probes, config probes). You confirm authorization.")
    table.add_row("3", "Aggressive", "Active + wordlist probe expansion + automatic harmless PoC proof on every recipe-able finding + exploit-chain impact analysis.")
    console.print(table)


def _ask(prompt: str, default: str) -> str:
    from rich.prompt import Prompt

    return Prompt.ask(f"[bold cyan]{prompt}[/]", default=default)


def _ask_int(prompt: str, default: int, lo: int, hi: int) -> int:
    from rich.prompt import IntPrompt

    value = IntPrompt.ask(f"[bold cyan]{prompt}[/]", default=default)
    return max(lo, min(value, hi))


def _ask_confirm(prompt: str, default: bool = False) -> bool:
    from rich.prompt import Confirm

    return Confirm.ask(f"[bold yellow]{prompt}[/]", default=default)


def cmd_run(args: argparse.Namespace) -> int:
    target = args.target or _ask("Target URL (must be yours/authorized)", "")
    if not target:
        console.print("[red]No target given.[/]")
        return 2
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    mode_key = args.mode
    if not mode_key:
        _print_mode_menu()
        from rich.prompt import Prompt

        mode_key = Prompt.ask("[bold cyan]Method", choices=list(MODES.keys()), default="1")
    if mode_key not in MODES:
        console.print(f"[red]Unknown mode '{mode_key}'.[/]")
        return 2
    mode, mode_label = MODES[mode_key]
    _print_banner(console, target, test_mode=(mode != "passive"))

    if args.yes:
        depth = args.depth if args.depth is not None else 3
        max_pages = args.max_pages if args.max_pages is not None else (200 if mode == "aggressive" else 100)
        rate = args.rate_limit if args.rate_limit is not None else (8 if mode == "aggressive" else 5)
    else:
        depth = args.depth if args.depth is not None else _ask_int("Crawl depth", 3, 1, 12)
        max_pages = args.max_pages if args.max_pages is not None else _ask_int("Max pages", 100 if mode != "aggressive" else 200, 5, 5000)
        rate = args.rate_limit if args.rate_limit is not None else _ask_int("Requests/second", 5 if mode != "aggressive" else 8, 1, 100)

    if mode != "passive" and not args.yes:
        console.print(Panel(
            "[bold yellow]Active/aggressive modes send non-destructive test requests to the target.[/]\n"
            "You confirm you own this target or have written permission to test it.\n"
            "AEGIS-X never extracts data, takes over accounts, or performs destructive actions.",
            title="Authorization required", box=box.ROUNDED, border_style="yellow",
        ))
        if not _ask_confirm("I confirm authorization to test this target"):
            console.print("[yellow]Switching to PASSIVE mode (no active requests).[/]")
            mode = "passive"

    console.print(f"[bold]Mode:[/] {mode_label}")

    overrides = {
        "depth": depth,
        "max_pages": max_pages,
        "rate_limit_rps": float(rate),
        "test_mode": mode != "passive",
        "aggressive": mode == "aggressive",
    }
    db = DatabaseStore(args.db)
    try:
        cfg = load_config(target, args.config, overrides)
        engine = AegisEngine(cfg, console=console, db=db)
        summary = asyncio.run(engine.run())
        _print_scan_results(console, db, summary)
    finally:
        db.close()

    wants_report = args.report or (not args.yes and _ask_confirm("Generate full HTML report now?", default=True))
    if wants_report:
        out = cmd_report_quiet(args, summary.scan_id)
        if out:
            console.print(f"[bold green]Report:[/] {out}")
    return 0


def cmd_report_quiet(args: argparse.Namespace, scan_id: str) -> str | None:
    db = DatabaseStore(args.db)
    try:
        data = ReportBuilder(db).from_db(scan_id)
        out_dir = Path("reports")
        out_dir.mkdir(parents=True, exist_ok=True)
        path = write_report(data, "html", out_dir=out_dir, db=db)
        db.save_report(scan_id, "html", str(path))
        return str(path)
    finally:
        db.close()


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
    _print_banner(console, target, args.i_am_authorized)
    db = DatabaseStore(args.db)
    engine = AegisEngine(cfg, console=console, db=db)
    summary = asyncio.run(engine.run())
    _print_scan_results(console, db, summary)
    db.close()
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
    findings = _sorted_findings(_rows_to_findings(db.findings_for_scan(scan_id)))

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", justify="right")
    grid.add_column(style="bold")
    grid.add_row("Target", scan["target"])
    grid.add_row("Scan ID", scan_id)
    console.print(Panel(grid, title="[bold cyan]Findings", box=box.ROUNDED, border_style="cyan"))

    if not findings:
        console.print(Panel("No findings recorded for this scan.", border_style="green"))
        db.close()
        return 0

    _severity_panel(console, findings)
    console.print(_findings_table(findings, len(findings), limit=100))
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


def _finding_model_from_row(row) -> Finding:
    return Finding(
        id=row["id"], detector_id=row["detector_id"], title=row["title"],
        category=row["category"], severity=row["severity"], status=row["status"],
        confidence=row["confidence"], endpoint_url=row["endpoint_url"], method=row["method"],
        parameter=row["parameter"], description=row["description"], remediation=row["remediation"],
        fp_possibilities=json.loads(row["fp_possibilities"]) if row.get("fp_possibilities") else [],
        evidence_ids=json.loads(row["evidence_ids"]) if row.get("evidence_ids") else [],
        metadata=json.loads(row["metadata_json"]) if row.get("metadata_json") else {},
    )


def _poc_package_panel(pkg) -> None:
    header = Table.grid(padding=(0, 2))
    header.add_column(style="dim", justify="right")
    header.add_column(style="bold")
    header.add_row("Recipe", pkg.recipe)
    header.add_row("Endpoint", f"{pkg.method} {pkg.endpoint_url}")
    header.add_row("Parameter", pkg.parameter or "-")
    header.add_row("Auto-confirm", "yes" if pkg.can_confirm else "no — manual verification required")
    console.print(Panel(header, title=f"[bold cyan]PoC package — {pkg.finding_id}[/] ([dim]{pkg.detector_id}[/])", box=box.ROUNDED, border_style="cyan"))
    if pkg.probes:
        table = Table(box=box.ROUNDED, row_styles=["", "dim"])
        table.add_column("Probe", no_wrap=True, style="bold")
        table.add_column("Harmless payload / request", overflow="fold")
        table.add_column("Expected behavior", overflow="fold")
        table.add_column("Proof", justify="center")
        for probe in pkg.probes:
            req = probe.request
            detail = f"[bold]{req.method}[/] {req.url}"
            if req.body:
                detail += f"\nbody: {req.body}"
            table.add_row(probe.name, detail, probe.expected_behavior, "✓" if probe.safe_proof else "—")
        console.print(table)
    for note in pkg.manual_notes:
        console.print(f"  [dim]• {note}[/]")


def cmd_poc(args: argparse.Namespace) -> int:
    db = DatabaseStore(args.db)
    rows = []
    if args.finding:
        row = db.finding_by_id(args.finding)
        if not row:
            console.print(f"[red]Finding '{args.finding}' not found.[/]")
            db.close()
            return 1
        rows = [row]
    else:
        scan_id = args.scan_id or db.latest_scan_id()
        if not scan_id:
            console.print("[red]No scans recorded yet — run a scan first.[/]")
            db.close()
            return 2
        lab = PayloadLab()
        rows = [r for r in db.findings_for_scan(scan_id)
                if lab.recipe_for(_finding_model_from_row(r))][: max(args.limit, 1)]
        if not rows:
            console.print("[yellow]No findings in this scan have an automated PoC recipe.[/]")
            db.close()
            return 0

    engine = PoCEngine()
    packages = [engine.build(_finding_model_from_row(r)) for r in rows]
    runs = []
    if args.run:
        if not args.i_am_authorized:
            console.print("[bold red]Execution denied:[/] running PoC probes sends requests to the target.")
            console.print("Re-run with [bold]--run --i-am-authorized[/] to confirm you may test this target.")
            db.close()
            return 3
        endpoint = rows[0]["endpoint_url"]
        _authorize_or_die(endpoint or args.target or "http://localhost", args.config)
        cfg = load_config(endpoint, args.config, {"test_mode": True})
        scope = ScopeEnforcer(cfg.target, cfg.scope)
        scope.authorize_target()
        http = HttpClient(cfg, scope)
        runner = PoCEngine(http=http)
        try:
            for finding in (_finding_model_from_row(r) for r in rows):
                run = asyncio.run(runner.execute(finding))
                runs.append(run)
                if run.proof:
                    db.update_finding_status(finding.id, run.verdict, run.confidence)
        finally:
            asyncio.run(http.aclose())

    for pkg in packages:
        _poc_package_panel(pkg)
    for run in runs:
        verdict_style = "bold green" if run.proof else "bold yellow"
        body = Table.grid(padding=(0, 2))
        body.add_column(style="dim", justify="right")
        body.add_column()
        body.add_row("Verdict", f"[{verdict_style}]{run.verdict.value}[/]")
        body.add_row("Confidence", f"{run.confidence:.2f}")
        for res in run.results:
            obs = res.observed or "no difference"
            style = "green" if res.interesting else "dim"
            body.add_row(f"probe {res.name}", f"[{style}]{obs}[/]")
        for note in run.notes:
            body.add_row("", f"[dim]{note}[/]")
        console.print(Panel(body, title=f"[bold]PoC run — {run.finding_id}", box=box.ROUNDED,
                            border_style="green" if run.proof else "yellow"))

    out = Path(args.out) if args.out else Path("reports") / f"poc-{rows[0]['id'] if len(rows) == 1 else (args.scan_id or 'latest')}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "poc.json").write_text(export_json(packages, runs), encoding="utf-8")
    (out / "poc.md").write_text(export_markdown(packages, runs), encoding="utf-8")
    console.print(f"[green]PoC package written:[/] {out / 'poc.json'} and {out / 'poc.md'}")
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

    p = sub.add_parser("run", help="guided single-command run with interactive method menu")
    p.add_argument("--target", default=None, help="target URL (skips the prompt)")
    p.add_argument("--mode", default=None, choices=["1", "2", "3", "passive", "active", "aggressive"], help="scan method (skips the menu)")
    p.add_argument("--depth", type=int, default=None)
    p.add_argument("--max-pages", type=int, default=None)
    p.add_argument("--rate-limit", type=int, default=None)
    p.add_argument("--report", action="store_true", help="always write the HTML report at the end")
    p.add_argument("--yes", action="store_true", help="non-interactive: accept defaults, skip authorization prompt")
    p.add_argument("--config", default=None)
    p.add_argument("--db", default=DB_PATH)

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

    p = sub.add_parser("poc", help="auto-generated proof-of-concept packages (non-destructive)")
    p.add_argument("--finding", default=None, help="finding ID (FND-...)")
    p.add_argument("--latest", action="store_true", help="use the latest scan")
    p.add_argument("--scan-id", default=None)
    p.add_argument("--limit", type=int, default=10, help="max findings to package when scanning latest")
    p.add_argument("--run", action="store_true", help="execute the probes (requires --i-am-authorized)")
    p.add_argument("--i-am-authorized", action="store_true", help="confirm target authorization for probe execution")
    p.add_argument("--target", default=None, help="target URL for scope validation")
    p.add_argument("--config", default=None)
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
    "run": cmd_run,
    "scan": cmd_scan,
    "crawl": cmd_crawl,
    "endpoints": cmd_endpoints,
    "fingerprint": cmd_fingerprint,
    "parameters": cmd_parameters,
    "findings": cmd_findings,
    "testcase": cmd_testcase,
    "poc": cmd_poc,
    "report": cmd_report,
    "history": cmd_history,
    "modules": cmd_modules,
}


def main(argv: list[str] | None = None) -> int:
    if argv is None and len(sys.argv) == 1:
        argv = ["run"]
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
