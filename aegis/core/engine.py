"""AEGIS-X orchestrator: runs the full pipeline for one authorized target.

Pipeline: scope gate -> crawl -> fingerprint -> JS intel -> endpoints ->
parameters -> detectors (passive always, active only in test mode) ->
persistence -> summary. Validation, test cases, correlation and reports are
built from the persisted finding set on demand.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from rich.console import Console

from .config import load_config
from .http import HttpClient
from .models import (
    CrawlPage,
    Endpoint,
    Finding,
    JSIntel,
    Parameter,
    ScanConfig,
    ScanSummary,
    Technology,
)
from .registry import DetectionContext, DetectorRegistry
from .scope import ScopeEnforcer
from ..correlation.engine import FindingCorrelationEngine
from ..crawler.crawler import Crawler
from ..database.store import DatabaseStore
from ..discovery.endpoints import EndpointDiscoveryEngine
from ..evidence.collector import EvidenceCollector
from ..fingerprint.engine import FingerprintEngine
from ..javascript.analyzer import JavaScriptAnalyzer
from ..parameters.collector import ParameterCollector
from ..parameters.correlation import ParameterCorrelationEngine


class AegisEngine:
    def __init__(self, config: ScanConfig, console: Console | None = None, db: DatabaseStore | None = None, transport=None):
        self.config = config
        self.transport = transport
        self.console = console or Console()
        self.db = db
        self.registry = DetectorRegistry()
        self.registry.load_builtin()
        self.registry.load_plugins(config.plugins_dir)

    async def run(self) -> ScanSummary:
        cfg = self.config
        summary = ScanSummary(target=cfg.target, config=cfg)
        scope = ScopeEnforcer(cfg.target, cfg.scope)
        scope.authorize_target()
        mode_label = "TEST MODE (authorized active checks)" if cfg.test_mode else "PASSIVE (no active probing)"
        self.console.print(f"[bold cyan]AEGIS-X[/] target [bold]{cfg.target}[/] — {mode_label}")
        self.console.print(f"  scope hosts: {', '.join(scope._allowed_hosts)} | depth={cfg.depth} max_pages={cfg.max_pages} rps={cfg.rate_limit_rps}")

        http = HttpClient(cfg, scope, transport=self.transport)
        evidence = EvidenceCollector(cfg)
        findings: list[Finding] = []
        js_analyzer = JavaScriptAnalyzer()
        try:
            # 1. Crawl
            crawler = Crawler(cfg, scope, http)
            with self.console.status("[cyan]Crawling..."):
                pages: list[CrawlPage] = await crawler.crawl()
            self.console.print(f"  [green]crawled[/] {len(pages)} pages, {crawler.stats.requests_sent} requests, {crawler.stats.duplicates_skipped} duplicates skipped")

            # 2. Fingerprint
            responses = [record for _req, record in http.log[-200:]]
            fingerprint = FingerprintEngine()
            technologies: list[Technology] = fingerprint.fingerprint(pages, responses)
            self.console.print(f"  [green]fingerprint[/] {len(technologies)} technologies: " + ", ".join(t.name for t in technologies[:8]))

            # 3. JavaScript intelligence
            js_intel: list[JSIntel] = []
            for page in pages:
                if page.is_javascript or (page.content_type == "" and "<html" not in page.body_excerpt.lower()[:400] and "function" in page.body_excerpt):
                    js_intel.append(js_analyzer.analyze(page, page.body_excerpt))
            for page in pages:
                if page.is_html:
                    # inline scripts from HTML bodies are analyzed too
                    if "<script" in page.body_excerpt:
                        js_intel.append(js_analyzer.analyze(page, page.body_excerpt))
            self.console.print(f"  [green]js-intel[/] analyzed {len(js_intel)} script sources")

            # 4. Endpoints
            discovery = EndpointDiscoveryEngine(cfg)
            endpoints: list[Endpoint] = discovery.from_pages(pages) + discovery.from_js_intel(js_intel)
            probe_endpoints = await discovery.active_probes(http, cfg.target)
            endpoints.extend(probe_endpoints)
            # de-duplicate by (method, url)
            uniq: dict[tuple[str, str], Endpoint] = {}
            for endpoint in endpoints:
                uniq.setdefault((endpoint.method, endpoint.url), endpoint)
            endpoints = list(uniq.values())
            self.console.print(f"  [green]endpoints[/] {len(endpoints)} discovered ({len(probe_endpoints)} via authorized probes)")

            # 5. Parameters
            collector = ParameterCollector()
            parameters: list[Parameter] = collector.collect(pages, endpoints, js_intel)
            header_params = collector.collect_from_headers(
                [(req.url, resp.headers) for req, resp in http.log[-200:] if resp.status]
            )
            parameters.extend(header_params)
            seen_params: set[tuple] = set()
            unique_params: list[Parameter] = []
            for param in parameters:
                key = (param.endpoint_url, param.method, param.source.value, param.name)
                if key in seen_params:
                    continue
                seen_params.add(key)
                unique_params.append(param)
            parameters = unique_params
            self.console.print(f"  [green]parameters[/] {len(parameters)} profiled")
            correlation = ParameterCorrelationEngine().correlate(parameters)
            if correlation:
                top = correlation[0]
                self.console.print(f"  [green]param-correlation[/] top review priority: {top.kind} '{top.key}' ({len(top.parameters)} params)")

            # 6. Detectors
            response_headers: dict[str, dict[str, str]] = {}
            for req, resp in http.log:
                if resp.status and req.url not in response_headers:
                    response_headers[req.url] = resp.headers
            ctx = DetectionContext(
                config=cfg,
                http=http,
                pages=pages,
                endpoints=endpoints,
                parameters=parameters,
                js_intel=js_intel,
                technologies=technologies,
                findings=findings,
                evidence_store=evidence,
                scan_id=summary.scan_id,
                response_headers=response_headers,
            )
            active = sum(1 for d in self.registry.all() if d.requires_test_mode)
            self.console.print(f"  [green]detectors[/] {len(self.registry)} registered ({active} active, gated by test mode)")
            errors: list[str] = []
            with self.console.status("[cyan]Running detectors...") as status:
                for detector in self.registry.all():
                    status.update(f"[cyan]{detector.id}")
                    detector_findings, detector_errors = await detector.run(ctx)
                    findings.extend(detector_findings)
                    errors.extend(detector_errors)
            if errors:
                self.console.print(f"  [yellow]detector errors:[/] {len(errors)} (first: {errors[0]})")
            self.console.print(f"  [green]findings[/] {len(findings)}")

            # 7. Correlation preview
            chains = FindingCorrelationEngine().correlate(findings)
            if chains:
                self.console.print(f"  [green]correlation[/] {len(chains)} review chains; top: '{chains[0].title}' ({len(chains[0].finding_ids)} findings)")

            # 8. Persist
            summary.pages_crawled = len(pages)
            summary.requests_sent = http.requests_sent
            summary.endpoints_found = len(endpoints)
            summary.parameters_found = len(parameters)
            summary.findings_count = len(findings)
            for finding in findings:
                summary.severity_distribution[finding.severity.value] = summary.severity_distribution.get(finding.severity.value, 0) + 1
            if self.db:
                self.db.save_scan(summary)
                self.db.save_pages(summary.scan_id, pages)
                self.db.save_endpoints(summary.scan_id, endpoints)
                self.db.save_parameters(summary.scan_id, parameters)
                self.db.save_technologies(summary.scan_id, technologies)
                self.db.save_findings(summary.scan_id, findings)
                self.db.save_evidence(summary.scan_id, evidence.all())
                summary.finished_at = datetime.now(timezone.utc).isoformat()
                self.db.finish_scan(summary.scan_id, summary)
            self.console.print(f"  [bold green]scan {summary.scan_id} complete[/] — {len(findings)} findings, {len(evidence)} evidence items")

            # 9. Aggressive pass: prove every recipe-able finding with harmless
            #    auto-PoC probes and link confirmed results into exploit chains.
            if cfg.aggressive:
                from ..poc.chains import ExploitChainBuilder
                from ..poc.engine import PoCEngine
                from ..poc.payloads import PayloadLab

                lab = PayloadLab()
                targets = [
                    f for f in findings
                    if lab.recipe_for(f)
                ]
                targets.sort(key=lambda f: (-f.confidence, f.severity.value))
                targets = targets[:15]
                if targets:
                    self.console.print(f"  [bold cyan]aggressive PoC pass[/] — proving {len(targets)} findings (non-destructive)")
                    poc_engine = PoCEngine(http=http)
                    confirmed_count = 0
                    for finding in targets:
                        try:
                            run = await poc_engine.execute(finding)
                        except Exception as exc:
                            self.console.print(f"    [yellow]poc {finding.detector_id} error:[/] {exc}")
                            continue
                        finding.status = run.verdict
                        if run.confidence > finding.confidence:
                            finding.confidence = round(min(run.confidence, 0.99), 2)
                        marker = "[bold green]CONFIRMED[/]" if run.proof else f"[yellow]{run.verdict.value}[/]"
                        self.console.print(f"    poc {finding.detector_id} → {marker}")
                        if run.proof:
                            confirmed_count += 1
                    chains = ExploitChainBuilder().build(findings)
                    if chains:
                        self.console.print(f"  [bold cyan]exploit chains[/] {len(chains)} attack paths demonstrated:")
                        for chain in chains[:4]:
                            self.console.print(f"    [bold]{chain.name}[/] [dim]({chain.severity_estimate}, {len(chain.finding_ids)} findings)[/]")
                    self.console.print(f"  [green]aggressive pass done[/] — {confirmed_count} confirmed by safe proof")
                    if self.db:
                        self.db.save_findings(summary.scan_id, findings)
                        summary.severity_distribution = {}
                        for f in findings:
                            summary.severity_distribution[f.severity.value] = summary.severity_distribution.get(f.severity.value, 0) + 1
                        summary.findings_count = len(findings)
                        summary.finished_at = datetime.now(timezone.utc).isoformat()
                        self.db.finish_scan(summary.scan_id, summary)

            return summary
        finally:
            await http.aclose()

    # ---- convenience wrappers used by the CLI ----------------------------
    async def crawl_only(self) -> list[CrawlPage]:
        scope = ScopeEnforcer(self.config.target, self.config.scope)
        scope.authorize_target()
        http = HttpClient(self.config, scope, transport=self.transport)
        try:
            crawler = Crawler(self.config, scope, http)
            return await crawler.crawl()
        finally:
            await http.aclose()

    async def fingerprint_only(self) -> list[Technology]:
        scope = ScopeEnforcer(self.config.target, self.config.scope)
        scope.authorize_target()
        http = HttpClient(self.config, scope, transport=self.transport)
        try:
            crawler = Crawler(self.config, scope, http)
            pages = await crawler.crawl()
            responses = [record for _req, record in http.log[-200:]]
            return FingerprintEngine().fingerprint(pages, responses)
        finally:
            await http.aclose()

    async def parameters_only(self) -> tuple[list[Parameter], list]:
        scope = ScopeEnforcer(self.config.target, self.config.scope)
        scope.authorize_target()
        http = HttpClient(self.config, scope, transport=self.transport)
        try:
            crawler = Crawler(self.config, scope, http)
            pages = await crawler.crawl()
            endpoints = EndpointDiscoveryEngine(self.config).from_pages(pages)
            js_intel = [JavaScriptAnalyzer().analyze(p, p.body_excerpt) for p in pages if p.is_javascript]
            params = ParameterCollector().collect(pages, endpoints, js_intel)
            return params, pages
        finally:
            await http.aclose()


def run_scan(target: str, config_path: str | None = None, overrides: dict | None = None, console: Console | None = None, db: DatabaseStore | None = None) -> ScanSummary:
    cfg = load_config(target, config_path, overrides)
    engine = AegisEngine(cfg, console=console, db=db)
    return asyncio.run(engine.run())
