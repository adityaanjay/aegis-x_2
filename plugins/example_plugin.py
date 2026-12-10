"""Example external plugin for AEGIS-X.

Drop any .py file into the plugins/ directory; it is loaded automatically when
a scan starts (config: plugins_dir). Detectors must subclass
aegis.core.registry.BaseDetector and implement a real detect() method.

Run: python main.py scan --target http://localhost:8000 --i-am-authorized
This example detector then probes one harmless path per scan.
"""
from __future__ import annotations

from aegis.core.models import FindingStatus, Severity
from aegis.core.registry import BaseDetector


class RobotsSitemapInfoDetector(BaseDetector):
    id = "plugin-robots-sitemap-info"
    name = "Robots/Sitemap Disclosure (plugin example)"
    category = "additional"
    description = (
        "Reports whether robots.txt declares sitemaps or disallowed paths — "
        "useful reconnaissance context for prioritizing manual review."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.INFO
    input_requirements = ["robots.txt reachable in crawl results"]
    fp_possibilities = ["robots.txt is a custom 200 error page"]
    tags = ["plugin", "passive", "recon"]

    async def detect(self, ctx):
        findings = []
        from urllib.parse import urljoin

        base = ctx.config.target.rstrip("/")
        response = await ctx.http.get(urljoin(base + "/", "robots.txt"))
        if response.status != 200 or "disallow" not in response.body.lower():
            return findings
        lines = [line for line in response.body.splitlines() if line.strip()][:10]
        findings.append(
            await self._report(ctx, "\n".join(lines))
        )
        return findings

    async def _report(self, ctx, excerpt):
        from ..detectors._helpers import attach_evidence, build_finding

        finding = build_finding(
            self,
            ctx,
            title="robots.txt declares crawl directives",
            description="robots.txt was found with Disallow/Sitemap directives; review them for hidden surface hints.",
            endpoint=ctx.config.target,
            confidence=0.9,
            status=FindingStatus.INFO,
            remediation="Ensure Disallow entries do not leak secret paths; keep security.txt alongside.",
        )
        attach_evidence(ctx, finding, description="robots.txt content", location=ctx.config.target, raw_excerpt=excerpt)
        return finding


DETECTORS = [RobotsSitemapInfoDetector]
