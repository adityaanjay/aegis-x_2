"""Dependency security detectors (category I): outdated/insecure frontend
libraries, exposed package metadata and dependency configuration hints."""
from __future__ import annotations

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import build_finding

# Small, verifiable set of well-known vulnerable version ceilings.
KNOWN_VULNERABLE = {
    "jquery": [("3.5.0", "XSS vulnerabilities fixed in 3.5.0 (CVE-2020-11022/11023 and earlier)")],
    "angular": [("1.8.0", "AngularJS 1.x sandbox escapes / template injection issues (EOL framework)")],
    "lodash": [("4.17.12", "Prototype pollution issues (CVE-2019-10744, CVE-2020-8203)")],
    "moment": [("2.29.2", "Path traversal in moment locale loading (CVE-2022-31129, CVE-2022-24785)")],
    "handlebars": [("4.7.7", "RCE-class template vulnerabilities in older versions (CVE-2021-23369)")],
}


class OutdatedFrontendLibrariesDetector(BaseDetector):
    id = "dependency-outdated-frontend"
    name = "Outdated Frontend Libraries"
    category = "dependencies"
    description = "Frontend libraries with known-vulnerable version ceilings were detected in served JavaScript."
    default_severity = Severity.LOW
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["JavaScript intelligence output"]
    references = ["https://owasp.org/www-project-dependency-check/"]
    fp_possibilities = ["Version regex matched documentation text rather than the library itself"]
    tags = ["passive", "dependencies", "version"]

    async def detect(self, ctx):
        findings = []
        seen: set[tuple[str, str]] = set()
        for intel in ctx.js_intel:
            for lib in intel.outdated_libraries:
                if not lib.get("outdated"):
                    continue
                key = (lib["library"], lib["version"])
                if key in seen:
                    continue
                seen.add(key)
                known = KNOWN_VULNERABLE.get(lib["library"], [])
                notes = "; ".join(note for ceiling, note in known if _lt(lib["version"], ceiling))
                severity = Severity.MEDIUM if known else Severity.INFO
                status = FindingStatus.CONFIRMED if known else FindingStatus.POTENTIAL
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"{lib['library']} {lib['version']} in use (outdated"
                        + (", known issues" if known else "") + ")",
                        description=(
                            f"Library '{lib['library']}' version {lib['version']} found in {intel.source_url}. "
                            + (f"Known issues: {notes}." if notes else "Version predates the recommended minimum; review the changelog.")
                        ),
                        endpoint=intel.source_url,
                        severity=severity,
                        status=status,
                        confidence=lib.get("confidence", 0.7),
                        remediation="Upgrade to a supported, patched version; pin dependencies and monitor advisories.",
                        metadata={"library": lib["library"], "version": lib["version"], "known_issues": notes or None},
                    )
                )
        return findings


class PackageMetadataDetector(BaseDetector):
    id = "dependency-package-metadata"
    name = "Exposed Package Metadata Files"
    category = "dependencies"
    description = "package.json / composer.json are publicly served, disclosing internal package structure and versions."
    default_severity = Severity.LOW
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["active probes (test mode)"]
    fp_possibilities = ["Intentionally published (e.g. a public npm package page)"]
    tags = ["passive", "dependencies", "metadata"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not (path.endswith("package.json") or path.endswith("composer.json")):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Package metadata exposed: {endpoint.url}",
                    description="Dependency manifest is publicly retrievable; it reveals internal package names and version pins.",
                    endpoint=endpoint.url,
                    confidence=0.8,
                    remediation="Do not deploy dependency manifests to the web root; strip them in the build pipeline.",
                )
            )
        return findings


class DependencyConfigDetector(BaseDetector):
    id = "dependency-config"
    name = "Insecure Dependency Configuration Indicators"
    category = "dependencies"
    description = "Client bundle data (e.g. integrity attributes missing on CDN scripts) suggest weak supply-chain controls."
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled HTML"]
    fp_possibilities = ["Scripts served same-origin with strict CSP (mitigation present)"]
    tags = ["passive", "supply-chain"]

    CDN_SCRIPT_RE = None  # compiled lazily

    async def detect(self, ctx):
        import re

        findings = []
        script_re = re.compile(r"<script[^>]+src=[\"']((?:https?:)?//[^\"']+)[\"'][^>]*>", re.IGNORECASE)
        checked_hosts: set[str] = set()
        for page in ctx.pages:
            if not page.is_html or page.status != 200:
                continue
            for match in script_re.finditer(page.body_excerpt):
                tag = match.group(0)
                src = match.group(1)
                if "integrity=" in tag:
                    continue
                host = src.split("/")[2] if "//" in src else "same-origin"
                if host in checked_hosts:
                    continue
                checked_hosts.add(host)
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Third-party script without Subresource Integrity (SRI): {host}",
                        description=f"Script from '{src[:100]}' lacks an integrity attribute; a CDN compromise injects scripts into your origin.",
                        endpoint=page.url,
                        confidence=0.5,
                        remediation="Add integrity=\"sha384-...\" crossorigin attributes, or self-host third-party scripts.",
                    )
                )
        return findings[:10]


def _lt(version: str, ceiling: str) -> bool:
    def parts(v: str) -> list[int]:
        out = [int(p) for p in "".join(c if c.isdigit() else " " for c in v).split()[:3]]
        while len(out) < 3:
            out.append(0)
        return out

    return parts(version) < parts(ceiling)
