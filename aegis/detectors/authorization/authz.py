"""Authorization security detectors (category E). Findings are risk indicators
that never access other users' accounts or data to confirm."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding


class IDORIndicatorDetector(BaseDetector):
    id = "idor-object-reference"
    name = "IDOR/BOLA Risk: Direct Object References"
    category = "authorization"
    description = (
        "Endpoints accept sequential or weakly-random object identifiers. "
        "Confirming IDOR requires a second account, so the framework flags "
        "these for manual authorization review instead of testing them."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "endpoint inventory"]
    references = ["https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control/"]
    fp_possibilities = ["Server enforces object ownership on every access"]
    tags = ["passive", "idor", "bola", "manual"]

    ID_PARAM_RE = re.compile(r"(?:^|_)(id|uid|guid|uuid|no|num|number)$", re.IGNORECASE)

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for param in ctx.parameters:
            if not self.ID_PARAM_RE.search(param.name):
                continue
            key = f"{param.endpoint_url}:{param.name}"
            if key in seen:
                continue
            seen.add(key)
            value = param.initial_value or ""
            sequential = value.isdigit()
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Direct object reference parameter '{param.name}' on {param.endpoint_url}",
                    description=(
                        f"Parameter '{param.name}' (source: {param.source.value}) carries an object identifier"
                        + (f" that looks sequential ('{value}')." if sequential else ".")
                        + " Manually verify per-user authorization; do not access other accounts."
                    ),
                    endpoint=param.endpoint_url,
                    method=param.method,
                    parameter=param.name,
                    confidence=0.4 if sequential else 0.3,
                    remediation="Enforce object-level authorization on every access; prefer opaque, non-guessable identifiers.",
                    metadata={"sequential": sequential},
                )
            )
        return findings[:25]


class BFLAIndicatorDetector(BaseDetector):
    id = "authorization-function-level"
    name = "BFLA Risk: Sensitive Function Endpoints"
    category = "authorization"
    description = (
        "Administrative or state-changing function endpoints were discovered. "
        "Function-level authorization must be verified manually per role."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["endpoint inventory"]
    fp_possibilities = ["Endpoints protected by server-side role checks"]
    tags = ["passive", "bfla", "manual"]

    SENSITIVE_PATHS = ("admin", "delete", "remove", "approve", "manage", "user/", "users", "roles", "invite", "export", "impersonate")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower()
            if not any(k in path for k in self.SENSITIVE_PATHS):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Sensitive function endpoint for manual BFLA review: {endpoint.url}",
                    description=f"Endpoint '{endpoint.url}' ({endpoint.method}) appears privileged; verify function-level authorization per role.",
                    endpoint=endpoint.url,
                    method=endpoint.method,
                    confidence=0.35,
                    remediation="Deny-by-default authorization on privileged functions; test each role.",
                )
            )
        return findings[:20]


class AdminEndpointExposureDetector(BaseDetector):
    id = "authorization-admin-exposure"
    name = "Administrative Interface Exposure"
    category = "authorization"
    description = (
        "Administrative interfaces were reachable during the scan with the "
        "unauthenticated scanner session. Exposure is verified from observed "
        "status codes only; no admin actions were performed."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled pages", "endpoint status codes"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = ["Admin requires auth on POST actions (GET pages only)"]
    tags = ["passive", "admin", "access-control"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_admin:
                continue
            if endpoint.status_code in (200, None) or endpoint.status_code == 0:
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Administrative endpoint reachable without credentials: {endpoint.url}",
                        description=f"Admin-classified endpoint returned status {endpoint.status_code or 'n/a'} to the unauthenticated scanner.",
                        endpoint=endpoint.url,
                        confidence=0.6 if endpoint.status_code == 200 else 0.35,
                        remediation="Require authentication + strong authorization; IP-allowlist admin surfaces; disable unused admin apps.",
                        metadata={"observed_status": endpoint.status_code},
                    )
                )
        return findings[:15]


class ExcessiveDataExposureDetector(BaseDetector):
    id = "authorization-excessive-data-exposure"
    name = "Excessive Data Exposure in API Responses"
    category = "authorization"
    description = (
        "JSON responses include sensitive-looking fields (passwords, hashes, "
        "tokens, secrets, internal IDs). Only field names are flagged; values "
        "are never extracted or reported."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JSON endpoints crawled"]
    references = ["https://owasp.org/API-Security/"]
    fp_possibilities = ["Fields are intentionally non-sensitive (e.g. booleans named similarly)"]
    tags = ["passive", "api", "data-exposure"]

    SENSITIVE_FIELD_RE = re.compile(
        r"['\"](\w*(?:password|passwd|pwd|secret|token|api[_-]?key|hash|salt|ssn|credit[_-]?card|card[_-]?number|cvv|private[_-]?key)\w*)['\"]\s*:",
        re.IGNORECASE,
    )

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if not page.is_json and '"password"' not in page.body_excerpt:
                continue
            fields = {m.group(1) for m in self.SENSITIVE_FIELD_RE.finditer(page.body_excerpt)}
            if not fields:
                continue
            finding = build_finding(
                self,
                ctx,
                title=f"Sensitive-looking fields in response from {page.url}",
                description=f"Response exposes fields: {', '.join(sorted(fields)[:12])}. Verify the API response schema hides non-required data.",
                endpoint=page.url,
                confidence=0.5,
                remediation="Return explicit response schemas (DTOs); never serialize raw domain objects.",
                metadata={"fields": sorted(fields)},
            )
            attach_evidence(ctx, finding, description="Sensitive field names (names only)", location=page.url, raw_excerpt=", ".join(sorted(fields)), kind="json")
            findings.append(finding)
        return findings[:20]


class PublicResourceExposureDetector(BaseDetector):
    id = "authorization-public-resource-exposure"
    name = "Publicly Accessible Sensitive Resource Indicators"
    category = "authorization"
    description = "Export/backup/report/download endpoints reachable unauthenticated are flagged for access-control review."
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["active probe results (test mode) or crawl data"]
    fp_possibilities = ["Resource intentionally public (e.g. public reports)"]
    tags = ["passive", "access-control"]

    RESOURCE_PATHS = ("export", "download", "backup", "dump", "report", "invoice", "statement", "archive")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower()
            if not any(k in path for k in self.RESOURCE_PATHS):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Resource endpoint flagged for access-control review: {endpoint.url}",
                    description="Export/download-style endpoint discovered; verify it requires authentication and object-level authorization.",
                    endpoint=endpoint.url,
                    method=endpoint.method,
                    confidence=0.35,
                    remediation="Authenticate resource access; validate ownership; sign URLs with short-lived scoped tokens.",
                )
            )
        return findings[:15]
