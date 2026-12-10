"""API security detectors (category H): GraphQL introspection (harmless, test
mode), documentation exposure, missing authentication indicators, versioning,
mass-assignment and error disclosure."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding


class GraphQLIntrospectionDetector(BaseDetector):
    id = "api-graphql-introspection"
    name = "GraphQL Introspection Enabled"
    category = "api-security"
    description = (
        "Sends the standard harmless introspection query to discovered GraphQL "
        "endpoints. Introspection exposes the full schema to any client and is "
        "a configuration weakness, not data exfiltration."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.CONFIRMED
    requires_test_mode = True
    input_requirements = ["GraphQL endpoint discovered", "test mode enabled"]
    references = ["https://graphql.org/learn/introspection/"]
    fp_possibilities = ["Introspection disabled only for unauthenticated users (check auth context)"]
    tags = ["active", "graphql", "config"]

    INTROSPECTION_QUERY = '{"query":"query AegisIntrospection { __schema { queryType { name } } }"}'

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_graphql:
                continue
            response = await ctx.http.request(
                "POST",
                endpoint.url,
                headers={"Content-Type": "application/json"},
                content=self.INTROSPECTION_QUERY,
            )
            if response.status == 0:
                continue
            body = response.body or ""
            if "__schema" in body and response.status == 200:
                finding = build_finding(
                    self,
                    ctx,
                    title=f"GraphQL introspection enabled at {endpoint.url}",
                    description="The endpoint answered a minimal introspection query, disclosing the schema to any client.",
                    endpoint=endpoint.url,
                    method="POST",
                    confidence=0.9,
                    status=FindingStatus.CONFIRMED,
                    remediation="Disable introspection in production or restrict it to authenticated developer roles.",
                )
                attach_evidence(ctx, finding, description="Introspection response contains __schema", location=endpoint.url, response=response, kind="graphql")
                findings.append(finding)
        return findings


class APIDocsExposureDetector(BaseDetector):
    id = "api-docs-exposure"
    name = "API Documentation Publicly Exposed"
    category = "api-security"
    description = "Interactive API documentation (Swagger/OpenAPI/GraphiQL) is reachable without authentication."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["endpoint inventory", "active probes (test mode)"]
    fp_possibilities = ["Docs intentionally public for a public API"]
    tags = ["passive", "api", "docs"]

    DOC_MARKERS = ("swagger", "openapi", "api-docs", "graphiql", "playground")

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower()
            if not any(m in path for m in self.DOC_MARKERS):
                continue
            if endpoint.status_code not in (200, None):
                continue
            key = endpoint.url
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"API documentation reachable: {endpoint.url}",
                    description=f"Documentation endpoint responded {endpoint.status_code or '200'} to the unauthenticated scanner.",
                    endpoint=endpoint.url,
                    confidence=0.6,
                    remediation="Protect docs with authentication, or confirm public exposure is intentional.",
                    metadata={"status": endpoint.status_code},
                )
            )
        return findings


class APIMissingAuthDetector(BaseDetector):
    id = "api-missing-auth"
    name = "API Endpoints Without Authentication Indicators"
    category = "api-security"
    description = (
        "API endpoints returned 200 to the unauthenticated scanner and no auth "
        "challenge was observed. Object-level checks are not inferred from this."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["endpoint inventory with status codes"]
    references = ["https://owasp.org/API-Security/"]
    fp_possibilities = ["Public API by design", "Auth enforced on non-GET methods"]
    tags = ["passive", "api", "auth"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_api or endpoint.status_code != 200:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"API endpoint returned data without authentication: {endpoint.url}",
                    description="Unauthenticated GET received HTTP 200 from an API route; verify this endpoint is intentionally public.",
                    endpoint=endpoint.url,
                    confidence=0.45,
                    remediation="Require authentication on non-public API routes; fail closed.",
                )
            )
        return findings[:20]


class APIVersioningDetector(BaseDetector):
    id = "api-versioning"
    name = "Insecure API Versioning Indicators"
    category = "api-security"
    description = "Multiple API major versions are simultaneously reachable, or API routes exist without any version prefix."
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["endpoint inventory"]
    fp_possibilities = ["Old versions intentionally maintained for compatibility"]
    tags = ["passive", "api"]

    async def detect(self, ctx):
        versioned: dict[str, list[str]] = {}
        unversioned: list[str] = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_api:
                continue
            match = re.search(r"/v(\d+)/", endpoint.url.lower())
            if match:
                versioned.setdefault(f"v{match.group(1)}", []).append(endpoint.url)
            elif re.search(r"/api/", endpoint.url.lower()):
                unversioned.append(endpoint.url)
        findings = []
        if len(versioned) > 1:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Multiple API versions reachable: {', '.join(sorted(versioned))}",
                    description="Older API versions often miss newer security controls. Verify deprecation policy.",
                    endpoint=ctx.config.target,
                    confidence=0.4,
                    remediation="Deprecate old versions; route legacy clients through maintained adapters.",
                    metadata={"versions": {k: len(v) for k, v in versioned.items()}},
                )
            )
        if len(unversioned) >= 3:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title="Unversioned API routes detected",
                    description=f"{len(unversioned)} /api/ routes carry no version segment; evolving them safely becomes harder.",
                    endpoint=ctx.config.target,
                    confidence=0.35,
                    remediation="Adopt explicit API versioning from the start.",
                )
            )
        return findings


class APIMassAssignmentDetector(BaseDetector):
    id = "api-mass-assignment-indicator"
    name = "Mass Assignment Risk Indicators"
    category = "api-security"
    description = (
        "Writable endpoints accept privilege-shaped fields (role, isAdmin, "
        "status) in their input surface. Manual testing required; the framework "
        "never submits crafted objects."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory"]
    references = ["https://owasp.org/API-Security/"]
    fp_possibilities = ["Server uses strict DTO binding (safe)"]
    tags = ["passive", "api", "manual"]

    PRIVILEGE_FIELDS = ("role", "isadmin", "is_admin", "permission", "group", "level", "status", "verified", "active", "balance")

    async def detect(self, ctx):
        findings = []
        for param in ctx.parameters:
            if param.source.value not in ("form", "json", "hidden"):
                continue
            if param.name.lower().replace("-", "_") not in self.PRIVILEGE_FIELDS:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Privilege-shaped input '{param.name}' accepted at {param.endpoint_url}",
                    description=f"Field '{param.name}' ({param.source.value}) resembles a server-side privilege attribute. Verify it is ignored or validated server-side.",
                    endpoint=param.endpoint_url,
                    method=param.method,
                    parameter=param.name,
                    confidence=0.4,
                    remediation="Use explicit DTOs/allowlists for input binding; ignore unknown fields.",
                )
            )
        return findings[:15]


class APIErrorDisclosureDetector(BaseDetector):
    id = "api-error-disclosure"
    name = "Verbose Errors in API Responses"
    category = "api-security"
    description = "API responses contain stack traces or internal exception details."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled JSON endpoints"]
    fp_possibilities = ["Debug mode only on non-production deployments"]
    tags = ["passive", "api", "errors"]

    TRACE_PATTERNS = (
        r"traceback \(most recent call last\)",
        r"at [a-z0-9_$.]+\([^)]*:\d+\)",
        r"exception in thread",
        r"file \"[^\"]+\.py\", line \d+",
    )

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if not (page.is_json or page.status in (0, 500)):
                continue
            lowered = page.body_excerpt.lower()
            for pattern in self.TRACE_PATTERNS:
                if re.search(pattern, lowered):
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Stack trace exposed in API response: {page.url}",
                            description=f"Response matches error pattern '{pattern}', leaking internal details.",
                            endpoint=page.url,
                            confidence=0.6,
                            remediation="Return generic error envelopes; log details server-side only.",
                        )
                    )
                    break
        return findings[:10]
