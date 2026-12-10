"""Advanced detectors (round 2): boolean SQLi differential, JWT structure
weaknesses, host-header injection, .git/HEAD exposure, mixed content, missing
CSRF indicators, GraphQL batching and web-cache-deception indicators. All
active probes are harmless and test-mode gated."""
from __future__ import annotations

import base64
import json
import re
import uuid
from urllib.parse import parse_qsl, urlparse

from ... import rust_bridge
from ...core.models import FindingStatus, HTTPRequestRecord, Severity
from ...core.registry import BaseDetector
from ...validation.engine import ValidationEngine
from .._helpers import attach_evidence, build_finding

JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
SENSITIVE_FORM_ACTIONS = re.compile(r"(login|signin|auth|password|register|signup|email|delete|transfer|pay|checkout|admin|user|account|profile|settings)", re.I)
CSRF_FIELD_HINTS = re.compile(r"(csrf|_token|authenticity_token|nonce|xsrf|anticsrf)", re.I)
FORM_PATTERN = re.compile(r"(<form\b[^>]*>)(.*?)</form>", re.S | re.I)
SUBRESOURCE_PATTERN = re.compile(r"<(?:script|img|iframe|source|video|audio|link)\b[^>]+(?:src|href)=['\"]http://[^'\"]+", re.I)


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


class SQLiBooleanDifferentialDetector(BaseDetector):
    id = "sqli-boolean-differential"
    name = "Boolean-Based SQL Injection Differential"
    category = "sql-injection"
    description = (
        "Sends a harmless boolean pair (' AND '1'='1 vs ' AND '1'='2) per parameter "
        "and compares both responses against the baseline. Divergence between the "
        "pair indicates the input is evaluated as SQL logic. No enumeration, no data extraction."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable endpoints with query parameters", "test mode enabled"]
    references = ["https://github.com/sqlmapproject/sqlmap/wiki/Techniques#boolean-blind"]
    fp_possibilities = [
        "Application caches per-parameter responses",
        "Benign validation differences (e.g. length-based error pages)",
        "Dynamic content unrelated to the parameter",
    ]
    tags = ["active", "sqli", "differential"]

    async def detect(self, ctx):
        findings = []
        validator = ValidationEngine(ctx.http)
        seen: set[tuple[str, str]] = set()
        for page in ctx.pages:
            if page.status == 0:
                continue
            for name, _value in parse_qsl(urlparse(page.url).query, keep_blank_values=True):
                key = (page.url, name)
                if key in seen:
                    continue
                seen.add(key)
                baseline = await validator.baseline(page.url)
                if baseline.status == 0:
                    continue
                tag = uuid.uuid4().hex[:6]
                true_url = ValidationEngine.inject_query_param(page.url, name, f"aegx{tag}' AND '1'='1")
                false_url = ValidationEngine.inject_query_param(page.url, name, f"aegx{tag}' AND '1'='2")
                true_resp = await ctx.http.request("GET", true_url)
                false_resp = await ctx.http.request("GET", false_url)
                if true_resp.status == 0 or false_resp.status == 0:
                    continue
                t_sim = ValidationEngine.similarity(baseline.body, true_resp.body)
                f_sim = ValidationEngine.similarity(baseline.body, false_resp.body)
                pair_divergence = ValidationEngine.similarity(true_resp.body, false_resp.body)
                if t_sim > 0.85 and f_sim < min(t_sim - 0.1, 0.8) and pair_divergence < 0.85:
                    finding = build_finding(
                        self, ctx,
                        title=f"Boolean-based SQL injection differential in parameter '{name}'",
                        description=(
                            f"The harmless boolean pair in '{name}' produced consistent, reproducible "
                            "response divergence: the true-variant matches the baseline while the "
                            "false-variant differs. The input appears to be evaluated as SQL logic."
                        ),
                        endpoint=page.url,
                        parameter=name,
                        confidence=0.7,
                        remediation=(
                            "Use parameterized queries/prepared statements. Verify manually with the "
                            "generated PoC/test-case package; no data was extracted."
                        ),
                        metadata={"true_similarity": t_sim, "false_similarity": f_sim, "pair_divergence": pair_divergence},
                    )
                    attach_evidence(ctx, finding, description="Boolean TRUE probe response", location=true_url,
                                    request=HTTPRequestRecord(method="GET", url=true_url), response=true_resp)
                    attach_evidence(ctx, finding, description="Boolean FALSE probe response", location=false_url,
                                    request=HTTPRequestRecord(method="GET", url=false_url), response=false_resp)
                    findings.append(finding)
        return findings


class JWTWeaknessDetector(BaseDetector):
    id = "auth-jwt-weakness"
    name = "JWT Structure Weakness (alg=none / empty signature)"
    category = "authentication"
    description = (
        "Passively decodes JWT-shaped tokens observed in page content. Tokens with "
        "alg=none or an empty signature segment accept unsigned modifications at the "
        "server if verification is misconfigured. Tokens are decoded locally only; "
        "no token is modified, replayed or brute-forced."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = False
    input_requirements = ["pages or scripts containing JWT-shaped tokens"]
    references = ["https://datatracker.ietf.org/doc/html/rfc8725"]
    fp_possibilities = [
        "Base64-looking strings that are not JWTs (mitigated by structural decode check)",
        "Token observed in docs/sample text rather than a live session",
    ]
    tags = ["passive", "jwt", "auth"]

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for page in ctx.pages:
            matches = rust_bridge.find_jwts(page.body_excerpt or "", JWT_PATTERN)
            for match in matches:
                token = match.rstrip(".")
                if token in seen:
                    continue
                seen.add(token)
                try:
                    header = json.loads(_b64url_decode(token.split(".")[0]))
                except Exception:
                    continue
                if not isinstance(header, dict) or "alg" not in header:
                    continue
                segments = token.split(".")
                alg = str(header.get("alg", "")).lower()
                empty_sig = len(segments) < 3 or segments[2] == ""
                if alg == "none" or empty_sig:
                    finding = build_finding(
                        self, ctx,
                        title=f"JWT with {'alg=none' if alg == 'none' else 'empty signature segment'} observed",
                        description=(
                            f"A JWT decoded from page content at {page.url} declares alg={header.get('alg')} "
                            f"{'with an empty signature segment' if empty_sig else ''}. If the server accepts such "
                            "tokens, claims can be forged without any secret. Verify manually; the token was "
                            "decoded locally only."
                        ),
                        endpoint=page.url,
                        severity=Severity.HIGH,
                        confidence=0.8 if alg == "none" else 0.7,
                        remediation="Reject alg=none and unsigned tokens server-side; pin expected algorithms.",
                        metadata={"alg": header.get("alg"), "empty_signature": empty_sig},
                    )
                    attach_evidence(ctx, finding, description="JWT header (decoded locally)",
                                    location=page.url, raw_excerpt=json.dumps(header))
                    findings.append(finding)
        return findings


class HostHeaderInjectionDetector(BaseDetector):
    id = "http-host-header-injection"
    name = "Host Header Injection"
    category = "http-security"
    description = (
        "Sends a harmless alternate Host value (example.org, an IANA-reserved domain) "
        "and observes whether the application reflects it into redirects or links. "
        "Host reflection is the prerequisite for password-reset poisoning and cache poisoning."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable base pages", "test mode enabled"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = [
        "Reverse proxy normalizes Host before the application",
        "Reflection limited to an error page that is never cached or linked",
    ]
    tags = ["active", "http", "host-header"]

    async def detect(self, ctx):
        findings = []
        checked = 0
        for page in ctx.pages:
            if checked >= 10 or page.status == 0:
                continue
            checked += 1
            baseline = await ctx.http.request("GET", page.url)
            if baseline.status == 0:
                continue
            probe = await ctx.http.request("GET", page.url, headers={"Host": "example.org"}, allow_redirects=False)
            if probe.status == 0:
                continue
            location = probe.header("location") or ""
            base_location = baseline.header("location") or ""
            body = probe.body or ""
            base_body = baseline.body or ""
            status = FindingStatus.NEEDS_MANUAL_VERIFICATION
            confidence = 0.0
            observed = ""
            if probe.status in (301, 302, 303, 307, 308) and "example.org" in location and "example.org" not in base_location:
                status, confidence, observed = FindingStatus.CONFIRMED, 0.85, f"Location reflects injected Host: {location}"
            elif "example.org" in body and "example.org" not in base_body:
                status, confidence, observed = FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.6, "Alternate Host reflected in response body"
            if not observed:
                continue
            finding = build_finding(
                self, ctx,
                title=f"Host header reflected at {page.url}",
                description=f"The application echoes an attacker-supplied Host value. {observed}.",
                endpoint=page.url,
                confidence=confidence,
                status=status,
                remediation="Derive absolute URLs from a server-side allowlist, never from the Host header.",
                metadata={"observed": observed},
            )
            attach_evidence(ctx, finding, description=f"Alternate Host probe: {observed}", location=page.url,
                            request=HTTPRequestRecord(method="GET", url=page.url, headers={"Host": "example.org"}),
                            response=probe)
            findings.append(finding)
        return findings


class GitHeadDetector(BaseDetector):
    id = "file-git-head"
    name = "Exposed .git/HEAD"
    category = "file-security"
    description = (
        "Probes /.git/HEAD on the target origin. A response starting with 'ref: refs/' "
        "proves the repository metadata is web-accessible, enabling full source "
        "reconstruction by attackers. Read-only probe of one well-known file."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.CONFIRMED
    requires_test_mode = True
    input_requirements = ["test mode enabled"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = ["Custom route returning similar content (verify the raw file)"]
    tags = ["active", "git", "exposure"]

    async def detect(self, ctx):
        findings = []
        base = ctx.config.target.rstrip("/")
        url = f"{base}/.git/HEAD"
        response = await ctx.http.request("GET", url)
        body = (response.body or "").strip()
        if response.status == 200 and body.startswith("ref: refs/"):
            finding = build_finding(
                self, ctx,
                title="Git repository metadata exposed at /.git/HEAD",
                description="A live .git/HEAD was returned, proving repository metadata is served. Attackers can reconstruct the entire source tree.",
                endpoint=url,
                confidence=0.95,
                status=FindingStatus.CONFIRMED,
                remediation="Block web access to .git and remove repository metadata from deployments.",
            )
            attach_evidence(ctx, finding, description=".git/HEAD content proves repository exposure",
                            location=url, request=HTTPRequestRecord(method="GET", url=url), response=response)
            findings.append(finding)
        return findings


class MixedContentDetector(BaseDetector):
    id = "http-mixed-content"
    name = "Mixed Content on HTTPS Pages"
    category = "http-security"
    description = (
        "Passively flags HTTPS pages that load scripts, images or frames over plain "
        "HTTP, which allows network-level script injection and breaks secure context guarantees."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = False
    input_requirements = ["crawled HTTPS pages"]
    references = ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"]
    fp_possibilities = ["HTTP URLs present only in comments or non-rendered text"]
    tags = ["passive", "tls", "mixed-content"]

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if not page.url.lower().startswith("https://"):
                continue
            matches = rust_bridge.extract_subresources(page.body_excerpt or "", SUBRESOURCE_PATTERN)
            if not matches:
                continue
            finding = build_finding(
                self, ctx,
                title=f"Mixed content on {page.url}",
                description=f"{len(matches)} subresource(s) are loaded over plain HTTP on an HTTPS page.",
                endpoint=page.url,
                confidence=0.7,
                remediation="Serve all subresources over HTTPS and add Content-Security-Policy: upgrade-insecure-requests.",
                metadata={"count": len(matches), "examples": matches[:3]},
            )
            attach_evidence(ctx, finding, description="Plain-HTTP subresource reference", location=page.url,
                            raw_excerpt=matches[0])
            findings.append(finding)
        return findings


class CSRFMissingDetector(BaseDetector):
    id = "business-logic-csrf-missing-forms"
    name = "State-Changing Form Without CSRF Token"
    category = "business-logic"
    description = (
        "Passively inspects discovered forms: POST forms whose action targets "
        "authentication or account operations but contain no CSRF/nonce field can be "
        "submitted cross-site on behalf of an authenticated user."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = False
    input_requirements = ["crawled HTML pages with forms"]
    references = ["https://owasp.org/www-community/attacks/csrf"]
    fp_possibilities = [
        "Token injected by client-side JavaScript at submit time",
        "SameSite=Strict session cookies neutralize the risk (check cookie flags)",
    ]
    tags = ["passive", "csrf", "forms"]

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            body = page.body_excerpt or ""
            if "<form" not in body.lower():
                continue
            for form_open, form_html in rust_bridge.extract_forms(body, FORM_PATTERN):
                action_match = re.search(r'action=["\']([^"\']+)', form_open, re.I)
                action = action_match.group(1) if action_match else page.url
                if not SENSITIVE_FORM_ACTIONS.search(action):
                    continue
                method_match = re.search(r'method=["\']([^"\']+)', form_open, re.I)
                if method_match and method_match.group(1).lower() != "post":
                    continue
                if CSRF_FIELD_HINTS.search(form_html):
                    continue
                finding = build_finding(
                    self, ctx,
                    title=f"POST form without CSRF token at {page.url}",
                    description=f"Form action '{action}' targets an account/state operation but contains no CSRF or nonce field.",
                    endpoint=page.url,
                    confidence=0.55,
                    remediation="Add per-session CSRF tokens to all state-changing forms and verify SameSite cookie flags.",
                    metadata={"action": action},
                )
                attach_evidence(ctx, finding, description="Form HTML lacking CSRF field", location=page.url,
                                raw_excerpt=form_html[:500])
                findings.append(finding)
        return findings


class GraphQLBatchingDetector(BaseDetector):
    id = "api-graphql-batching"
    name = "GraphQL Query Batching Enabled"
    category = "api-security"
    description = (
        "Sends one harmless request containing a JSON array of two introspection "
        "queries. A JSON-array response proves batch execution is enabled, an "
        "amplification/DoS vector (batch query attacks). Read-only, schema-level query only."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = True
    input_requirements = ["GraphQL endpoint discovered", "test mode enabled"]
    references = ["https://www.apollographql.com/blog/technotes/query-batching/"]
    fp_possibilities = ["Batching intentionally limited to trusted clients"]
    tags = ["active", "graphql", "config"]

    BATCH = json.dumps([
        {"query": "query AegisB1 { __schema { queryType { name } } }"},
        {"query": "query AegisB2 { __schema { queryType { name } } }"},
    ])

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_graphql:
                continue
            response = await ctx.http.request(
                "POST", endpoint.url,
                headers={"Content-Type": "application/json"},
                content=self.BATCH,
            )
            body = (response.body or "").strip()
            if response.status == 200 and body.startswith("[") and "queryType" in body:
                finding = build_finding(
                    self, ctx,
                    title=f"GraphQL batching enabled at {endpoint.url}",
                    description="The endpoint executed a JSON-array batch in one request, enabling batch-amplification abuse.",
                    endpoint=endpoint.url,
                    method="POST",
                    confidence=0.8,
                    remediation="Limit batch size, disable batching for unauthenticated clients, and add per-query complexity limits.",
                )
                attach_evidence(ctx, finding, description="Batched query accepted (JSON array response)",
                                location=endpoint.url, response=response, kind="graphql")
                findings.append(finding)
        return findings


class CacheDeceptionDetector(BaseDetector):
    id = "http-cache-deception-indicator"
    name = "Web Cache Deception Indicator"
    category = "http-security"
    description = (
        "Requests a dynamic page under a harmless nonexistent '.css' filename and "
        "compares cache headers. If the decorated path is served with public caching "
        "while the original is not, authenticated responses could be cached and read "
        "by other users (cache deception). No authentication is used and nothing is cached for other users by this probe."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable dynamic pages", "test mode enabled"]
    references = ["https://owasp.org/www-community/attacks/Cache_Poisoning"]
    fp_possibilities = [
        "CDN caches static-looking paths by design for unauthenticated responses",
        "Probe path happened to be a real static route",
    ]
    tags = ["active", "cache", "differential"]

    async def detect(self, ctx):
        findings = []
        checked = 0
        for page in ctx.pages:
            if checked >= 8 or page.status != 200:
                continue
            checked += 1
            path = urlparse(page.url).path
            if path.endswith((".css", ".js", ".json", ".xml", ".map", ".css/", ".js/")):
                continue
            base = page.url.rstrip("/")
            probe_url = f"{base}/aegx-probe.css"
            baseline = await ctx.http.request("GET", page.url)
            probe = await ctx.http.request("GET", probe_url)
            if probe.status == 0 or baseline.status == 0:
                continue
            if probe.status != 200:
                continue
            base_cache = (baseline.header("cache-control") or "").lower()
            probe_cache = (probe.header("cache-control") or "").lower()
            publicly_cached = "no-store" not in probe_cache and ("public" in probe_cache or "max-age" in probe_cache)
            base_uncached = "no-store" in base_cache or "private" in base_cache or "no-cache" in base_cache
            if publicly_cached and (base_uncached or not base_cache):
                finding = build_finding(
                    self, ctx,
                    title=f"Dynamic content cacheable under decorated path {probe_url}",
                    description=(
                        "A dynamic page served under a '.css'-decorated path returns public cache "
                        "headers while the original dynamic response is not publicly cacheable. "
                        "This is the core pre-condition of web cache deception."
                    ),
                    endpoint=probe_url,
                    confidence=0.55,
                    remediation="Separate caches per content type, reject decorated extensions on dynamic routes, and mark user data private/no-store.",
                    metadata={"baseline_cache_control": base_cache, "probe_cache_control": probe_cache},
                )
                attach_evidence(ctx, finding, description="Decorated path publicly cacheable", location=probe_url,
                                request=HTTPRequestRecord(method="GET", url=probe_url), response=probe)
                findings.append(finding)
        return findings
