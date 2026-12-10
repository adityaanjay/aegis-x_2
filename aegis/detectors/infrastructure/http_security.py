"""HTTP security detectors (category F): security headers, CSP strength, CORS,
clickjacking, open-redirect indicators, method configuration, cache-control,
information disclosure, directory listing, debug endpoints, transport and
host-header configuration."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding

HEADER_REMEDIATION = "Set the header on every response (including errors) at the edge or framework layer."


def _response_headers_map(ctx) -> dict[str, dict[str, str]]:
    return ctx.response_headers


class MissingSecurityHeadersDetector(BaseDetector):
    id = "http-security-headers"
    name = "Missing HTTP Security Headers"
    category = "http-security"
    description = (
        "Baseline hardening headers are absent. Each missing header is a "
        "low-severity configuration weakness that combines with other issues."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["response headers"]
    references = ["https://owasp.org/www-project-secure-headers/"]
    fp_possibilities = ["Header set only on specific routes"]
    tags = ["passive", "headers", "config"]

    REQUIRED = {
        "content-security-policy": "Defines script/style origins; primary XSS mitigation.",
        "strict-transport-security": "Forces HTTPS for future visits (HSTS).",
        "x-content-type-options": "Prevents MIME-type sniffing (set to nosniff).",
        "referrer-policy": "Limits referrer leakage to third parties.",
        "permissions-policy": "Restricts powerful browser features.",
    }

    async def detect(self, ctx):
        findings = []
        checked_hosts: set[str] = set()
        for url, headers in _response_headers_map(ctx).items():
            host = re.sub(r"^https?://([^/]+).*$", r"\1", url)
            if host in checked_hosts or not headers:
                continue
            checked_hosts.add(host)
            missing = [h for h in self.REQUIRED if h not in headers]
            if not missing or len(checked_hosts) > 3:
                continue
            finding = build_finding(
                self,
                ctx,
                title=f"Missing security headers on {host}: {len(missing)} absent",
                description="Missing: " + ", ".join(missing) + ".",
                endpoint=url,
                confidence=0.9,
                remediation="; ".join(f"{h}: {desc}" for h, desc in ((m, self.REQUIRED[m]) for m in missing)),
                metadata={"missing": missing},
            )
            attach_evidence(ctx, finding, description="Observed response headers", location=url, raw_excerpt="\n".join(f"{k}: {v}" for k, v in sorted(headers.items())[:20]))
            findings.append(finding)
        return findings


class CSPWeaknessDetector(BaseDetector):
    id = "http-csp-weak"
    name = "Weak Content-Security-Policy"
    category = "http-security"
    description = "A CSP is present but allows unsafe inline/eval or wildcard sources, neutralizing most XSS protection."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["response headers"]
    references = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy"]
    fp_possibilities = ["Nonce/hash-based policy flagged by the regex (re-verify)"]
    tags = ["passive", "headers", "csp"]

    WEAK_PATTERNS = [
        (r"unsafe-inline", "'unsafe-inline' permits inline scripts"),
        (r"unsafe-eval", "'unsafe-eval' permits eval-like APIs"),
        (r"default-src\s*\*", "wildcard default-src"),
        (r"script-src\s*[^;]*\*", "wildcard script sources"),
    ]

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for url, headers in _response_headers_map(ctx).items():
            csp = headers.get("content-security-policy", "")
            if not csp:
                continue
            host = url.split("/")[2] if "://" in url else url
            if host in seen:
                continue
            seen.add(host)
            issues = [note for pattern, note in self.WEAK_PATTERNS if re.search(pattern, csp, re.IGNORECASE)]
            if issues:
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Weak CSP on {host}: {'; '.join(issues)}",
                        description=f"CSP observed: {csp[:200]}",
                        endpoint=url,
                        confidence=0.7,
                        remediation="Use nonce- or hash-based script policies; remove unsafe-inline/unsafe-eval and wildcards.",
                        metadata={"issues": issues, "csp": csp[:500]},
                    )
                )
        return findings


class CORSMisconfigurationDetector(BaseDetector):
    id = "http-cors-misconfiguration"
    name = "CORS Misconfiguration"
    category = "http-security"
    description = (
        "Reflects an arbitrary attacker Origin in Access-Control-Allow-Origin "
        "(optionally with credentials), allowing any site to read responses. "
        "Passive observations plus a harmless single echo-probe per host."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable endpoint", "test mode enabled"]
    references = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"]
    fp_possibilities = ["Origin allowlist includes only trusted partner domains (verify list)"]
    tags = ["active", "cors", "headers"]

    EVIL_ORIGIN = "https://cors-probe.aegis-invalid.example"

    async def detect(self, ctx):
        findings = []
        probed: set[str] = set()
        for page in ctx.pages:
            if page.status == 0 or page.url in probed:
                continue
            probed.add(page.url)
            response = await ctx.http.get(page.url, headers={"Origin": self.EVIL_ORIGIN})
            acao = response.header("access-control-allow-origin") or ""
            acac = response.header("access-control-allow-credentials") or ""
            reflected = acao == self.EVIL_ORIGIN
            wildcard_with_credentials = acao == "*" and acac.lower() == "true"
            if not reflected and not wildcard_with_credentials:
                continue
            finding = build_finding(
                self,
                ctx,
                title=f"CORS reflects arbitrary origin on {page.url}",
                description=(
                    f"Origin '{self.EVIL_ORIGIN}' echoed in Access-Control-Allow-Origin"
                    + (" with credentials allowed." if acac.lower() == "true" else ".")
                ),
                endpoint=page.url,
                confidence=0.8 if acac.lower() == "true" else 0.6,
                remediation="Validate Origin against a strict allowlist; never combine credentials with reflection or '*'.",
            )
            attach_evidence(ctx, finding, description="CORS echo probe", location=page.url, response=response)
            findings.append(finding)
        return findings[:10]


class ClickjackingDetector(BaseDetector):
    id = "http-clickjacking"
    name = "Clickjacking Protection Missing"
    category = "http-security"
    description = "Neither Content-Security-Policy frame-ancestors nor X-Frame-Options protects pages from framing."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["response headers", "HTML pages"]
    references = ["https://owasp.org/www-community/attacks/Clickjacking"]
    fp_possibilities = ["Page has no state-changing controls (low impact)"]
    tags = ["passive", "headers", "clickjacking"]

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for page in ctx.pages:
            if not page.is_html or page.status != 200:
                continue
            host = page.url.split("/")[2] if "://" in page.url else page.url
            if host in seen:
                continue
            seen.add(host)
            headers = ctx.response_headers.get(page.url, {})
            if "x-frame-options" in headers:
                continue
            csp = headers.get("content-security-policy", "")
            if "frame-ancestors" in csp:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Clickjacking protection missing on {host}",
                    description="No X-Frame-Options header and no CSP frame-ancestors directive observed.",
                    endpoint=page.url,
                    confidence=0.8,
                    remediation="Send CSP frame-ancestors 'self' (or X-Frame-Options: SAMEORIGIN/DENY).",
                )
            )
        return findings


class OpenRedirectIndicatorDetector(BaseDetector):
    id = "http-open-redirect"
    name = "Open Redirect Risk Indicators"
    category = "http-security"
    description = (
        "Redirect-taking parameters were observed and redirect responses are "
        "issued by the application. Manual verification: supply an external "
        "allowlisted marker host and confirm the Location header."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "redirect observations"]
    references = ["https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet"]
    fp_possibilities = ["Redirect target validated against an allowlist"]
    tags = ["passive", "redirect", "manual"]

    REDIRECT_PARAMS = ("next", "redirect", "return", "returnto", "goto", "url", "dest", "destination", "continue", "r", "back", "callback")

    async def detect(self, ctx):
        findings = []
        for param in ctx.parameters:
            if param.name.lower() not in self.REDIRECT_PARAMS:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Redirect parameter '{param.name}' flagged for open-redirect review",
                    description=f"Parameter '{param.name}' on {param.endpoint_url} controls a redirect target. Verify server-side allowlisting.",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=0.45,
                    remediation="Validate redirect targets against a strict same-site allowlist; prefer relative paths with server-side mapping.",
                )
            )
        return findings[:15]


class DirectoryListingDetector(BaseDetector):
    id = "http-directory-listing"
    name = "Directory Listing Enabled"
    category = "http-security"
    description = "Web server returns auto-index pages listing directory contents."
    default_severity = Severity.LOW
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["crawled pages"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = ["Application page literally titled 'Index of' (rare)"]
    tags = ["passive", "listing"]

    async def detect(self, ctx):
        findings = []
        candidates = [(p.url, p.body_excerpt, p.url) for p in ctx.pages if p.status == 200]
        if ctx.config.test_mode:
            for endpoint in ctx.endpoints:
                if endpoint.status_code == 200 and endpoint.discovered_via == "active-probe" and not any(u == endpoint.url for u, _b, _l in candidates):
                    fetched = await ctx.http.get(endpoint.url)
                    if fetched.status == 200:
                        candidates.append((endpoint.url, fetched.body, endpoint.url))
        for url, body_excerpt, location in candidates:
            body = body_excerpt.lower()
            if "<title>index of /" in body or ("<h1>index of" in body and "parent directory" in body):
                finding = build_finding(
                    self,
                    ctx,
                    title=f"Directory listing exposed: {url}",
                    description="Response is an auto-index page listing directory contents.",
                    endpoint=url,
                    confidence=0.9,
                    status=FindingStatus.CONFIRMED,
                    remediation="Disable autoindex; return 403/404 for directory paths.",
                )
                attach_evidence(ctx, finding, description="Auto-index marker in body", location=location, raw_excerpt=body_excerpt[:400])
                findings.append(finding)
        return findings


class InformationDisclosureDetector(BaseDetector):
    id = "http-info-disclosure"
    name = "Server Information Disclosure"
    category = "http-security"
    description = "Server/X-Powered-By headers or generator meta tags disclose software and versions to attackers."
    default_severity = Severity.INFO
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["response headers", "HTML pages"]
    fp_possibilities = ["Version string obfuscated/proxied"]
    tags = ["passive", "disclosure"]

    DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-drupal-cache")

    async def detect(self, ctx):
        findings = []
        seen: set[tuple[str, str]] = set()
        for url, headers in _response_headers_map(ctx).items():
            for header in self.DISCLOSURE_HEADERS:
                value = headers.get(header)
                if not value:
                    continue
                key = (url.split("/")[2] if "://" in url else url, header)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Information disclosure via '{header}' header",
                        description=f"Header '{header}: {value[:100]}' discloses server technology details.",
                        endpoint=url,
                        confidence=0.9,
                        status=FindingStatus.CONFIRMED,
                        remediation="Remove or genericize version-revealing headers.",
                        metadata={"header": header, "value": value[:100]},
                    )
                )
        return findings[:10]


class VerboseErrorsDetector(BaseDetector):
    id = "http-verbose-errors"
    name = "Verbose Error Pages"
    category = "http-security"
    description = "Error responses expose stack traces, paths or framework internals."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled responses"]
    fp_possibilities = ["Errors only occur for genuinely malformed requests"]
    tags = ["passive", "errors"]

    ERROR_PATTERNS = [
        (r"traceback \(most recent call last\)", "Python traceback"),
        (r"file \"[^\"]+\.py\", line \d+", "Python source path"),
        (r"at [\w$.]+\([\w.]+\.java:\d+\)", "Java stack frame"),
        (r"fatal error: .+ in \S+\.php on line \d+", "PHP fatal error with path"),
        (r"warning: [^<]{5,80} in \S+\.php on line \d+", "PHP warning with path"),
        (r"system\.\w+exception", ".NET exception"),
        (r"django debug page|you're seeing this error because debug\s*=\s*true", "Django debug page"),
    ]

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if page.status == 0:
                continue
            lowered = page.body_excerpt.lower()
            for pattern, label in self.ERROR_PATTERNS:
                if re.search(pattern, lowered):
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Verbose error page ({label}) at {page.url}",
                            description=f"Response status {page.status} contains {label} details.",
                            endpoint=page.url,
                            confidence=0.7,
                            remediation="Enable generic error pages; disable debug mode in production.",
                        )
                    )
                    break
        return findings[:10]


class DebugEndpointDetector(BaseDetector):
    id = "http-debug-endpoint-exposure"
    name = "Debug/Diagnostic Endpoint Exposure"
    category = "http-security"
    description = "Diagnostic endpoints (actuator, phpinfo, server-status, /debug) returned 200 without authentication."
    default_severity = Severity.HIGH
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["active probe results (test mode)", "endpoint inventory"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = ["Endpoint protected at network level (evidenced only if probed)"]
    tags = ["passive", "debug", "config"]

    DEBUG_PATHS = ("actuator/env", "actuator/heapdump", "phpinfo.php", "info.php", "server-status", "debug/vars", "_profiler/", "trace.axd", "elmah.axd")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if not any(dp.rstrip("/") in path for dp in self.DEBUG_PATHS):
                continue
            if endpoint.status_code != 200:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Diagnostic endpoint exposed: {endpoint.url}",
                    description=f"Diagnostic endpoint returned 200 to the unauthenticated scanner (discovered via {endpoint.discovered_via}).",
                    endpoint=endpoint.url,
                    confidence=0.85,
                    remediation="Disable diagnostic endpoints in production or require authentication + network allowlisting.",
                    metadata={"discovered_via": endpoint.discovered_via},
                )
            )
        return findings


class HTTPMethodConfigDetector(BaseDetector):
    id = "http-method-misconfiguration"
    name = "HTTP Method Configuration Weaknesses"
    category = "http-security"
    description = (
        "OPTIONS reveals permissive method sets or TRACE remains enabled — "
        "both expand attack surface. Harmless OPTIONS/TRACE probes only."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = True
    input_requirements = ["reachable root endpoint", "test mode enabled"]
    fp_possibilities = ["Gateway strips dangerous methods upstream"]
    tags = ["active", "methods", "config"]

    async def detect(self, ctx):
        findings = []
        target = ctx.config.target
        options = await ctx.http.request("OPTIONS", target)
        allow = options.header("allow") or options.header("access-control-allow-methods") or ""
        if options.status in (200, 204) and allow:
            dangerous = [m for m in ("TRACE", "TRACK", "CONNECT", "PUT", "DELETE") if re.search(rf"\b{m}\b", allow, re.IGNORECASE)]
            if dangerous:
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Permissive HTTP methods advertised: {', '.join(dangerous)}",
                        description=f"Allow header announces: {allow[:120]}",
                        endpoint=target,
                        confidence=0.6,
                        remediation="Disable unused/dangerous methods at the web server.",
                    )
                )
        trace = await ctx.http.request("TRACE", target)
        if trace.status == 200 and "trace" in (trace.body or "").lower()[:200]:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title="TRACE method enabled (Cross-Site Tracing surface)",
                    description="TRACE request returned 200.",
                    endpoint=target,
                    confidence=0.8,
                    remediation="Disable TRACE at the server (TraceEnable off / TraceEnable=false).",
                )
            )
        return findings


class CacheControlDetector(BaseDetector):
    id = "http-cache-control-weakness"
    name = "Cache-Control Weakness on Sensitive Pages"
    category = "http-security"
    description = "Authentication/profile pages lack no-store directives, allowing shared-cache retention of private content."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["response headers on auth pages"]
    fp_possibilities = ["No sensitive content rendered on the page"]
    tags = ["passive", "cache", "headers"]

    async def detect(self, ctx):
        findings = []
        auth_pages = [e for e in ctx.endpoints if e.is_auth_page or e.is_admin]
        for endpoint in auth_pages[:10]:
            headers = ctx.response_headers.get(endpoint.url, {})
            cache = headers.get("cache-control", "")
            if "no-store" in cache.lower() or "private" in cache.lower():
                continue
            if endpoint.status_code not in (200, None):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Sensitive page without no-store: {endpoint.url}",
                    description=f"Cache-Control is '{cache or 'absent'}' on an authentication/admin page.",
                    endpoint=endpoint.url,
                    confidence=0.5,
                    remediation="Send Cache-Control: no-store on all authenticated responses.",
                )
            )
        return findings


class InsecureTransportDetector(BaseDetector):
    id = "http-insecure-transport"
    name = "Insecure Transport (Plain HTTP Target)"
    category = "http-security"
    description = "The target is served over plain HTTP; all traffic including credentials is observable on-path."
    default_severity = Severity.HIGH
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["target scheme"]
    fp_possibilities = ["HTTP endpoint exists solely to redirect to HTTPS (verify redirect behavior)"]
    tags = ["passive", "transport", "tls"]

    async def detect(self, ctx):
        if not ctx.config.target.startswith("http://"):
            return []
        response = ctx.response_headers.get(ctx.config.target, {})
        location = response.get("location", "")
        redirected_to_https = location.startswith("https://")
        return [
            build_finding(
                self,
                ctx,
                title="Target reachable over plain HTTP",
                description=(
                    "Primary target uses HTTP."
                    + (" It redirects to HTTPS — verify HSTS and direct-HTTPS enforcement." if redirected_to_https else " No HTTPS redirect observed in the initial response.")
                ),
                endpoint=ctx.config.target,
                confidence=0.9,
                remediation="Serve over TLS 1.2+; redirect HTTP->HTTPS; add HSTS with preload.",
                metadata={"redirects_to_https": redirected_to_https},
            )
        ]


class HostHeaderConfigDetector(BaseDetector):
    id = "http-host-header-config"
    name = "Host Header Handling Weakness"
    category = "http-security"
    description = (
        "A harmless marker Host header changes the response (reflected in body "
        "or redirects), indicating password-reset poisoning/cache-key risks. "
        "Marker domain only; no interaction with the marker host occurs."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable target", "test mode enabled"]
    references = ["https://portswigger.net/web-security/host-header"]
    fp_possibilities = ["Virtual host serves default site for unknown hosts (benign)"]
    tags = ["active", "host-header", "differential"]

    MARKER_HOST = "aegis-marker.invalid"

    async def detect(self, ctx):
        target = ctx.config.target
        baseline = await ctx.http.get(target)
        if baseline.status == 0:
            return []
        probe = await ctx.http.get(target, headers={"Host": self.MARKER_HOST})
        reflected = self.MARKER_HOST in (probe.body or "")
        location = probe.header("location") or ""
        redirect_to_marker = self.MARKER_HOST in location
        if not reflected and not redirect_to_marker:
            return []
        findings = [
            build_finding(
                self,
                ctx,
                title="Host header influences response (poisoning risk indicator)",
                description="Response body reflects the attacker-chosen Host value." if reflected else f"Redirect Location follows attacker Host: {location[:120]}",
                endpoint=target,
                confidence=0.7,
                remediation="Bind routing to a fixed server-side allowlist of Host values; never use the Host header to build links.",
            )
        ]
        return findings
