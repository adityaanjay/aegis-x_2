"""Server-side vulnerability detectors (category C): SSRF, LFI/RFI, path
traversal, template injection, command injection, LDAP/XPath injection, XXE,
unsafe deserialization, CRLF injection and request-smuggling configuration
indicators. Passive where possible; the one active probe (template math marker)
is arithmetic-only and gated behind test mode."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding, successful_pages


def _params_of(ctx):
    """Yield (page_or_endpoint_url, name, source) for every known parameter."""
    seen = set()
    for param in ctx.parameters:
        key = (param.endpoint_url, param.name, param.source.value)
        if key in seen:
            continue
        seen.add(key)
        yield param.endpoint_url, param.name, param.source.value


def _matching_params(ctx, keywords) -> list:
    result = []
    for param in ctx.parameters:
        lname = param.name.lower()
        if any(kw in lname for kw in keywords):
            result.append(param)
    return result


class SSRFOutboundFetchDetector(BaseDetector):
    id = "ssrf-outbound-fetch"
    name = "SSRF Risk: URL-Taking Parameters"
    category = "server-side"
    description = (
        "Parameters accept URLs or hostnames. If the server fetches them, this "
        "may allow SSRF against internal services. Indicators only; manual "
        "verification required."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory"]
    references = ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"]
    fp_possibilities = ["Parameter used purely client-side (redirect) and never fetched server-side"]
    tags = ["passive", "ssrf"]

    KEYWORDS = ("url", "uri", "host", "fetch", "feed", "proxy", "load", "src", "target", "webhook", "callback", "domain", "site", "ping")

    async def detect(self, ctx):
        findings = []
        for param in _matching_params(ctx, self.KEYWORDS):
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"URL-shaped parameter '{param.name}' may trigger server-side fetch",
                    description=f"Parameter '{param.name}' on {param.endpoint_url} ({param.source.value}) takes URL/host-like input.",
                    endpoint=param.endpoint_url,
                    method=param.method,
                    parameter=param.name,
                    confidence=0.4,
                    remediation="Validate destination against an allowlist; block internal address ranges and schemes (file://, gopher://).",
                )
            )
        return findings[:25]


class PathTraversalDetector(BaseDetector):
    id = "ssrf-path-traversal"
    name = "Path Traversal Risk Indicators"
    category = "server-side"
    description = (
        "File/path-shaped parameters combined with file-related error messages "
        "or download endpoints suggest traversal exposure. Manual verification "
        "required; the framework never reads arbitrary files itself."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "crawled responses"]
    references = ["https://owasp.org/www-community/attacks/Path_Traversal"]
    fp_possibilities = ["Framework resolves paths against a virtual allowlist"]
    tags = ["passive", "lfi", "traversal"]

    FILE_PARAM_KEYWORDS = ("file", "path", "doc", "document", "download", "include", "template", "page", "read", "load", "dir")
    FILE_ERROR_PATTERNS = [
        r"no such file or directory",
        r"failed to open stream",
        r"open_basedir restriction",
        r"permission denied",
        r"file_get_contents\(",
        r"include\(\)",
    ]

    async def detect(self, ctx):
        findings = []
        risky = _matching_params(ctx, self.FILE_PARAM_KEYWORDS)
        error_pages = []
        for page in successful_pages(ctx):
            lowered = page.body_excerpt.lower()
            for pattern in self.FILE_ERROR_PATTERNS:
                if re.search(pattern, lowered):
                    error_pages.append((page, pattern))
                    break
        for param in risky:
            notes = "; ".join(param.risk_notes)
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"File-path parameter '{param.name}' flagged for traversal review",
                    description=f"Parameter '{param.name}' on {param.endpoint_url} accepts path-like input ({notes}).",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=0.4,
                    remediation="Resolve files from a fixed allowlist; reject '..' and absolute paths; chroot where possible.",
                )
            )
        for page, pattern in error_pages[:10]:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Filesystem error message exposed at {page.url}",
                    description=f"Response contains filesystem error text matching '{pattern}'.",
                    endpoint=page.url,
                    confidence=0.5,
                    severity=Severity.LOW,
                    status=FindingStatus.POTENTIAL,
                    remediation="Return generic errors; never expose server paths.",
                )
            )
        return findings[:30]


class RemoteFileInclusionDetector(BaseDetector):
    id = "ssrf-file-inclusion"
    name = "Remote File Inclusion Risk Indicators"
    category = "server-side"
    description = "Include-like parameters combined with http(s) values observed in links or JS suggest RFI exposure."
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "crawled pages"]
    fp_possibilities = ["Values used client-side only"]
    tags = ["passive", "rfi"]

    INCLUDE_PARAMS = ("include", "require", "tpl", "template", "view", "layout", "theme", "partial")

    async def detect(self, ctx):
        findings = []
        for param in _matching_params(ctx, self.INCLUDE_PARAMS):
            if param.initial_value and param.initial_value.startswith(("http", "//")):
                confidence, note = 0.55, "observed value is a remote URL"
            else:
                confidence, note = 0.35, "include-shaped parameter name"
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Include-shaped parameter '{param.name}' on {param.endpoint_url}",
                    description=f"Parameter '{param.name}' ({note}) may be used for file inclusion server-side.",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=confidence,
                    remediation="Map include targets to fixed server-side identifiers; never pass raw paths/URLs.",
                )
            )
        return findings[:20]


class TemplateInjectionDetector(BaseDetector):
    id = "ssrf-template-injection-indicator"
    name = "Template Injection Risk (with harmless math-marker probe)"
    category = "server-side"
    description = (
        "Template/format-controlled parameters are evaluated for SSTI by "
        "sending an arithmetic-only marker (${7*7} / {{7*7}}) and checking "
        "whether the literal result (49) is rendered. No side effects beyond "
        "evaluating an arithmetic expression."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["parameters controlling templates/format", "test mode enabled"]
    references = ["https://portswigger.net/research/server-side-template-injection"]
    fp_possibilities = ["Framework renders the marker literally (no template evaluation)", "Caching layers distort responses"]
    tags = ["active", "ssti"]

    TEMPLATE_PARAM_KEYWORDS = ("template", "tpl", "view", "render", "format", "message", "subject", "body", "content", "name", "greeting")
    MARKERS = [("${7*7}", "49"), ("{{7*7}}", "49"), ("<%= 7*7 %>", "49")]

    async def detect(self, ctx):
        findings = []
        from ...validation.engine import ValidationEngine

        validator = ValidationEngine(ctx.http)
        checked: set[tuple[str, str]] = set()
        for param in _matching_params(ctx, self.TEMPLATE_PARAM_KEYWORDS):
            key = (param.endpoint_url, param.name)
            if key in checked:
                continue
            checked.add(key)
            baseline = await validator.baseline(param.endpoint_url)
            if baseline.status == 0:
                continue
            for marker, expected in self.MARKERS:
                result = await validator.probe_query_param(param.endpoint_url, param.name, marker, baseline=baseline)
                if expected in result.probe.body and expected not in baseline.body:
                    finding = build_finding(
                        self,
                        ctx,
                        title=f"Template injection indicator in parameter '{param.name}'",
                        description=f"Marker '{marker}' was evaluated: response contains '{expected}' while baseline does not.",
                        endpoint=param.endpoint_url,
                        parameter=param.name,
                        confidence=0.7,
                        status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                        remediation="Avoid user input in template source; use data-binding instead of string templating.",
                        metadata={"marker": marker},
                    )
                    attach_evidence(ctx, finding, description=f"Probe '{marker}' rendered '{expected}'", location=param.endpoint_url, response=result.probe)
                    findings.append(finding)
                    break
        return findings


class CommandInjectionIndicatorDetector(BaseDetector):
    id = "ssrf-command-injection-indicator"
    name = "Command Injection Risk Indicators"
    category = "server-side"
    description = (
        "Execution-shaped parameters combined with shell-related error output "
        "are flagged for manual verification. The framework never executes "
        "commands against the target."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "crawled responses"]
    references = ["https://owasp.org/www-community/attacks/Command_Injection"]
    fp_possibilities = ["Parameter handled by safe library APIs", "Error text coincidental"]
    tags = ["passive", "command-injection", "manual"]

    EXEC_PARAM_KEYWORDS = ("cmd", "exec", "command", "run", "ping", "host", "ip", "domain", "user", "file")
    SHELL_ERROR_PATTERNS = [
        r"sh: \d*: ",
        r"/bin/(?:ba)?sh: .*: command not found",
        r"(?:unexpected token|syntax error).*near",
        r"ping: unknown host",
    ]

    async def detect(self, ctx):
        findings = []
        exec_params = _matching_params(ctx, self.EXEC_PARAM_KEYWORDS)
        shell_error_pages = []
        for page in successful_pages(ctx):
            lowered = page.body_excerpt.lower()
            for pattern in self.SHELL_ERROR_PATTERNS:
                if re.search(pattern, lowered):
                    shell_error_pages.append((page, pattern))
                    break
        if not exec_params:
            return []
        for param in exec_params[:15]:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Execution-shaped parameter '{param.name}' flagged for manual command-injection review",
                    description=f"Parameter '{param.name}' on {param.endpoint_url} resembles an OS-command input. Manual review only.",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=0.35,
                    remediation="Avoid shell invocation with user input; use library APIs and strict allowlists.",
                )
            )
        for page, pattern in shell_error_pages[:8]:
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Shell error text exposed at {page.url}",
                    description=f"Response contains shell error text matching '{pattern}'.",
                    endpoint=page.url,
                    confidence=0.5,
                    severity=Severity.MEDIUM,
                    status=FindingStatus.POTENTIAL,
                    remediation="Suppress shell errors; validate input against strict allowlists.",
                )
            )
        return findings


class LDAPXPathInjectionDetector(BaseDetector):
    id = "ssrf-ldap-xpath-injection-indicator"
    name = "LDAP/XPath Injection Risk Indicators"
    category = "server-side"
    description = "Query/search-shaped parameters on lookup endpoints are flagged for manual LDAP/XPath injection review."
    default_severity = Severity.LOW
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory"]
    fp_possibilities = ["Backend uses parameterized or escaped queries"]
    tags = ["passive", "ldap", "xpath", "manual"]

    LOOKUP_PARAM_KEYWORDS = ("search", "q", "filter", "query", "cn", "uid", "dn", "group", "ou")

    async def detect(self, ctx):
        findings = []
        for param in _matching_params(ctx, self.LOOKUP_PARAM_KEYWORDS):
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Lookup parameter '{param.name}' flagged for LDAP/XPath injection review",
                    description=f"Parameter '{param.name}' on {param.endpoint_url} feeds a lookup/search operation.",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=0.3,
                    remediation="Escape special characters for the target query language; use parameterized APIs.",
                )
            )
        return findings[:15]


class XXEDetector(BaseDetector):
    id = "ssrf-xxe-indicator"
    name = "XML External Entity Risk Indicators"
    category = "server-side"
    description = (
        "XML-accepting endpoints are flagged for XXE review: the framework "
        "checks content types and DTD references in observed traffic only."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled pages", "endpoint inventory"]
    references = ["https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"]
    fp_possibilities = ["Parser has external entities disabled"]
    tags = ["passive", "xxe"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if "xml" not in (endpoint.content_type or ""):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"XML-accepting endpoint flagged for XXE review: {endpoint.url}",
                    description=f"Endpoint accepts {endpoint.content_type}. Verify the parser disables external entities and DTDs.",
                    endpoint=endpoint.url,
                    method=endpoint.method,
                    confidence=0.4,
                    remediation="Disable DTDs/external entities in the XML parser (defusedxml, SAX hardening flags).",
                )
            )
        for page in ctx.pages:
            if "<!doctype" in page.body_excerpt.lower() and "<!entity" in page.body_excerpt.lower().replace(" ", ""):
                finding = build_finding(
                    self,
                    ctx,
                    title=f"DTD/ENTITY processing observed at {page.url}",
                    description="Observed XML contains DTD entity declarations; verify server-side parsers are hardened.",
                    endpoint=page.url,
                    confidence=0.5,
                )
                attach_evidence(ctx, finding, description="DOCTYPE/ENTITY in body", location=page.url, raw_excerpt=page.body_excerpt[:400])
                findings.append(finding)
        return findings[:15]


class UnsafeDeserializationDetector(BaseDetector):
    id = "ssrf-unsafe-deserialization-indicator"
    name = "Unsafe Deserialization Risk Indicators"
    category = "server-side"
    description = (
        "Serialized blobs observed in parameters or cookies (Java/PHP/Python "
        "serialization signatures) are flagged for manual review; never decoded "
        "or modified by the framework."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory", "cookie observations"]
    references = ["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"]
    fp_possibilities = ["Signatures belong to safe encoding formats (e.g. base64 JSON)"]
    tags = ["passive", "deserialization", "manual"]

    SERIALIZED_SIGNATURES = {
        "java": r"\brO0AB\b",
        "php": r"\bO:\d+:\"[A-Za-z_]",
        "python": r"\bgASV[A-Za-z0-9+/=]{8,}",
        "dotnet": r"^/wEy",
    }

    async def detect(self, ctx):
        findings = []
        for param in ctx.parameters:
            value = param.initial_value or ""
            for runtime, pattern in self.SERIALIZED_SIGNATURES.items():
                if re.search(pattern, value):
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Possible {runtime} serialized object in parameter '{param.name}'",
                            description=f"Value of '{param.name}' on {param.endpoint_url} matches a {runtime} serialization signature.",
                            endpoint=param.endpoint_url,
                            parameter=param.name,
                            confidence=0.55,
                            remediation="Avoid native deserialization of untrusted input; use plain data formats with schema validation.",
                        )
                    )
                    break
        return findings[:15]


class CRLFInjectionDetector(BaseDetector):
    id = "ssrf-crlf-indicator"
    name = "CRLF Injection Configuration Indicator"
    category = "server-side"
    description = (
        "Test mode: a harmless marker with CRLF sequences is sent in a query "
        "parameter; the framework only checks whether the marker surfaces in a "
        "response header (header injection) — no further payloads are sent."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = True
    input_requirements = ["reachable parameterized endpoint", "test mode enabled"]
    references = ["https://owasp.org/www-community/vulnerabilities/CRLF_Injection"]
    fp_possibilities = ["Server URL-encodes CRLF, making the check benign"]
    tags = ["active", "crlf", "differential"]

    async def detect(self, ctx):
        findings = []
        from ...validation.engine import ValidationEngine

        validator = ValidationEngine(ctx.http)
        marker = f"aegis{__import__('uuid').uuid4().hex[:8]}"
        checked: set[str] = set()
        for param in ctx.parameters:
            if param.source.value not in ("query", "javascript"):
                continue
            if param.endpoint_url in checked:
                continue
            checked.add(param.endpoint_url)
            baseline = await validator.baseline(param.endpoint_url)
            if baseline.status == 0:
                continue
            result = await validator.probe_query_param(param.endpoint_url, param.name, f"{marker}%0d%0aX-Aegis-Marker: 1", baseline=baseline)
            injected = result.probe.headers.get("x-aegis-marker")
            if injected:
                finding = build_finding(
                    self,
                    ctx,
                    title=f"CRLF header injection indicator via parameter '{param.name}'",
                    description="CRLF sequence in the parameter produced a new response header — header injection indicator.",
                    endpoint=param.endpoint_url,
                    parameter=param.name,
                    confidence=0.7,
                    status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                    remediation="Reject CR/LF in user input destined for headers; use header APIs that forbid control characters.",
                )
                attach_evidence(ctx, finding, description="Injected header observed", location=param.endpoint_url, response=result.probe)
                findings.append(finding)
            checked.add(param.endpoint_url)
        return findings


class RequestSmugglingConfigDetector(BaseDetector):
    id = "http-request-smuggling-indicator"
    name = "Request Smuggling Configuration Indicators"
    category = "server-side"
    description = (
        "Header evidence of mixed proxy/server stacks with differing "
        "Transfer-Encoding/Content-Length handling surfaced during crawling. "
        "Configuration-risk indicator; verification is manual by policy."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["observed response headers", "technology fingerprint"]
    references = ["https://portswigger.net/web-security/request-smuggling"]
    fp_possibilities = ["Single homogeneous stack (no smuggling surface)"]
    tags = ["passive", "smuggling", "config"]

    async def detect(self, ctx):
        proxy_techs = {t.name.lower() for t in ctx.technologies if t.category in ("cdn", "web-server", "reverse-proxy", "waf")}
        if len(proxy_techs) < 1:
            return []
        multi_layer = {"cloudflare", "nginx", "apache", "akamai", "fastly"} & proxy_techs
        app_server = {"express", "asp.net", "php"} & proxy_techs
        if multi_layer and app_server:
            return [
                build_finding(
                    self,
                    ctx,
                    title="Multi-layer HTTP stack present (smuggling configuration review)",
                    description=(
                        f"CDN/proxy layer {sorted(multi_layer)} in front of application layer {sorted(app_server)}; "
                        "verify both layers agree on Content-Length vs Transfer-Encoding."
                    ),
                    endpoint=ctx.config.target,
                    confidence=0.3,
                    remediation="Normalize Transfer-Encoding handling at every layer; reject ambiguous requests.",
                )
            ]
        return []
