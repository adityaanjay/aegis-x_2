"""PayloadLab: context-aware, strictly harmless payload generation.

Every payload is auto-generated from the finding's parameter context. The lab
enforces a hard harmlessness contract: no destructive SQL, no command
execution, no script execution, no data exfiltration, no credential access.
Proves exploitability by observation (reflection, differential responses,
computed values) — never by damage.
"""
from __future__ import annotations

import json
import re
import uuid
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .. import rust_bridge
from ..core.models import Finding, HTTPRequestRecord

BLOCKED_PATTERNS = [
    "drop table", "insert into", "delete from", "update users set",
    "rm -", "; cat ", "document.cookie", "window.location", "fetch(",
    "xmlhttprequest", "/etc/passwd", "/etc/shadow", "id_rsa", "web.config",
    "<script", "onerror=", "onload=", "javascript:", "eval(", "<img src",
    "sleep(", "benchmark(", "pg_sleep", "waitfor delay",
]

JSON_BODY_PATTERN = re.compile(r"^\s*[\[{]")


def assert_harmless(payload: str) -> str:
    lowered = payload.lower()
    for pattern in BLOCKED_PATTERNS:
        if pattern in lowered:
            raise ValueError(f"payload rejected by harmlessness contract: contains '{pattern}'")
    return payload


def _marker(tag: str) -> str:
    return f"aegx{tag}"


def _inject_query_param_py(url: str, name: str, value: str) -> str:
    """Reference implementation (mirrors ValidationEngine.inject_query_param)."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    new_pairs, replaced = [], False
    for key, existing in pairs:
        if key == name:
            new_pairs.append((key, value))
            replaced = True
        else:
            new_pairs.append((key, existing))
    if not replaced:
        new_pairs.append((name, value))
    return urlunparse(parsed._replace(query=urlencode(new_pairs)))


def inject_query_param(url: str, name: str, value: str) -> str:
    return rust_bridge.inject_query_param(url, name, value, _inject_query_param_py)


def inject_body_param(body: str, name: str, value: str, content_type: str) -> str:
    if "json" in content_type:
        try:
            data = json.loads(body or "{}")
        except json.JSONDecodeError:
            data = {}
        if isinstance(data, dict):
            data[name] = value
        return json.dumps(data)
    pairs = [(k, v) for k, v in parse_qsl(body or "", keep_blank_values=True)]
    new_pairs, replaced = [], False
    for key, existing in pairs:
        if key == name:
            new_pairs.append((key, value))
            replaced = True
        else:
            new_pairs.append((key, existing))
    if not replaced:
        new_pairs.append((name, value))
    return urlencode(new_pairs)


def build_request(finding: Finding, value: str) -> HTTPRequestRecord:
    """Return the finding's request shape with `value` injected into its parameter."""
    method = (finding.method or "GET").upper()
    url = finding.endpoint_url
    name = finding.parameter
    if not url:
        raise ValueError("finding has no endpoint_url; cannot build a probe request")
    if not name or method == "GET":
        return HTTPRequestRecord(method="GET", url=inject_query_param(url, name or "aegisx", value))
    content_type = "application/x-www-form-urlencoded"
    body = None
    if method in ("POST", "PUT", "PATCH"):
        stored = (finding.metadata or {}).get("content_type")
        if stored:
            content_type = stored
        baseline_body = (finding.metadata or {}).get("baseline_body")
        if baseline_body and JSON_BODY_PATTERN.match(baseline_body):
            content_type = "application/json" if "json" not in content_type else content_type
        body = inject_body_param(baseline_body or "", name, value, content_type)
    return HTTPRequestRecord(
        method=method,
        url=url,
        headers={"Content-Type": content_type} if body else {},
        body=body,
    )


RECIPE_XSS = "xss-context-breakout"
RECIPE_SQLI = "sqli-error-boolean"
RECIPE_SSTI = "ssti-arithmetic"
RECIPE_OPEN_REDIRECT = "open-redirect"
RECIPE_CRLF = "crlf-header-injection"
RECIPE_TRAVERSAL = "path-traversal-differential"
RECIPE_SSRF = "ssrf-loopback-differential"
RECIPE_GRAPHQL = "graphql-introspection"
RECIPE_HOST_HEADER = "host-header-injection"
RECIPE_CORS = "cors-origin-reflection"

RECIPES_BY_DETECTOR = {
    "xss-reflected-marker": RECIPE_XSS,
    "xss-dom-sinks": RECIPE_XSS,
    "sqli-error-based": RECIPE_SQLI,
    "sqli-error-disclosure": RECIPE_SQLI,
    "sqli-boolean-differential": RECIPE_SQLI,
    "sqli-syntax-leak": RECIPE_SQLI,
    "ssrf-template-injection-indicator": RECIPE_SSTI,
    "http-open-redirect": RECIPE_OPEN_REDIRECT,
    "ssrf-crlf-indicator": RECIPE_CRLF,
    "ssrf-path-traversal": RECIPE_TRAVERSAL,
    "ssrf-file-inclusion": RECIPE_TRAVERSAL,
    "ssrf-outbound-fetch": RECIPE_SSRF,
    "api-graphql-introspection": RECIPE_GRAPHQL,
    "http-host-header-injection": RECIPE_HOST_HEADER,
    "http-cors-misconfiguration": RECIPE_CORS,
}

RECIPES_BY_CATEGORY = {
    "xss": RECIPE_XSS,
    "sql-injection": RECIPE_SQLI,
    "server-side": RECIPE_TRAVERSAL,
}


class PayloadLab:
    """Generates PoC probe sets per finding. Pure function of the finding; no I/O."""

    def recipe_for(self, finding: Finding) -> Optional[str]:
        if finding.detector_id in RECIPES_BY_DETECTOR:
            return RECIPES_BY_DETECTOR[finding.detector_id]
        for fragment, recipe in RECIPES_BY_CATEGORY.items():
            if fragment in finding.category.lower():
                return recipe
        return None

    def probes(self, finding: Finding, recipe: Optional[str] = None) -> list[tuple[str, str, str, bool]]:
        """Return (probe_name, payload, expected_behavior, safe_proof) tuples."""
        tag = uuid.uuid4().hex[:8]
        recipe = recipe or self.recipe_for(finding)
        if recipe is None:
            return []
        builders = {
            RECIPE_XSS: self._xss_probes,
            RECIPE_SQLI: self._sqli_probes,
            RECIPE_SSTI: self._ssti_probes,
            RECIPE_OPEN_REDIRECT: self._open_redirect_probes,
            RECIPE_CRLF: self._crlf_probes,
            RECIPE_TRAVERSAL: self._traversal_probes,
            RECIPE_SSRF: self._ssrf_probes,
            RECIPE_GRAPHQL: self._graphql_probes,
            RECIPE_HOST_HEADER: self._host_header_probes,
        RECIPE_CORS: self._cors_probes,
        }
        return builders[recipe](finding, tag)

    def _xss_probes(self, finding: Finding, tag: str):
        m = _marker(tag)
        return [
            ("tag-context", assert_harmless(f"<{m}/>"),
             "Marker reflected unencoded inside the HTML body (injection present; custom tag executes nothing)", False),
            ("attribute-breakout", assert_harmless(f'"><{m}/>'),
             "Quote-breakout sequence reflected verbatim: attribute boundary can be escaped by user input", True),
            ("js-string-probe", assert_harmless(f"';//{m}"),
             "Marker reflected inside a JavaScript string context without encoding", False),
        ]

    def _sqli_probes(self, finding: Finding, tag: str):
        m = _marker(tag)
        return [
            ("quote-syntax", assert_harmless(f"{m}'"),
             "A NEW database error appears versus the baseline (DB fingerprint)", True),
            ("boolean-true", assert_harmless(f"{m}' AND '1'='1"),
             "Response matches the syntactically-valid baseline shape", False),
            ("boolean-false", assert_harmless(f"{m}' AND '1'='2"),
             "Response differs from the boolean-true probe (evaluated boolean)", False),
        ]

    def _ssti_probes(self, finding: Finding, tag: str):
        return [
            ("jinja-arithmetic", assert_harmless("{{7*7}}"),
             "Literal computed value 49 appears in the response while the raw {{7*7}} does not", True),
            ("erb-arithmetic", assert_harmless("<%= 7*7 %>"),
             "Literal computed value 49 appears for the ERB form", True),
            ("control-expr", assert_harmless("{7*7}"),
             "Single-brace control value must NOT be computed (false-positive control)", False),
        ]

    def _open_redirect_probes(self, finding: Finding, tag: str):
        return [
            ("reserved-domain", assert_harmless(f"https://example.org/{_marker(tag)}"),
             "Redirect (3xx Location) or client-side redirect toward example.org proves the target redirects to attacker-controlled URLs", True),
        ]

    def _crlf_probes(self, finding: Finding, tag: str):
        m = _marker(tag)
        return [
            ("header-split", assert_harmless(f"%0d%0aX-AegisX-Marker:{m}"),
             "Response contains a new header X-AegisX-Marker: the server emits CRLF into response headers", True),
        ]

    def _traversal_probes(self, finding: Finding, tag: str):
        m = _marker(tag)
        return [
            ("depth-control", assert_harmless(f"../../{m}-no-file"),
             "Response differs from baseline (status/length) for a nonexistent traversal target", False),
            ("depth-ladder", assert_harmless("../../../../..//"),
             "Status/length changes at depth vs the depth control (behavioral traversal indicator)", False),
        ]

    def _ssrf_probes(self, finding: Finding, tag: str):
        return [
            ("loopback-closed-port", assert_harmless(f"http://127.0.0.1:9/{_marker(tag)}"),
             "Response/timing differs from baseline when the target fetches a closed loopback port (outbound fetch indicator)", False),
        ]

    def _graphql_probes(self, finding: Finding, tag: str):
        return [
            ("introspection", assert_harmless('{"query":"query AegisPoc { __schema { queryType { name } } }"}'),
             "HTTP 200 body contains __schema: introspection is enabled", True),
        ]

    def _host_header_probes(self, finding: Finding, tag: str):
        return [
            ("alternate-host", assert_harmless("example.org"),
             "Response Location/body reflects the alternate Host value (cache/redirect poisoning prerequisite)", True),
        ]

    def _cors_probes(self, finding: Finding, tag: str):
        return [
            ("origin-reflection", assert_harmless("https://example.org"),
             "Access-Control-Allow-Origin echoes the attacker origin (credentials combo checked separately)", True),
        ]
