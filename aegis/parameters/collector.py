"""Parameter profiling: builds a risk-aware inventory of every input surface.

Each parameter carries: name, source, endpoint, method, content type, observed
value, input location, risk notes, and the detectors most relevant to it.
"""
from __future__ import annotations

from urllib.parse import parse_qsl, urlparse

from ..core.models import CrawlPage, Endpoint, JSIntel, ParamSource, Parameter

RISK_RULES: list[tuple[tuple[str, ...], list[str], list[str]]] = [
    (
        ("id", "uid", "user_id", "userid", "account", "profile", "order", "invoice", "doc", "ref"),
        ["potential object identifier: IDOR/BOLA risk"],
        ["idor-object-reference", "authorization-access-control"],
    ),
    (
        ("url", "redirect", "next", "return", "returnto", "goto", "target", "dest", "continue", "callback"),
        ["URL-taking parameter: open redirect / SSRF risk"],
        ["ssrf-outbound-fetch", "http-open-redirect"],
    ),
    (
        ("file", "path", "page", "include", "template", "doc", "download", "read", "load"),
        ["file/path-taking parameter: path traversal / LFI risk"],
        ["ssrf-path-traversal", "ssrf-file-inclusion"],
    ),
    (
        ("q", "search", "query", "filter", "sort", "keyword", "name", "term"),
        ["reflected-input candidate: XSS / SQL injection risk"],
        ["xss-reflected-marker", "sqli-error-based"],
    ),
    (
        ("email", "mail", "user", "username", "login", "account"),
        ["identity input: injection / user enumeration risk"],
        ["sqli-error-based", "auth-user-enumeration"],
    ),
    (
        ("cmd", "exec", "command", "run", "ping", "host", "ip", "domain"),
        ["execution-shaped input: command injection risk (passive only)"],
        ["ssrf-command-injection-indicator"],
    ),
    (
        ("token", "session", "sid", "auth", "key", "secret"),
        ["security-token input: exposure / fixation risk"],
        ["auth-session-cookie-flags", "http-info-disclosure"],
    ),
    (
        ("price", "amount", "discount", "qty", "quantity", "total", "cost", "credit"),
        ["monetary input: business-logic / tampering risk"],
        ["business-logic-server-side-validation"],
    ),
    (
        ("role", "admin", "isadmin", "permission", "group", "level"),
        ["privilege-shaped input: privilege escalation risk"],
        ["authorization-access-control"],
    ),
    (
        ("format", "type", "render", "view", "export", "lang", "locale"),
        ["render/format control: template injection risk"],
        ["ssrf-template-injection-indicator"],
    ),
]


def _risk_for(name: str) -> tuple[list[str], list[str]]:
    lname = name.lower()
    notes: list[str] = []
    detectors: list[str] = []
    for keywords, note_list, detector_list in RISK_RULES:
        if any(kw in lname for kw in keywords):
            notes.extend(note_list)
            detectors.extend(detector_list)
    if not notes:
        notes.append("generic input: validate encoding and type handling")
        detectors.append("xss-reflected-marker")
    return notes, detectors


class ParameterCollector:
    def collect(self, pages: list[CrawlPage], endpoints: list[Endpoint], js_intel: list[JSIntel]) -> list[Parameter]:
        params: dict[tuple[str, str, str], Parameter] = {}

        def add(name: str, source: ParamSource, url: str, method: str = "GET",
                content_type: str = "text/html", value: str | None = None, location: str = "") -> None:
            if not name:
                return
            key = (url, method, f"{source}:{name}")
            if key in params:
                if value and not params[key].initial_value:
                    params[key].initial_value = value[:200]
                return
            notes, detectors = _risk_for(name)
            params[key] = Parameter(
                name=name,
                source=source,
                endpoint_url=url,
                method=method,
                content_type=content_type,
                initial_value=value[:200] if value else None,
                location=location,
                risk_notes=notes,
                relevant_detectors=detectors,
            )

        # 1. Query parameters observed on crawled URLs.
        for page in pages:
            parsed = urlparse(page.url)
            for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                add(name, ParamSource.QUERY, page.url, "GET", "text/html", value, "URL query string")

        # 2. Form fields.
        for page in pages:
            for form in page.forms:
                action = form.get("action") or page.url
                method = (form.get("method") or "GET").upper()
                enctype = form.get("content_type", "application/x-www-form-urlencoded")
                for field in form.get("fields", []):
                    name = field.get("name") or ""
                    if not name:
                        continue
                    source = ParamSource.HIDDEN if field.get("type") == "hidden" else ParamSource.FORM
                    add(name, source, action, method, enctype, field.get("value"), f"{form.get('method', 'GET')} form on {page.url}")

        # 3. Parameters from endpoint inventory (e.g. discovered via forms).
        for endpoint in endpoints:
            parsed = urlparse(endpoint.url)
            for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                add(name, ParamSource.QUERY, endpoint.url, endpoint.method, endpoint.content_type, value, "endpoint query")

        # 4. Parameters referenced by JavaScript.
        for intel in js_intel:
            for item in intel.urls + intel.api_routes:
                parsed = urlparse(item if "://" in item else f"https://example.invalid/{item.lstrip('/')}")
                for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                    add(name, ParamSource.JAVASCRIPT, intel.source_url, "GET", "application/json", value, f"JS reference in {intel.source_url}")
            for route in intel.api_routes:
                if "{" in route or ":" in route and "/" in route:
                    add("path-placeholder", ParamSource.PATH, intel.source_url, "GET", "application/json", route, "JS templated route")

        # 5. Nothing else: cookie/header profiles are built from observed
        # response headers via collect_from_headers().
        return list(params.values())

    def collect_from_headers(self, responses: list[tuple[str, dict[str, str]]]) -> list[Parameter]:
        """Build cookie/header parameter profiles from observed response headers.
        Input is [(url, lowercased-header-dict)]."""
        params: dict[tuple[str, str], Parameter] = {}

        def add(name: str, source: ParamSource, url: str, location: str, value: str | None) -> None:
            key = (url, f"{source}:{name}")
            if key in params:
                return
            notes, detectors = _risk_for(name)
            params[key] = Parameter(
                name=name,
                source=source,
                endpoint_url=url,
                method="GET",
                content_type="text/html",
                initial_value=value[:120] if value else None,
                location=location,
                risk_notes=notes,
                relevant_detectors=detectors,
            )

        for url, headers in responses:
            for cookie_header in ([headers.get("set-cookie")] if headers.get("set-cookie") else []):
                first_pair = cookie_header.split(";")[0]
                name = first_pair.split("=", 1)[0].strip()
                value = first_pair.split("=", 1)[1].strip() if "=" in first_pair else None
                if name:
                    add(name, ParamSource.COOKIE, url, "Set-Cookie response header", value)
            for header in headers:
                if header.startswith("x-") and header not in ("x-powered-by",):
                    add(header, ParamSource.HEADER, url, f"response header '{header}'", headers.get(header))
        return list(params.values())
