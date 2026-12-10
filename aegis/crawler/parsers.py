"""Parsers: HTML link/form extraction, robots.txt, sitemap.xml, JS URL extraction."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

URL_IN_TEXT_RE = re.compile(r"""['"(]((?:https?:)?//[^'")\s]+|/[A-Za-z0-9_\-./~%?=&#]+)['")\s]""")
SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
ROBOTS_AGENT_RE = re.compile(r"user-agent:\s*(.*)", re.IGNORECASE)
ROBOTS_RULE_RE = re.compile(r"(allow|disallow|sitemap):\s*(.*)", re.IGNORECASE)


def extract_links(html: str, base_url: str) -> list[str]:
    """Extract href/src/action links from HTML, resolved against base_url."""
    links: list[str] = []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return links
    for tag, attr in (
        ("a", "href"),
        ("link", "href"),
        ("area", "href"),
        ("base", "href"),
        ("script", "src"),
        ("img", "src"),
        ("iframe", "src"),
        ("form", "action"),
        ("source", "src"),
    ):
        for element in soup.find_all(tag):
            value = element.get(attr)
            if value and not value.lower().startswith(("javascript:", "data:", "mailto:", "tel:", "#")):
                links.append(urljoin(base_url, value.strip()))
    for match in URL_IN_TEXT_RE.finditer(html):
        raw = match.group(1)
        if raw.startswith("http") or raw.startswith("/"):
            links.append(urljoin(base_url, raw))
    return links


def extract_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    """Return form descriptors: action, method, content_type, fields (with type)."""
    forms: list[dict[str, Any]] = []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return forms
    for form in soup.find_all("form"):
        fields: list[dict[str, Any]] = []
        for element in form.find_all(["input", "textarea", "select"]):
            tag = element.name or "input"
            field: dict[str, Any] = {
                "name": element.get("name") or "",
                "type": element.get("type", tag) if tag == "input" else tag,
                "required": element.has_attr("required"),
                "value": element.get("value"),
            }
            if field["type"] == "hidden":
                field["hidden"] = True
            fields.append(field)
        action = form.get("action") or ""
        method = (form.get("method") or "get").upper()
        enctype = (form.get("enctype") or "application/x-www-form-urlencoded").lower()
        forms.append(
            {
                "action": urljoin(base_url, action) if action else base_url,
                "method": method,
                "content_type": enctype,
                "fields": fields,
            }
        )
    return forms


def extract_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        return match.group(1).strip()[:200]
    return None


def parse_robots(robots_text: str) -> dict[str, Any]:
    """Return sitemaps, disallowed and allowed paths from robots.txt."""
    result: dict[str, Any] = {"sitemaps": [], "disallow": [], "allow": []}
    for line in robots_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rule = ROBOTS_RULE_RE.match(line)
        if not rule:
            continue
        key, value = rule.group(1).lower(), rule.group(2).strip()
        if key == "sitemap" and value:
            result["sitemaps"].append(value)
        elif key in ("allow", "disallow") and value:
            result[key].append(value.split("?")[0])
    return result


def parse_sitemap(xml_text: str) -> list[str]:
    """Return URLs from a sitemap or sitemap index (locations only)."""
    return SITEMAP_LOC_RE.findall(xml_text)[:500]


def normalize_url(url: str, *, drop_fragment: bool = True) -> str:
    """Canonicalize: lowercase scheme/host, drop default ports, drop fragments,
    drop common tracking params, sort query params, collapse duplicate slashes."""
    from urllib.parse import parse_qsl, urlencode, urlunparse

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower() or "http"
    host = (parsed.hostname or "").lower()
    if not host:
        return url.strip()
    port = parsed.port
    default = {"http": 80, "https": 443}.get(scheme)
    netloc = host if port in (None, default) else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parsed.path or "/") or "/"
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
    tracking = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid"}
    query_pairs = [(k, v) for k, v in query_pairs if k not in tracking]
    query_pairs.sort()
    query = urlencode(query_pairs)
    fragment = "" if drop_fragment else parsed.fragment
    return urlunparse((scheme, netloc, path, "", query, fragment))


def url_depth(url: str, base_url: str) -> int:
    """Path depth of url relative to the target root path."""
    base = urlparse(base_url)
    parsed = urlparse(url)
    base_path = base.path.rstrip("/")
    path = parsed.path or "/"
    if base_path and path.startswith(base_path):
        path = path[len(base_path):]
    return max(0, len([seg for seg in path.split("/") if seg]) - 1)


def classify_url(url: str) -> dict[str, bool]:
    """Heuristic classification used by endpoint discovery."""
    parsed = urlparse(url)
    path = (parsed.path or "").lower()
    return {
        "is_api": any(seg in path for seg in ("/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/services/")),
        "is_graphql": "graphql" in path,
        "is_auth": any(k in path for k in ("login", "signin", "sign-in", "auth", "session", "oauth", "password")),
        "is_admin": any(k in path for k in ("admin", "administrator", "manager", "dashboard", "wp-admin", "console")),
    }


def same_origin(url_a: str, url_b: str) -> bool:
    a, b = urlparse(url_a), urlparse(url_b)
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)
