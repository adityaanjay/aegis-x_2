"""Technology fingerprinting: multi-indicator detection with confidence.

Indicators come from response headers, HTML content, cookies, generator meta
tags and JavaScript hints. Each match contributes weighted evidence; final
confidence is the combined score of independent indicators.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.models import CrawlPage, HTTPResponseRecord, Technology


@dataclass
class Indicator:
    technology: str
    category: str
    weight: float
    kind: str  # "header" | "cookie" | "body" | "meta"
    pattern: str
    version_group: int = 0
    evidence_template: str = "{kind} '{where}' matched /{pattern}/"


@dataclass
class _TechScore:
    name: str
    category: str
    score: float = 0.0
    version: str | None = None
    evidence: list[str] = field(default_factory=list)


HEADER_INDICATORS = [
    Indicator("nginx", "web-server", 0.5, "header", r"nginx"),
    Indicator("Apache", "web-server", 0.5, "header", r"apache"),
    Indicator("Microsoft-IIS", "web-server", 0.6, "header", r"microsoft-iis/([\d.]+)", 1),
    Indicator("Caddy", "web-server", 0.5, "header", r"caddy"),
    Indicator("LiteSpeed", "web-server", 0.5, "header", r"litespeed"),
    Indicator("Cloudflare", "cdn", 0.6, "header", r"cloudflare"),
    Indicator("Fastly", "cdn", 0.6, "header", r"fastly"),
    Indicator("Akamai", "cdn", 0.6, "header", r"akamai"),
    Indicator("Vercel", "platform", 0.6, "header", r"^vercel$", 0),
    Indicator("Express", "backend-framework", 0.4, "header", r"express"),
    Indicator("Next.js", "backend-framework", 0.5, "header", r"x-powered-by", 0),
    Indicator("PHP", "language-runtime", 0.6, "header", r"php/([\d.]+)", 1),
    Indicator("ASP.NET", "backend-framework", 0.6, "header", r"asp\.net(?: version ([\d.]+))?", 1),
    Indicator("Jenkins", "backend-framework", 0.7, "header", r"jenkins"),
]

COOKIE_INDICATORS = [
    Indicator("PHP", "language-runtime", 0.7, "cookie", r"PHPSESSID"),
    Indicator("JSESSIONID (Java)", "language-runtime", 0.7, "cookie", r"JSESSIONID"),
    Indicator("ASP.NET", "backend-framework", 0.7, "cookie", r"ASP\.NET_SessionId|\.ASPXAUTH"),
    Indicator("Rails", "backend-framework", 0.6, "cookie", r"_session_id"),
    Indicator("Laravel", "backend-framework", 0.7, "cookie", r"laravel_session|XSRF-TOKEN"),
    Indicator("Django", "backend-framework", 0.6, "cookie", r"csrftoken|sessionid"),
    Indicator("Express/connect", "backend-framework", 0.5, "cookie", r"connect\.sid"),
    Indicator("WordPress", "cms", 0.8, "cookie", r"wordpress_(?:logged_in|sec)"),
]

BODY_INDICATORS = [
    Indicator("WordPress", "cms", 0.8, "body", r"wp-content|wp-includes"),
    Indicator("Drupal", "cms", 0.8, "body", r"drupal|sites/default/files"),
    Indicator("Joomla", "cms", 0.8, "body", r"joomla|/media/jui/"),
    Indicator("Shopify", "cms", 0.7, "body", r"cdn\.shopify\.com|shopify\.theme"),
    Indicator("React", "frontend-framework", 0.5, "body", r"data-reactroot|__NEXT_DATA__|react(?:\-dom)?[.@-]"),
    Indicator("Vue.js", "frontend-framework", 0.5, "body", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?[.@-]"),
    Indicator("Angular", "frontend-framework", 0.6, "body", r"ng-version=|angular(?:\.min)?\.js"),
    Indicator("Next.js", "frontend-framework", 0.6, "body", r"__NEXT_DATA__|/_next/static"),
    Indicator("Nuxt", "frontend-framework", 0.6, "body", r"__NUXT__|/_nuxt/"),
    Indicator("jQuery", "js-library", 0.5, "body", r"jquery[.\-/]?([\d.]+)?(?:\.min)?\.js", 1),
    Indicator("Bootstrap", "js-library", 0.4, "body", r"bootstrap(?:\.min)?\.(?:css|js)"),
    Indicator("Tailwind CSS", "js-library", 0.4, "body", r"tailwind"),
    Indicator("Google Analytics", "third-party", 0.5, "body", r"google-analytics\.com|gtag\(|googletagmanager"),
    Indicator("GraphQL", "api-framework", 0.8, "body", r"graphql"),
    Indicator("reCAPTCHA", "third-party", 0.6, "body", r"recaptcha|grecaptcha"),
    Indicator("Sentry", "third-party", 0.5, "body", r"sentry(?:\-cdn|\.io)"),
]

META_INDICATORS = [
    Indicator("WordPress", "cms", 0.6, "meta", r"<meta[^>]+generator[^>]+wordpress\s+([\d.]+)", 1),
    Indicator("Drupal", "cms", 0.6, "meta", r"<meta[^>]+generator[^>]+drupal\s+(\d+)", 1),
    Indicator("Joomla", "cms", 0.6, "meta", r"<meta[^>]+generator[^>]+joomla!\s+([\d.]+)", 1),
    Indicator("Ghost", "cms", 0.7, "meta", r"<meta[^>]+generator[^>]+ghost\s+([\d.]+)", 1),
]

WAF_HEADERS = {
    "server": r"cloudflare",
    "cf-ray": r".*",
    "x-sucuri-id": r".*",
    "x-waf-status": r".*",
    "x-cdn": r".*",
}


class FingerprintEngine:
    def __init__(self) -> None:
        self._header_res = [
            (ind, re.compile(ind.pattern, re.IGNORECASE)) for ind in HEADER_INDICATORS
        ]
        self._cookie_res = [(ind, re.compile(ind.pattern)) for ind in COOKIE_INDICATORS]
        self._body_res = [(ind, re.compile(ind.pattern, re.IGNORECASE)) for ind in BODY_INDICATORS]
        self._meta_res = [(ind, re.compile(ind.pattern, re.IGNORECASE)) for ind in META_INDICATORS]

    def fingerprint(
        self,
        pages: list[CrawlPage],
        responses: list[HTTPResponseRecord] | None = None,
    ) -> list[Technology]:
        scores: dict[str, _TechScore] = {}

        def bump(ind: Indicator, where: str, version: str | None = None) -> None:
            score = scores.setdefault(ind.technology, _TechScore(ind.technology, ind.category))
            score.score += ind.weight
            evidence = ind.evidence_template.format(kind=ind.kind, where=where, pattern=ind.pattern)
            if evidence not in score.evidence:
                score.evidence.append(evidence)
            if version and not score.version:
                score.version = version

        for page in pages:
            if page.status == 0:
                continue
            body = page.body_excerpt
            headers = self._headers_for(page, responses)
            for ind, rx in self._header_res:
                for key, value in headers.items():
                    match = rx.search(value)
                    if match:
                        version = match.group(ind.version_group) if ind.version_group and match.groups() else None
                        bump(ind, f"response header {key}", version)
            for ind, rx in self._cookie_res:
                cookie_header = headers.get("set-cookie", "")
                if rx.search(cookie_header):
                    bump(ind, "Set-Cookie cookie name")
            if page.is_html:
                for ind, rx in self._body_res:
                    match = rx.search(body)
                    if match:
                        version = match.group(ind.version_group) if ind.version_group and match.groups() else None
                        bump(ind, "HTML body", version)
                generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]*', body, re.IGNORECASE)
                if generator:
                    for ind, rx in self._meta_res:
                        match = rx.search(generator.group(0))
                        if match:
                            version = match.group(ind.version_group) if ind.version_group else None
                            bump(ind, "generator meta tag", version)

        # WAF detection from distinctive headers.
        for page in pages:
            headers = self._headers_for(page, responses)
            if "cf-ray" in headers:
                scores.setdefault("Cloudflare WAF", _TechScore("Cloudflare WAF", "waf")).score += 0.9
                scores["Cloudflare WAF"].evidence.append("cf-ray header present")
            if "x-sucuri-id" in headers:
                scores.setdefault("Sucuri WAF", _TechScore("Sucuri WAF", "waf")).score += 0.9
                scores["Sucuri WAF"].evidence.append("x-sucuri-id header present")

        results = []
        for score in scores.values():
            confidence = min(score.score / 1.5, 0.99) if score.score else 0.0
            results.append(
                Technology(
                    name=score.name,
                    category=score.category,
                    version=score.version,
                    confidence=round(confidence, 2),
                    evidence=score.evidence[:8],
                )
            )
        results.sort(key=lambda t: t.confidence, reverse=True)
        return results

    @staticmethod
    def _headers_for(page: CrawlPage, responses: list[HTTPResponseRecord] | None) -> dict[str, str]:
        if responses:
            for response in responses:
                target = response.redirects[-1] if response.redirects else ""
                if response.body[:4000] == page.body_excerpt or target == page.url or not page.body_excerpt:
                    return response.headers
        return {}
