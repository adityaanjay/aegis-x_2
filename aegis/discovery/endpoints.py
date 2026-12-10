"""Endpoint discovery: consolidates crawl results, JS intelligence and (only in
authorized test mode) a conservative list of high-value path probes."""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

from ..core.models import CrawlPage, Endpoint, JSIntel, ScanConfig
from ..crawler.parsers import classify_url, normalize_url
from .wordlists import ACTIVE_PROBE_PATHS, AGGRESSIVE_PROBE_PATHS

API_DOCS_HINTS = ("/swagger", "/openapi", "/api-docs", "/docs", "/graphiql", "/playground")


class EndpointDiscoveryEngine:
    def __init__(self, config: ScanConfig):
        self.config = config

    def from_pages(self, pages: list[CrawlPage]) -> list[Endpoint]:
        endpoints: dict[str, Endpoint] = {}
        for page in pages:
            if page.status == 0:
                continue
            cls = classify_url(page.url)
            endpoint = Endpoint(
                url=page.url,
                method="GET",
                content_type=page.content_type or "text/html",
                discovered_via=page.discovered_via,
                status_code=page.status,
                title=page.title,
                is_api=cls["is_api"],
                is_graphql=cls["is_graphql"],
                is_auth_page=cls["is_auth"],
                is_admin=cls["is_admin"],
                depth=page.depth,
            )
            for form in page.forms:
                action = normalize_url(form.get("action") or page.url)
                method = (form.get("method") or "GET").upper()
                key = f"{method} {action}"
                existing = endpoints.get(key) or endpoints.get(f"GET {action}")
                if existing:
                    existing.method = method
                    existing.content_type = form.get("content_type", existing.content_type)
                    existing.discovered_via = f"{existing.discovered_via}+form"
                else:
                    endpoints[key] = Endpoint(
                        url=action,
                        method=method,
                        content_type=form.get("content_type", "application/x-www-form-urlencoded"),
                        discovered_via="form",
                    )
            endpoints[f"GET {page.url}"] = endpoint
        return list(endpoints.values())

    def from_js_intel(self, js_intel: list[JSIntel]) -> list[Endpoint]:
        endpoints: list[Endpoint] = []
        seen: set[str] = set()
        for intel in js_intel:
            for route in intel.api_routes + intel.urls:
                url = self._absolute(route, intel.source_url)
                if not url:
                    continue
                norm = normalize_url(url)
                if norm in seen:
                    continue
                seen.add(norm)
                cls = classify_url(norm)
                endpoints.append(
                    Endpoint(
                        url=norm,
                        method="GET",
                        content_type="application/json" if cls["is_api"] else "text/html",
                        discovered_via="javascript",
                        is_api=cls["is_api"],
                        is_graphql=cls["is_graphql"],
                        is_auth_page=cls["is_auth"],
                        is_admin=cls["is_admin"],
                    )
                )
        return endpoints

    def _absolute(self, raw: str, source_url: str) -> str | None:
        raw = raw.strip().strip("'\"")
        if raw.startswith("http://") or raw.startswith("https://"):
            return raw
        if raw.startswith("/"):
            base = urlparse(source_url)
            return f"{base.scheme or 'http'}://{base.netloc}{raw}"
        return None

    async def active_probes(self, http, base_url: str) -> list[Endpoint]:
        """Authorized test mode only: GET a small, safe list of high-value paths."""
        if not self.config.test_mode:
            return []
        found: list[Endpoint] = []
        paths = list(ACTIVE_PROBE_PATHS)
        if getattr(self.config, "aggressive", False):
            paths += AGGRESSIVE_PROBE_PATHS
        for path in paths:
            url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            response = await http.get(url)
            if response.status in (200, 401, 403) and response.status != 0:
                cls = classify_url(url)
                is_docs = any(h in url.lower() for h in API_DOCS_HINTS)
                found.append(
                    Endpoint(
                        url=url,
                        method="GET",
                        content_type=response.content_type,
                        discovered_via="active-probe",
                        status_code=response.status,
                        is_api=cls["is_api"] or is_docs,
                        is_graphql=cls["is_graphql"],
                        is_auth_page=cls["is_auth"],
                        is_admin=cls["is_admin"],
                    )
                )
        return found
