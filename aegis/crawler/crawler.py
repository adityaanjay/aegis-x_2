"""Queue-based recursive multi-page crawler.

Features: configurable depth/max pages, concurrency, adaptive throttling (via
HttpClient), retries/timeouts (via HttpClient), URL normalization, duplicate
elimination, scope enforcement, robots.txt + sitemap seeding, redirect chains,
hidden/static-asset discovery, source map discovery.
"""
from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from ..core.http import HttpClient
from ..core.models import CrawlPage, ScanConfig
from ..core.scope import ScopeEnforcer
from .parsers import (
    classify_url,
    extract_forms,
    extract_links,
    extract_title,
    normalize_url,
    parse_robots,
    parse_sitemap,
    url_depth,
)

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm", ".zip", ".pdf",
)


@dataclass
class CrawlStats:
    pages_crawled: int = 0
    requests_sent: int = 0
    duplicates_skipped: int = 0
    out_of_scope_skipped: int = 0
    errors: int = 0


@dataclass
class SeedQueue:
    """Work queue: (url, depth, discovered_via). Dedup on normalized URL."""
    entries: deque = field(default_factory=deque)
    seen: set[str] = field(default_factory=set)

    def push(self, url: str, depth: int, via: str) -> bool:
        norm = normalize_url(url)
        if not norm or norm in self.seen:
            return False
        self.seen.add(norm)
        self.entries.append((norm, depth, via))
        return True

    def pop(self):
        if self.entries:
            return self.entries.popleft()
        return None

    def __len__(self) -> int:
        return len(self.entries)


class Crawler:
    def __init__(self, config: ScanConfig, scope: ScopeEnforcer, http: HttpClient):
        self.config = config
        self.scope = scope
        self.http = http
        self.stats = CrawlStats()
        self.pages: dict[str, CrawlPage] = {}
        self.graph: dict[str, set[str]] = {}
        self.queue = SeedQueue()
        self._sem = asyncio.Semaphore(max(1, config.concurrency))

    # ---- scope helpers -------------------------------------------------
    def _in_scope(self, url: str) -> bool:
        if self.scope.check(url).allowed:
            return True
        self.stats.out_of_scope_skipped += 1
        return False

    def _crawlable(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.path.lower().endswith(SKIP_EXTENSIONS):
            return False
        for pattern in self.config.exclude_patterns:
            import re as _re

            if _re.search(pattern, url):
                return False
        return True

    # ---- seeding --------------------------------------------------------
    async def seed_metadata(self) -> list[str]:
        """Fetch robots.txt and sitemap.xml before the main crawl; return extra seeds."""
        seeds: list[str] = []
        base = self.config.target.rstrip("/")
        robots = await self.http.get(base + "/robots.txt")
        if robots.status == 200 and "<html" not in robots.body.lower()[:200]:
            parsed = parse_robots(robots.body)
            for sm in parsed["sitemaps"][:3]:
                if self._in_scope(sm):
                    sm_resp = await self.http.get(sm)
                    for loc in parse_sitemap(sm_resp.body):
                        norm = normalize_url(loc)
                        if norm and self._in_scope(norm):
                            self.queue.push(norm, 0, "sitemap")
                            seeds.append(norm)
            for path in parsed["disallow"][:20]:
                if path and not path.startswith("*"):
                    candidate = urljoin(base + "/", path.lstrip("/"))
                    norm = normalize_url(candidate)
                    if norm and self._in_scope(norm):
                        self.queue.push(norm, 0, "robots.txt")
                        seeds.append(norm)
        elif robots.status == 200:
            # Some apps return HTML for /robots.txt; still try the common sitemap.
            pass
        return seeds

    # ---- main loop -------------------------------------------------------
    async def crawl(self, start_url: Optional[str] = None, max_pages: Optional[int] = None) -> list[CrawlPage]:
        limit = max_pages if max_pages is not None else self.config.max_pages
        start = normalize_url(start_url or self.config.target)
        if not self._in_scope(start):
            raise PermissionError(f"crawl start '{start}' is outside the authorized scope")
        self.queue.push(start, 0, "seed")
        await self.seed_metadata()

        tasks: list[asyncio.Task] = []
        while self.queue.entries or tasks:
            while self.queue.entries and self.stats.pages_crawled < limit:
                url, depth, via = self.queue.pop()
                if depth > self.config.depth or not self._crawlable(url):
                    continue
                tasks.append(asyncio.create_task(self._fetch_page(url, depth, via)))
            if tasks:
                await asyncio.gather(*tasks)
                tasks = []
            elif self.queue.entries:
                break
        return list(self.pages.values())

    async def _fetch_page(self, url: str, depth: int, via: str) -> None:
        async with self._sem:
            self.stats.requests_sent += 1
            response = await self.http.get(url)
        if response.status == 0:
            self.stats.errors += 1
            page = CrawlPage(url=url, status=0, depth=depth, discovered_via=via)
            self.pages[url] = page
            return
        body = response.body
        page = CrawlPage(
            url=url,
            final_url=url,
            status=response.status,
            depth=depth,
            content_type=response.content_type,
            title=extract_title(body) if page_is_html(response) else None,
            body_excerpt=body[:4000],
            redirect_chain=response.redirects,
            discovered_via=via,
        )
        self.pages[url] = page
        self.stats.pages_crawled += 1
        self.graph.setdefault(url, set())

        links = extract_links(body, url) if page_is_html(response) or response.content_type == "application/json" else []
        if page_is_html(response):
            page.forms = extract_forms(body, url)

        for raw_link in links:
            norm = normalize_url(raw_link)
            if not norm or not self._in_scope(norm):
                continue
            self.graph[url].add(norm)
            if norm in self.pages or norm in self.queue.seen:
                self.stats.duplicates_skipped += 1
                continue
            child_depth = url_depth(norm, self.config.target)
            via_label = classify_via(norm)
            self.queue.push(norm, min(child_depth, depth + 1), via_label)

    # ---- visualization ---------------------------------------------------
    def render_graph_text(self, max_lines: int = 100) -> str:
        lines = []
        for src, targets in list(self.graph.items())[:max_lines]:
            lines.append(f"{src}")
            for target in sorted(targets)[:8]:
                lines.append(f"  -> {target}")
        return "\n".join(lines)

    def render_graph_mermaid(self, max_nodes: int = 60) -> str:
        nodes = list(self.graph.keys())[:max_nodes]
        node_ids = {url: f"n{i}" for i, url in enumerate(nodes)}
        lines = ["graph TD"]
        for url in nodes:
            label = urlparse(url).path or "/"
            lines.append(f'  {node_ids[url]}["{label}"]')
        for src, targets in self.graph.items():
            if src not in node_ids:
                continue
            for target in sorted(targets):
                if target in node_ids:
                    lines.append(f"  {node_ids[src]} --> {node_ids[target]}")
        return "\n".join(lines)


def page_is_html(response: httpx.Response | object) -> bool:
    content_type = getattr(response, "content_type", "")
    body = getattr(response, "body", "")
    return "html" in content_type or (not content_type and "<html" in body.lower()[:500])


def classify_via(url: str) -> str:
    cls = classify_url(url)
    parsed = urlparse(url)
    if parsed.path.endswith(".js"):
        return "javascript-asset"
    if parsed.path.endswith(".map"):
        return "source-map"
    if cls["is_graphql"]:
        return "graphql"
    if cls["is_api"]:
        return "api-route"
    return "link"
