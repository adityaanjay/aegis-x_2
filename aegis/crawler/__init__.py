"""Crawler package."""
from .crawler import Crawler, CrawlStats
from .parsers import (
    classify_url,
    extract_forms,
    extract_links,
    normalize_url,
    parse_robots,
    parse_sitemap,
    same_origin,
    url_depth,
)

__all__ = [
    "Crawler",
    "CrawlStats",
    "classify_url",
    "extract_forms",
    "extract_links",
    "normalize_url",
    "parse_robots",
    "parse_sitemap",
    "same_origin",
    "url_depth",
]
