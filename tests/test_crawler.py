"""Crawler integration tests against the offline demo app."""


from aegis.core.http import HttpClient
from aegis.crawler.crawler import Crawler


async def test_crawl_discovers_pages(scan_config, scope, transport):
    http = HttpClient(scan_config, scope, transport=transport)
    crawler = Crawler(scan_config, scope, http)
    pages = await crawler.crawl()
    urls = {p.url for p in pages}
    await http.aclose()
    assert any(u.endswith("/") or u.endswith("demo.local") for u in urls)
    assert "http://demo.local/about" in urls
    assert "http://demo.local/login" in urls
    assert "http://demo.local/contact" in urls  # from sitemap
    assert all(scope.check(u).allowed for u in urls)


async def test_crawl_respects_max_pages(scan_config, scope, transport):
    cfg = scan_config.model_copy(update={"max_pages": 3})
    http = HttpClient(cfg, scope, transport=transport)
    crawler = Crawler(cfg, scope, http)
    await crawler.crawl()
    await http.aclose()
    assert crawler.stats.pages_crawled <= 3 + cfg.concurrency  # in-flight batch may finish


async def test_crawl_deduplicates(scan_config, scope, transport):
    http = HttpClient(scan_config, scope, transport=transport)
    crawler = Crawler(scan_config, scope, http)
    await crawler.crawl()
    await http.aclose()
    assert crawler.stats.duplicates_skipped >= 1


async def test_crawl_extracts_forms(scan_config, scope, transport):
    http = HttpClient(scan_config, scope, transport=transport)
    crawler = Crawler(scan_config, scope, http)
    pages = await crawler.crawl()
    await http.aclose()
    home = next(p for p in pages if p.url.rstrip("/") == "http://demo.local")
    assert any(f["action"].endswith("/login") for f in home.forms)


async def test_crawl_out_of_scope_links_are_skipped(scan_config, scope, transport):
    http = HttpClient(scan_config, scope, transport=transport)
    crawler = Crawler(scan_config, scope, http)
    await crawler.crawl()
    await http.aclose()
    assert crawler.stats.out_of_scope_skipped >= 1  # cdn.example.com link
    assert not any("cdn.example.com" in p.url for p in crawler.pages.values())
