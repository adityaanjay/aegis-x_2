"""Parser unit tests: URL normalization, robots/sitemap, links, forms, depth."""
from aegis.crawler.parsers import (
    classify_url,
    extract_forms,
    extract_links,
    normalize_url,
    parse_robots,
    parse_sitemap,
    same_origin,
    url_depth,
)


def test_normalize_drops_fragment_and_tracking():
    assert normalize_url("http://Demo.local:80/a//b?utm_source=x&b=2&a=1#frag") == "http://demo.local/a/b?a=1&b=2"


def test_normalize_keeps_non_default_port():
    assert normalize_url("http://demo.local:8080/x") == "http://demo.local:8080/x"


def test_extract_links_resolves_relative():
    html = '<a href="/x">1</a><script src="/y.js"></script><a href="javascript:void(0)">skip</a><a href="mailto:a@b.c">skip</a>'
    links = extract_links(html, "http://demo.local/page")
    assert "http://demo.local/x" in links
    assert "http://demo.local/y.js" in links
    assert not any("javascript" in l for l in links)
    assert not any("mailto" in l for l in links)


def test_extract_forms_captures_fields_and_hidden():
    html = '<form action="/login" method="POST"><input name="u"><input type="hidden" name="csrf" value="t"><input type="file" name="f"></form>'
    forms = extract_forms(html, "http://demo.local/")
    assert forms[0]["action"] == "http://demo.local/login"
    assert forms[0]["method"] == "POST"
    names = [f["name"] for f in forms[0]["fields"]]
    assert names == ["u", "csrf", "f"]
    hidden = [f for f in forms[0]["fields"] if f.get("hidden")]
    assert hidden and hidden[0]["name"] == "csrf"


def test_parse_robots():
    result = parse_robots("User-agent: *\nDisallow: /admin\nAllow: /admin/public\nSitemap: http://x/s.xml")
    assert result["disallow"] == ["/admin"]
    assert result["allow"] == ["/admin/public"]
    assert result["sitemaps"] == ["http://x/s.xml"]


def test_parse_sitemap():
    urls = parse_sitemap("<urlset><url><loc>http://a/1</loc></url><url><loc> http://a/2 </loc></url></urlset>")
    assert urls == ["http://a/1", "http://a/2"]


def test_url_depth():
    base = "http://demo.local"
    assert url_depth("http://demo.local/", base) == 0
    assert url_depth("http://demo.local/a", base) == 0
    assert url_depth("http://demo.local/a/b", base) == 1


def test_classify_url():
    cls = classify_url("http://x/api/v1/users")
    assert cls["is_api"] and not cls["is_graphql"]
    assert classify_url("http://x/graphql")["is_graphql"]
    assert classify_url("http://x/login")["is_auth"]
    assert classify_url("http://x/admin")["is_admin"]


def test_same_origin():
    assert same_origin("http://a/x", "http://a/y")
    assert not same_origin("http://a/x", "https://a/y")
