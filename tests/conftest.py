"""Shared fixtures: an in-memory vulnerable demo app served through
httpx.MockTransport, so tests are deterministic, offline and safe."""
from __future__ import annotations

import json

import httpx
import pytest

from aegis.core.config import load_config
from aegis.core.models import ScanConfig
from aegis.core.scope import ScopeEnforcer

BASE = "http://demo.local"

INDEX_HTML = """<!DOCTYPE html>
<html><head><title>Demo App</title>
<meta name="generator" content="WordPress 6.2">
<script src="/app.js"></script>
<script src="https://cdn.example.com/lib.js"></script>
</head><body>
<a href="/about">About</a>
<a href="/login">Login</a>
<a href="/admin">Admin</a>
<a href="/api/users">Users API</a>
<a href="/search?q=hello">Search</a>
<a href="/item?id=42">Item</a>
<a href="/orders?from=2023">Orders</a>
<a href="/redirect?next=/dashboard">Dashboard</a>
<a href="/uploads/">Uploads</a>
<a href="/wp-content/themes/main/style.css">Theme</a>
<form action="/login" method="POST">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="hidden" name="role" value="user">
  <input type="hidden" name="price" value="10">
  <input type="checkbox" name="remember_me">
</form>
<form action="/comment" method="POST" enctype="multipart/form-data">
  <input type="file" name="attachment">
  <textarea name="comment"></textarea>
</form>
<script>document.getElementById("out").innerHTML = location.hash.slice(1);</script>
</body></html>"""

APP_JS = """
// demo bundle
var CONFIG = window.__CONFIG__ = {debug: true, apiKey: "AIzaSyD-demo-placeholder-1234567890123"};
fetch("/api/v1/items");
axios.post("/api/v1/orders", {});
var xhr = new XMLHttpRequest(); xhr.open("GET", "/api/v1/me", true);
localStorage.setItem("authToken", userToken);
document.addEventListener("message", function(e){ document.getElementById("x").innerHTML = e.data; });
window.addEventListener("message", function(e){ render(e.data); });
document.write("<b>hi</b>");
eval(userInput);
var deployKey = "AKIAZ7YXWVUTSRQONMLK";
//# sourceMappingURL=app.js.map
/*! jQuery v2.2.4 */
"""

ENV_BODY = "DB_PASSWORD=supersecret\nAPP_KEY=base64:xyz\n"

LOGIN_HTML = """<html><head><title>Login</title></head><body>
<form action="/login" method="POST"><input name="username"><input name="password" type="password"></form>
</body></html>"""

ADMIN_HTML = "<html><head><title>Admin Panel</title></head><body>Admin functions</body></html>"

LISTING_HTML = "<html><head><title>Index of /docs/</title></head><body><h1>Index of /docs/</h1><a href=\"a.txt\">Parent Directory</a></body></html>"

TRACEBACK_HTML = "<html><body><pre>Traceback (most recent call last):<br>File \"/app/main.py\", line 42</pre></body></html>"

MYSQL_ERROR_HTML = "<html><body>Warning: mysqli_query(): You have an error in your SQL syntax near '' ORDER BY id</body></html>"


def demo_app_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    method = request.method
    headers = {
        "server": "nginx/1.18.0",
        "x-powered-by": "PHP/7.4.3",
        "content-type": "text/html; charset=utf-8",
    }
    if path == "/" and method == "GET":
        return httpx.Response(200, text=INDEX_HTML, headers=headers)
    if path == "/robots.txt":
        return httpx.Response(200, text="User-agent: *\nDisallow: /admin\nSitemap: http://demo.local/sitemap.xml\n", headers=headers)
    if path == "/sitemap.xml":
        return httpx.Response(200, text="<urlset><url><loc>http://demo.local/about</loc></url><url><loc>http://demo.local/contact</loc></url></urlset>", headers=headers)
    if path == "/app.js":
        return httpx.Response(200, text=APP_JS, headers={**headers, "content-type": "application/javascript"})
    if path == "/app.js.map":
        return httpx.Response(200, text='{"version":3,"sources":["app.ts"]}', headers={**headers, "content-type": "application/json"})
    if path == "/about" or path == "/contact":
        return httpx.Response(200, text="<html><body>About page. Contact: admin@demo.local</body></html>", headers=headers)
    if path == "/login":
        if method == "POST":
            return httpx.Response(302, headers={**headers, "location": "/", "set-cookie": "sessid=abc123; Path=/"})
        return httpx.Response(200, text=LOGIN_HTML, headers={**headers, "set-cookie": "sessid=abc123; Path=/"})
    if path == "/admin":
        return httpx.Response(200, text=ADMIN_HTML, headers=headers)
    if path == "/api/users":
        return httpx.Response(200, text=json.dumps({"users": [{"id": 1, "username": "demo", "password": "x", "api_key": "k"}]}), headers={**headers, "content-type": "application/json"})
    if path == "/api/v1/items" or path == "/api/v1/me" or path == "/api/v1/orders":
        return httpx.Response(200, text=json.dumps({"ok": True, "data": []}), headers={**headers, "content-type": "application/json"})
    if path == "/search":
        q = request.url.params.get("q", "")
        return httpx.Response(200, text=f"<html><body>Results for <div>{q}</div></body></html>", headers=headers)
    if path == "/item":
        item_id = request.url.params.get("id", "")
        if "'" in item_id:
            return httpx.Response(200, text=MYSQL_ERROR_HTML, headers=headers)
        return httpx.Response(200, text=f"<html><body>Item {item_id}</body></html>", headers=headers)
    if path == "/orders":
        return httpx.Response(500, text=MYSQL_ERROR_HTML, headers=headers)
    if path == "/redirect":
        return httpx.Response(302, headers={**headers, "location": request.url.params.get("next", "/")})
    if path == "/graphql":
        if method == "POST":
            body = request.content.decode() if request.content else ""
            if "__schema" in body:
                return httpx.Response(200, text=json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}), headers={**headers, "content-type": "application/json"})
        return httpx.Response(200, text="GraphiQL playground", headers=headers)
    if path == "/.env":
        return httpx.Response(200, text=ENV_BODY, headers=headers)
    if path == "/actuator/env":
        return httpx.Response(200, text=json.dumps({"activeProfiles": ["prod"]}), headers={**headers, "content-type": "application/json"})
    if path == "/docs/":
        return httpx.Response(200, text=LISTING_HTML, headers=headers)
    if path == "/debug/vars":
        return httpx.Response(200, text=json.dumps({"cmdline": ["app"]}), headers={**headers, "content-type": "application/json"})
    if path == "/uploads/":
        return httpx.Response(200, text=LISTING_HTML, headers=headers)
    if path == "/nonexistent":
        return httpx.Response(200, text=TRACEBACK_HTML, headers=headers)
    if path == "/download":
        return httpx.Response(200, text="<html>export report</html>", headers=headers)
    if path == "/logout":
        return httpx.Response(200, text="logged out", headers=headers)
    if path == "/comment":
        return httpx.Response(200, text="<html>comment saved</html>", headers=headers)
    if path == "/wp-content/themes/main/style.css":
        return httpx.Response(200, text="body{}", headers={**headers, "content-type": "text/css"})
    return httpx.Response(404, text="<html><body>404 not found</body></html>", headers=headers)


@pytest.fixture()
def transport() -> httpx.MockTransport:
    return httpx.MockTransport(demo_app_handler)


@pytest.fixture()
def scan_config(transport) -> ScanConfig:
    return load_config(
        BASE,
        overrides={
            "depth": 2,
            "max_pages": 25,
            "rate_limit_rps": 500,
            "concurrency": 5,
        },
    )


@pytest.fixture()
def scope(scan_config) -> ScopeEnforcer:
    return ScopeEnforcer(scan_config.target, scan_config.scope)


@pytest.fixture()
def test_config(transport) -> ScanConfig:
    """Authorized test-mode config for active detectors."""
    return load_config(
        BASE,
        overrides={"depth": 2, "max_pages": 25, "rate_limit_rps": 500, "test_mode": True},
    )
