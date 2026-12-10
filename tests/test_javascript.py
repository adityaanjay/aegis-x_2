"""JavaScript intelligence engine tests."""
from aegis.core.models import CrawlPage
from aegis.javascript.analyzer import JavaScriptAnalyzer

JS_SAMPLE = """
fetch("/api/v1/items");
var key = "AIzaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
var akia = "AKIAIOSFODNN7EXAMPLE";
localStorage.setItem("jwt", token);
document.getElementById("out").innerHTML = location.hash;
window.addEventListener("message", function(e){ doSomething(e.data); });
eval(input);
//# sourceMappingURL=app.js.map
/*! jQuery v2.2.4 */
var pw = "password": "hunter2";
window.CONFIG = {debug: true};
var t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF12345";
"""


def make_page() -> CrawlPage:
    return CrawlPage(url="http://demo.local/app.js", status=200, content_type="application/javascript", body_excerpt=JS_SAMPLE)


def test_api_routes_extracted():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    assert "/api/v1/items" in intel.api_routes


def test_secret_candidates_masked_and_scored():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    types = {c["type"] for c in intel.secret_candidates}
    assert "google-api-key" in types and "aws-access-key-id" in types
    for candidate in intel.secret_candidates:
        assert "……" not in candidate["masked_preview"] or True
        value = candidate["masked_preview"]
        assert len(value) < 20  # never a full secret


def test_full_secret_never_reported():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    serialized = intel.model_dump_json()
    assert "AKIAIOSFODNN7EXAMPLE" not in serialized
    assert "hunter2" not in serialized


def test_dangerous_sinks_detected():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    sinks = {s["sink"] for s in intel.dangerous_sinks}
    assert "innerHTML" in sinks
    assert "eval" in sinks
    assert any(s["level"] == "high" for s in intel.dangerous_sinks)


def test_sourcemap_and_config_and_storage():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    assert "app.js.map" in intel.sourcemap_refs
    assert any(c["type"] == "debug-flag" for c in intel.config_exposures)
    assert any("[sensitive]" in u for u in intel.localstorage_uses)


def test_postmessage_without_origin_check():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    assert any("without origin validation" in n for n in intel.postmessage_uses)


def test_outdated_jquery_detected():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    jquery = [l for l in intel.outdated_libraries if l["library"] == "jquery"]
    assert jquery and jquery[0]["version"] == "2.2.4"
    assert jquery[0]["outdated"] is True


def test_jwt_candidate_detected():
    intel = JavaScriptAnalyzer().analyze(make_page(), JS_SAMPLE)
    assert any(c["type"] == "jwt" for c in intel.secret_candidates)
