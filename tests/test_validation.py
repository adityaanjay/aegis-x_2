"""Validation engine: differential analysis, reflection contexts, status ladder."""
from aegis.core.models import HTTPResponseRecord
from aegis.validation.engine import ValidationEngine, ValidationResult


def resp(status: int, body: str, headers: dict | None = None) -> HTTPResponseRecord:
    return HTTPResponseRecord(status=status, headers=headers or {}, body=body)


def test_similarity_identical_and_different():
    assert ValidationEngine.similarity("abc", "abc") == 1.0
    assert ValidationEngine.similarity("", "") == 1.0
    assert ValidationEngine.similarity("a" * 100, "b" * 100) < 0.5


def test_inject_query_param_preserves_others():
    url = "http://x/p?a=1&b=2"
    out = ValidationEngine.inject_query_param(url, "a", "MARK")
    assert "a=MARK" in out and "b=2" in out
    out2 = ValidationEngine.inject_query_param("http://x/p", "new", "v")
    assert "new=v" in out2


def test_db_error_detection_by_dbms():
    errors = ValidationEngine.db_errors("You have an error in your SQL syntax; check the manual")
    assert "MySQL" in errors
    assert ValidationEngine.db_errors("all good") == []


def test_reflection_contexts():
    assert ValidationEngine.reflection_context("<p>hello MARKER world</p>", "MARKER") == "html-body-context"
    assert "attribute-context" == ValidationEngine.reflection_context('<a title="MARKER">x</a>', "MARKER")
    assert "javascript-context" == ValidationEngine.reflection_context("<script>var x = 'MARKER';</script>", "MARKER")
    assert ValidationEngine.reflection_context("no marker here", "MARKER") == ""


def test_analyze_reflection_verdict():
    engine = ValidationEngine(http=None)  # analyze() is pure
    baseline = resp(200, "<p>static</p>")
    probe = resp(200, "<p>static MARKERVALUE longer</p>")
    result = engine.analyze(baseline, probe, "MARKERVALUE")
    assert result.reflection_found
    assert result.reflection_context == "html-body-context"
    assert "reflected" in result.verdict


def test_analyze_db_error_introduction():
    engine = ValidationEngine(http=None)
    baseline = resp(200, "<p>fine</p>")
    probe = resp(500, "<p>You have an error in your SQL syntax</p>")
    result = engine.analyze(baseline, probe, "MARKER123")
    assert "MySQL" in result.new_db_errors
    assert "db-error-introduced" in result.verdict


def test_status_ladder_never_confirmed_for_indications():
    assert ValidationEngine.status_for("no-difference") is not None
    assert ValidationEngine.status_for("reflected").value == "NEEDS_MANUAL_VERIFICATION"
    assert ValidationEngine.status_for("db-error-introduced", has_strong_evidence=True).value == "NEEDS_MANUAL_VERIFICATION"


def test_result_defaults():
    result = ValidationResult(baseline=resp(200, "a"), probe=resp(200, "a"))
    assert not result.is_interesting
