"""Safe validation engine: baseline/probe differential analysis.

The engine never declares CONFIRMED unless safe, sufficient proof exists. It
computes response similarity, reflection contexts and error indicators so
detectors can assign statuses on the ladder INFO -> POTENTIAL ->
NEEDS_MANUAL_VERIFICATION -> CONFIRMED.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .. import rust_bridge
from ..core.models import FindingStatus, HTTPResponseRecord

DB_ERROR_SIGNATURES = {
    "MySQL": [r"you have an error in your sql syntax", r"warning: mysql", r"unclosed quotation mark", r"mysqli?_?[a-z_]*\("],
    "PostgreSQL": [r"pg_query\(\)", r"postgresql", r"unterminated quoted string", r"pg_[a-z_]+\("],
    "MSSQL": [r"microsoft sql server", r"odbc sql server driver", r"unclosed quotation mark before"],
    "Oracle": [r"ora-\d{5}", r"oracle error"],
    "SQLite": [r"sqlite3?\b.*error", r"unrecognized token", r"sqlite_master"],
    "Generic": [r"sql syntax", r"sql error", r"invalid query", r"database error"],
}

STACK_TRACE_SIGNATURES = [
    r"traceback \(most recent call last\)",
    r"file \"[^\"]+\.py\", line \d+",
    r"at [a-z0-9_$.]+\([A-Za-z0-9_.]+\.java:\d+\)",
    r"fatal error: ",
    r"uncaught (?:exception|error)",
    r"system\.\w+exception",
    r"warning: [a-z_]+\(\): supplied argument",
    r"notice: undefined (?:index|variable|offset)",
]


def _inject_query_param_py(url: str, name: str, value: str) -> str:
    """Reference implementation: set/replace a single query parameter."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    replaced = False
    new_pairs = []
    for key, existing in pairs:
        if key == name:
            new_pairs.append((key, value))
            replaced = True
        else:
            new_pairs.append((key, existing))
    if not replaced:
        new_pairs.append((name, value))
    return urlunparse(parsed._replace(query=urlencode(new_pairs)))


@dataclass
class ValidationResult:
    baseline: HTTPResponseRecord
    probe: HTTPResponseRecord
    marker: str = ""
    reflection_found: bool = False
    reflection_context: str = ""
    body_similarity: float = 1.0
    status_changed: bool = False
    new_headers: dict[str, str] = field(default_factory=dict)
    new_db_errors: list[str] = field(default_factory=list)
    new_stack_traces: list[str] = field(default_factory=list)
    verdict: str = "no-difference"
    notes: list[str] = field(default_factory=list)

    @property
    def is_interesting(self) -> bool:
        return self.verdict != "no-difference"


class ValidationEngine:
    def __init__(self, http):
        self.http = http

    async def baseline(self, url: str, method: str = "GET", headers: Optional[dict] = None,
                       content: Optional[str] = None) -> HTTPResponseRecord:
        return await self.http.request(method, url, headers=headers, content=content)

    @staticmethod
    def inject_query_param(url: str, name: str, value: str) -> str:
        """Set/replace a single query parameter, preserving the rest."""
        return rust_bridge.inject_query_param(url, name, value, _inject_query_param_py)

    async def probe_query_param(
        self,
        url: str,
        param: str,
        marker: str,
        baseline: Optional[HTTPResponseRecord] = None,
        method: str = "GET",
    ) -> ValidationResult:
        probe_url = self.inject_query_param(url, param, marker)
        if baseline is None:
            baseline = await self.baseline(url, method)
        probe = await self.http.request(method, probe_url)
        return self.analyze(baseline, probe, marker)

    def analyze(
        self,
        baseline: HTTPResponseRecord,
        probe: HTTPResponseRecord,
        marker: str = "",
        original_value: str = "",
    ) -> ValidationResult:
        result = ValidationResult(baseline=baseline, probe=probe, marker=marker)
        result.body_similarity = self.similarity(baseline.body, probe.body)
        result.status_changed = baseline.status != probe.status and baseline.status != 0
        result.new_headers = {
            k: v for k, v in probe.headers.items() if baseline.headers.get(k) != v and k not in ("date", "set-cookie", "content-length")
        }
        base_errors = self.db_errors(baseline.body)
        probe_errors = self.db_errors(probe.body)
        result.new_db_errors = [e for e in probe_errors if e not in base_errors]
        base_traces = self.stack_traces(baseline.body)
        probe_traces = self.stack_traces(probe.body)
        result.new_stack_traces = [t for t in probe_traces if t not in base_traces]

        if marker and len(marker) >= 6:
            reflection = self.reflection_context(probe.body, marker)
            if reflection:
                result.reflection_found = True
                result.reflection_context = reflection

        verdicts = []
        if result.reflection_found:
            verdicts.append("reflected")
        if result.new_db_errors:
            verdicts.append("db-error-introduced")
        if result.new_stack_traces:
            verdicts.append("stack-trace-introduced")
        if result.status_changed:
            verdicts.append("status-changed")
        if result.body_similarity < 0.98 and "reflected" not in verdicts:
            verdicts.append("body-changed")
        result.verdict = "+".join(verdicts) if verdicts else "no-difference"
        return result

    @staticmethod
    def similarity(a: str, b: str) -> float:
        if a == b:
            return 1.0
        if not a and not b:
            return 1.0
        ratio = difflib.SequenceMatcher(None, a, b).ratio()
        return round(ratio, 4)

    @staticmethod
    def db_errors(body: str) -> list[str]:
        if rust_bridge.RUST_ENABLED:
            return rust_bridge.db_errors(body, None)
        found = []
        lowered = body.lower()
        for dbms, patterns in DB_ERROR_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, lowered):
                    found.append(dbms)
                    break
        return found

    @staticmethod
    def stack_traces(body: str) -> list[str]:
        if rust_bridge.RUST_ENABLED:
            return rust_bridge.stack_traces(body, None)
        lowered = body.lower()
        return [p for p in STACK_TRACE_SIGNATURES if re.search(p, lowered)]

    @staticmethod
    def reflection_context(body: str, marker: str) -> str:
        """Classify how (and where) a marker is reflected in the response body."""
        if rust_bridge.RUST_ENABLED:
            return rust_bridge.reflection_context(body, marker, None)
        idx = body.find(marker)
        if idx < 0:
            return ""
        before = body[max(0, idx - 80): idx]
        after = body[idx + len(marker): idx + len(marker) + 80]
        if re.search(r"<script[\s>]", before, re.IGNORECASE) or re.search(r"</script>", after, re.IGNORECASE):
            return "javascript-context"
        if re.search(r"<[a-zA-Z][^>]*$", before) and re.search(r"[^>]*/?>", after):
            # Marker sits inside a tag opening; attribute if quoted.
            if re.search(r"['\"]\s*$", before):
                return "attribute-context"
            return "tag-context"
        if re.search(r"<[a-zA-Z][^>]*>", before) and not re.search(r"<", after.split(">")[0]):
            return "html-body-context"
        if re.search(r"(?:^|>)\s*[^<>]*$", before):
            return "html-body-context"
        return "unknown-context"

    @staticmethod
    def status_for(verdict: str, has_strong_evidence: bool = False) -> FindingStatus:
        """Conservative status ladder: indications never become CONFIRMED."""
        if "db-error-introduced" in verdict and has_strong_evidence:
            return FindingStatus.NEEDS_MANUAL_VERIFICATION
        if verdict in ("no-difference", ""):
            return FindingStatus.INFO
        if "reflected" in verdict:
            return FindingStatus.NEEDS_MANUAL_VERIFICATION
        return FindingStatus.POTENTIAL
