"""SQL injection detectors: error fingerprinting (passive), harmless syntax
probes with differential validation (test mode), syntax leakage and second-order
risk indicators. Never enumerates databases, never extracts data, never uses
time-delay payloads that load the target."""
from __future__ import annotations

import re
import uuid

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from ...validation.engine import ValidationEngine
from .._helpers import attach_evidence, build_finding, make_request_record


class SQLiErrorDisclosureDetector(BaseDetector):
    """Passive: database error fingerprints visible in crawled responses."""

    id = "sqli-error-disclosure"
    name = "Database Error Disclosure"
    category = "sql-injection"
    description = (
        "Database-specific error messages are exposed in responses. Error text "
        "helps an attacker fingerprint the DBMS and craft injections; it is an "
        "enabling condition for SQL injection, not proof of injectability."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled response bodies"]
    references = ["https://owasp.org/www-community/attacks/SQL_Injection"]
    fp_possibilities = [
        "Educational or documentation content quoting SQL errors",
        "Security scan output rendered on the page",
    ]
    tags = ["passive", "sqli", "info-disclosure"]

    DBMS_PATTERNS = {
        "MySQL": [r"you have an error in your sql syntax", r"mysqli?_[a-z_]+\("],
        "PostgreSQL": [r"pg_[a-z_]+\(\)|postgresql.*(error|warning)"],
        "MSSQL": [r"microsoft sql server", r"odbc sql server driver"],
        "Oracle": [r"ora-\d{5}"],
        "SQLite": [r"sqlite3?\.[A-Za-z]+\.?exception|unrecognized token"],
    }

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if page.status == 0:
                continue
            lowered = page.body_excerpt.lower()
            for dbms, patterns in self.DBMS_PATTERNS.items():
                matched = [p for p in patterns if re.search(p, lowered)]
                if not matched:
                    continue
                finding = build_finding(
                    self,
                    ctx,
                    title=f"Database error disclosure ({dbms}) on {page.url}",
                    description=f"Response contains {dbms}-specific error text, leaking DBMS details.",
                    endpoint=page.url,
                    confidence=0.6 if dbms != "SQLite" else 0.5,
                    remediation="Disable verbose DB errors in production; return generic error pages and log server-side.",
                    metadata={"dbms": dbms, "patterns": matched},
                )
                start = lowered.find(matched[0].split("|")[0][:20])
                attach_evidence(
                    ctx,
                    finding,
                    description=f"{dbms} error signature in response",
                    location=page.url,
                    response=None,
                    raw_excerpt=page.body_excerpt[max(0, start - 120): start + 200],
                )
                findings.append(finding)
                break
        return findings


class SQLiErrorProbeDetector(BaseDetector):
    """Active (test mode): harmless single-quote syntax probe per parameter with
    baseline differential analysis. Only observes whether a NEW database error
    appears; no data extraction, no time delays, no enumeration."""

    id = "sqli-error-based"
    name = "Error-Based SQL Injection Indicator"
    category = "sql-injection"
    description = (
        "Injecting a harmless single-quote syntax marker into a parameter "
        "introduces a database error that was absent in the baseline response. "
        "This is a strong injectability indicator requiring manual verification."
    )
    default_severity = Severity.HIGH
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable endpoints with query parameters", "test mode enabled"]
    references = ["https://github.com/sqlmapproject/sqlmap/wiki/Techniques"]
    fp_possibilities = [
        "Application rejects malformed input with a generic error mentioning SQL",
        "WAF blocks the probe and returns its own error page",
        "Parameter is used by a non-SQL backend that echoes input in errors",
    ]
    tags = ["active", "sqli", "differential"]

    async def detect(self, ctx):
        findings = []
        validator = ValidationEngine(ctx.http)
        seen_pairs: set[tuple[str, str]] = set()
        for page in ctx.pages:
            if page.status == 0:
                continue
            from urllib.parse import parse_qsl, urlparse

            params = parse_qsl(urlparse(page.url).query, keep_blank_values=True)
            for name, _value in params:
                key = (page.url, name)
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)
                baseline = await validator.baseline(page.url)
                if baseline.status == 0:
                    continue
                marker = "aegis'" + uuid.uuid4().hex[:6]
                result = await validator.probe_query_param(page.url, name, marker, baseline=baseline)
                if not result.new_db_errors:
                    continue
                dbms = result.new_db_errors[0]
                finding = build_finding(
                    self,
                    ctx,
                    title=f"Possible error-based SQL injection in parameter '{name}'",
                    description=(
                        f"A harmless quote marker in parameter '{name}' introduced a {dbms} "
                        "error absent from the baseline. Manual verification required; "
                        "no data was extracted."
                    ),
                    endpoint=page.url,
                    parameter=name,
                    confidence=0.75 if dbms != "Generic" else 0.55,
                    status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                    remediation=(
                        "Use parameterized queries/prepared statements, validate input types, "
                        "and disable verbose DB errors. Verify manually with authorized SQLMap-style testing."
                    ),
                    metadata={"dbms_fingerprint": dbms, "verdict": result.verdict, "similarity": result.body_similarity},
                )
                attach_evidence(
                    ctx,
                    finding,
                    description="Baseline response (no DB error)",
                    location=page.url,
                    request=make_request_record("GET", page.url),
                    response=baseline,
                )
                attach_evidence(
                    ctx,
                    finding,
                    description=f"Probe response introduced {dbms} error",
                    location=page.url,
                    request=make_request_record("GET", ValidationEngine.inject_query_param(page.url, name, marker)),
                    response=result.probe,
                )
                findings.append(finding)
        return findings


class SQLSyntaxLeakDetector(BaseDetector):
    """Passive: raw SQL fragments leaked into responses (debug output, errors)."""

    id = "sqli-syntax-leak"
    name = "SQL Syntax Leakage in Responses"
    category = "sql-injection"
    description = "Response bodies contain SQL statement fragments, indicating debug output or error leakage."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled response bodies"]
    fp_possibilities = ["Code snippets intentionally displayed (tutorials, docs)"]
    tags = ["passive", "sqli"]

    SQL_RE = r"(?i)\b(select\s+.+\s+from\s+\w+|insert\s+into\s+\w+|update\s+\w+\s+set\s+|delete\s+from\s+\w+)\b"

    async def detect(self, ctx):
        findings = []
        import re

        for page in ctx.pages:
            if page.status == 0:
                continue
            match = re.search(self.SQL_RE, page.body_excerpt)
            if not match:
                continue
            fragment = match.group(0)
            if "code" in page.body_excerpt.lower() and "<pre" in page.body_excerpt.lower():
                continue  # looks like intentionally rendered code
            finding = build_finding(
                self,
                ctx,
                title=f"SQL fragment leaked in response from {page.url}",
                description=f"Response contains a SQL statement fragment: '{fragment[:80]}'.",
                endpoint=page.url,
                confidence=0.45,
                remediation="Remove SQL from responses; enable generic error handling.",
            )
            attach_evidence(ctx, finding, description="SQL fragment in body", location=page.url, raw_excerpt=page.body_excerpt[max(0, match.start() - 100): match.end() + 120])
            findings.append(finding)
        return findings


class SQLiSecondOrderRiskDetector(BaseDetector):
    """Passive: parameters stored via forms (names/fields) that are later likely
    re-used in queries — flagged for manual second-order testing, never tested
    automatically because second-order confirmation requires stored data."""

    id = "sqli-second-order-risk"
    name = "Second-Order SQL Injection Risk Indicators"
    category = "sql-injection"
    description = (
        "Form inputs whose values are typically persisted (profile fields, "
        "names, notes) may be re-used unsafely in later queries. Flagged for "
        "manual second-order review only."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms"]
    fp_possibilities = ["Application parameterizes all persisted inputs correctly"]
    tags = ["passive", "sqli", "manual"]

    RISKY_FIELD_HINTS = ("name", "comment", "note", "bio", "desc", "address", "company", "title", "message")

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for page in ctx.pages:
            for form in page.forms:
                for field in form.get("fields", []):
                    fname = (field.get("name") or "").lower()
                    if field.get("type") in ("hidden", "checkbox", "radio"):
                        continue
                    if not any(hint in fname for hint in self.RISKY_FIELD_HINTS):
                        continue
                    action = form.get("action") or page.url
                    key = f"{action}:{fname}"
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Persistable input '{field.get('name')}' on {action} (second-order review)",
                            description=(
                                f"Field '{field.get('name')}' on form at {page.url} likely persists user-supplied "
                                "text. Verify manually whether the stored value is later used in SQL without parameterization."
                            ),
                            endpoint=action,
                            method=form.get("method", "GET"),
                            parameter=field.get("name"),
                            confidence=0.35,
                            remediation="Treat stored values as untrusted at every use site; use parameterized queries everywhere.",
                        )
                    )
        return findings[:20]
