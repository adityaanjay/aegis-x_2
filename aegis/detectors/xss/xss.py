"""XSS detectors: harmless reflection markers with output-context analysis
(active, test mode), DOM sink analysis, unsafe client-side rendering and
postMessage weaknesses (passive, from the JavaScript intelligence engine)."""
from __future__ import annotations

import uuid

from ...core.models import FindingStatus, HTTPRequestRecord, Severity
from ...core.registry import BaseDetector
from ...validation.engine import ValidationEngine
from .._helpers import attach_evidence, build_finding

XSS_REMEDIATION = (
    "Contextually encode output (HTML entity, attribute, JS, URL encoding), "
    "add a strict Content-Security-Policy, and avoid innerHTML/document.write with user data."
)


class XSSReflectedMarkerDetector(BaseDetector):
    id = "xss-reflected-marker"
    name = "Reflected Input Marker with Output-Context Analysis"
    category = "xss"
    description = (
        "Injects a unique harmless alphanumeric marker into each query "
        "parameter, detects reflection, and classifies the output context "
        "(HTML body, attribute, JS string, tag). Reflection alone never proves "
        "XSS; it prioritizes manual verification with context-appropriate encoding checks."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["parameterized GET endpoints", "test mode enabled"]
    references = ["https://owasp.org/www-community/attacks/xss/"]
    fp_possibilities = [
        "Output is contextually encoded before rendering (safe)",
        "Reflection occurs in a response the browser never renders (e.g. JSON download)",
        "Marker matches static content by coincidence (mitigated by uniqueness)",
    ]
    tags = ["active", "xss", "differential"]

    async def detect(self, ctx):
        findings = []
        validator = ValidationEngine(ctx.http)
        checked: set[tuple[str, str]] = set()
        for page in ctx.pages:
            if page.status == 0:
                continue
            from urllib.parse import parse_qsl, urlparse

            for name, _value in parse_qsl(urlparse(page.url).query, keep_blank_values=True):
                key = (page.url, name)
                if key in checked:
                    continue
                checked.add(key)
                marker = "aegx" + uuid.uuid4().hex[:8]
                baseline = await validator.baseline(page.url)
                if baseline.status == 0:
                    continue
                result = await validator.probe_query_param(page.url, name, marker, baseline=baseline)
                if not result.reflection_found:
                    continue
                context = result.reflection_context
                confidence = {
                    "javascript-context": 0.7,
                    "attribute-context": 0.65,
                    "tag-context": 0.6,
                    "html-body-context": 0.55,
                    "unknown-context": 0.4,
                }.get(context, 0.4)
                if result.body_similarity > 0.999:
                    confidence -= 0.05
                finding = build_finding(
                    self,
                    ctx,
                    title=f"Reflected input in parameter '{name}' ({context})",
                    description=(
                        f"The harmless marker injected into '{name}' is reflected in the response within a "
                        f"{context}. No script was injected; manually verify whether the context permits breakout."
                    ),
                    endpoint=page.url,
                    parameter=name,
                    confidence=confidence,
                    remediation=XSS_REMEDIATION,
                    metadata={"reflection_context": context, "verdict": result.verdict},
                )
                probe_url = ValidationEngine.inject_query_param(page.url, name, marker)
                attach_evidence(
                    ctx,
                    finding,
                    description=f"Marker reflected in {context}",
                    location=page.url,
                    request=HTTPRequestRecord(method="GET", url=probe_url),
                    response=result.probe,
                )
                findings.append(finding)
        return findings


class XSSDOMSinksDetector(BaseDetector):
    id = "xss-dom-sinks"
    name = "Dangerous DOM Sinks in JavaScript"
    category = "xss"
    description = (
        "Client-side code writes to dangerous DOM sinks (innerHTML, "
        "document.write, eval-like APIs). If any sink can receive "
        "attacker-controlled data, DOM XSS may be possible. Manual source "
        "analysis required."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["JavaScript files crawled", "JS intelligence output"]
    references = ["https://owasp.org/www-community/attacks/DOM_Based_XSS"]
    fp_possibilities = ["Sink receives only trusted/static data", "Sanitizer applied before the sink"]
    tags = ["passive", "xss", "dom"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            high_sinks = [s for s in intel.dangerous_sinks if s.get("level") == "high"]
            if not high_sinks:
                continue
            by_sink: dict[str, list] = {}
            for sink in high_sinks:
                by_sink.setdefault(sink["sink"], []).append(sink)
            finding = build_finding(
                self,
                ctx,
                title=f"Dangerous DOM sinks in {intel.source_url}",
                description=(
                    "Found high-risk sinks: "
                    + ", ".join(f"{name} x{len(uses)}" for name, uses in by_sink.items())
                    + ". Verify whether any can receive URL/attacker-controlled data."
                ),
                endpoint=intel.source_url,
                confidence=min(0.3 + 0.05 * len(high_sinks), 0.7),
                remediation="Use textContent/createTextNode; sanitize with DOMPurify if HTML rendering is required.",
                metadata={"sinks": high_sinks[:10]},
            )
            attach_evidence(
                ctx,
                finding,
                description="Sink excerpts",
                location=intel.source_url,
                raw_excerpt="\n".join(f"line {s['line']}: {s['excerpt']}" for s in high_sinks[:6]),
                kind="javascript",
            )
            findings.append(finding)
        return findings


class XSSUnsafeRenderingDetector(BaseDetector):
    id = "xss-unsafe-client-rendering"
    name = "Unsafe Client-Side Rendering Patterns"
    category = "xss"
    description = (
        "Client-side templates/rendering combine user-controlled URL state "
        "(hash/query) with HTML insertion, a classic DOM XSS prerequisite."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    fp_possibilities = ["Rendering path is fully static"]
    tags = ["passive", "xss"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            sinks = {s["sink"] for s in intel.dangerous_sinks}
            uses_hash_state = any("location.hash" in u or "#/" in u for u in intel.urls)
            if ("innerHTML" in sinks or "jquery-html" in sinks) and uses_hash_state:
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Hash-state rendering with HTML sinks in {intel.source_url}",
                        description="URL hash/state appears to flow near HTML-rendering sinks; verify DOM XSS reachability manually.",
                        endpoint=intel.source_url,
                        confidence=0.45,
                        remediation="Decode state safely; render via textContent or a strict templating policy.",
                    )
                )
        return findings


class XSSPostMessageDetector(BaseDetector):
    id = "xss-postmessage-weakness"
    name = "postMessage Handler Without Origin Validation"
    category = "xss"
    description = (
        "A window message listener was found without an origin check, allowing "
        "any origin to deliver messages that may reach DOM sinks."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    references = ["https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage"]
    fp_possibilities = ["Origin validated elsewhere in the handler (regex missed it)"]
    tags = ["passive", "xss", "postmessage"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            for note in intel.postmessage_uses:
                if "without origin validation" not in note:
                    continue
                finding = build_finding(
                    self,
                    ctx,
                    title=f"postMessage listener without origin validation in {intel.source_url}",
                    description="The listener appears not to check event.origin. Combined with DOM sinks this enables cross-origin DOM XSS.",
                    endpoint=intel.source_url,
                    confidence=0.55,
                    remediation="Validate event.origin against an allowlist before processing; validate message schema.",
                )
                attach_evidence(ctx, finding, description=note, location=intel.source_url, kind="javascript")
                findings.append(finding)
        return findings


class XSSStoredRiskDetector(BaseDetector):
    id = "xss-stored-risk-indicator"
    name = "Stored XSS Risk Indicators"
    category = "xss"
    description = (
        "Comment/review/profile-style forms persist user HTML and the same "
        "content is rendered back on public pages. Flagged for manual stored "
        "XSS verification; the framework never injects persistent payloads."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms", "crawled pages"]
    fp_possibilities = ["Output escaped on render"]
    tags = ["passive", "xss", "manual"]

    PERSIST_FORM_HINTS = ("comment", "review", "message", "post", "profile", "bio", "note")

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            for form in page.forms:
                action = (form.get("action") or "").lower()
                fields = [str(f.get("name", "")).lower() for f in form.get("fields", [])]
                if any(hint in action or any(hint in f for f in fields) for hint in self.PERSIST_FORM_HINTS):
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Persistable rich-input form at {form.get('action') or page.url}",
                            description="Form likely stores user text rendered back to other users; verify output encoding on display pages.",
                            endpoint=form.get("action") or page.url,
                            method=form.get("method", "GET"),
                            confidence=0.35,
                            remediation="Encode on output, sanitize rich input server-side, add CSP.",
                        )
                    )
        return findings[:15]
