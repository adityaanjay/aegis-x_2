"""SQLMap-inspired manual test-case generator (non-destructive).

For every finding a structured package is produced: baseline request/response,
harmless marker, expected vs observed behavior, evidence, confidence, false-
positive possibilities, manual instructions and remediation. Export in JSON and
Markdown. No payloads for dumping, extraction, execution, shells, exfiltration,
bypass or takeover are ever generated."""
from __future__ import annotations

import json
from typing import Optional

from ..core.models import Finding, HTTPRequestRecord, HTTPResponseRecord, TestCase
from ..evidence.collector import EvidenceCollector

MANUAL_PLAYBOOKS: dict[str, list[str]] = {
    "sql-injection": [
        "Re-run the harmless marker manually and confirm the differential behavior in a browser.",
        "If authorized, run sqlmap with --level=1 --risk=1 --batch against this exact parameter only.",
        "Never enumerate or extract data: confirm injectability with the boolean/error technique alone.",
        "Record the exact request (method, URL, parameter, content type) before testing.",
    ],
    "xss": [
        "Determine the output context (HTML body, attribute, JS string) from the evidence.",
        "Test a context-appropriate harmless breakout (e.g. a quoted attribute suffix) in a browser.",
        "Confirm whether output encoding would have neutralized any breakout.",
        "Check CSP effectiveness in the browser console before reporting exploitability.",
    ],
    "server-side": [
        "Reproduce the baseline request exactly, then the probe request, and compare.",
        "For SSRF-shaped parameters, use a DNS callback service you own to verify fetch behavior.",
        "For traversal indicators, verify with a benign read of an allowlisted file you own.",
        "Document both responses as evidence; do not proceed to exploitation.",
    ],
    "authentication": [
        "Use two test accounts you own to observe session and token behavior.",
        "For rate limits, count allowed attempts manually with delays between tries.",
        "For enumeration, compare timing and message wording with synthetic identifiers only.",
    ],
    "authorization": [
        "Use two accounts you own (different roles) and compare object access.",
        "Never access real user data: stop at the first authorization difference you own.",
        "For BFLA, verify each privileged function per role with a harmless state check.",
    ],
    "api-security": [
        "Repeat the request in an API client, then remove/alter auth headers one at a time.",
        "For introspection, confirm which roles can query __schema.",
        "For mass assignment, test on a test account with harmless field values only.",
    ],
    "http-security": [
        "Reproduce the header observation with curl -i and capture the exact response.",
        "For CORS, repeat the echo probe with an origin you control and check credentials behavior.",
        "For host-header findings, repeat with your own domain and observe link generation only.",
    ],
    "file-security": [
        "Confirm the file listing/content type with a HEAD request you own the path of.",
        "Report the exposure; do not download or redistribute the file contents.",
    ],
    "frontend": [
        "Open the flagged file in a debugger and trace the flagged line's data flow.",
        "For secret candidates, verify in the secret manager whether the value is live, then rotate.",
    ],
    "dependencies": [
        "Confirm the library version from the vendor changelog and the served bundle.",
        "Check the specific CVEs against the exact version before reporting.",
    ],
    "business-logic": [
        "Design a minimal benign test that never completes a real transaction.",
        "Use test accounts and sandbox/staging data exclusively.",
    ],
    "additional": [
        "Repeat the observation manually with your own marker values.",
        "Confirm the configuration finding against current server settings before reporting.",
    ],
}


class TestCaseGenerator:
    def __init__(self, evidence_store: EvidenceCollector):
        self.evidence_store = evidence_store

    def generate(self, finding: Finding, baseline_request: Optional[HTTPRequestRecord] = None,
                 baseline_response: Optional[HTTPResponseRecord] = None) -> TestCase:
        evidence = self.evidence_store.for_finding(finding.id)
        baseline = baseline_request
        baseline_info: dict = {}
        if baseline_response is not None:
            baseline_info = {
                "status": baseline_response.status,
                "content_type": baseline_response.content_type,
                "elapsed_ms": baseline_response.elapsed_ms,
                "body_length": len(baseline_response.body),
                "security_headers": {k: v for k, v in baseline_response.headers.items() if "security" in k or k in ("content-security-policy", "strict-transport-security")},
            }
        if baseline is None and evidence:
            baseline = next((e.request for e in evidence if e.request), None)
        if baseline_response is None and evidence:
            baseline_response = next((e.response for e in evidence if e.response), None)
            if baseline_response:
                baseline_info = {
                    "status": baseline_response.status,
                    "content_type": baseline_response.content_type,
                    "elapsed_ms": baseline_response.elapsed_ms,
                    "body_length": len(baseline_response.body),
                }
        category_playbook = MANUAL_PLAYBOOKS.get(finding.category, MANUAL_PLAYBOOKS["additional"])
        instructions = list(category_playbook)
        if finding.parameter:
            instructions.insert(0, f"Focus on parameter '{finding.parameter}' on {finding.method} {finding.endpoint_url}.")
        return TestCase(
            finding_id=finding.id,
            name=finding.title,
            category=finding.category,
            endpoint_url=finding.endpoint_url,
            method=finding.method,
            parameter=finding.parameter,
            content_type=(baseline_response.content_type if baseline_response else "text/html"),
            baseline_request=baseline,
            baseline_response_info=baseline_info,
            harmless_marker="aegis-<unique-random-token> (alphanumeric only, no metacharacters)",
            expected_behavior="Safe application: identical or uniformly-handled response; input encoded/rejected; no new errors, no state change.",
            observed_behavior=finding.description,
            evidence_ids=list(finding.evidence_ids),
            confidence=finding.confidence,
            fp_possibilities=list(finding.fp_possibilities),
            manual_instructions=instructions,
            remediation=finding.remediation,
        )

    def export_json(self, cases: list[TestCase]) -> str:
        return json.dumps(
            [case.model_dump(mode="json") for case in cases],
            indent=2,
            ensure_ascii=False,
        )

    def export_markdown(self, cases: list[TestCase]) -> str:
        lines = ["# AEGIS-X Manual Testing Packages", ""]
        lines.append("> All packages are non-destructive. No dumping, extraction, execution,")
        lines.append("> exfiltration, bypass or takeover payloads are included or endorsed.")
        lines.append("")
        for case in cases:
            lines.append(f"## {case.name} ({case.id})")
            lines.append(f"- **Finding:** {case.finding_id}")
            lines.append(f"- **Category:** {case.category}")
            lines.append(f"- **Endpoint:** `{case.method} {case.endpoint_url}`")
            if case.parameter:
                lines.append(f"- **Parameter:** `{case.parameter}`")
            lines.append(f"- **Content type:** {case.content_type}")
            lines.append(f"- **Confidence:** {case.confidence:.2f}")
            if case.baseline_request:
                req = case.baseline_request
                lines.append("")
                lines.append("**Baseline request structure**")
                lines.append("```http")
                lines.append(f"{req.method} {req.url} HTTP/1.1")
                for key, value in list(req.headers.items())[:8]:
                    lines.append(f"{key}: {value}")
                if req.body:
                    lines.append("")
                    lines.append(req.body[:300])
                lines.append("```")
            if case.baseline_response_info:
                lines.append("")
                lines.append("**Baseline response information**")
                lines.append("```json")
                lines.append(json.dumps(case.baseline_response_info, indent=2))
                lines.append("```")
            lines.append("")
            lines.append(f"**Harmless marker:** {case.harmless_marker}")
            lines.append("")
            lines.append(f"**Expected behavior:** {case.expected_behavior}")
            lines.append("")
            lines.append(f"**Observed behavior:** {case.observed_behavior}")
            if case.evidence_ids:
                lines.append("")
                lines.append(f"**Evidence:** {', '.join(case.evidence_ids)}")
            if case.fp_possibilities:
                lines.append("")
                lines.append("**False-positive possibilities:**")
                for fp in case.fp_possibilities:
                    lines.append(f"- {fp}")
            lines.append("")
            lines.append("**Manual testing instructions:**")
            for step in case.manual_instructions:
                lines.append(f"1. {step}")
            if case.remediation:
                lines.append("")
                lines.append(f"**Remediation:** {case.remediation}")
            lines.append("")
            lines.append("---")
            lines.append("")
        return "\n".join(lines)
