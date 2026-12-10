"""Frontend security detectors (category from JS intelligence): secret
candidates, exposed configuration, insecure localStorage, client-side auth
logic. Secrets are never reported verbatim and never used."""
from __future__ import annotations

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding


class FrontendSecretCandidatesDetector(BaseDetector):
    id = "frontend-secret-candidates"
    name = "Hardcoded Secret Candidates in JavaScript"
    category = "frontend"
    description = (
        "Strings matching credential patterns were found in client-side "
        "JavaScript. Candidates are masked previews with confidence scores; "
        "the framework never attempts to use them."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["JavaScript intelligence output"]
    references = ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"]
    fp_possibilities = [
        "Placeholder/example values in demo code",
        "Public identifiers (e.g. publishable keys) that are not secrets",
    ]
    tags = ["passive", "secrets", "frontend"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            for candidate in intel.secret_candidates:
                if candidate["confidence"] < 0.35:
                    continue
                finding = build_finding(
                    self,
                    ctx,
                    title=f"Secret candidate ({candidate['type']}) in {intel.source_url}",
                    description=(
                        f"Pattern '{candidate['type']}' matched at line {candidate['line']} with confidence "
                        f"{candidate['confidence']:.2f}. Masked preview: {candidate['masked_preview']}. "
                        "Manually verify whether it is a real secret; rotate immediately if it is."
                    ),
                    endpoint=intel.source_url,
                    confidence=candidate["confidence"],
                    remediation="Remove secrets from client bundles; move to server-side vaults; rotate any exposed credential.",
                    metadata={"type": candidate["type"], "line": candidate["line"], "masked": candidate["masked_preview"]},
                )
                attach_evidence(
                    ctx,
                    finding,
                    description=f"Masked match of {candidate['type']} (value never reported verbatim)",
                    location=f"{intel.source_url} line {candidate['line']}",
                    raw_excerpt=candidate["masked_preview"],
                    kind="javascript",
                )
                findings.append(finding)
        return findings


class FrontendConfigExposureDetector(BaseDetector):
    id = "frontend-config-exposure"
    name = "Exposed Client-Side Configuration"
    category = "frontend"
    description = "Configuration objects (window.config, process.env references, debug flags) are embedded in client JavaScript."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    fp_possibilities = ["Config intentionally public (feature flags only)"]
    tags = ["passive", "config", "frontend"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            if not intel.config_exposures:
                continue
            types = sorted({c["type"] for c in intel.config_exposures})
            finding = build_finding(
                self,
                ctx,
                title=f"Client-side configuration exposure in {intel.source_url}",
                description=f"Configuration patterns found: {', '.join(types)}. Verify no sensitive values (internal hosts, keys) are included.",
                endpoint=intel.source_url,
                confidence=0.45,
                remediation="Ship only public configuration to clients; inject environment values at build time with review.",
                metadata={"types": types},
            )
            attach_evidence(
                ctx,
                finding,
                description="Config exposure excerpts",
                location=intel.source_url,
                raw_excerpt="\n".join(f"line {c['line']}: {c['excerpt']}" for c in intel.config_exposures[:5]),
                kind="javascript",
            )
            findings.append(finding)
        return findings


class FrontendLocalStorageDetector(BaseDetector):
    id = "frontend-localstorage-sensitive"
    name = "Sensitive Data in Web Storage"
    category = "frontend"
    description = (
        "Client code stores sensitive-looking keys (tokens, auth material) in "
        "localStorage/sessionStorage, which any XSS can read."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    fp_possibilities = ["Values are non-sensitive UI state"]
    tags = ["passive", "storage", "frontend"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            sensitive = [u for u in intel.localstorage_uses if "[sensitive]" in u]
            if not sensitive:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Sensitive keys stored in web storage in {intel.source_url}",
                    description="Storage keys observed: " + ", ".join(u for u in sensitive[:8]) + ". Any XSS can exfiltrate them.",
                    endpoint=intel.source_url,
                    confidence=0.55,
                    remediation="Prefer HttpOnly cookies for session material; keep only non-sensitive data in web storage.",
                    metadata={"keys": sensitive[:8]},
                )
            )
        return findings


class FrontendClientAuthDetector(BaseDetector):
    id = "frontend-client-side-auth"
    name = "Client-Side Authentication Logic"
    category = "frontend"
    description = (
        "Authorization decisions (isAdmin checks, client-side tokens) appear in "
        "client JavaScript. Client-side checks are UX only and never a security "
        "control; server-side enforcement must be verified manually."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    fp_possibilities = ["Same logic duplicated server-side (expected pattern)"]
    tags = ["passive", "auth", "frontend", "business-logic"]

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            if not intel.auth_logic_notes:
                continue
            finding = build_finding(
                self,
                ctx,
                title=f"Client-side auth decision logic in {intel.source_url}",
                description="Auth-related logic observed in client code:\n- " + "\n- ".join(intel.auth_logic_notes[:5]),
                endpoint=intel.source_url,
                confidence=0.5,
                remediation="Treat every client-side check as cosmetic; enforce authorization on the server for each request.",
                metadata={"notes": intel.auth_logic_notes[:5]},
            )
            attach_evidence(ctx, finding, description="Auth logic lines", location=intel.source_url, raw_excerpt="\n".join(intel.auth_logic_notes[:5]), kind="javascript")
            findings.append(finding)
        return findings
