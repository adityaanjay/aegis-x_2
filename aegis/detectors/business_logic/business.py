"""Business logic detectors (category J): trust-boundary and server-side
validation indicators derived from client-side controls. All findings route to
manual verification; no state-changing requests are ever crafted."""
from __future__ import annotations

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import build_finding


class TrustBoundaryDetector(BaseDetector):
    id = "business-logic-trust-boundary"
    name = "Trust Boundary: Security-Deciding Hidden Fields"
    category = "business-logic"
    description = (
        "Hidden form fields carry security-relevant values (price, role, "
        "discount, user id). If the server trusts them, tampering becomes "
        "trivial. Manual verification only; no tampered requests are sent."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms"]
    references = ["https://owasp.org/www-project-top-ten/2021/A04_2021-Insecure_Design/"]
    fp_possibilities = ["Server recomputes all security-relevant values (safe)"]
    tags = ["passive", "trust-boundary", "manual"]

    SECURITY_FIELDS = ("price", "amount", "total", "discount", "role", "isadmin", "is_admin", "userid", "user_id", "credit", "balance", "status")

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for page in ctx.pages:
            for form in page.forms:
                for field in form.get("fields", []):
                    if field.get("type") != "hidden":
                        continue
                    name = str(field.get("name", "")).lower()
                    if not any(sec in name for sec in self.SECURITY_FIELDS):
                        continue
                    key = f"{form.get('action') or page.url}:{name}"
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Security-relevant hidden field '{field.get('name')}' on {form.get('action') or page.url}",
                            description=(
                                f"Hidden field '{field.get('name')}' (value type: {type(field.get('value')).__name__}) "
                                "influences a transaction or identity. Verify the server ignores or re-derives it."
                            ),
                            endpoint=form.get("action") or page.url,
                            method=form.get("method", "GET"),
                            parameter=field.get("name"),
                            confidence=0.5,
                            remediation="Re-derive prices/roles/identity server-side; hidden fields must never be authoritative.",
                        )
                    )
        return findings[:20]


class ClientSideOnlyValidationDetector(BaseDetector):
    id = "business-logic-client-side-validation"
    name = "Client-Side-Only Validation Indicators"
    category = "business-logic"
    description = (
        "Forms rely on client-side validation controls (pattern/maxlength) for "
        "critical fields. Client-side validation is bypassable; server-side "
        "validation must be verified manually."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms", "JavaScript intelligence output"]
    fp_possibilities = ["Server-side validation present (client hints are additive)"]
    tags = ["passive", "validation", "manual"]

    CRITICAL_FIELDS = ("email", "phone", "amount", "price", "quantity", "zip", "postal", "date", "ssn")

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            body = page.body_excerpt
            for form in page.forms:
                for field in form.get("fields", []):
                    name = str(field.get("name", "")).lower()
                    if not any(crit in name for crit in self.CRITICAL_FIELDS):
                        continue
                    has_client_pattern = bool(field.get("required")) or "pattern=" in body
                    if has_client_pattern:
                        # Client-side constraint present; server-side behavior
                        # still unverifiable passively, but lower priority.
                        continue
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Field '{field.get('name')}' shows no validation signals at {form.get('action') or page.url}",
                            description="Critical field has no visible validation constraint. Verify server-side validation manually.",
                            endpoint=form.get("action") or page.url,
                            method=form.get("method", "GET"),
                            parameter=field.get("name"),
                            confidence=0.3,
                            remediation="Validate every input server-side (type, range, format); treat client validation as UX only.",
                        )
                    )
        return findings[:15]


class InconsistentWorkflowDetector(BaseDetector):
    id = "business-logic-workflow-indicators"
    name = "Multi-Step Workflow Indicators (Manual Review)"
    category = "business-logic"
    description = (
        "Checkout/registration-style multi-step flows discovered. Skipped-step "
        "and out-of-order request testing is generated as manual cases only; "
        "no transactions are initiated."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms", "endpoint inventory"]
    fp_possibilities = ["Flow enforces server-side state machine correctly"]
    tags = ["passive", "workflow", "manual"]

    STEP_HINTS = ("checkout", "cart", "confirm", "review", "step", "payment", "shipping", "billing", "register", "onboarding")

    async def detect(self, ctx):
        findings = []
        flow_urls: list[str] = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower()
            if any(hint in path for hint in self.STEP_HINTS) and endpoint.url not in flow_urls:
                flow_urls.append(endpoint.url)
        if len(flow_urls) < 2:
            return []
        findings.append(
            build_finding(
                self,
                ctx,
                title=f"Multi-step flow detected across {len(flow_urls)} endpoints",
                description="Endpoints: " + ", ".join(flow_urls[:8]) + ". Manually test step-skipping, replay and back-button state handling.",
                endpoint=flow_urls[0],
                confidence=0.4,
                remediation="Enforce a server-side state machine: each step validates prior completion; reject replay and reordering.",
                metadata={"flow_endpoints": flow_urls[:12]},
            )
        )
        return findings


class TransactionConfigDetector(BaseDetector):
    id = "business-logic-transaction-config"
    name = "Transaction Configuration Indicators"
    category = "business-logic"
    description = (
        "Monetary parameters observed on transactional endpoints. Negative-"
        "value, zero-cost and currency-mismatch tests are manual-only."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["parameter inventory"]
    fp_possibilities = ["Server validates amount ranges and currency strictly"]
    tags = ["passive", "transaction", "manual"]

    MONETARY_PARAMS = ("price", "amount", "total", "discount", "cost", "credit", "qty", "quantity")

    async def detect(self, ctx):
        findings = []
        for param in ctx.parameters:
            if param.name.lower() not in self.MONETARY_PARAMS:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Monetary parameter '{param.name}' on {param.endpoint_url} (manual transaction review)",
                    description="Verify server-side: amount range checks, currency consistency, integer-overflow handling and race conditions on concurrent purchases.",
                    endpoint=param.endpoint_url,
                    method=param.method,
                    parameter=param.name,
                    confidence=0.35,
                    remediation="Validate monetary values server-side; compute totals server-side; use idempotency keys.",
                )
            )
        return findings[:10]
