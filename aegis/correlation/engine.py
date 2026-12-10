"""Finding correlation: links related evidence across findings into review
chains. Correlated indications raise review priority; they are never treated as
automatic proof of exploitability."""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..core.models import Finding


@dataclass
class CorrelationChain:
    id: str
    title: str
    finding_ids: list[str] = field(default_factory=list)
    rationale: str = ""
    review_priority: int = 0
    manual_actions: list[str] = field(default_factory=list)


SEVERITY_WEIGHT = {"INFO": 1, "LOW": 2, "MEDIUM": 4, "HIGH": 7, "CRITICAL": 10}


class FindingCorrelationEngine:
    def correlate(self, findings: list[Finding]) -> list[CorrelationChain]:
        chains: list[CorrelationChain] = []
        if not findings:
            return chains
        by_id = {f.id: f for f in findings}

        def add(finding_ids: list[str], title: str, rationale: str, actions: list[str]) -> None:
            ids = [fid for fid in dict.fromkeys(finding_ids) if fid in by_id]
            if len(ids) < 2:
                return
            priority = sum(SEVERITY_WEIGHT.get(by_id[fid].severity.value, 1) for fid in ids)
            chains.append(
                CorrelationChain(
                    id=f"COR-{len(chains) + 1:03d}",
                    title=title,
                    finding_ids=ids,
                    rationale=rationale,
                    review_priority=priority,
                    manual_actions=actions,
                )
            )

        # Chain 1: injection surface chain — reflection + missing protections.
        reflected = [f.id for f in findings if f.detector_id in ("xss-reflected-marker", "sqli-error-based")]
        weak_headers = [f.id for f in findings if f.detector_id in ("http-security-headers", "http-csp-weak", "http-clickjacking")]
        dom_sinks = [f.id for f in findings if f.detector_id in ("xss-dom-sinks", "xss-unsafe-client-rendering")]
        add(
            reflected + weak_headers + dom_sinks,
            "Input reflection without browser protections",
            "Parameter reflection indicators co-occur with weak CSP/headers and DOM sinks — a plausible end-to-end XSS path.",
            ["Verify the reflection context manually", "Check CSP enforcement in the browser", "Trace DOM sink data flow from URL to sink"],
        )

        # Chain 2: injection chain — DB errors + verbose errors + parameterized inputs.
        db_errors = [f.id for f in findings if f.detector_id in ("sqli-error-disclosure", "sqli-error-based", "sqli-syntax-leak")]
        verbose = [f.id for f in findings if f.detector_id in ("http-verbose-errors", "api-error-disclosure")]
        add(
            db_errors + verbose,
            "Database error surface across responses",
            "Multiple database/verbose error disclosures widen the injection reconnaissance surface.",
            ["Confirm error origin (framework vs DB)", "Re-check with parameterized-query audit of the flagged parameter"],
        )

        # Chain 3: auth chain — session cookies + auth endpoints + rate limits.
        cookie_issues = [f.id for f in findings if f.detector_id in ("auth-session-cookie-flags", "additional-cookie-scope", "auth-session-fixation-risk")]
        auth_surface = [f.id for f in findings if f.detector_id in ("auth-rate-limit-indicator", "auth-user-enumeration", "auth-remember-me-config")]
        add(
            cookie_issues + auth_surface,
            "Session management weaknesses around authentication",
            "Cookie flag issues co-occur with rate-limit/enumeration exposure on authentication endpoints.",
            ["Review session lifecycle with test accounts", "Verify throttling on credential endpoints"],
        )

        # Chain 4: exposure chain — config/backup/debug + admin exposure.
        file_exposure = [f.id for f in findings if f.detector_id.startswith("file-") or f.detector_id in ("dependency-package-metadata",)]
        admin = [f.id for f in findings if f.detector_id in ("authorization-admin-exposure", "http-debug-endpoint-exposure")]
        add(
            file_exposure + admin,
            "Sensitive resource exposure cluster",
            "Multiple exposed files/endpoints suggest a weak deployment-hardening baseline; prioritize a broader audit.",
            ["Enumerate the deployment directory policy", "Rotate any credentials plausibly exposed"],
        )

        # Chain 5: per-endpoint chains for endpoints with several distinct findings.
        by_endpoint: dict[str, list[str]] = {}
        for finding in findings:
            if not finding.endpoint_url:
                continue
            by_endpoint.setdefault(finding.endpoint_url, []).append(finding.id)
        for url, ids in by_endpoint.items():
            if len(ids) < 3:
                continue
            add(
                ids,
                f"Multiple findings converge on {urlparse(url).path or url}",
                f"{len(ids)} distinct findings share this endpoint; a focused manual review is the highest-value action.",
                ["Review all evidence for this endpoint in one pass", "Reproduce each indicator manually before escalating"],
            )

        chains.sort(key=lambda c: c.review_priority, reverse=True)
        return chains
