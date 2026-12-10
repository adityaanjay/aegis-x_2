"""Shared helpers for detectors: finding construction with evidence attachment."""
from __future__ import annotations

from typing import Optional

from ..core.models import (
    Evidence,
    Finding,
    FindingStatus,
    HTTPRequestRecord,
    HTTPResponseRecord,
    Severity,
)


def build_finding(
    detector,
    ctx,
    *,
    title: str,
    description: str,
    endpoint: str = "",
    method: str = "GET",
    parameter: Optional[str] = None,
    severity: Optional[Severity] = None,
    status: Optional[FindingStatus] = None,
    confidence: float = 0.0,
    remediation: str = "",
    metadata: Optional[dict] = None,
) -> Finding:
    finding = Finding(
        detector_id=detector.id,
        title=title,
        category=detector.category,
        severity=severity or detector.default_severity,
        status=status or detector.default_status,
        confidence=round(min(max(confidence, 0.0), 0.99), 2),
        endpoint_url=endpoint,
        method=method,
        parameter=parameter,
        description=description,
        remediation=remediation,
        metadata=metadata or {},
    )
    return finding


def attach_evidence(
    ctx,
    finding: Finding,
    *,
    description: str = "",
    location: str = "",
    request: Optional[HTTPRequestRecord] = None,
    response: Optional[HTTPResponseRecord] = None,
    raw_excerpt: str = "",
    kind: str = "http",
) -> Evidence:
    evidence = ctx.evidence.add(
        finding_id=finding.id,
        kind=kind,
        description=description,
        location=location,
        request=request,
        response=response,
        raw_excerpt=raw_excerpt,
    )
    if evidence.id not in finding.evidence_ids:
        finding.evidence_ids.append(evidence.id)
    return evidence


def html_pages(ctx):
    return [p for p in ctx.pages if p.is_html and p.status == 200]


def successful_pages(ctx):
    return [p for p in ctx.pages if p.status == 200]


def find_page(ctx, url: str):
    for page in ctx.pages:
        if page.url == url:
            return page
    return None


def make_request_record(method: str, url: str, headers: Optional[dict] = None, content: Optional[str] = None):
    return HTTPRequestRecord(method=method, url=url, headers=headers or {}, body=content)
