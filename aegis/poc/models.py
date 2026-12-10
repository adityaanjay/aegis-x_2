"""Pydantic models for PoC packages and runs."""
from __future__ import annotations

import uuid
from typing import Any, Optional

from pydantic import BaseModel, Field

from ..core.models import FindingStatus, HTTPRequestRecord, HTTPResponseRecord


class PoCProbe(BaseModel):
    """One auto-generated, harmless probe request inside a PoC package."""
    name: str
    request: HTTPRequestRecord
    expected_behavior: str = ""
    safe_proof: bool = False


class PoCPackage(BaseModel):
    """Auto-generated proof-of-concept package for one finding."""
    finding_id: str
    detector_id: str
    recipe: str
    endpoint_url: str = ""
    method: str = "GET"
    parameter: Optional[str] = None
    safety_statement: str = (
        "All payloads are non-destructive: harmless custom markers, arithmetic "
        "expressions and safe reserved-domain references only. No data extraction, "
        "no account takeover, no command execution, no destructive operations."
    )
    probes: list[PoCProbe] = Field(default_factory=list)
    manual_notes: list[str] = Field(default_factory=list)
    can_confirm: bool = False


class PoCProbeResult(BaseModel):
    name: str
    request: HTTPRequestRecord
    response: HTTPResponseRecord
    observed: str = ""
    interesting: bool = False


class PoCRun(BaseModel):
    """Result of executing a PoC package (requires explicit authorization)."""
    finding_id: str
    recipe: str
    verdict: FindingStatus = FindingStatus.NEEDS_MANUAL_VERIFICATION
    confidence: float = 0.0
    proof: bool = False
    results: list[PoCProbeResult] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExploitChainStep(BaseModel):
    """One attacker step in an exploit path. Described, never executed."""
    title: str
    detail: str = ""
    safe_action: str = ""


class ExploitChain(BaseModel):
    """A demonstrated attack path linking multiple findings. Pure analysis:
    describes how findings combine into real impact, with safe verification
    steps. Nothing in a chain performs destructive or exfiltrating actions."""
    id: str = Field(default_factory=lambda: f"CHN-{uuid.uuid4().hex[:12]}")
    name: str
    finding_ids: list[str] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    impact: str = ""
    steps: list[ExploitChainStep] = Field(default_factory=list)
    manual_verification: list[str] = Field(default_factory=list)
    severity_estimate: str = "HIGH"
