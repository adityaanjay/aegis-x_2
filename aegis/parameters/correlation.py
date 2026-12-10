"""Parameter correlation: analyzes parameters sharing an endpoint or a name to
surface combined-risk groups and prioritize manual review. Correlation is a
prioritization signal, never automatic proof of exploitability."""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..core.models import Parameter


@dataclass
class CorrelationGroup:
    kind: str  # "same-endpoint" | "same-name"
    key: str
    parameters: list[Parameter] = field(default_factory=list)
    combined_risks: list[str] = field(default_factory=list)
    review_priority: int = 0  # higher = review sooner


HIGH_VALUE_RISK_MARKERS = (
    "IDOR/BOLA",
    "open redirect / SSRF",
    "path traversal / LFI",
    "command injection",
    "privilege escalation",
    "template injection",
    "monetary",
)


class ParameterCorrelationEngine:
    def correlate(self, parameters: list[Parameter]) -> list[CorrelationGroup]:
        groups: list[CorrelationGroup] = []

        by_endpoint: dict[str, list[Parameter]] = {}
        for param in parameters:
            by_endpoint.setdefault(param.endpoint_url, []).append(param)
        for url, params in by_endpoint.items():
            if len(params) < 2:
                continue
            risks: list[str] = []
            for param in params:
                risks.extend(param.risk_notes)
            risks = sorted(set(risks))
            priority = sum(
                3 if any(marker in risk for marker in HIGH_VALUE_RISK_MARKERS) else 1
                for risk in risks
            )
            groups.append(
                CorrelationGroup(
                    kind="same-endpoint",
                    key=url,
                    parameters=params,
                    combined_risks=risks,
                    review_priority=priority,
                )
            )

        by_name: dict[str, list[Parameter]] = {}
        for param in parameters:
            by_name.setdefault(param.name.lower(), []).append(param)
        for name, params in by_name.items():
            endpoints = {urlparse(p.endpoint_url).path for p in params}
            if len(endpoints) > 1 and len(params) >= 3:
                risks = sorted({note for p in params for note in p.risk_notes})
                priority = sum(
                    2 if any(marker in risk for marker in HIGH_VALUE_RISK_MARKERS) else 1
                    for risk in risks
                )
                groups.append(
                    CorrelationGroup(
                        kind="same-name",
                        key=name,
                        parameters=params,
                        combined_risks=risks,
                        review_priority=priority,
                    )
                )

        groups.sort(key=lambda g: g.review_priority, reverse=True)
        return groups
