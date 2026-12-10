"""Export PoC packages/runs to JSON and Markdown."""
from __future__ import annotations

import json
from typing import Optional

from .models import PoCPackage, PoCRun


def export_json(packages: list[PoCPackage], runs: Optional[list[PoCRun]] = None) -> str:
    data = {
        "packages": [json.loads(p.model_dump_json()) for p in packages],
        "runs": [json.loads(r.model_dump_json()) for r in (runs or [])],
    }
    return json.dumps(data, indent=2)


def _render_package(p: PoCPackage) -> list[str]:
    lines = [
        f"### PoC: {p.detector_id} — finding `{p.finding_id}`",
        "",
        f"- **Recipe:** `{p.recipe}`",
        f"- **Endpoint:** `{p.method} {p.endpoint_url}`",
        f"- **Parameter:** `{p.parameter or '-'}`",
        f"- **Auto-confirm capable:** {'yes' if p.can_confirm else 'no (manual verification required)'}",
        "",
        f"> {p.safety_statement}",
        "",
    ]
    if p.probes:
        lines += ["| Probe | Payload / Request | Expected behavior | Safe proof |",
                  "|---|---|---|---|"]
        for probe in p.probes:
            req = probe.request
            if req.body:
                detail = f"`{req.method} {req.url}` body: `{req.body}`"
            else:
                detail = f"`{req.method} {req.url}`"
            lines.append(f"| {probe.name} | {detail} | {probe.expected_behavior} | {'yes' if probe.safe_proof else 'no'} |")
        lines.append("")
    for note in p.manual_notes:
        lines.append(f"- {note}")
    lines.append("")
    return lines


def _render_run(r: PoCRun) -> list[str]:
    lines = [
        f"### PoC run: finding `{r.finding_id}` ({r.recipe})",
        "",
        f"- **Verdict:** `{r.verdict.value}`",
        f"- **Proof:** {'YES' if r.proof else 'no'} (confidence {r.confidence:.2f})",
        "",
    ]
    for res in r.results:
        lines.append(f"- `{res.name}` → status {res.response.status}" + (f", observed: {res.observed}" if res.observed else ", no difference"))
    for note in r.notes:
        lines.append(f"- {note}")
    lines.append("")
    return lines


def export_markdown(packages: list[PoCPackage], runs: Optional[list[PoCRun]] = None) -> str:
    lines = ["# AEGIS-X Proof-of-Concept packages", "",
             "All payloads are non-destructive and authorization-gated.", ""]
    for p in packages:
        lines += _render_package(p)
    for r in (runs or []):
        lines += _render_run(r)
    return "\n".join(lines)
