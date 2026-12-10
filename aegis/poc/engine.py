"""PoCEngine: builds and (only when authorized) executes PoC packages.

Execution is differential: a baseline is always fetched first, probes are
compared against it, and a CONFIRMED verdict requires a safe, unambiguous
observation defined per recipe. Findings without a safe proof recipe keep
NEEDS_MANUAL_VERIFICATION. Nothing here extracts data or mutates state.
"""
from __future__ import annotations

from typing import Optional

from ..core.models import Finding, FindingStatus, HTTPRequestRecord
from ..validation.engine import ValidationEngine
from .models import PoCProbe, PoCProbeResult, PoCPackage, PoCRun
from .payloads import (
    PayloadLab,
    RECIPE_CORS,
    RECIPE_CRLF,
    RECIPE_GRAPHQL,
    RECIPE_HOST_HEADER,
    RECIPE_OPEN_REDIRECT,
    RECIPE_SSTI,
    RECIPE_XSS,
    assert_harmless,
)

MAX_PROBES_PER_RUN = 8


class PoCEngine:
    def __init__(self, http=None, lab: Optional[PayloadLab] = None):
        self.http = http
        self.lab = lab or PayloadLab()

    # ------------------------------------------------------------------ build

    def build(self, finding: Finding) -> PoCPackage:
        recipe = self.lab.recipe_for(finding)
        probes: list[PoCProbe] = []
        if recipe:
            for name, payload, expected, safe_proof in self.lab.probes(finding, recipe):
                probes.append(
                    PoCProbe(
                        name=name,
                        request=self._probe_request(finding, recipe, name, payload),
                        expected_behavior=expected,
                        safe_proof=safe_proof,
                    )
                )
        return PoCPackage(
            finding_id=finding.id,
            detector_id=finding.detector_id,
            recipe=recipe or "manual-only",
            endpoint_url=finding.endpoint_url,
            method=finding.method,
            parameter=finding.parameter,
            probes=probes[:MAX_PROBES_PER_RUN],
            manual_notes=self._manual_notes(finding, recipe),
            can_confirm=bool(recipe and any(p.safe_proof for p in probes)),
        )

    @staticmethod
    def _probe_request(finding: Finding, recipe: str, name: str, payload: str):
        from .payloads import assert_harmless, build_request

        payload = assert_harmless(payload)
        if recipe == RECIPE_GRAPHQL:
            return HTTPRequestRecord(
                method="POST",
                url=finding.endpoint_url,
                headers={"Content-Type": "application/json"},
                body=payload,
            )
        if recipe == RECIPE_HOST_HEADER:
            return HTTPRequestRecord(method="GET", url=finding.endpoint_url or finding.metadata.get("page_url", ""))
        return build_request(finding, payload)

    @staticmethod
    def _manual_notes(finding: Finding, recipe: Optional[str]) -> list[str]:
        notes = [
            "Review the finding in a browser session with your own test account.",
            "Keep payloads harmless; never extract, modify or delete target data.",
        ]
        if recipe is None:
            notes.insert(0, "No automated PoC recipe exists for this detector — package is manual-only.")
        if finding.parameter is None:
            notes.append("No parameter was identified; verify the injection point manually.")
        return notes

    # ----------------------------------------------------------------- execute

    async def execute(self, finding: Finding, run_package: Optional[PoCPackage] = None) -> PoCRun:
        if self.http is None:
            raise ValueError("PoCEngine.execute requires an HTTP client (authorization gate: --i-am-authorized)")
        package = run_package or self.build(finding)
        if package.recipe == "manual-only":
            return PoCRun(
                finding_id=finding.id,
                recipe=package.recipe,
                verdict=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                notes=["Manual-only package: no automated probes sent."],
            )
        validator = ValidationEngine(self.http)
        baseline = await validator.baseline(package.endpoint_url, package.method)
        if baseline.status == 0:
            return PoCRun(
                finding_id=finding.id,
                recipe=package.recipe,
                verdict=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                notes=["Baseline request failed; target unreachable — nothing was probed."],
            )
        results: list[PoCProbeResult] = []
        for probe in package.probes:
            if probe.request.body:
                assert_harmless(probe.request.body)
            headers = dict(probe.request.headers)
            if package.recipe == RECIPE_HOST_HEADER:
                headers["Host"] = "example.org"
            elif package.recipe == RECIPE_CORS:
                headers["Origin"] = "https://example.org"
            allow_redirects = package.recipe != RECIPE_OPEN_REDIRECT
            response = await self.http.request(
                probe.request.method, probe.request.url, headers=headers or None,
                content=probe.request.body, allow_redirects=allow_redirects,
            )
            observed = self._observed(package.recipe, probe, baseline, response)
            results.append(
                PoCProbeResult(
                    name=probe.name,
                    request=probe.request,
                    response=response,
                    observed=observed,
                    interesting=bool(observed),
                )
            )
        verdict, confidence, proof, notes = self._verdict(package.recipe, baseline, results)
        return PoCRun(
            finding_id=finding.id,
            recipe=package.recipe,
            verdict=verdict,
            confidence=confidence,
            proof=proof,
            results=results,
            notes=notes,
        )

    # ---------------------------------------------------------------- checkers

    @staticmethod
    def _raw_reflection(response_body: str, probe_request_url: str, marker_fragment: str) -> bool:
        from urllib.parse import parse_qsl, unquote, urlparse

        candidate_values = [marker_fragment]
        for _, value in parse_qsl(urlparse(probe_request_url).query, keep_blank_values=True):
            candidate_values.append(unquote(value))
        return any(v in response_body for v in candidate_values if len(v) >= 6)

    def _observed(self, recipe: str, probe: PoCProbe, baseline, response) -> str:
        body = response.body or ""
        base_body = baseline.body or ""
        if recipe == RECIPE_XSS:
            from urllib.parse import parse_qsl, unquote, urlparse

            for _, value in parse_qsl(urlparse(probe.request.url).query, keep_blank_values=True):
                decoded = unquote(value)
                if decoded and decoded in body and decoded not in base_body:
                    return "payload reflected verbatim (unencoded) in response body"
            return ""
        if recipe == RECIPE_SSTI:
            if probe.name == "control-expr":
                return ""
            if "49" in body and "49" not in base_body and "{{7*7}}" not in body:
                return "computed value 49 appeared while the raw expression did not (template evaluated)"
            return ""
        if recipe == RECIPE_OPEN_REDIRECT:
            location = response.header("location") or ""
            if response.status in (301, 302, 303, 307, 308) and "example.org" in location:
                return f"3xx redirect to attacker-controllable host: {location}"
            if "example.org" in body and "example.org" not in base_body:
                return "example.org reflected in body (possible client-side redirect)"
            return ""
        if recipe == RECIPE_CRLF:
            if response.header("x-aegisx-marker"):
                return f"new response header X-AegisX-Marker emitted: {response.header('x-aegisx-marker')}"
            return ""
        if recipe == RECIPE_GRAPHQL:
            if response.status == 200 and "__schema" in body:
                return "introspection accepted: __schema present in 200 response"
            return ""
        if recipe == RECIPE_CORS:
            acao = response.header("access-control-allow-origin") or ""
            if acao == "https://example.org" or acao == "*":
                acac = response.header("access-control-allow-credentials") or ""
                note = f"Access-Control-Allow-Origin reflects attacker origin: {acao}"
                if acac.lower() == "true":
                    note += " (with Allow-Credentials: true)"
                return note
            return ""
        if recipe == RECIPE_HOST_HEADER:
            location = response.header("location") or ""
            if "example.org" in location and response.status in (301, 302, 303, 307, 308):
                return f"Location reflects attacker Host value: {location}"
            if "example.org" in body and "example.org" not in base_body:
                return "alternate Host value reflected in response body"
            return ""
        # differential recipes
        if response.status == 0:
            return ""
        if response.status != baseline.status or abs(len(body) - len(base_body)) > 0.1 * max(len(base_body), 1):
            return f"response differs from baseline (status {baseline.status} -> {response.status}, size {len(base_body)} -> {len(body)})"
        return ""

    def _verdict(self, recipe: str, baseline, results: list[PoCProbeResult]):
        by_name = {r.name: r for r in results}

        if recipe == RECIPE_XSS:
            breakout = by_name.get("attribute-breakout")
            if breakout and breakout.observed.startswith("payload reflected verbatim"):
                return FindingStatus.CONFIRMED, 0.9, True, [
                    "Quote-breakout reflected verbatim in HTML: input can escape its attribute context.",
                    "No script was executed; re-verify in a browser with an inert marker before remediating.",
                ]
            reflected = [r.name for r in results if r.observed]
            if reflected:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.55, False, [
                    f"Probes reflected but no breakout-capable sequence was preserved: {', '.join(reflected)}.",
                ]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["No reflection observed at PoC time."]

        if recipe == RECIPE_SSTI:
            hits = [r.name for r in results if r.observed and "template evaluated" in r.observed]
            if hits:
                return FindingStatus.CONFIRMED, 0.9, True, [
                    "Arithmetic template expression was evaluated server-side (harmless constant).",
                ]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.4, False, ["No template evaluation observed."]

        if recipe == RECIPE_OPEN_REDIRECT:
            probe = results[0] if results else None
            if probe and probe.observed.startswith("3xx redirect"):
                return FindingStatus.CONFIRMED, 0.92, True, [probe.observed]
            if probe and probe.observed:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.6, False, [probe.observed]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["No redirect toward example.org observed."]

        if recipe == RECIPE_CRLF:
            probe = results[0] if results else None
            if probe and probe.observed.startswith("new response header"):
                return FindingStatus.CONFIRMED, 0.9, True, [probe.observed]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.35, False, ["No header injection observed."]

        if recipe == RECIPE_GRAPHQL:
            probe = results[0] if results else None
            if probe and probe.observed:
                return FindingStatus.CONFIRMED, 0.95, True, [probe.observed]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["Introspection not enabled."]

        if recipe == RECIPE_CORS:
            probe = results[0] if results else None
            if probe and "Allow-Credentials" in (probe.observed or ""):
                return FindingStatus.CONFIRMED, 0.9, True, [probe.observed]
            if probe and probe.observed:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.7, False, [probe.observed]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["Origin not reflected."]

        if recipe == RECIPE_HOST_HEADER:
            probe = results[0] if results else None
            if probe and probe.observed.startswith("Location reflects"):
                return FindingStatus.CONFIRMED, 0.85, True, [probe.observed]
            if probe and probe.observed:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.6, False, [probe.observed]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["Host value not reflected."]

        if recipe == "sqli-error-boolean":
            quote = by_name.get("quote-syntax")
            true_p, false_p = by_name.get("boolean-true"), by_name.get("boolean-false")
            db_error = bool(quote and quote.response.body and ValidationEngine.db_errors(quote.response.body)
                            and not ValidationEngine.db_errors(baseline.body))
            boolean_differs = bool(
                true_p and false_p and true_p.response.status != 0
                and true_p.response.body != false_p.response.body
                and (true_p.observed or false_p.observed)
            )
            if db_error and boolean_differs:
                return FindingStatus.CONFIRMED, 0.85, True, [
                    "Quote probe introduced a fresh database error AND boolean true/false probes diverged.",
                    "No data was extracted; verify table context manually before remediation planning.",
                ]
            if db_error:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.75, False, [
                    "Fresh database error on quote probe; boolean probes did not diverge clearly.",
                ]
            if boolean_differs:
                return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.65, False, [
                    "Boolean true/false probes diverged; re-run to exclude transient behavior.",
                ]
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.3, False, ["No injectability signal at PoC time."]

        # traversal / ssrf differential: never auto-confirm
        interesting = [r.observed for r in results if r.observed]
        if interesting:
            return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.5, False, interesting
        return FindingStatus.NEEDS_MANUAL_VERIFICATION, 0.25, False, ["No differential behavior observed."]
