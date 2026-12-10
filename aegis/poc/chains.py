"""ExploitChainBuilder: links confirmed findings into demonstrated attack
paths. Pure offline analysis over the finding set — it describes how findings
combine into real impact and gives safe, inert verification steps. It never
executes destructive, exfiltrating or account-level actions; the worst thing a
chain asks a tester to do is open an inert marker in their own browser."""
from __future__ import annotations



from ..core.models import Finding
from .models import ExploitChain, ExploitChainStep

CONFIRMED_LIKE = {"CONFIRMED"}


def _is(findings: list[Finding], detector_id: str, confirmed_only: bool = False) -> list[Finding]:
    hits = [f for f in findings if f.detector_id == detector_id]
    if confirmed_only:
        hits = [f for f in hits if f.status.value in CONFIRMED_LIKE]
    return hits


def _by_category(findings: list[Finding], fragment: str) -> list[Finding]:
    return [f for f in findings if fragment in f.detector_id or fragment in f.category.lower()]


class ExploitChainBuilder:
    """Builds exploit chains from safe proofs and strong indicators."""

    def build(self, findings: list[Finding]) -> list[ExploitChain]:
        chains: list[ExploitChain] = []
        chains.extend(self._xss_paths(findings))
        chains.extend(self._sqli_paths(findings))
        chains.extend(self._redirect_oauth_paths(findings))
        chains.extend(self._cors_paths(findings))
        chains.extend(self._cache_paths(findings))
        chains.extend(self._graphql_paths(findings))
        chains.extend(self._host_header_paths(findings))
        chains.extend(self._source_reconstruction_paths(findings))
        return chains

    # ------------------------------------------------------------------ paths

    def _xss_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        xss = [f for f in _by_category(findings, "xss") if "reflected" in f.detector_id or "dom-sinks" in f.detector_id]
        csp = [f for f in findings if f.detector_id in ("http-csp-weak", "http-security-headers")]
        postmessage = _is(findings, "xss-postmessage-weakness")
        localstorage = _is(findings, "frontend-localstorage-sensitive")
        if xss and (csp or postmessage):
            confirmed = [f for f in xss if f.status.value in CONFIRMED_LIKE] or xss
            steps = [
                ExploitChainStep(
                    title="Reflect the inert marker",
                    detail=f"Confirmed reflection at {confirmed[0].endpoint_url} (parameter {confirmed[0].parameter}).",
                    safe_action="Use the PoC package's inert marker only — no real script.",
                ),
                ExploitChainStep(
                    title="Browser executes unescaped markup",
                    detail="No effective CSP blocks inline injection"
                    + (" and postMessage flows feed attacker data into DOM sinks." if postmessage else "."),
                    safe_action="Verify in YOUR browser against YOUR session; observe that arbitrary markup renders.",
                ),
            ]
            if localstorage:
                steps.append(ExploitChainStep(
                    title="Session material reachable from script context",
                    detail="Sensitive values are stored in localStorage, readable by any successful injection.",
                    safe_action="Confirm presence only; never exfiltrate or read third-party values.",
                ))
            out.append(ExploitChain(
                name="Reflected XSS end-to-end path",
                finding_ids=[f.id for f in confirmed + csp + postmessage + localstorage],
                prerequisites=["Victim clicks an attacker-crafted link"],
                impact="Script execution in a victim's browser session: session actions, page defacement, credential phishing via DOM.",
                steps=steps,
                manual_verification=[
                    "Open the reflected URL with the inert marker in a browser you own.",
                    "Confirm the marker renders as markup (right-click > Inspect).",
                    "Never test against another person's session or real credentials.",
                ],
                severity_estimate="HIGH" if confirmed[0].status.value != "CONFIRMED" else "CRITICAL",
            ))
        return out

    def _sqli_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        sqli = [f for f in findings if f.category == "sql-injection" and f.parameter]
        verbose = _is(findings, "http-verbose-errors") or _is(findings, "sqli-error-disclosure")
        if sqli:
            confirmed = [f for f in sqli if f.status.value in CONFIRMED_LIKE] or sqli
            out.append(ExploitChain(
                name="Database access path via injection point",
                finding_ids=[f.id for f in confirmed + verbose],
                prerequisites=["Network access to the vulnerable endpoint"],
                impact=(
                    "An evaluated injection point lets an attacker issue arbitrary read queries in the "
                    "application's DB user context. With verbose errors the schema is easier to map."
                    if verbose else
                    "An evaluated injection point allows blind reading of database content over repeated requests."
                ),
                steps=[
                    ExploitChainStep(
                        title="Inject point confirmed",
                        detail=f"{confirmed[0].endpoint_url} parameter '{confirmed[0].parameter}' evaluates input as SQL.",
                        safe_action="PoC package proves evaluation with harmless quote/boolean probes only.",
                    ),
                    ExploitChainStep(
                        title="Attacker-side enumeration (NOT part of AEGIS-X)",
                        detail="Real attackers would enumerate schema and rows. AEGIS-X stops at proving evaluation.",
                        safe_action="Do not enumerate. Record the proof and hand to remediation.",
                    ),
                ],
                manual_verification=[
                    "Verify with the generated PoC package (quote + boolean pair).",
                    "Check the DB user's least-privilege configuration with the DBA instead of extracting data.",
                ],
                severity_estimate="CRITICAL",
            ))
        return out

    def _redirect_oauth_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        redirects = _is(findings, "http-open-redirect", confirmed_only=False)
        oauth = _is(findings, "auth-oauth-config") + _is(findings, "auth-endpoint-exposure")
        if redirects and oauth:
            out.append(ExploitChain(
                name="OAuth/authorization code interception via open redirect",
                finding_ids=[f.id for f in redirects + oauth],
                prerequisites=["A victim mid-login on the target's OAuth flow"],
                impact="A confirmed redirect lets an attacker bounce the OAuth/code response through a URL they control.",
                steps=[
                    ExploitChainStep(
                        title="Redirect confirmed to attacker-controllable host",
                        detail=f"{redirects[0].endpoint_url} follows attacker URLs (proven with example.org).",
                        safe_action="Proof used the reserved domain example.org only.",
                    ),
                    ExploitChainStep(
                        title="Login flow reachable",
                        detail="OAuth/authorization endpoints discovered on the same origin.",
                        safe_action="Map redirect_uri allowlist manually with the auth server config.",
                    ),
                ],
                manual_verification=[
                    "Review registered redirect_uri values against the open redirect param.",
                    "Verify state/PKCE is enforced before flagging as exploitable.",
                ],
                severity_estimate="CRITICAL",
            ))
        return out

    def _cors_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        cors = _is(findings, "http-cors-misconfiguration")
        cookies = _is(findings, "auth-session-cookie-flags")
        api = [f for f in findings if "api" in f.category.lower()]
        if cors:
            confirmed = [f for f in cors if f.status.value in CONFIRMED_LIKE] or cors
            out.append(ExploitChain(
                name="Cross-origin authenticated read path",
                finding_ids=[f.id for f in confirmed + cookies + api[:3]],
                prerequisites=["Victim with an active session visits an attacker page"],
                impact=(
                    "Arbitrary origins can read API responses with the victim's credentials"
                    + ("; missing cookie hardening keeps the ambient session attached." if cookies else ".")
                ),
                steps=[
                    ExploitChainStep(
                        title="Origin reflection confirmed",
                        detail="Access-Control-Allow-Origin echoes attacker origins.",
                        safe_action="PoC used the reserved origin https://example.org.",
                    ),
                    ExploitChainStep(
                        title="Authenticated GET reachable from that origin",
                        detail="Browser sends cookies on cross-origin fetch when credentials are allowed.",
                        safe_action="Verify header combo only (ACAO + ACAC) — never read real user data.",
                    ),
                ],
                manual_verification=[
                    "Check Access-Control-Allow-Credentials alongside the reflected origin.",
                    "Confirm which endpoints return sensitive payloads (your own test account only).",
                ],
                severity_estimate="HIGH",
            ))
        return out

    def _cache_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        cache = _is(findings, "http-cache-deception-indicator")
        exposure = _is(findings, "authorization-excessive-data-exposure") + _is(findings, "idor-object-reference")
        if cache:
            out.append(ExploitChain(
                name="Cache deception data-leak path",
                finding_ids=[f.id for f in cache + exposure],
                prerequisites=["A victim with an authenticated session; a shared cache between them and the app"],
                impact="Authenticated pages become cacheable under a decorated URL, so the next unauthenticated request may read the victim's page from cache.",
                steps=[
                    ExploitChainStep(
                        title="Decorated path publicly cacheable",
                        detail="'.css'-decorated dynamic URLs return public cache headers.",
                        safe_action="Probe used a nonexistent inert path only; nothing of the victim was cached by AEGIS-X.",
                    ),
                    ExploitChainStep(
                        title="Sensitive page response stored",
                        detail="Any authenticated page reached through the decorated path may be stored and served to others.",
                        safe_action="Verify with YOUR OWN session only: fetch decorated URL while logged in, then fetch it logged out.",
                    ),
                ],
                manual_verification=[
                    "Use your own test account for the authenticated step.",
                    "Confirm the cache actually stores the response (cache-hit header on the second fetch).",
                ],
                severity_estimate="HIGH",
            ))
        return out

    def _graphql_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        introspection = _is(findings, "api-graphql-introspection")
        batching = _is(findings, "api-graphql-batching")
        if introspection and batching:
            out.append(ExploitChain(
                name="GraphQL schema harvest + batch amplification path",
                finding_ids=[f.id for f in introspection + batching],
                prerequisites=["Network access to the GraphQL endpoint"],
                impact="A complete schema map plus batch execution lets attackers enumerate every query and amplify automated probing cheaply.",
                steps=[
                    ExploitChainStep(
                        title="Full schema disclosed",
                        detail="Introspection enabled: every type and field is queryable.",
                        safe_action="Minimal __schema query only — schema metadata, not object data.",
                    ),
                    ExploitChainStep(
                        title="Batch execution accepted",
                        detail="JSON-array batches run in one request, multiplying attacker throughput.",
                        safe_action="Two-query harmless batch only; no alias bombing performed.",
                    ),
                ],
                manual_verification=[
                    "Review the schema for sensitive fields before remediation planning.",
                    "Add query complexity limits and disable batching for untrusted clients.",
                ],
                severity_estimate="MEDIUM",
            ))
        return out

    def _host_header_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        host = _is(findings, "http-host-header-injection")
        reset = [f for f in findings if "password" in (f.title or "").lower() or "reset" in (f.title or "").lower()]
        auth_pages = [f for f in findings if f.detector_id == "auth-endpoint-exposure"]
        if host and (reset or auth_pages):
            out.append(ExploitChain(
                name="Password-reset poisoning path",
                finding_ids=[f.id for f in host + reset + auth_pages],
                prerequisites=["Victim requests a password reset"],
                impact="If reset links are built from the Host header, an attacker-controlled host receives the victim's reset token.",
                steps=[
                    ExploitChainStep(
                        title="Host reflection confirmed",
                        detail="Application builds absolute URLs from the attacker-supplied Host (proven with example.org).",
                        safe_action="Proof used the reserved domain; no real email or reset token was touched.",
                    ),
                    ExploitChainStep(
                        title="Reset flow discovered on the same origin",
                        detail="Password reset / auth endpoints reachable where link generation likely occurs.",
                        safe_action="Inspect reset-link generation in code or with your own test account only.",
                    ),
                ],
                manual_verification=[
                    "Request a reset for YOUR OWN test account and inspect the generated link's host.",
                    "Never trigger resets for accounts you do not own.",
                ],
                severity_estimate="CRITICAL",
            ))
        return out

    def _source_reconstruction_paths(self, findings: list[Finding]) -> list[ExploitChain]:
        out: list[ExploitChain] = []
        git = _is(findings, "file-git-head") + [f for f in _is(findings, "file-exposed-config") if ".git" in (f.endpoint_url or "")]
        maps = _is(findings, "file-sourcemap-exposure")
        if git:
            out.append(ExploitChain(
                name="Full source reconstruction path",
                finding_ids=[f.id for f in git + maps],
                prerequisites=["Network access to exposed repository metadata"],
                impact=(
                    "Repository metadata exposure allows reconstructing application source"
                    + (" and original frontend code via source maps." if maps else ".")
                    + " Source review reveals secrets, logic and further vulnerabilities."
                ),
                steps=[
                    ExploitChainStep(
                        title="Repository metadata confirmed",
                        detail="A live .git metadata file is served by the web server.",
                        safe_action="Single read-only existence check only.",
                    ),
                    ExploitChainStep(
                        title="Attacker-side reconstruction (NOT part of AEGIS-X)",
                        detail="Real attackers clone the full tree. AEGIS-X records the exposure only.",
                        safe_action="Do not clone the target repository; hand the finding to remediation.",
                    ),
                ],
                manual_verification=[
                    "Confirm the deployment method ships .git (CI artifact misconfiguration).",
                    "Scan the exposed source yourself offline for hardcoded secrets — on your own copy, not by exfiltrating data.",
                ],
                severity_estimate="HIGH",
            ))
        return out
