"""Authentication security detectors (category D). All findings avoid touching
user accounts: rate-limit probes send unauthenticated GETs only; enumeration
and credential checks are generated as manual test cases, never executed."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import build_finding


class SessionCookieFlagsDetector(BaseDetector):
    id = "auth-session-cookie-flags"
    name = "Session Cookie Security Flags"
    category = "authentication"
    description = (
        "Session cookies should be sent with Secure, HttpOnly and a strict "
        "SameSite attribute. Missing flags enable interception, XSS theft and CSRF."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["observed Set-Cookie headers"]
    references = ["https://owasp.org/www-community/controls/SecureCookieAttribute"]
    fp_possibilities = ["Cookie is a non-session analytics cookie (severity then lower)"]
    tags = ["passive", "cookies", "session"]

    SESSION_COOKIE_HINTS = ("sess", "sid", "token", "auth", "login", "jwt", "sessionid", "jsessionid", "phpsessid", "connect.sid", "aspxauth")

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        headers_map = ctx.response_headers
        for url, headers in headers_map.items():
            for raw in self._split_set_cookie(headers.get("set-cookie", "")):
                name = raw.split("=", 1)[0].strip()
                lname = name.lower()
                if not any(hint in lname for hint in self.SESSION_COOKIE_HINTS):
                    continue
                if name in seen:
                    continue
                seen.add(name)
                missing = [
                    flag
                    for flag, present in (
                        ("Secure", "secure" in raw.lower()),
                        ("HttpOnly", "httponly" in raw.lower()),
                        ("SameSite", "samesite" in raw.lower()),
                    )
                    if not present
                ]
                if not missing:
                    continue
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Session cookie '{name}' missing flags: {', '.join(missing)}",
                        description=f"Set-Cookie for '{name}' lacks {', '.join(missing)} on {url}.",
                        endpoint=url,
                        confidence=0.8,
                        remediation="Set Secure; HttpOnly; SameSite=Lax (or Strict) on every session cookie.",
                        metadata={"cookie": name, "missing": missing},
                    )
                )
        return findings

    @staticmethod
    def _split_set_cookie(value: str) -> list[str]:
        if not value:
            return []
        return [value] if ";" not in value or "," not in value else value.split(", ")


class RateLimitIndicatorDetector(BaseDetector):
    id = "auth-rate-limit-indicator"
    name = "Missing Rate-Limit Indicators on Authentication Endpoints"
    category = "authentication"
    description = (
        "Repeated unauthenticated GET requests to an authentication endpoint "
        "return identical fast responses with no 429/lockout signal, suggesting "
        "no rate limiting. GET-only; no credentials are ever submitted."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    requires_test_mode = True
    input_requirements = ["authentication endpoint discovered", "test mode enabled"]
    references = ["https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"]
    fp_possibilities = ["Rate limiting applied only to POST/credential flows", "CDN throttles only at higher volumes"]
    tags = ["active", "auth", "rate-limit"]

    async def detect(self, ctx):
        auth_endpoints = [e for e in ctx.endpoints if e.is_auth_page]
        findings = []
        for endpoint in auth_endpoints[:3]:
            elapsed = []
            limited = False
            for _ in range(5):
                response = await ctx.http.get(endpoint.url)
                if response.status == 0:
                    break
                if response.status in (429, 403):
                    limited = True
                elapsed.append(response.elapsed_ms)
            if limited or not elapsed:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"No rate-limit response observed on {endpoint.url}",
                    description=f"5 consecutive GETs returned normal responses (avg {sum(elapsed)/len(elapsed):.0f} ms) with no 429/throttle signal.",
                    endpoint=endpoint.url,
                    confidence=0.35,
                    remediation="Apply per-account and per-IP throttling + progressive lockout on authentication endpoints.",
                    metadata={"samples_ms": [round(e) for e in elapsed]},
                )
            )
        return findings


class AuthenticationEndpointExposureDetector(BaseDetector):
    id = "auth-endpoint-exposure"
    name = "Authentication Endpoint Transport Exposure"
    category = "authentication"
    description = "Login/auth pages reachable over plain HTTP transmit credentials in cleartext."
    default_severity = Severity.HIGH
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["endpoint inventory"]
    references = ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html"]
    fp_possibilities = ["HTTP is redirected to HTTPS before the form is ever submitted (mitigation present)"]
    tags = ["passive", "auth", "transport"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if not endpoint.is_auth_page:
                continue
            if endpoint.url.startswith("http://"):
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Authentication page served over plain HTTP: {endpoint.url}",
                        description="Auth flows over HTTP expose credentials to network interception.",
                        endpoint=endpoint.url,
                        confidence=0.7,
                        remediation="Serve auth only over HTTPS; HSTS; redirect all HTTP traffic.",
                    )
                )
        return findings


class OAuthConfigDetector(BaseDetector):
    id = "auth-oauth-config"
    name = "OAuth/OIDC Configuration Weakness Indicators"
    category = "authentication"
    description = (
        "OAuth/OIDC entry points are checked for state-parameter presence and "
        "redirect_uri handling based on observed links and JS. Config review only."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled pages", "JS intelligence output"]
    references = ["https://datatracker.ietf.org/doc/html/rfc6749#section-10.12"]
    fp_possibilities = ["State generated client-side before redirect (still discouraged)"]
    tags = ["passive", "oauth", "oidc"]

    OAUTH_URL_RE = re.compile(r"(?:authorize|auth\?)[^\"'\s]*", re.IGNORECASE)

    async def detect(self, ctx):
        findings = []
        for intel in ctx.js_intel:
            for url in intel.urls + intel.api_routes:
                if "authorize" not in url and "oauth" not in url.lower() and "/auth?" not in url:
                    continue
                has_state = "state=" in url.lower()
                has_redirect = "redirect_uri=" in url.lower() or "redirect" in url.lower()
                notes = []
                if not has_state:
                    notes.append("no state parameter (CSRF on authorization flow)")
                if has_redirect and re.search(r"redirect(?:_uri)?=(https?%3a%2f%2f|https?://)(?!localhost)[^&\s\"']+", url, re.IGNORECASE):
                    notes.append("hardcoded redirect_uri (verify allowlist handling)")
                if not notes:
                    continue
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"OAuth configuration indicator: {', '.join(notes)}",
                        description=f"OAuth URL observed in {intel.source_url}: {'; '.join(notes)}.",
                        endpoint=intel.source_url,
                        confidence=0.45,
                        remediation="Always bind a cryptographically random state; validate redirect_uri strictly server-side.",
                    )
                )
        return findings[:10]


class UserEnumerationDetector(BaseDetector):
    id = "auth-user-enumeration"
    name = "User Enumeration Exposure (Manual Review)"
    category = "authentication"
    description = (
        "Login/reset surfaces identified. Comparing responses for valid vs "
        "invalid accounts is generated as a manual test case; the framework "
        "never submits credentials or probes accounts."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["authentication endpoints discovered"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/03-Identity_Management_Testing/"]
    fp_possibilities = ["Application already returns uniform responses"]
    tags = ["passive", "auth", "manual"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if endpoint.is_auth_page and any(k in endpoint.url.lower() for k in ("login", "signin", "password", "reset", "register", "forgot")):
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Verify account-enumeration resistance on {endpoint.url}",
                        description="Manual check: responses for valid vs invalid identifiers and password-reset flows should be indistinguishable.",
                        endpoint=endpoint.url,
                        confidence=0.0,
                        status=FindingStatus.NEEDS_MANUAL_VERIFICATION,
                        remediation="Return uniform messages and timings; rate-limit reset requests; avoid username disclosure in errors.",
                    )
                )
        return findings[:10]


class RememberMeDetector(BaseDetector):
    id = "auth-remember-me-config"
    name = "Remember-Me Configuration Indicators"
    category = "authentication"
    description = "Long-lived remember-me tokens are reviewed for flag hygiene and lifetime signals from cookie attributes."
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled forms", "cookie observations"]
    fp_possibilities = ["Token is opaque, rotated server-side and short-lived"]
    tags = ["passive", "auth"]

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            for form in page.forms:
                fields = [str(f.get("name", "")).lower() + " " + str(f.get("type", "")).lower() for f in form.get("fields", [])]
                if any("remember" in f for f in fields):
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Remember-me functionality present at {form.get('action') or page.url}",
                            description="Verify: token entropy, server-side revocation on logout/password change, Secure+HttpOnly flags, reasonable lifetime.",
                            endpoint=form.get("action") or page.url,
                            confidence=0.3,
                            remediation="Use rotating high-entropy tokens with server-side revocation; cap lifetime.",
                        )
                    )
        return findings[:5]


class LogoutInvalidationDetector(BaseDetector):
    id = "auth-logout-invalidation"
    name = "Logout Session Invalidation (Manual Review)"
    category = "authentication"
    description = "Logout endpoints discovered; server-side session invalidation cannot be verified without account access."
    default_severity = Severity.INFO
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["endpoint inventory"]
    fp_possibilities = ["Sessions invalidated server-side correctly"]
    tags = ["passive", "auth", "manual"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            if "logout" in endpoint.url.lower() or "signout" in endpoint.url.lower():
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Verify server-side invalidation on logout: {endpoint.url}",
                        description="Manual check: after logout, the old session token must be rejected server-side (not just client cookie deletion).",
                        endpoint=endpoint.url,
                        confidence=0.0,
                        remediation="Invalidate server session state on logout; clear cookies with expired attributes.",
                    )
                )
        return findings[:5]


class SessionFixationDetector(BaseDetector):
    id = "auth-session-fixation-risk"
    name = "Session Fixation Risk Indicators"
    category = "authentication"
    description = (
        "Session identifiers observed before authentication are flagged: if "
        "the same ID is kept after login, fixation may be possible. Requires "
        "account access to confirm; manual review only."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["observed Set-Cookie headers on auth pages"]
    fp_possibilities = ["Session ID rotated server-side at login (safe)"]
    tags = ["passive", "auth", "manual"]

    async def detect(self, ctx):
        headers_map = ctx.response_headers
        findings = []
        auth_urls = {e.url for e in ctx.endpoints if e.is_auth_page}
        for url, headers in headers_map.items():
            if url not in auth_urls:
                continue
            set_cookie = headers.get("set-cookie", "")
            if any(h in set_cookie.lower() for h in ("sessionid", "jsessionid", "phpsessid", "connect.sid", "aspsessionid")):
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Session cookie issued on pre-auth page: {url}",
                        description="Session identifier set before authentication; verify it is regenerated on login.",
                        endpoint=url,
                        confidence=0.3,
                        remediation="Rotate the session identifier at login, privilege change and logout.",
                    )
                )
        return findings[:5]
