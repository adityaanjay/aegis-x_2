"""Additional category (K): WebSocket security, email exposure, cookie scope,
security.txt, cache-poisoning indicators and privacy configuration."""
from __future__ import annotations

import re

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import build_finding


class WebSocketSecurityDetector(BaseDetector):
    id = "additional-websocket-insecure"
    name = "Insecure WebSocket Endpoints"
    category = "additional"
    description = "ws:// (unencrypted) WebSocket endpoints referenced by client code transmit data in cleartext."
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["JavaScript intelligence output"]
    fp_possibilities = ["ws:// used only for localhost development builds"]
    tags = ["passive", "websocket"]

    WS_URL_RE = re.compile(r"ws://[^\s'\"<>]+")

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for intel in ctx.js_intel:
            for url in intel.urls:
                if not url.startswith("ws://") or url in seen:
                    continue
                seen.add(url)
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Insecure WebSocket endpoint referenced: {url[:120]}",
                        description=f"ws:// endpoint found in {intel.source_url}. Verify production builds use wss:// and validate the Origin header server-side.",
                        endpoint=intel.source_url,
                        confidence=0.6,
                        remediation="Use wss:// (TLS); validate Origin on the handshake; authenticate the session.",
                    )
                )
        return findings[:10]


class EmailExposureDetector(BaseDetector):
    id = "additional-email-exposure"
    name = "Email Address Exposure on Public Pages"
    category = "additional"
    description = "Email addresses are published in page content, enabling spam and targeted phishing of the organization."
    default_severity = Severity.INFO
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["crawled HTML"]
    fp_possibilities = ["Emails intentionally published (e.g. support contact)"]
    tags = ["passive", "email", "privacy"]

    EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

    async def detect(self, ctx):
        findings = []
        seen_emails: set[str] = set()
        for page in ctx.pages:
            if page.status != 200 or not page.is_html:
                continue
            emails = set(self.EMAIL_RE.findall(page.body_excerpt)) - seen_emails
            if not emails:
                continue
            seen_emails |= emails
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Email addresses exposed on {page.url}",
                    description=f"Found {len(emails)} address(es): {', '.join(sorted(emails)[:5])}.",
                    endpoint=page.url,
                    confidence=0.9,
                    remediation="Use contact forms; if publishing is required, consider obfuscation and spam protection.",
                    metadata={"emails": sorted(emails)[:10]},
                )
            )
        return findings[:10]


class CookieScopeDetector(BaseDetector):
    id = "additional-cookie-scope"
    name = "Overly Broad Cookie Scope"
    category = "additional"
    description = "Cookies set with Domain=.tld are shared with every subdomain, expanding the theft surface via any subdomain takeover."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["observed Set-Cookie headers"]
    fp_possibilities = ["Domain attribute intentionally scoped for SSO across subdomains"]
    tags = ["passive", "cookies"]

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for url, headers in ctx.response_headers.items():
            raw = headers.get("set-cookie", "")
            if not raw:
                continue
            match = re.search(r"domain=\.?([a-z0-9.-]+)", raw, re.IGNORECASE)
            if not match:
                continue
            domain = match.group(1).lower()
            name = raw.split("=", 1)[0].strip()
            key = f"{name}:{domain}"
            if key in seen or domain.count(".") < 1:
                continue
            seen.add(key)
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Cookie '{name}' scoped to parent domain '.{domain}'",
                    description=f"Cookie set with Domain={domain} on {url}; every subdomain receives it.",
                    endpoint=url,
                    confidence=0.6,
                    remediation="Scope cookies to the exact host unless cross-subdomain sharing is required; audit subdomain takeover risk.",
                )
            )
        return findings


class SecurityTxtDetector(BaseDetector):
    id = "additional-security-txt"
    name = "security.txt Presence"
    category = "additional"
    description = (
        "RFC 9116 security.txt check: its presence helps researchers report "
        "issues; its absence is informational, not a vulnerability."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.INFO
    input_requirements = ["active probes (test mode)"]
    references = ["https://www.rfc-editor.org/rfc/rfc9116"]
    fp_possibilities = ["security.txt present but not linked anywhere (discovery relied on probe)"]
    tags = ["passive", "config", "info"]

    async def detect(self, ctx):
        from urllib.parse import urljoin

        base = ctx.config.target.rstrip("/")
        response = await ctx.http.get(urljoin(base + "/", ".well-known/security.txt"))
        if response.status != 200 or "contact:" not in response.body.lower():
            return []
        return [
            build_finding(
                self,
                ctx,
                title="security.txt is published",
                description="A security.txt policy was found; ensure Contact and Policy fields stay current.",
                endpoint=ctx.config.target,
                confidence=0.9,
                status=FindingStatus.INFO,
                remediation="Keep security.txt accurate (expiry, contacts, policy).",
            )
        ]


class CachePoisoningIndicatorDetector(BaseDetector):
    id = "additional-cache-poisoning-indicator"
    name = "Cache Poisoning Risk Indicators"
    category = "additional"
    description = (
        "A harmless X-Forwarded-Host marker changes the response while cache "
        "headers indicate shared caching — a web-cache-poisoning prerequisite. "
        "No cacheable poisoned entry is intentionally stored."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    requires_test_mode = True
    input_requirements = ["reachable cached endpoint", "test mode enabled"]
    references = ["https://portswigger.net/research/practical-web-cache-poisoning"]
    fp_possibilities = ["Cache keys include all incoming headers (safe)", "Response variation caused by dynamic content"]
    tags = ["active", "cache", "differential"]

    MARKER_HOST = "aegis-cache-probe.invalid"

    async def detect(self, ctx):
        from ...validation.engine import ValidationEngine

        validator = ValidationEngine(ctx.http)
        findings = []
        seen: set[str] = set()
        for page in ctx.pages[:20]:
            if page.status != 200 or page.url in seen:
                continue
            seen.add(page.url)
            baseline = await validator.baseline(page.url)
            if baseline.status == 0:
                continue
            cache_headers = {k for k in baseline.headers if "cache" in k or k in ("age", "etag", "expires")}
            if not cache_headers:
                continue
            probe = await ctx.http.get(page.url, headers={"X-Forwarded-Host": self.MARKER_HOST})
            reflected = self.MARKER_HOST in (probe.body or "")
            if not reflected:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"X-Forwarded-Host reflected on cached page: {page.url}",
                    description=f"Response includes cache headers ({', '.join(sorted(cache_headers))}) and reflects the forwarded host marker.",
                    endpoint=page.url,
                    confidence=0.5,
                    remediation="Do not reflect unkeyed headers; restrict X-Forwarded-* to trusted proxies; key the cache on reflected values.",
                )
            )
        return findings[:5]


class PrivacyConfigDetector(BaseDetector):
    id = "additional-privacy-config"
    name = "Privacy Configuration Indicators"
    category = "additional"
    description = (
        "Third-party trackers were observed without a visible consent "
        "mechanism, a privacy/compliance configuration concern (GDPR/ePrivacy)."
    )
    default_severity = Severity.INFO
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["crawled HTML", "fingerprint results"]
    fp_possibilities = ["Consent gate loads trackers only after approval (checked manually)"]
    tags = ["passive", "privacy", "compliance"]

    TRACKER_MARKERS = ("google-analytics.com", "googletagmanager.com", "facebook.net", "hotjar", "doubleclick", "segment.io", "mixpanel")

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            if page.status != 200 or not page.is_html:
                continue
            body = page.body_excerpt.lower()
            trackers = [m for m in self.TRACKER_MARKERS if m in body]
            if not trackers:
                continue
            has_consent = any(k in body for k in ("cookiebot", "onetrust", "cookie-consent", "gdpr", "consent"))
            if has_consent:
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Trackers loaded without visible consent mechanism: {page.url}",
                    description=f"Tracker domains observed: {', '.join(trackers[:5])}. No consent-manager markers found.",
                    endpoint=page.url,
                    confidence=0.4,
                    remediation="Gate trackers behind consent; document lawful basis; honor DNT/GPC signals where required.",
                )
            )
        return findings[:5]
