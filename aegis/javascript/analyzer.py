"""JavaScript intelligence engine.

Extracts URLs, API routes, source maps, dangerous DOM sinks, secret *candidates*
(never treated as valid credentials and never used), exposed configuration,
suspicious auth logic, insecure localStorage/postMessage usage and outdated
frontend libraries. Every item carries a confidence score.
"""
from __future__ import annotations

import re

from ..core.models import CrawlPage, JSIntel
from ..discovery.wordlists import KNOWN_FRONTEND_LIBRARIES

# --- extraction patterns -----------------------------------------------------
ABSOLUTE_URL_RE = re.compile(r"https?://[^\s'\"<>()\\]+")
RELATIVE_PATH_RE = re.compile(r"""['"`](/[A-Za-z0-9_\-./~%]+(?:\?[A-Za-z0-9_=&%.-]+)?)['"`]""")
API_ROUTE_RE = re.compile(
    r"""(?:fetch\(|axios(?:\.[a-z]+)?\(|\.open\(\s*['"`](?:GET|POST|PUT|PATCH|DELETE)['"`]\s*,|\$\.ajax\(\s*\{|url:\s*)['"`]([^'"`]{2,200})['"`]"""
)
TEMPLATE_ROUTE_RE = re.compile(r"""['"`]((?:/api|/v\d)[^'"`]*\{[^'"`]+\})['"`]""")
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s]+)")
SINK_PATTERNS = [
    ("innerHTML", r"\.innerHTML\s*=", "high"),
    ("outerHTML", r"\.outerHTML\s*=", "high"),
    ("document.write", r"document\.write\s*\(", "high"),
    ("document.writeln", r"document\.writeln\s*\(", "high"),
    ("eval", r"(?<![.\w])eval\s*\(", "high"),
    ("setTimeout-string", r"setTimeout\s*\(\s*['\"`]", "medium"),
    ("setInterval-string", r"setInterval\s*\(\s*['\"`]", "medium"),
    ("insertAdjacentHTML", r"insertAdjacentHTML\s*\(", "high"),
    ("jquery-html", r"\$\([^)]*\)\.html\s*\(", "medium"),
    ("location-assign", r"(?:window\.)?location(?:\.href)?\s*=", "medium"),
    ("document-domain", r"document\.domain\s*=", "medium"),
    ("dynamic-script-src", r"(?:document\.createElement\(['\"]script['\"]\)[\s\S]{0,200}\.src\s*=)", "medium"),
]
SECRET_PATTERNS = [
    ("aws-access-key-id", r"\b(AKIA[0-9A-Z]{16})\b", 0.9),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b", 0.85),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b", 0.8),
    ("private-key-block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", 0.95),
    ("slack-token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b", 0.85),
    ("generic-api-key", r"""(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token)['"\s:=]+['"]([A-Za-z0-9_\-]{16,64})['"]""", 0.4),
    ("bearer-token", r"""[Bb]earer\s+[A-Za-z0-9_\-\.=]{20,}""", 0.35),
    ("password-literal", r"""(?:password|passwd|pwd)['"]?\s*[:=]\s*['"][^'"]{4,}['"]""", 0.3),
]
CONFIG_PATTERNS = [
    ("window-config", r"window\.(?:config|CONFIG|__CONFIG__)\s*=", 0.7),
    ("init-state", r"(?:window\.)?__INITIAL_STATE__\s*=", 0.5),
    ("env-in-client", r"process\.env\.[A-Z_]+", 0.6),
    ("firebase-config", r"(?:apiKey|authDomain|projectId|storageBucket)['\"]?\s*[:=]", 0.5),
    ("debug-flag", r"""(?:debug|DEBUG)['"]?\s*[:=]\s*true""", 0.4),
]
AUTH_LOGIC_PATTERNS = [
    r"(?:isAdmin|is_admin|role\s*===?\s*['\"]admin)",
    r"(?:localStorage|sessionStorage)\.(?:get|set)Item\(\s*['\"][^'\"]*(?:token|jwt|auth|session)",
    r"(?:password|passwd)[^.]{0,20}\.(?:length|toLowerCase)\s*(?:<|<=|>|>=)?\s*\d+",
    r"btoa\s*\(\s*[^)]*(?:user|pass)",
]
LOCALSTORAGE_RE = re.compile(r"(?:localStorage|sessionStorage)\.(?:get|set)Item\(\s*['\"]([^'\"]+)['\"]")
POSTMESSAGE_LISTEN_RE = re.compile(r"addEventListener\(\s*['\"]message['\"]")
POSTMESSAGE_ORIGIN_CHECK_RE = re.compile(r"(?:event|e|msg)\.origin")
POSTMESSAGE_SEND_RE = re.compile(r"\.postMessage\s*\(")


def _mask_secret_like(text: str) -> str:
    """Scrub credential-shaped strings from human-readable excerpts so full
    secrets never leave the analyzer (only masked previews are kept)."""
    masked = text
    for _name, pattern, _base in SECRET_PATTERNS:
        def _sub(m):
            value = m.group(1) if m.groups() else m.group(0)
            return (value[:4] + "…" + value[-2:]) if len(value) > 8 else "…"
        masked = re.sub(pattern, _sub, masked)
    return masked


def _confidence_for_secret(pattern_name: str, base: float, context: str) -> float:
    """Score secret candidates. Downgrade generic-looking strings aggressively;
    we never assume a key-like string is a live credential and never use it."""
    score = base
    if pattern_name in ("generic-api-key", "bearer-token", "password-literal"):
        score *= 0.6
    if re.search(r"(?:placeholder|example|xxx|test|dummy|sample|your[_-])", context, re.IGNORECASE):
        score *= 0.3
    return round(min(score, 0.99), 2)


class JavaScriptAnalyzer:
    def analyze(self, page: CrawlPage, body: str) -> JSIntel:
        intel = JSIntel(source_url=page.url)
        intel.urls = self.extract_urls(body)
        intel.api_routes = self.extract_api_routes(body)
        intel.sourcemap_refs = self.extract_sourcemaps(body)
        intel.dangerous_sinks = self.find_dangerous_sinks(body)
        intel.secret_candidates = self.find_secret_candidates(body)
        intel.config_exposures = self.find_config_exposures(body)
        intel.auth_logic_notes = self.find_auth_logic(body)
        intel.localstorage_uses = self.find_localstorage_uses(body)
        intel.postmessage_uses = self.analyze_postmessage(body)
        intel.outdated_libraries = self.detect_outdated_libraries(body)
        return intel

    def extract_urls(self, body: str) -> list[str]:
        urls = set(ABSOLUTE_URL_RE.findall(body))
        for path in RELATIVE_PATH_RE.findall(body):
            urls.add(path)
        return sorted(urls)[:300]

    def extract_api_routes(self, body: str) -> list[str]:
        routes = set()
        for match in API_ROUTE_RE.finditer(body):
            raw = match.group(1)
            if raw.startswith(("http", "/")) and not raw.endswith((".css", ".png", ".jpg", ".svg", ".gif")):
                routes.add(raw)
        routes.update(TEMPLATE_ROUTE_RE.findall(body))
        return sorted(routes)[:200]

    def extract_sourcemaps(self, body: str) -> list[str]:
        return SOURCEMAP_RE.findall(body)

    def find_dangerous_sinks(self, body: str) -> list[dict]:
        sinks = []
        for name, pattern, level in SINK_PATTERNS:
            for match in re.finditer(pattern, body):
                line = body.count("\n", 0, match.start()) + 1
                sinks.append(
                    {
                        "sink": name,
                        "level": level,
                        "line": line,
                        "excerpt": _mask_secret_like(body[max(0, match.start() - 60): match.end() + 60].strip()[:160]),
                    }
                )
                if len(sinks) >= 50:
                    return sinks
        return sinks

    def find_secret_candidates(self, body: str) -> list[dict]:
        candidates = []
        for name, pattern, base in SECRET_PATTERNS:
            for match in re.finditer(pattern, body):
                # Never store the full secret: keep a short masked preview only.
                value = match.group(1) if match.groups() else match.group(0)
                masked = (value[:4] + "…" + value[-2:]) if len(value) > 8 else "…"
                candidates.append(
                    {
                        "type": name,
                        "masked_preview": masked,
                        "confidence": _confidence_for_secret(name, base, body[max(0, match.start() - 80): match.end() + 80]),
                        "line": body.count("\n", 0, match.start()) + 1,
                    }
                )
                if len(candidates) >= 30:
                    return candidates
        return candidates

    def find_config_exposures(self, body: str) -> list[dict]:
        exposures = []
        for name, pattern, confidence in CONFIG_PATTERNS:
            for match in re.finditer(pattern, body):
                line = body.count("\n", 0, match.start()) + 1
                exposures.append(
                    {
                        "type": name,
                        "confidence": confidence,
                        "line": line,
                        "excerpt": _mask_secret_like(body[max(0, match.start() - 40): match.end() + 80].strip()[:160]),
                    }
                )
        return exposures

    def find_auth_logic(self, body: str) -> list[str]:
        notes = []
        for pattern in AUTH_LOGIC_PATTERNS:
            for match in re.finditer(pattern, body):
                line = body.count("\n", 0, match.start()) + 1
                excerpt = _mask_secret_like(body[max(0, match.start() - 40): match.end() + 60].strip()[:140])
                notes.append(f"line {line}: client-side auth decision logic: {excerpt}")
        return notes[:20]

    def find_localstorage_uses(self, body: str) -> list[str]:
        uses = []
        for key in LOCALSTORAGE_RE.findall(body):
            sensitive = any(k in key.lower() for k in ("token", "jwt", "auth", "session", "password", "secret", "card", "ssn"))
            uses.append(f"key='{key}'" + (" [sensitive]" if sensitive else ""))
        return sorted(set(uses))[:30]

    def analyze_postmessage(self, body: str) -> list[str]:
        notes = []
        for match in POSTMESSAGE_LISTEN_RE.finditer(body):
            window_after = body[match.end(): match.end() + 400]
            has_origin_check = bool(POSTMESSAGE_ORIGIN_CHECK_RE.search(window_after))
            notes.append(
                "message listener without origin validation (risk)"
                if not has_origin_check
                else "message listener with origin check"
            )
        if POSTMESSAGE_SEND_RE.search(body):
            notes.append("postMessage usage present (verify target origin is validated)")
        return notes[:10]

    def detect_outdated_libraries(self, body: str) -> list[dict]:
        found = []
        seen: set[str] = set()
        for lib, pattern, vulnerable_below in KNOWN_FRONTEND_LIBRARIES:
            for match in re.finditer(pattern, body, re.IGNORECASE):
                version = match.group(1)
                key = f"{lib}@{version}"
                if key in seen:
                    continue
                seen.add(key)
                entry: dict = {"library": lib, "version": version, "confidence": 0.7}
                if vulnerable_below and self._version_lt(version, vulnerable_below):
                    entry["outdated"] = True
                    entry["known_issues_below"] = vulnerable_below
                found.append(entry)
        return found

    @staticmethod
    def _version_lt(version: str, other: str) -> bool:
        def parts(v: str) -> list[int]:
            return [int(p) for p in re.findall(r"\d+", v)[:3]] or [0]

        a, b = parts(version), parts(other)
        while len(a) < 3:
            a.append(0)
        while len(b) < 3:
            b.append(0)
        return a < b
