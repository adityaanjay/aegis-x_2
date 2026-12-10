"""Scope enforcement: the single authorization gate for every HTTP request.

No component may bypass ScopeEnforcer. Requests outside the allowlisted scope
raise ScopeViolation and are never sent.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .models import ScopeConfig


class ScopeViolation(PermissionError):
    """Raised when a request would leave the authorized scope."""


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str = ""


class ScopeEnforcer:
    def __init__(self, target: str, scope: ScopeConfig):
        self.target = target
        self.scope = scope
        parsed = urlparse(target)
        self.target_scheme = parsed.scheme.lower() or "http"
        self.target_host = (parsed.hostname or "").lower()
        self.target_port = parsed.port
        hosts = list(scope.allowed_hosts)
        if not hosts and self.target_host:
            # No explicit allowlist configured: the target itself is trusted,
            # nothing else. Explicit allowlists are enforced as written.
            hosts.append(self.target_host)
        self._allowed_hosts = [h.lower() for h in hosts if h]
        self._denied_res = []
        for pattern in scope.denied_paths:
            try:
                self._denied_res.append(re.compile(pattern))
            except re.error:
                pass  # glob-style patterns are handled by fnmatch below
        self._request_count = 0

    @property
    def requests_used(self) -> int:
        return self._request_count

    def check(self, url: str) -> ScopeDecision:
        try:
            parsed = urlparse(url)
        except ValueError:
            return ScopeDecision(False, "unparseable URL")
        if (parsed.scheme or "").lower() not in self.scope.allowed_schemes:
            return ScopeDecision(False, f"scheme '{parsed.scheme}' not allowed")
        host = (parsed.hostname or "").lower()
        if not host:
            return ScopeDecision(False, "missing host")
        if not self._host_allowed(host):
            return ScopeDecision(False, f"host '{host}' outside allowlist")
        if self.target_port is not None and parsed.port is not None and parsed.port != self.target_port:
            return ScopeDecision(False, f"port {parsed.port} differs from target port {self.target_port}")
        path = parsed.path or "/"
        for pattern in self.scope.denied_paths:
            if fnmatch.fnmatch(path, pattern):
                return ScopeDecision(False, f"path matches denied pattern '{pattern}'")
        for rx in self._denied_res:
            if rx.search(path):
                return ScopeDecision(False, "path matches denied regex")
        if self._request_count >= self.scope.max_requests:
            return ScopeDecision(False, "max request budget exhausted")
        return ScopeDecision(True)

    def _host_allowed(self, host: str) -> bool:
        for allowed in self._allowed_hosts:
            if host == allowed:
                return True
            if self.scope.allow_subdomains and host.endswith("." + allowed):
                return True
        return False

    def enforce(self, url: str) -> str:
        decision = self.check(url)
        if not decision.allowed:
            raise ScopeViolation(f"blocked '{url}': {decision.reason}")
        self._request_count += 1
        return url

    def authorize_target(self) -> None:
        """Confirm the configured target itself is in scope (startup gate)."""
        decision = self.check(self.target)
        if not decision.allowed:
            raise ScopeViolation(f"target '{self.target}' not in scope: {decision.reason}")
