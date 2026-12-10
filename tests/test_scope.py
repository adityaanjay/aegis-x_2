"""Scope enforcement: the authorization gate must never be bypassable."""
import pytest

from aegis.core.models import ScopeConfig
from aegis.core.scope import ScopeEnforcer, ScopeViolation


def make_scope(**kwargs) -> ScopeEnforcer:
    scope_cfg = ScopeConfig(allowed_hosts=["demo.local"], **kwargs)
    return ScopeEnforcer("http://demo.local/", scope_cfg)


def test_same_host_allowed():
    assert make_scope().check("http://demo.local/page?q=1").allowed


def test_other_host_blocked():
    decision = make_scope().check("http://evil.local/steal")
    assert not decision.allowed
    with pytest.raises(ScopeViolation):
        make_scope().enforce("http://evil.local/steal")


def test_subdomains_blocked_by_default():
    assert not make_scope().check("http://cdn.demo.local/x").allowed


def test_subdomains_allowed_when_configured():
    assert make_scope(allow_subdomains=True).check("http://cdn.demo.local/x").allowed


def test_denied_paths_block():
    scope = make_scope(denied_paths=["/logout", "/admin/delete*"])
    assert not scope.check("http://demo.local/logout").allowed
    assert not scope.check("http://demo.local/admin/delete/5").allowed
    assert scope.check("http://demo.local/admin").allowed


def test_scheme_restriction():
    scope = make_scope()
    scope.scope.allowed_schemes = ["https"]
    assert not scope.check("http://demo.local/x").allowed


def test_request_budget():
    scope = make_scope()
    scope.scope.max_requests = 2
    scope.enforce("http://demo.local/a")
    scope.enforce("http://demo.local/b")
    with pytest.raises(ScopeViolation):
        scope.enforce("http://demo.local/c")


def test_target_host_implicitly_authorized():
    scope = ScopeEnforcer("http://demo.local/", ScopeConfig(allowed_hosts=[]))
    scope.authorize_target()
    assert scope.check("http://demo.local/anything").allowed
