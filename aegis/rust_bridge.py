"""Optional Rust accelerator bridge.

`aegis_rust` (built from rust/, PyO3) accelerates exact-parity hot-path
functions. Every function here returns the same result as the pure-Python
implementation — the Python fallback is the reference behavior. Disable with
AEGIS_NO_RUST=1. If the module is not installed (e.g. Termux without Rust),
everything falls back silently and nothing changes functionally.
"""
from __future__ import annotations

import os

RUST_ENABLED = False

_rs_db_errors = None
_rs_stack_traces = None
_rs_reflection_context = None
_rs_inject_query_param = None
_rs_find_jwts = None
_rs_jwt_weakness = None
_rs_extract_forms = None
_rs_extract_subresources = None

if os.environ.get("AEGIS_NO_RUST") != "1":
    try:
        from aegis_rust import (
            db_errors as _rs_db_errors,
            extract_forms as _rs_extract_forms,
            extract_subresources as _rs_extract_subresources,
            find_jwts as _rs_find_jwts,
            inject_query_param as _rs_inject_query_param,
            jwt_weakness as _rs_jwt_weakness,
            reflection_context as _rs_reflection_context,
            stack_traces as _rs_stack_traces,
        )
        RUST_ENABLED = True
    except Exception:
        RUST_ENABLED = False


def db_errors(body: str, fallback) -> list[str]:
    if RUST_ENABLED and _rs_db_errors is not None:
        return _rs_db_errors(body)
    return fallback(body)


def stack_traces(body: str, fallback) -> list[str]:
    if RUST_ENABLED and _rs_stack_traces is not None:
        return _rs_stack_traces(body)
    return fallback(body)


def reflection_context(body: str, marker: str, fallback) -> str:
    if RUST_ENABLED and _rs_reflection_context is not None:
        return _rs_reflection_context(body, marker)
    return fallback(body, marker)


def inject_query_param(url: str, name: str, value: str, fallback) -> str:
    if RUST_ENABLED and _rs_inject_query_param is not None:
        return _rs_inject_query_param(url, name, value)
    return fallback(url, name, value)


def find_jwts(body: str, pattern) -> list[str]:
    if RUST_ENABLED and _rs_find_jwts is not None:
        return _rs_find_jwts(body)
    return pattern.findall(body)


def jwt_weakness(token: str, header_decoder) -> tuple[str, bool] | None:
    """Return (alg, empty_signature) or None, mirroring JWTWeaknessDetector."""
    if RUST_ENABLED and _rs_jwt_weakness is not None:
        return _rs_jwt_weakness(token)
    return header_decoder(token)


def extract_forms(body: str, pattern) -> list[tuple[str, str]]:
    if RUST_ENABLED and _rs_extract_forms is not None:
        return _rs_extract_forms(body)
    return pattern.findall(body)


def extract_subresources(body: str, pattern) -> list[str]:
    if RUST_ENABLED and _rs_extract_subresources is not None:
        return _rs_extract_subresources(body)
    return pattern.findall(body)
