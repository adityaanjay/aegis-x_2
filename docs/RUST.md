# Rust Accelerator (`rust/`)

AEGIS-X ships an optional Rust extension (`aegis_rust`, built with PyO3) that
accelerates the hot paths — response scanning and URL/payload construction.
**Functionality is identical**: every Rust function is an exact-parity port of
its Python reference, guarded by a parity test suite (135 cases). When the
module is not installed — or when `AEGIS_NO_RUST=1` is set — the Python core
silently falls back to the original implementations and nothing changes.

## Accelerated functions

| Rust function | Python reference | Used by |
|---|---|---|
| `db_errors` | `ValidationEngine.db_errors` | SQLi detection, validation differential |
| `stack_traces` | `ValidationEngine.stack_traces` | verbose-error detection |
| `reflection_context` | `ValidationEngine.reflection_context` | XSS context classification |
| `inject_query_param` | `ValidationEngine.inject_query_param` | every active probe & PoC payload |
| `find_jwts` / `jwt_weakness` | `JWTWeaknessDetector` | JWT structure checks |
| `extract_forms` | CSRF detector | form scanning |
| `extract_subresources` | mixed-content detector | asset scanning |

Measured speedups (release build, this repo's parity corpus): ~10–13x for
`inject_query_param` and `db_errors`.

## Build

```bash
pip install maturin
cd rust
maturin build --release          # produces a wheel in target/wheels/
pip install --force-reinstall target/wheels/aegis_rust-*.whl
```

Or in editable mode inside a virtualenv: `maturin develop --release`.

Requirements: Rust toolchain (rustup). Python needs no changes — the bridge in
`aegis/rust_bridge.py` picks the module up automatically.

## Termux / Android

PyO3 wheels generally cannot be built on Android's Rust target, and that is
fine: AEGIS-X runs the pure-Python implementations there. The accelerator is a
drop-in speedup for desktop/CI environments. Set `AEGIS_NO_RUST=1` anywhere to
disable it explicitly (useful for debugging).

## Parity guarantee

`tests/test_rust_parity.py` compares Rust output against independent
re-implementations of the Python reference behavior on a fixed corpus plus
randomized bodies/URLs, and asserts the Rust path is actually faster in the
benchmark case. CI-less environments can run:

```bash
python -m pytest tests/test_rust_parity.py -q
AEGIS_NO_RUST=1 python -m pytest tests/ -q   # full fallback verification
```
