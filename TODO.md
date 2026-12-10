# AEGIS-X ULTIMATE — TODO

## Status: v1.3.0 — Rust accelerator (hybrid), 244/244 tests green (111 without Rust)

### Completed
- [x] PHASE 1 — Plan (`docs/PLAN.md`), skeleton, environment verified
- [x] PHASE 2 — Core: Pydantic models, config, scope enforcement, HTTP client
      (rate limiting/retries/concurrency/logging), detector registry (auto-load
      + plugins), orchestrator engine
- [x] PHASE 3 — Multi-page crawler: queue-based, depth/max-pages, concurrency,
      throttling, retries, normalization, dedup, scope enforcement, robots.txt +
      sitemap seeding, redirect chains, text/mermaid graph rendering
- [x] PHASE 4 — Endpoint discovery (crawl, forms, JS, API/GraphQL/auth/admin
      classification, authorized active probes) + parameter profiling (query,
      form, hidden, JSON, path, header, cookie, JS) + parameter correlation
- [x] PHASE 5 — JavaScript intelligence: URL/API extraction, source maps,
      dangerous DOM sinks, secret candidates (masked + confidence, never used),
      config exposure, auth logic, web storage, postMessage, outdated libraries
- [x] PHASE 6 — Technology fingerprinting: header/cookie/body/meta indicators,
      multi-indicator confidence, WAF detection
- [x] PHASE 7 — 76 real detectors across 12 categories (A–K), contract
      validation (id/name/description/input requirements/FP possibilities)
- [x] PHASE 8 — Validation engine: baseline/probe differential, similarity,
      DB-error & stack-trace deltas, reflection contexts, status ladder
- [x] PHASE 9 — Test-case generator: 15-field packages, per-category playbooks,
      JSON + Markdown export, non-destructive by construction
- [x] PHASE 10 — Evidence collector (capped, deduped) + finding correlation
      chains with review priority
- [x] PHASE 11 — Reporting (HTML/JSON/Markdown/CSV) + SQLite store (scans,
      pages, endpoints, parameters, fingerprints, findings, evidence, test
      cases, reports) + history comparison + Rich CLI (10 commands)
- [x] PHASE 12 — 79 automated tests (offline mock app), pyflakes clean
- [x] v1.1.0 — PoC engine (`aegis/poc/`): auto-generated harmless payloads,
      9 recipes, authorization-gated execution, differential verdicts,
      JSON/Markdown export, finding status persistence
- [x] v1.1.0 — 9 round-2 detectors (boolean SQLi, JWT weaknesses, host-header
      injection, .git/HEAD, mixed content, CSRF indicator, GraphQL batching,
      cache deception) — 85 detectors total
- [x] v1.1.0 — Rich CLI redesign: live findings after scan, banner, severity
      bars, correlation chains, `poc` command
- [x] v1.2.0 — One-command wizard: `python main.py` / `run` with interactive
      method menu (passive/active/aggressive), scriptable via flags + `--yes`
- [x] v1.2.0 — Aggressive mode: expanded probe wordlist (~50 read-only paths),
      auto-PoC proof pass over recipe-able findings with status persistence,
      CORS origin-reflection recipe (10 recipes total)
- [x] v1.2.0 — ExploitChainBuilder: offline attack-path analysis linking
      confirmed findings (XSS+CSP, SQLi+verbose errors, redirect+OAuth,
      CORS+cookies, cache deception, GraphQL harvest, host-header+reset,
      .git+source maps) with safe verification steps
- [x] v1.2.0 — end-to-end aggressive smoke test on loopback demo app
- [x] v1.3.0 — Rust accelerator (`rust/`, PyO3): exact-parity ports of hot
      paths (db_errors, stack_traces, reflection_context, inject_query_param,
      JWT/form/subresource extraction) with Python fallback (AEGIS_NO_RUST=1),
      135 parity tests + benchmark, ~10-13x speedup on accelerated paths
- [ ] Rust accelerator: port response-similarity with exact difflib parity
- [ ] Rust accelerator: SIMD body prefilter for signature scanning

### Next steps / ideas
- [ ] Playwright integration for JS-rendered crawling (optional extra wired,
      dynamic DOM inspection not yet implemented)
- [ ] More detector coverage per category (registry supports hundreds; each
      must ship with unit tests + documentation per policy)
- [ ] Stored-XSS PoC round-trip with owned test accounts (write + read back
      harmless marker only)
- [ ] Response-timing analysis for blind SQLi (statistical, throttled)
- [ ] Second-order finding storage checks (requires owned test accounts)
- [ ] Async plugin API with per-plugin timeouts and resource limits
- [ ] SARIF export for CI integration
- [ ] Diffable HTML report with historical trend charts
- [ ] Authentication-aware crawling (owned credentials, session reuse)
- [ ] Rate-limit auto-tuning from 429/Retry-After responses
- [ ] Packaging: publish to PyPI, `aegis` entrypoint smoke test in CI
- [ ] CI workflow: pytest + pyflakes on push
