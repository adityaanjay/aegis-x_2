# AEGIS-X ULTIMATE — Implementation Plan

Advanced Autonomous Web Reconnaissance & Vulnerability Assessment Framework.

## Mission

A modular, plugin-based web security framework that performs deep reconnaissance,
endpoint/parameter discovery, JavaScript intelligence, technology fingerprinting,
massive vulnerability detection (registry of hundreds of pluggable detectors),
safe validation, manual test-case generation, evidence correlation and automated
reporting — all in **non-destructive, authorization-gated** mode.

## Design Principles

1. **Modular & plugin-based** — every engine runs standalone or integrated; detectors
   auto-register from `aegis/detectors/**` and external `plugins/` directory.
2. **Non-destructive by default** — active probing only with `--i-am-authorized`
   (test mode) and an allowlisted scope. No data extraction, no takeover, no payloads
   for dumping/execution/exfiltration.
3. **Evidence over guesses** — findings carry confidence scores, evidence, and status
   (`INFO` / `POTENTIAL` / `NEEDS_MANUAL_VERIFICATION` / `CONFIRMED`). `CONFIRMED`
   only when safe, sufficient proof exists.
4. **Differential analysis** — baseline vs probe responses to suppress false positives.
5. **Everything persisted** — SQLite scan history with historical comparison.

## Architecture

```
aegis/
├── core/          models (Pydantic), config, scope enforcement, http client
│                  (rate-limit, retries, concurrency), detector registry, engine
├── crawler/       queue-based recursive crawler, parsers (links/forms/robots/
│                  sitemap), graph visualization
├── discovery/     endpoint discovery (JS, API, GraphQL, docs), hidden nav
├── parameters/    parameter profiling + correlation engine
├── javascript/    JS intelligence (URLs, sinks, secrets, config, postMessage...)
├── fingerprint/   multi-indicator tech fingerprinting w/ confidence
├── detectors/     A..K categories, each module = real detectors, auto-loaded
├── validation/    baseline/differential validation engine, status ladder
├── testcase/      SQLMap-inspired manual test-case generator (JSON/Markdown)
├── evidence/      evidence collection + storage
├── correlation/   cross-finding correlation & prioritization
├── reporting/     HTML / JSON / Markdown / CSV renderers
├── database/      SQLite store, scan history, comparison
└── cli/           Rich terminal UI (`main.py` entrypoint)
```

## Pipeline (per scan)

1. Scope check + authorization gate → 2. Crawl (queue, depth, throttle) →
3. Fingerprint → 4. JS intelligence → 5. Endpoint discovery → 6. Parameter
profiling → 7. Detector registry run (passive always; active only in test mode) →
8. Validation (differential) → 9. Correlation → 10. Test-case generation →
11. Persist + report.

## Environment Notes

- Python 3.12, httpx, pydantic, rich, beautifulsoup4, sqlite3 (stdlib).
- **Playwright is optional**: not installable in this sandbox; the crawler and JS
  engine fall back to HTTP-fetch-based analysis. If installed, dynamic DOM
  inspection is enabled automatically.
- Tests use `httpx.MockTransport` (no live network) — deterministic, fast, safe.

## Detector Policy

Every detector ships: detection logic, input requirements, evidence collection,
confidence calculation, false-positive handling, and unit tests. No fake detectors.

## Phases

| Phase | Deliverable |
|-------|-------------|
| 1 | Plan, skeleton, environment verified |
| 2 | Core: models, config, scope, HTTP client, registry, engine |
| 3 | Crawler + parsers + visualization |
| 4 | Endpoint + parameter discovery |
| 5 | JS intelligence |
| 6 | Fingerprinting |
| 7 | Detector registry + detectors (categories A–K) |
| 8 | Validation engine |
| 9 | Test-case generator |
| 10 | Evidence + correlation |
| 11 | Reporting + database + CLI |
| 12 | Tests green, docs, TODO |
