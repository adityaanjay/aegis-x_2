# AEGIS-X ULTIMATE

**Advanced Autonomous Web Reconnaissance & Vulnerability Assessment Framework**

AEGIS-X is a modular, plugin-based Python framework for deep, non-destructive
web application security assessment: multi-page crawling, endpoint/parameter
discovery, JavaScript intelligence, technology fingerprinting, a registry of
76+ real vulnerability detectors across 12 categories, safe differential
validation, SQLMap-inspired manual test-case generation, evidence correlation
and automated reporting (HTML / JSON / Markdown / CSV) with SQLite scan history.

> **Authorization first.** Every HTTP request passes a scope allowlist gate.
> Active probing only runs with `--i-am-authorized` (test mode) and stays
> non-destructive: no data extraction, no account takeover, no destructive
> operations, no payloads for dumping/execution/exfiltration. Findings are
> indicators with confidence scores — `CONFIRMED` is only assigned when safe,
> sufficient proof exists.

---

## Quick start — one command

```bash
python main.py                      # interactive wizard: pick a method, then scan
```

The wizard asks for the target, then offers three methods:

| # | Method | What runs |
|---|--------|-----------|
| 1 | **Passive** | Crawl + fingerprint + JS intel + passive detectors. Zero active probing. |
| 2 | **Active** | + non-destructive active checks (marker reflection, quote probes, config probes). Authorization confirmed first. |
| 3 | **Aggressive** | Active + ~50-path probe expansion + **automatic harmless PoC proof on every recipe-able finding** + **exploit-chain impact analysis** + optional HTML report. |

Non-interactive form (scriptable, skips all prompts):

```bash
python main.py run --target http://localhost:8000 --mode aggressive --yes --report
```

Aggressive mode never becomes destructive: PoC payloads are drawn from the
harmlessness-contract payload lab, exploit chains are described offline (no
requests), and status `CONFIRMED` is only granted for safe, unambiguous
observations.

## Quick start (individual commands)

```bash
pip install -e .            # or: pip install httpx pydantic rich beautifulsoup4

# Passive reconnaissance & detection (no active probing):
python main.py scan --target http://localhost:8000

# Deeper crawl:
python main.py scan --target http://localhost:8000 --depth 8

# Enable non-destructive active checks (you confirm authorization):
python main.py scan --target http://localhost:8000 --i-am-authorized

python main.py crawl       --target http://localhost:8000
python main.py endpoints   --target http://localhost:8000
python main.py fingerprint --target http://localhost:8000
python main.py parameters  --target http://localhost:8000
python main.py findings    --latest
python main.py testcase    --finding FND-xxxxxxxxxxxx
python main.py poc         --latest
python main.py poc         --finding FND-xxxxxxxxxxxx --run --i-am-authorized
python main.py report      --latest --format html
python main.py history     --compare
python main.py modules list
python main.py modules info sqli-error-based
```

## Architecture

```
aegis/
├── core/          models (Pydantic), config, scope enforcement, HTTP client
│                  (rate limiting, retries, concurrency), detector registry, engine
├── crawler/       queue-based recursive crawler, robots/sitemap/form parsers, graph
├── discovery/     endpoint discovery (crawl, JS, API, GraphQL, authorized probes)
├── parameters/    parameter profiling + correlation engine
├── javascript/    JS intelligence: URLs, sinks, secret candidates (masked),
│                  config, auth logic, storage, postMessage, outdated libraries
├── fingerprint/   multi-indicator technology detection with confidence
├── detectors/     76+ detectors, auto-loaded per category (see below)
├── validation/    baseline/probe differential engine, reflection contexts, ladder
├── testcase/      manual testing packages (JSON + Markdown export)
├── evidence/      capped, hash-deduplicated evidence collection
├── correlation/   cross-finding correlation chains with review priority
├── reporting/     HTML / JSON / Markdown / CSV renderers
├── database/      SQLite persistence + historical comparison
└── cli/           Rich terminal UI (argparse)
```

### Detector categories

| Category | Package | Examples |
|---|---|---|
| SQL Injection | `detectors/injection/sqli.py` | error disclosure, harmless error-based probe, syntax leak, second-order risk |
| XSS | `detectors/xss/xss.py` | reflected marker + output-context analysis, DOM sinks, unsafe rendering, postMessage, stored-risk |
| Server-side | `detectors/injection/server_side.py` | SSRF, LFI/RFI, traversal, SSTI (arithmetic marker), command-injection indicators, LDAP/XPath, XXE, deserialization, CRLF, smuggling config |
| Authentication | `detectors/authentication/auth.py` | session cookie flags, rate-limit indicators, transport, OAuth/OIDC config, enumeration (manual), remember-me, logout invalidation, fixation |
| Authorization | `detectors/authorization/authz.py` | IDOR/BOLA indicators, BFLA, admin exposure, excessive data exposure, public resources |
| HTTP security | `detectors/infrastructure/http_security.py` | security headers, weak CSP, CORS echo probe, clickjacking, open redirect, directory listing, info disclosure, verbose errors, debug endpoints, methods, cache-control, insecure transport, host header |
| File security | `detectors/infrastructure/file_security.py` | exposed .env/config, backups, source maps, logs, dev files, upload config, metadata, storage |
| API security | `detectors/api/api.py` | GraphQL introspection, docs exposure, missing auth, versioning, mass assignment, error disclosure |
| Frontend | `detectors/frontend/frontend.py` | secret candidates (masked, never used), config exposure, sensitive web storage, client-side auth |
| Dependencies | `detectors/dependencies/dependencies.py` | outdated/vulnerable frontend libraries, package metadata, SRI |
| Business logic | `detectors/business_logic/business.py` | trust-boundary hidden fields, client-side-only validation, workflow, transaction indicators |
| Additional | `detectors/additional/additional.py` | WebSocket, email exposure, cookie scope, security.txt, cache-poisoning indicator, privacy |

List everything: `python main.py modules list`.

### Finding statuses

`INFO` → `POTENTIAL` → `NEEDS_MANUAL_VERIFICATION` → `CONFIRMED`.

Indications never become CONFIRMED automatically. Active detectors use
differential validation (baseline vs probe: status, headers, similarity,
DB-error and stack-trace deltas, reflection context) to suppress false
positives; every finding carries evidence, confidence, false-positive
possibilities and remediation.

## Proof-of-Concept engine (`aegis/poc/`)

`poc` generates — and, only with explicit authorization, executes —
non-destructive PoC packages per finding:

- `python main.py poc --latest` builds packages (offline, zero requests) for
  the top findings with an automated recipe.
- `python main.py poc --finding FND-xxxx --run --i-am-authorized` executes the
  probes behind the same scope gate as scans and persists the verdict.
- 9 recipes: XSS context breakout, SQLi error+boolean differential, SSTI
  arithmetic, open redirect, CRLF header injection, path traversal differential,
  SSRF loopback differential, GraphQL introspection, host-header injection.
- A finding is upgraded to `CONFIRMED` only on a safe, unambiguous observation
  (verbatim harmless breakout reflection, fresh DB error + boolean divergence,
  computed template constant, redirect to a reserved domain, injected response
  header). Everything else stays `NEEDS_MANUAL_VERIFICATION`.
- The payload lab enforces a hard harmlessness contract (see
  `aegis/poc/payloads.py`): no destructive SQL, no command execution, no script
  execution, no data exfiltration — payloads are rejected at generation time.
- Packages/runs export to `reports/poc-*/poc.json` and `poc.md`.

### Exploit chains (`aegis/poc/chains.py`)

In aggressive mode (or via the PoC run), confirmed findings are linked offline
into demonstrated attack paths — e.g. reflected XSS + weak CSP (+ localStorage
secrets) = end-to-end script execution; open redirect + OAuth endpoints =
code interception; host-header reflection + reset flow = reset poisoning;
`.git` exposure + source maps = full source reconstruction. Each chain lists
prerequisites, impact, step-by-step attacker logic, and **safe verification
steps** (inert markers, your own session only). Chains never send requests and
never include destructive or exfiltrating actions.

Round-2 detectors (85 total, category `advanced`): boolean SQLi differential,
JWT alg=none/empty-signature structure weaknesses, host-header injection,
exposed `.git/HEAD`, mixed content, state-changing forms without CSRF tokens,
GraphQL batching, web-cache-deception indicators.

## Safety model

- **Scope enforcement** (`aegis/core/scope.py`): host allowlist, scheme and port
  checks, denied-path patterns, request budget. Not bypassable — every request
  from every engine goes through it.
- **Conservative defaults** (`config/default.json`): 5 rps, 5 concurrent, 100
  pages, depth 3, denied paths for logout/delete actions.
- **Test mode gate**: active detectors declare `requires_test_mode`; the
  registry skips them unless `--i-am-authorized` was given.
- **Secrets**: JS secret candidates are masked previews with confidence scores,
  never reported verbatim, never used.
- **Evidence**: capped excerpts, redacted config/log bodies.

## Optional Rust accelerator

Hot paths (response signature scanning, reflection-context classification,
URL/payload injection, JWT/form/asset extraction) run through a Rust extension
when installed — **10–13x faster on those paths, with identical results**
(enforced by a 135-case parity suite). If the module is missing — e.g. on
Termux — AEGIS-X silently uses the pure-Python implementations and behavior
does not change. Build it with:

```bash
pip install maturin && (cd rust && maturin build --release && pip install --force-reinstall target/wheels/aegis_rust-*.whl)
```

Details and disable switch (`AEGIS_NO_RUST=1`): [docs/RUST.md](docs/RUST.md).

## Plugins

Drop a `.py` file into `plugins/` exposing `DETECTORS = [MyDetector]`
(subclass `aegis.core.registry.BaseDetector` with a real `detect()`), and it is
loaded automatically. See `plugins/example_plugin.py`.

## Tests

```bash
python -m pytest tests/ -q     # 79 tests, offline via httpx.MockTransport
```

The suite ships an in-memory vulnerable demo app (mock transport), so all
detection, validation, persistence, reporting and CLI behavior is tested
deterministically without touching any network.

## Optional: dynamic DOM inspection

Playwright is an optional extra (`pip install .[dynamic]`). Without it, AEGIS-X
falls back to HTTP-fetch-based analysis; with it, JS-rendered discovery can be
enabled in the crawler.

## License

MIT — use only against systems you own or are explicitly authorized to test.
