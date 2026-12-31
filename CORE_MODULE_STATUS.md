# Core Module Status

Legend: NOT STARTED · IN DEVELOPMENT · IMPLEMENTED · TESTING · VERIFIED · BLOCKED.
"Verified" means tested on this Windows host. No macOS/Linux verification was possible.

## Shared engine libraries

| Requested module | Crate | Status | Evidence / notes |
|---|---|---|---|
| Detection | `crates/core` | VERIFIED | 19 Home rules, dedup/suppression, unit tests (Home suite) |
| Risk scoring | `crates/core` | VERIFIED | risk vs confidence, bands; unit tests |
| Explanation | `crates/core` | VERIFIED | deterministic assistant answers, gaps; unit tests |
| Threat intelligence | `crates/core` | VERIFIED | Ed25519 signed feed verification; starter feeds empty by design |
| Health scoring | `crates/core` | VERIFIED | weighted components, inactive sensors score zero |
| Platform / Network / Endpoint / File Integrity | `crates/platform` | VERIFIED (Windows) / BLOCKED (macOS/Linux native) | real OS calls; capability registry honest; adapter tests on Windows |
| Storage | `crates/database` | VERIFIED | SQLx/SQLite migrations, retention, integrity, tests |
| Event engine | `crates/event-engine` | VERIFIED | 4 tests: normalize, validate, from_finding, provenance |
| Licensing engine | `crates/licensing-engine` | VERIFIED (crate + Home) | 4 crate tests: Ed25519 offline license, free entitlements, critical alerts never gated; Home integration verified by 3 Home license tests |
| Correlation engine | `crates/correlation-engine` | VERIFIED | 3 tests; rule `CORR-CROSS-001`; used by Fleet server |
| Policy engine | `crates/policy-engine` | VERIFIED | 3 tests; validation, hash, compliance; used by Fleet server and agent |
| Audit engine | `crates/audit-engine` | VERIFIED | 3 tests; hash chain append/verify; used by Fleet server |
| Local AI provider | `crates/local-ai` | VERIFIED (crate) / TESTING (real local model) | 5 tests; deterministic fallback; provider guard; `complete_with_local_model` not exercised with a real model |
| Intelligence (custom rules, Sigma/YARA subset) | `crates/intelligence-engine` | VERIFIED (crate) | 5 tests; custom rule evaluation; Sigma single-selection subset; YARA literal subset |

Facade crates (`response-engine`, `detection-engine`, `storage-engine`, etc.) are **NOT CREATED** by design; the mapping above is the contract.

## Products

| Module | Status | Notes |
|---|---|---|
| Home desktop app (v0.1.0) | VERIFIED (Windows) | Earlier release verification; `cargo check` passes after monorepo move; boundary + UI unit tests pass |
| Home freemium/licensing integration | IMPLEMENTED | Free plan keeps detection, live monitoring, protection actions and 5 report types (including threat detections); premium unlock: longer retention (license limit, free cap 7 days) and the 4 extra report types. Settings → License UI; critical alerts never gated. Not visually checked in the GUI |
| Home optional local AI | NOT STARTED | `local-ai` exists; Home UI not wired |
| Advanced backend | VERIFIED (unit tests) | 7 tests pass: session enforcement, hunt/inferred provenance, Sigma/YARA/AI deterministic, cases/report, process/file rule kind matching, evidence listing title lookup, case delete (notes and event links removed in one transaction, stored events kept) |
| Advanced monitoring loop | VERIFIED (Windows, Workbench live check) | Real platform collection in background thread; Workbench smoke showed Endpoint and Network sensors ACTIVE after the first cycle with 600 events, 361 processes, 157 connections |
| Advanced UI | VERIFIED (Windows visual review) | Typecheck + Vite build pass; debug exe built; all ten pages visually reviewed live with real data at wide and narrow widths; issues fixed (Evidence SQL, header wrap, narrow grid overflow, Timeline time/loading, Evidence row clamp); Cases page has an inline-confirmed Delete case action |
| Home UI tests/build | VERIFIED | 18/18 UI unit tests pass; `npm --prefix apps/home/ui run build` passes |
| Fleet server | VERIFIED | Integration tests pass against real binary (end-to-end flow + cookie session, security headers, login lockout); 2 unit tests pass; live curl check over direct HTTPS passed (CSP/HSTS headers, HttpOnly cookie login, 429 after 5 bad logins) |
| Fleet agent | VERIFIED (Windows) | 7 tests: outbox, quarantine path refusal, unsupported actions fail, real monitor truthfulness, baseline |
| Fleet console UI | VERIFIED (Windows visual review) | Builds; all nine pages reviewed in a browser against the real server (enrollment, policy change, two-person approval, quarantine_file executed, block_app honest failure, audit chain verified); issues fixed (agent action-result route, login org_name, narrow grid overflow, Audit/Enrollment table fit, overview trend day label, inline approve/reject and revoke forms); session moved to an HttpOnly cookie after the visual review (server tested, browser not re-viewed) |
| Fleet reverse proxy / external ingress | NOT STARTED | Server serves TLS directly; no nginx/Caddy config shipped |
| Fleet PostgreSQL adapter | NOT STARTED | SQLite only |
| Fleet Docker deployment | BLOCKED (verification) | Files written; Docker unavailable on host |
| Remote action UAC/elevation | BLOCKED (verification) | Requires interactive UAC prompt; not tested unattended |
| macOS/Linux | BLOCKED (verification) | Source adapters exist; no native builds/tests on this Windows host |
