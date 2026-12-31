# Test strategy and record

GuardPilot keeps tests close to the code they protect and adds a static boundary suite under `tests/security`. The master strategy's categories map to the following real checks.

## Automated suites

| Category | Location | What is covered |
|---|---|---|
| Unit — core | `crates/core/src/*.rs` (`#[cfg(test)]`) | Detection rules and dedup/suppression/correlation, risk and confidence separation, health scoring (inactive sensors, empty feed, firewall off), intel Ed25519 verification (valid, tampered payload, wrong key, kind mismatch), version matching (product name alone does not match, publisher check), assistant answers (never claims safe, lists gaps, no invented vulnerabilities), PDF writer (byte offsets, sanitization) |
| Unit — database | `crates/database/src/lib.rs` tests | Migrations and quick_check, corrupt DB recovery, alert creation/dedup, feedback cannot close high-confidence malicious alert, startup sync, retention, app listing filters |
| Unit — platform | `crates/platform/src/common.rs` tests + windows parse tests | SHA-256 known vector, signature status normalization, quoted target extraction, netstat parsing and direction heuristics |
| Unit — frontend | `apps/desktop/src/lib/*.test.ts` (Vitest) | Formatters and IPC `call()` behavior including token injection, camelCase conversion and raw `params` preservation |
| Integration — feed pipeline | `crates/core/src/intel.rs` tests | Signed package verification and rejection paths; signing helper matches the same canonical payload format |
| Security — static boundaries | `tests/security/verify-boundaries.mjs` | Strict CSP and minimal Tauri capability, no HTTP client in Rust/Cargo/frontend, no committed private keys, every non-bootstrap IPC command requires the session token |
| Unit — shared ecosystem crates | `crates/{event-engine,licensing-engine,correlation-engine,policy-engine,audit-engine,local-ai,intelligence-engine}` | Canonical event normalization/validation, Ed25519 licenses and free entitlements, cross-device correlation, policy validation/compliance, audit hash chain, guarded AI prompts/fallback/model verification, custom rule validation/evaluation, Sigma subset and YARA literal subset |
| Unit — Advanced | `apps/advanced/desktop/src-tauri/src/lib.rs` tests | Session token enforcement, hunting and inferred-provenance rule events, Sigma import + YARA literal scanning + deterministic AI, cases/notes/links and HTML report file, process/file rule kind matching, evidence listing title lookup |
| Integration — Fleet server | `fleet/server/tests/integration.rs` | Real spawned server binary: enrollment, single-use token, mTLS enforcement, forced identity, heartbeat/compliance drift, event ingestion/validation, cross-device correlation incident, policy save/version/assign/delivery, stale heartbeat, RBAC/self-approval, action policy gate, agent action pull/result, spoofed result 403, multi-org isolation, revocation, rotation, report/overview counts, audit chain |
| Unit — Fleet agent | `fleet/agent/src/*.rs` tests | Durable outbox/dedupe/trim, quarantine + system-path refusal, unsupported actions fail honestly, monitor truthfulness, disabled sensors inactive, file baseline benign vs modified exe |
| Security — boundaries | `tests/security/verify-boundaries.mjs` | Also checks Advanced/Home make no network calls, Fleet console uses one same-origin `/api` helper, all non-bootstrap Tauri commands require the session token |
| Build checks | `npm run check` | `cargo test --workspace`, Home web tests, boundary script, and production builds of Home, Advanced and Fleet console UIs |
| Build — desktop | `npm run build:advanced:debug` (and `npm run build:home`) | Tauri CLI builds the desktop binary with embedded frontend |

### Ecosystem test notes

- Fleet integration test needs a Windows-free TCP port and spawns `CARGO_BIN_EXE_guardpilot-fleet-server`; its temp data dirs live under the OS temp folder.
- Advanced tests call helper functions directly; `export_case_report` file behavior is covered through the case test and the backend helper, but the Tauri `State` wrapper is not unit-tested.
- Not covered automatically: real GUI interaction, real local-LLM generation, Docker Compose, macOS/Linux builds, unattended UAC elevation, malware scenarios.

Run everything:

```bash
node tests/security/verify-boundaries.mjs
npm run check
```

## Manual end-to-end record on Windows (v0.1.0 verification, 2026-12-30)

Exercised in the real debug build on this host:

1. App launches, Command Center renders, all 5 monitors become active (network sockets, endpoint processes, protected folders, posture, privacy); installed software and Authenticode signatures populate.
2. Live Network shows real connections, process attribution, relationship map, and navigates to 13 pages without crash.
3. Applications lists running/installed apps and 23 startup entries with real signature data (64 valid / 6 unsigned among running apps at the time).
4. File Integrity: added a probe folder (silent baseline), modified a file, a real `modified` event with hash was recorded.
5. Threat Detection, Vulnerabilities (truthful empty feed message), Privacy (Windows last-use records), Security Health (explainable weighted factors), timeline, assistant (question answered from local data), protection center, reports, settings all rendered.
6. Assistant asked "Is my computer safe right now?" produced a grounded answer with facts and data gaps; no invented findings.
7. Report generation produced a valid 84,850-byte PDF in the local reports folder.
8. Signed feed import rejected a malformed signature with an explicit error and imported nothing.
9. Quarantine action: preview → typed `QUARANTINE` → file moved with SHA-256 and audit entries → action history "Applied" with Undo → typed `ROLLBACK` → original file restored and action marked `rolled_back`.
10. Theme toggle switched to light theme and persisted; sidebar/score ring rendering fixed and rechecked.

## Not covered by automated or live verification

- UAC-elevated firewall block/unblock and machine-wide startup disable were not clicked through a real UAC prompt. Their previews, validation and confirmation logic exist; treat first use as a manual check.
- Alert drawer feedback and application-level Block/Startup buttons were not exercised with a live alert (no alerts were generated on the clean host; rules are covered by unit tests).
- macOS and Linux build/run: not compiled or tested on this Windows host.
- Long-running stability, high-DPI/200% scaling beyond the host's observed scaling, screen-reader navigation and performance profiling are not formally measured.
- No live malware, exploit or destructive payloads were used; all fixtures are synthetic/benign.
