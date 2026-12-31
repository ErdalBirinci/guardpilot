# GuardPilot Product Roadmap

Status values: NOT STARTED · IN DEVELOPMENT · IMPLEMENTED · TESTING · VERIFIED · BLOCKED.

## Phase 0 — Home v0.1.0 (baseline)
- Consumer desktop app, 5 monitors, 19 rules, scoring, health, timeline, assistant, protection center, reports, signed feeds, Windows NSIS installer.
- Status: **VERIFIED** on Windows (earlier v0.1.0 release verification). macOS/Linux **BLOCKED** (no native hosts).

## Phase 1 — Shared core extraction
- Keep `crates/core`, `crates/platform`, `crates/database` as canonical shared engine libraries.
- Add `event-engine`, `licensing-engine`, `correlation-engine`, `policy-engine`, `audit-engine`, `local-ai`, `intelligence-engine` with unit tests.
- Status: **VERIFIED** (unit tests pass; boundary test passes).

## Phase 2 — GuardPilot Advanced (standalone professional)
- Backend: monitoring, hunting, process tree, network analyzer, evidence explorer, timeline data, Rule Studio (custom + Sigma subset + YARA subset literal scan), cases/notes/links/HTML report export, local AI analyst with deterministic engine and optional local model.
- Frontend: ten-page dense workbench, built and embedded in debug Tauri build.
- Status: **VERIFIED (Windows, visual review)** — backend 7 unit tests pass, debug exe built, frontend typecheck/build passes, all ten pages visually reviewed at wide and narrow widths. Not verified: local model path with a real model, light theme, Delete case button clicked in the GUI, report export from the GUI.
- Not done in 0.1.0: threat-intel feed import, DNS source, PDF export, macOS/Linux builds (**NOT STARTED** / **BLOCKED**).

## Phase 3 — GuardPilot Fleet (self-hosted)
- Server: enrollment, mTLS, revocation, rotation, multi-org RBAC, policies, central events, cross-device correlation, approved remote actions, audit chain, reporting summary, console hosting.
- Agent: durable outbox, heartbeat, policies, local monitoring, limited remote actions.
- Console: ten pages, built.
- Deployment: Dockerfile, Compose, backup/restore documentation.
- Status: server and agent **VERIFIED** by integration tests and live checks on Windows; console **VERIFIED** by browser visual review on Windows (through a temporary local proxy; direct HTTPS URL checked with curl only; cookie-session change not re-viewed in a browser); login lockout, CSP/security headers and HttpOnly cookie session implemented and tested; Docker deployment **IMPLEMENTED / BLOCKED** for verification (no Docker daemon on host).

## Phase 4 — Freemium and local AI for Home
- [DONE, partly] Integrate `licensing-engine` into Home: free tier keeps genuine detection, live monitoring and essential actions; premium unlocks longer retention and 4 extra report types; critical findings are never suppressed.
- [DONE, not verified live] Optional local AI in Home behind explicit user choice: Settings offers deterministic or local-llm mode (Ollama or llama.cpp), Premium-gated; answers use the guarded prompt and fall back to the deterministic answer with a warning. Verified by unit tests and builds only; no real model run and no GUI review yet.
- Status: **IN DEVELOPMENT** (Home AI wiring done in code; real-model run and GUI review pending).

## Phase 5 — Production hardening
- Done so far: Fleet login lockout persisted in SQLite, CSP and security headers, HttpOnly cookie session, agent Windows service mode (`--service`, install/uninstall documented, verified live: service started, enrolled and sent heartbeats), automatic scheduled Fleet backups with pruning, Fleet server certificate renewal (startup check plus daily check; running listener needs a restart), TOTP MFA for Fleet accounts (setup, enable, disable, login code), Home local AI mode, CI workflow file (not run on GitHub yet).
- Signed installers/notarization, PostgreSQL adapter for Fleet, live certificate reload without restart, macOS/Linux native verification, ETW/Endpoint Security/eBPF event sources, unattended UAC validation, MFA recovery codes, SSO, Docker verification.
- Status: **IN DEVELOPMENT** (partly done).
