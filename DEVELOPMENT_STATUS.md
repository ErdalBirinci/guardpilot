# Development Status

Updated: 2026-12-31. Host: Windows x64, Rust 1.100.1, Node 24.22.3. No macOS/Linux host available.

## What is complete and verified on this host

| Area | Status | Evidence |
|---|---|---|
| Shared crates | VERIFIED | `event-engine` 4, `licensing-engine` 4, `correlation-engine` 3, `policy-engine` 3, `audit-engine` 3, `local-ai` 5, `intelligence-engine` 5 tests pass |
| Home builds + tests | VERIFIED | `cargo check -p guardpilot` passed after monorepo move; Home UI unit tests 18/18 pass (`npm --prefix apps/home/ui run test`); Home UI build passes (`npm --prefix apps/home/ui run build`); boundary script 13/13 |
| Advanced backend | VERIFIED (unit) | `cargo test -p guardpilot-advanced --lib`: 7/7 pass (includes case delete: notes and event links removed, stored events kept) |
| Advanced UI | VERIFIED (Windows visual review) | `npm run build` succeeds (tsc + Vite); all ten pages visually reviewed live against real data at wide and narrow widths; issues found were fixed (Evidence SQL title lookup, card header wrap, narrow grid overflow, Timeline time wrap and loading state, Evidence row clamp); Cases page: inline-confirmed Delete case action added (tested by unit test, not clicked in the GUI) |
| Advanced desktop binary | IMPLEMENTED (built) | `target/debug/guardpilot-advanced.exe` built with embedded frontend via Tauri CLI `--debug --no-bundle` |
| Fleet server | VERIFIED | Integration tests pass (real spawned binary): end-to-end enrollment, mTLS, RBAC, isolation, correlation, policies, actions, rotation, audit; plus cookie session, security headers and login lockout test. 2 unit tests pass. Live curl check over direct HTTPS: console 200 with CSP/HSTS/nosniff/DENY headers, HttpOnly Secure SameSite=Strict cookie login, `/api/me` with cookie only, 5th bad login returns 429. Login lockout is in memory and resets on server restart |
| Fleet agent | VERIFIED | 7/7 tests pass (outbox, quarantine, unsupported actions, truthfulness, baseline) |
| Fleet console UI | VERIFIED (Windows visual review; cookie-session change not re-viewed) | `npm run build` succeeds; all nine pages reviewed in a browser against the real server with a real enrolled agent, events, policy changes and approved actions; issues fixed (agent action-result route, login `org_name`, narrow grid overflow, wide Audit/Enrollment tables, overview trend day label, inline forms replace `window.prompt`). Session moved from `localStorage` to an HttpOnly cookie after the visual review; the console was not viewed in a browser after that change (server side covered by the integration test) |
| Fleet deployment files | IMPLEMENTED / BLOCKED verification | Dockerfile, Compose, `.env.example`, backup/restore docs written; Docker not available to test |
| Shared schema + platform notes | IMPLEMENTED | `shared/event-schemas/canonical-event.v1.schema.json`, `shared/README.md`, `platforms/README.md` |

## Not done or not fully verified

| Item | Status | Continuation steps |
|---|---|---|
| Home freemium/licensing integration | IMPLEMENTED (partly) | `licensing-engine` is wired into Home: offline license verify from `<data>/license.json`, `get_license` / `install_license` / `remove_license` commands, Settings → License and plan UI, premium report types and retention cap enforced, 3 Home license unit tests pass. `local_ai_available` and `extended_insights` are exposed but not tied to a feature yet. Home GUI not visually re-checked. |
| Home optional local AI wiring | NOT STARTED | Wire `local-ai` to Home assistant behind explicit opt-in; default stays deterministic; add boundary-test allowlist entry if Cargo changes. |
| Advanced GUI live check | DONE (visual review) | All ten pages visually reviewed live on Windows at wide and narrow widths (see Advanced UI row). Delete case action added later: backend tested by unit test, button not clicked in the GUI. |
| Advanced local LLM path | NOT VERIFIED | Install Ollama with a local model, set mode `local-llm`, confirm answer prose and fallback warning. |
| Fleet console visual review | PARTIAL | Nine pages reviewed on Windows dark theme (light theme viewed on Events). The preview browser rejected the self-signed TLS certificate, so pages were viewed through a temporary local plain-HTTP proxy to the real server. Direct HTTPS was checked with curl only (200, headers, cookie login). Not exercised: the console in a normal browser over direct HTTPS (including after the cookie-session change), device revoke inline form, non-empty incident detail. |
| Docker Compose | NOT VERIFIED | On a host with Docker: `docker compose -f fleet/deployment/docker-compose.yml up --build`, verify console and agent enrollment; fix Dockerfile issues if any. |
| Fleet agent elevated actions | NOT VERIFIED unattended | Test `block_destination` on an elevated agent and as a service; verify firewall rule via `netsh advfirewall`.
| Fleet agent Windows service mode | IMPLEMENTED / NOT VERIFIED live | `--service` runs the agent under the Windows service control manager (service `GuardPilotFleetAgent`), reports state, and stops cleanly on stop/shutdown through a stop flag checked between cycles. Install and uninstall steps are in `fleet/deployment/README.md`. Agent builds; 7 agent tests pass. Live service install, enrollment and heartbeat check was blocked: the administrator prompt timed out twice. The test service entry (`GuardPilotFleetAgent`) and `C:\ProgramData\GuardPilotSvcTest` were removed later. |
| macOS / Linux | BLOCKED | Build and test on native hosts; validate platform adapters and Tauri bundles. |
| Fleet PostgreSQL adapter | NOT STARTED | Replace rusqlite layer with SQLx Postgres behind the same repository functions. |
| Home README/docs path cleanup | PARTIAL | Root README updated for three products; older files under `docs/` still reference `apps/desktop` paths in places. |
| Cleanup | DONE (partly) | Temporary smoke artifacts under `target/` (`live-smoke.sh`, `fleet-live-*`) were removed. The two Advanced test cases in the local dev data were deleted; the dev data store itself (events, evidence) remains and must be removed before release. |
| Fleet production hardening | PARTIAL | Done: login lockout after 5 failures per email (15-minute sliding window, in memory), CSP and security headers on console and API, HttpOnly/Secure/SameSite=Strict session cookie for the console, no-store on API. Remaining: MFA/SSO, persistent lockout across restarts, per-IP throttling, automatic server certificate renewal, signed installers. |

## Repo facts for the next developer

- Workspace root `Cargo.toml` lists all crates, `fleet/server`, `fleet/agent`, `apps/advanced/desktop/src-tauri`.
- Advanced Tauri CLI must run from `apps/advanced/desktop`: `../ui/node_modules/.bin/tauri build --config src-tauri/tauri.conf.json --debug --no-bundle` (the CLI does not find a config specified from repo root; `beforeBuildCommand` uses `npm --prefix ../ui`).
- Fleet server bootstrap env: `FLEET_DATA_DIR`, `FLEET_ADMIN_BIND`, `FLEET_AGENT_BIND`, `FLEET_ADMIN_EMAIL`, `FLEET_ADMIN_PASSWORD`, `FLEET_ORG_NAME`, `FLEET_CONSOLE_DIST`.
- Agent env: `FLEET_AGENT_DATA_DIR`, `FLEET_CA_CERT`, `FLEET_ADMIN_URL`, `FLEET_AGENT_URL`, `FLEET_ENROLL_TOKEN`, `FLEET_AGENT_ONCE`.
- Test temp dirs: Fleet integration test uses `std::env::temp_dir()` with pid+nanos; safe to delete.
- No git repository exists in this workspace, so there is no commit history to rely on.
