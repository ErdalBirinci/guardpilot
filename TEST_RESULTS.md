# Test Results

Date: 2026-12-31. Host: Windows x64 (Git Bash). Only checks actually run are listed.

## Passed in this pass

| Check | Command | Result |
|---|---|---|
| Static security boundaries | `node tests/security/verify-boundaries.mjs` | 13 passed, 0 failed — CSP, capabilities, no HTTP crate in Home/Advanced, console single same-origin helper, no private keys, session auth on all Tauri commands |
| Advanced backend unit tests | `cargo test -p guardpilot-advanced --lib` | 7 passed, 0 failed (session enforcement, hunting + inferred provenance, Sigma/YARA subset + deterministic AI, cases/notes/links/report file, process/file rule kind matching, evidence listing reads event title from payload and marks removed events, delete_case removes notes and links in one transaction, keeps stored events, rejects unknown id) |
| Fleet server end-to-end | `cargo test -p guardpilot-fleet-server --test integration` | 1 passed, 0 failed, 6.16 s — real spawned server binary: enrollment and single-use token, mTLS enforcement, forced device identity, heartbeat/compliance drift, event ingestion and validation rejection, cross-device correlation incident, policy save/version/assign/delivery, stale heartbeat, RBAC/self-approval block, policy action gate, agent action pull/result, spoofed result 403, multi-org isolation 403s, revocation, certificate rotation, report/overview counts, audit chain valid for all orgs. A second integration test covers the HttpOnly cookie session (cookie-only `/api/me`, logout revokes token and clears cookie), CSP/HSTS/nosniff/DENY/no-store headers, and login lockout (4×401, 5th and 6th = 429; other accounts unaffected). Unit tests: 2 passed (LoginGuard window logic, cookie parsing). Live curl check on the built server over direct HTTPS: console 200 with CSP/HSTS/nosniff/DENY/Referrer-Policy/Permissions-Policy, JS asset 200, login Set-Cookie `HttpOnly; Secure; SameSite=Strict; Max-Age=43200`, `/api/me` with cookie only 200, 5 bad logins for one email ended in 429 |
| Advanced UI build | `npm --prefix apps/advanced/ui run build` | tsc + Vite build passed (229.24 kB JS / 21.67 kB CSS) |
| Advanced debug desktop binary | Tauri CLI `build --debug --no-bundle` from `apps/advanced/desktop` | Built `target/debug/guardpilot-advanced.exe` with embedded frontend; rebuilt after the Cases Delete case action and the grid fixes (exit 0). The Delete case button was not clicked in the rebuilt exe |
| Fleet console build | `npm --prefix apps/fleet-console/ui run build` | Built `dist/` (tsc + Vite, 213.35 kB JS / 17.65 kB CSS) |
| Fleet console visual review | Real `guardpilot-fleet-server.exe` with `FLEET_CONSOLE_DIST=apps/fleet-console/ui/dist` on a fresh temp data dir, real enrolled agent, admin console opened in the preview browser through a temporary plain-HTTP proxy (8080 → 8443, self-signed cert rejected by the preview browser) at 1440×900 and 390×844 | All nine pages viewed (Overview, Endpoints, Incidents, Events, Policies, Response, Enrollment, Audit, Access). Real flow: UI-created token → agent enrolled (`dev-75832bd73669`), Overview/Endpoints populated, policy edited to v3, owner requested `quarantine_file` and `block_app`, admin2 approved both; `quarantine_file` EXECUTED (file moved to agent quarantine), `block_app` FAILED with honest reason; Audit showed "Chain verified for 1 organization chain(s)" with action.requested/approved/result rows. Issues found and fixed: (1) agent posted action results to `/agent/actions/{id}` instead of `/agent/actions/{id}/result`, so actions stayed APPROVED — fixed in `fleet/agent/src/lib.rs`; (2) login response lacked `org_name` — added in `fleet/server/src/api.rs`; (3) narrow-width grids let cards overflow (Overview 578 px at 390 px) — added `grid-cols-1` and `min-w-0` in `apps/fleet-console/ui/src/App.tsx`; all nine pages now fit 390 px; (4) Audit (1447 px) and Enrollment tables hid columns at 1440 — tightened cells, both fit the card; (5) Overview trend buckets were labelled with the window start day — now labelled with the end day; (6) `window.prompt` for approve/reject and device revoke is blocked in some embedded browsers — replaced with inline forms; inline reject with note verified end-to-end. Light theme viewed on Events and toggled back. After the UI rebuild and server restart, the 390 px width of every page and the 1440 px Audit/Enrollment tables were re-measured and pass. Not exercised: device revoke inline form (only device would be revoked), non-empty incident detail (clean host yields no cross-device incidents), direct HTTPS console URL.
| Advanced GUI review (all pages) | Launched rebuilt `target/debug/guardpilot-advanced.exe` and inspected every page with UI Automation + screenshots at maximized (wide) and restored (~1016 CSS px, narrow) sizes | Workbench, Threat Hunt, Process Tree, Network, Evidence, Timeline, Rule Studio, Cases, AI Analyst and Settings viewed against real stored data (~900 events, 300 evidence rows, 340+ processes, ~150 sockets; sensors ACTIVE). Issues found and fixed: Evidence query used a non-existent `events.title` column (now reads `json_extract(ev.payload_json, '$.title')`; page listed 300 rows); card header actions clipped at narrow width (now wrap); narrow-width grids let wide tables widen the page (now `grid-cols-1`, tables scroll inside their card); Timeline time column wrapped "AM" (now 92px, nowrap); Timeline showed an empty-filter message while loading (now shows Loading…); long Evidence values had no height bound (now clamped to 3 lines, full value in tooltip). Cases: a real case was created and opened (summary, badges, notes, linked events shown); AI Analyst deterministic analysis ran on stored events. Not verified: live local-LLM generation, case report export file from the GUI. App closed after the check. |
| Home license unit tests | `cargo test -p guardpilot` | 3 passed, 0 failed — free plan keeps critical alerts/actions and 5 report kinds, invalid/expired license falls back to free with protection intact, valid premium unlocks extra report kinds and longer retention |
| Home web tests | `npm --prefix apps/home/ui run test` | 18 passed (format + api tests) |
| Home UI build | `npm --prefix apps/home/ui run build` | Passed (355.57 kB JS / 44.67 kB CSS) |
| Full Rust workspace | `cargo test --workspace` | Exit 0. All suites pass, including 43 Home core tests, 8/7/6/5/4/3/3/1 test suites across shared crates, Advanced (7), Fleet agent (7), Fleet server unit (2) and Fleet integration (2). |

## Next-steps round live checks (2026-12-31)

| Check | Method | Result |
|---|---|---|
| CI workflow first run | GitHub Actions run 52970554337 on `windows-latest` for commit `34bc16f` | Success: all steps passed (install, UI builds, `npm run check`) |
| Home release installer | `GuardPilot-Home_0.1.0_x64-setup.exe /S` (the file from the `v0.1.0` release); opened the installed `%LOCALAPPDATA%\GuardPilot\guardpilot.exe` and viewed it with UI Automation and screenshots | Install exit 0; window title `GuardPilot`, responding; Applications page (154 apps, 5/5 monitors active), Settings AI card (`Runtime found - Local Ollama CLI found`), Security Assistant page all render. Fleet chip in the sidebar was not clicked |
| Home local AI with real Ollama | Temporary example calling `guardpilot_local_ai::generate_explanation` (same function `assistant_ask` uses) with `qwen3:4b-instruct-2507-q4_K_M`, mode `local-llm` | `provider=ollama`, `used_fallback=false`, plain-language answer with no invented facts. Example file removed after the check |
| Fleet lockout across a real restart | Built `guardpilot-fleet-server.exe` on a fresh temp data folder: 5 wrong logins → 401×4 then 429; server killed; server started again on the same data folder → wrong password 429, correct password 429 | Lockout persisted through the restart |
| Fleet startup backup | Same server run with default 24 h interval | `fleet: backup created at .../data/backups/backup-20261231-131155` at startup. The later scheduled tick was not waited for |
| Fleet MFA in a browser | Real server + console `dist` through a temporary plain-HTTP proxy; owner account; TOTP code computed locally from the shown base32 secret | Account page shows status DISABLED, Start setup shows otpauth link and secret; Enable two-factor with a real code → status ENABLED; Sign out → sign in → `Verification code` field appears → fresh code accepted → Overview loads. Proxy, temp data folder and script removed after the check |
| Service test folder cleanup | Elevated PowerShell `Remove-Item -Recurse -Force 'C:\ProgramData\GuardPilotSvcTest'` | Folder removed (path no longer exists) |

Blocked on this host: code-signed installers (no certificate), Docker Compose run (Docker Client present, daemon not running), macOS/Linux build (no host or target), payment checkout (no payment provider account; product decision).

## Passed earlier in this task (not repeated after last edits unless noted)

- Shared crate tests: `event-engine` 4, `licensing-engine` 4, `correlation-engine` 3, `policy-engine` 3, `audit-engine` 3, `local-ai` 5, `intelligence-engine` 5 — all passed.
- Fleet agent tests: 7 passed (outbox durability/dedupe/trim, quarantine success + system path refusal, unsupported actions honest failure, real monitor truthfulness, disabled sensors inactive, file baseline benign/modified exe).
- Live Fleet smoke on Windows: server started with bootstrap owner, console `/` returned 200 HTML, real agent enrolled via CSR, ran one cycle with 3 active sensors (endpoint/network/file), heartbeat compliant, 92 info events stored, overview showed 1 endpoint online/protected/compliant.
- Home: `cargo check -p guardpilot` passed after monorepo path fix; `npm --prefix apps/home/ui run test:security` passed 12/12 (superseded by the 13/13 boundary run and the 18/18 UI test run listed above).

## Not run / not verified

- Advanced: all ten pages were visually reviewed in the dark theme; light theme was not viewed; local LLM with a real model was not run; Delete case button and report export were not exercised from the GUI.
- Fleet console: not viewed in a browser after the switch to the HttpOnly cookie session (server flow covered by integration test and curl); direct HTTPS in a normal browser, device revoke form and non-empty incident detail not exercised.
- Docker daemon was not running on this host, so the Compose deployment was not started.
- No code-signing certificate is configured, so installers were not signed; `cargo audit` is not installed on this host, so dependency audits were not run.
- Docker Compose build/run.
- macOS/Linux builds and tests.
- Unattended UAC elevation for agent firewall action.
- No live malware, exploit or destructive payload was used. All scenarios are benign and synthetic.

## Next-steps round (2026-12-31)

| Check | Command / setup | Result |
|---|---|---|
| Full workspace check | `npm run check` | Exit 0: all Rust workspace tests (Fleet server 19 unit + 3 integration, Fleet agent 7, Home 7, shared crates), Home web tests 18, boundary checks 13/13, three UI builds (Home, Advanced, Fleet console) passed |
| Fleet agent Windows service live check | Fresh Fleet server on a temp data dir; test service `GuardPilotFleetAgent` created with the documented `binPath` (`--service`) and `Environment` value; `sc.exe start` | Service reached `RUNNING`; `service.log` showed enrollment as `dev-ccc0d4b3e04e`; `/api/devices` showed the device `online: true` and `last_seen_at` advanced over time (heartbeats received); service stopped and `sc.exe delete` removed it; temp data folder removed |
| Fleet backups | Unit tests in `fleet/server/src/backup.rs`; startup smoke by subagent | 5 backup unit tests pass; smoke server created `backups/backup-YYYYMMDD-HHMMSS/` with `fleet.db` and `tls/` files; temp folder removed |
| Fleet cert renewal | Unit tests in `fleet/server/src/tls.rs` | 3 tests pass (expiry helper, renewal window, renewal keeps the CA); live renewal of a running listener not run |
| Fleet lockout + TOTP MFA | Unit tests in `fleet/server/src/api.rs` / `mfa.rs` and integration test `fleet_totp_mfa_setup_login_and_disable` | Pass as part of the 19 unit + 3 integration Fleet server tests; lockout persistence proven by reopening the SQLite file in a test, not by a live server restart |
| Home local AI | `cargo test -p guardpilot`, `npm --prefix apps/home/ui run test`, `npm --prefix apps/home/ui run build` | 7 Rust tests (4 new), 18 web tests, UI build pass. No run with a real Ollama model and no GUI view |
| Docker Compose syntax | `FLEET_ADMIN_EMAIL=... FLEET_ADMIN_PASSWORD=... docker compose -f fleet/deployment/docker-compose.yml config` | Syntax valid with placeholder env vars; Docker daemon is not running on this host, so the stack was not started |
| CI workflow | `.github/workflows/ci.yml` added | Not run on GitHub yet; it runs the same commands that pass locally |

Not done in this round: macOS/Linux builds (only the Windows Rust target is installed), Docker run, direct browser review of the new Fleet Account/MFA screens, signed installers, Advanced GUI review, unattended UAC firewall action.
