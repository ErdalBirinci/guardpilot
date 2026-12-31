# Release Checklist

Use this before publishing any product. Items marked [x] were done for the current internal state; most packaging/signing items remain open.

## Common

- [x] No private keys or secrets committed (boundary test checks key material).
- [x] Static boundary suite passes (`node tests/security/verify-boundaries.mjs`).
- [x] Shared and product crate unit tests pass (`cargo test --workspace` — run again before release).
- [x] Frontend builds pass for Home, Advanced, Fleet console.
- [ ] `cargo audit` and `npm audit` reviewed with no unaccepted high findings.
- [ ] `KNOWN_LIMITATIONS.md`, `DEVELOPMENT_STATUS.md`, `TEST_RESULTS.md` updated for the release.
- [ ] Temporary smoke artifacts under `target/` removed (`live-smoke.sh`, `fleet-live-*`).
- [x] Version numbers aligned in `Cargo.toml`, `tauri.conf.json`, `package.json` (all 0.1.0, checked 2026-12-31).

## GuardPilot Home

- [ ] Home UI tests and production build pass after monorepo move.
- [ ] Release build with installers (`npm run build:home`), NSIS installer produced.
- [ ] SHA-256 checksums recorded in `packaging/README.md`.
- [ ] Manual smoke: monitors active, one report generated, one quarantine + rollback.
- [ ] Code-sign and timestamp the installer before public distribution.
- [ ] macOS/Linux builds verified on native hosts (or release limited to Windows and say so).

## GuardPilot Advanced

- [x] Backend unit tests pass; TypeScript check and Vite build pass.
- [x] Debug desktop binary builds with embedded frontend (`npm run build:advanced:debug`).
- [x] Visual review of all ten pages with live data at wide and narrow widths, dark theme (light theme not viewed). Delete case action was added later and not clicked in the GUI.
- [ ] Release build with installers (`npm run build:advanced`); check bundle identifiers and icons.
- [ ] Test local AI with a real local model and with the runtime missing (fallback warning).
- [ ] Confirm reports folder, quarantine/evidence paths and data directory on a clean machine.
- [ ] Code-sign installers before distribution.

## GuardPilot Fleet

- [x] Server integration test and agent tests pass.
- [x] Console production build passes.
- [ ] Live smoke on target host: enroll a real agent, heartbeat, events, policy change, approved action, revoke, rotate.
- [x] Browser visual review of console pages and theme toggle (Windows; temporary plain-HTTP proxy; direct HTTPS URL not viewed in a browser, only checked with curl).
- [ ] Re-check the console in a browser after the HttpOnly cookie session change (login, page reload, sign out).
- [ ] Build and run `docker compose -f fleet/deployment/docker-compose.yml up --build`; verify volumes, env bootstrap, backup and restore steps. (Blocked on this host: Docker daemon not running.)
- [ ] Advisory: restrict admin port access with a reverse proxy or firewall. The server now sets CSP, HSTS, X-Content-Type-Options, X-Frame-Options and Referrer-Policy, and the console session uses an HttpOnly, Secure, SameSite=Strict cookie.
- [ ] Confirm CA/server certificate handling and document trust steps for operators.
- [ ] Rotate bootstrap admin password or create named users after first login.
- [ ] Decide whether remote elevated actions are supported in the release or documented as experimental.

## Honesty gate

- [ ] Every status doc lists what was not verified for this release.
- [ ] No claim of a feature that returns "unsupported" or relies on an unavailable sensor.
- [ ] Inactive sensors shown inactive; empty feeds shown as no coverage.
