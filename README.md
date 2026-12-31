# GuardPilot

**One Core. Three Products.**

GuardPilot is a local-first, cross-platform security ecosystem built on one shared Rust security core. Everything it knows stays on the computer where it runs unless you run Fleet, which you host yourself.

- Product page (GitHub Pages): <https://erdalbirinci.github.io/guardpilot/>
- Source repository: <https://github.com/ErdalBirinci/guardpilot>
- License: [MIT](LICENSE)

| Product | What it is | State |
|---|---|---|
| **GuardPilot Home** (`apps/home`) | Consumer desktop app (Tauri 2 + React). Live network, endpoint processes, file integrity, vulnerabilities, privacy, security health, timeline, assistant, approval-based protection center, reports, signed feeds, offline licensing. | v0.1.0, verified on Windows. Free plan keeps detection, live monitoring, critical alerts, protection actions and 5 report types; Premium adds longer retention and 4 extra report types. Local AI is wired into the Home assistant as an optional Premium mode (deterministic, or a local Ollama/llama.cpp model with guarded prompts and honest fallback). The local-model path was run once with a real Ollama model; the installed GUI was viewed on Windows. |
| **GuardPilot Advanced** (`apps/advanced`) | Standalone professional workbench (Tauri 2 + React). Threat hunting, process tree, network analyzer, evidence explorer, timeline, Rule Studio (custom rules, Sigma subset, YARA subset literal scan), cases with notes/links/HTML reports, local AI analyst. | Backend tested, UI built and embedded in a debug desktop binary. GUI and real local-model path not yet visually verified. |
| **GuardPilot Fleet** (`fleet/*`, `apps/fleet-console`) | Self-hosted server + endpoint agent + web console. Enrollment tokens, mTLS, revocation/rotation, multi-org RBAC, policies, central events, cross-device correlation, approved remote actions, hash-chained audit, reporting. | Server and agent verified by integration tests and live smoke on Windows. Console pages visually reviewed in a browser on Windows through a temporary local proxy; direct HTTPS URL and macOS/Linux rendering not reviewed. Docker files written, not verified. |

> **Honest status.** Windows is the only verified host. macOS/Linux adapters exist but were not compiled or tested. No live malware is used in tests. Read `DEVELOPMENT_STATUS.md` and `KNOWN_LIMITATIONS.md` before relying on any feature.

## Download

All releases: <https://github.com/ErdalBirinci/guardpilot/releases/latest>

| Product | File | Link |
|---|---|---|
| **GuardPilot Home** | `GuardPilot-Home_0.1.0_x64-setup.exe` (installer) | <https://github.com/ErdalBirinci/guardpilot/releases/latest/download/GuardPilot-Home_0.1.0_x64-setup.exe> |
| **GuardPilot Advanced** | `GuardPilot-Advanced_0.1.0_x64-setup.exe` (installer) | <https://github.com/ErdalBirinci/guardpilot/releases/latest/download/GuardPilot-Advanced_0.1.0_x64-setup.exe> |
| **GuardPilot Fleet** | `GuardPilot-Fleet_0.1.0_windows-x64.zip` (server, agent, console, Docker files, `README.txt`) | <https://github.com/ErdalBirinci/guardpilot/releases/latest/download/GuardPilot-Fleet_0.1.0_windows-x64.zip> |

- The builds are for **Windows x64** only. macOS and Linux are not built or tested.
- The builds are **not code-signed**. Windows SmartScreen can show a warning. Choose "More info", then "Run anyway".
- Payment is not active yet. All three downloads are free for now.
- These are development builds. Read `KNOWN_LIMITATIONS.md` before you use them.

## Repository layout

```
apps/home/{desktop,ui}             Home Tauri app + React UI
apps/advanced/{desktop,ui}         Advanced Tauri app + React UI
apps/fleet-console/{web,ui}        Fleet console (UI; `web/` reserved for server-side assets)
crates/core                        Detection, risk, explanation, threat-intel verification, health, PDF
crates/platform                    OS adapters (Windows verified; macOS/Linux source only)
crates/database                    SQLite storage for Home
crates/event-engine                Canonical event schema v1.0.0
crates/licensing-engine            Offline Ed25519 licenses, free/premium entitlements
crates/correlation-engine          Cross-device correlation
crates/policy-engine               Fleet policy validation/hash/compliance
crates/audit-engine                Hash-chained audit trail
crates/local-ai                    Local AI provider abstraction, guarded prompts, deterministic fallback
crates/intelligence-engine         Custom rules, Sigma subset, YARA subset
fleet/server                       Fleet server (axum + rustls, SQLite)
fleet/agent                        Fleet endpoint agent (durable outbox, mTLS)
fleet/deployment                   Dockerfile, docker-compose.yml, backup/restore docs
shared/                            Canonical event JSON schema, shared design notes
rules/                             Home detection rules and signed starter feeds
platforms/                         Platform notes
tests/                             Test map + static boundary checks
docs/                              Detailed Home documentation
```

## Quick start

Prerequisites: Node.js 20+, Rust stable (MSVC on Windows), Tauri 2 prerequisites. See `docs/` for Home details.

```bash
npm install --prefix apps/home/ui
npm install --prefix apps/advanced/ui
npm install --prefix apps/fleet-console/ui

npm run check            # Rust workspace tests + Home web tests + boundary checks + all three UI builds
npm run dev:home         # Home in development
npm run dev:advanced     # Advanced in development (port 1421)

# Advanced debug desktop build (embedded frontend)
npm run build:advanced:debug

# Fleet server (build console first)
npm run build:web:fleet
cargo build --release -p guardpilot-fleet-server
FLEET_DATA_DIR=./fleet-data FLEET_ADMIN_EMAIL=admin@example.com FLEET_ADMIN_PASSWORD='long-password' \
FLEET_CONSOLE_DIST=apps/fleet-console/ui/dist target/release/guardpilot-fleet-server
```

Fleet with Docker and backup/restore: `fleet/deployment/README.md`.

## Documentation

Ecosystem:
- [LICENSE](LICENSE) — MIT license text
- [MASTER_ARCHITECTURE.md](MASTER_ARCHITECTURE.md) — architecture, shared engine mapping, trust boundaries
- [PRODUCT_ROADMAP.md](PRODUCT_ROADMAP.md) — phases and status
- [CORE_MODULE_STATUS.md](CORE_MODULE_STATUS.md) — module status with evidence
- [PLATFORM_COMPATIBILITY.md](PLATFORM_COMPATIBILITY.md) — per-OS capability state
- [SECURITY_THREAT_MODEL.md](SECURITY_THREAT_MODEL.md) — assets, threats, mitigations, residual risk
- [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) — Home, Advanced, Fleet, agent storage
- [API_CONTRACTS.md](API_CONTRACTS.md) — canonical event, Advanced IPC, Fleet management and agent APIs, local AI contract
- [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) — verified / unverified / continuation steps
- [TEST_RESULTS.md](TEST_RESULTS.md) — what ran and what did not
- [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)
- [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)

Home detail (existing): `docs/architecture/overview.md`, `docs/architecture/database.md`, `docs/platform-support/matrix.md`, `docs/detection-rules.md`, `docs/risk-scoring.md`, `docs/scoring-methodology.md`, `docs/explanation-engine.md`, `docs/threat-intelligence.md`, `docs/response-and-remediation.md`, `docs/reports.md`, `docs/privacy/privacy.md`, `docs/threat-model/threat-model.md`, `docs/installation.md`, `docs/troubleshooting.md`, `docs/developer-guide.md`, `docs/build-and-release.md`. Note: some older docs still use pre-monorepo paths (`apps/desktop`, `src-tauri`).

## GuardPilot Home v0.1.0 details

- **No fabricated data.** When a sensor, feed or check is unavailable, Home says so and lowers the score. An empty vulnerability feed scores as no coverage.
- **Snapshot-based monitoring.** Process/network sensors poll at 0.6–6 s depending on intensity. Short-lived events can be missed; ETW/eBPF/auditd/Endpoint Security are not connected.
- **Windows-only response actions** for firewall blocks; other platforms report them unavailable. Feed rollback is manual (re-import the old signed file).
- **Privacy coverage is Windows-only** (last-use camera/microphone timestamps, not live events).
- **Home licensing is offline and enforced for report types and retention**: free keeps detection, live monitoring, critical alerts, protection actions and 5 report types; premium unlocks longer retention and 4 extra report types. Local AI is available in the Home assistant as an optional Premium mode: deterministic answers stay the default, and a local Ollama or llama.cpp model can be selected in Settings. A real Ollama run of the library function passed and the installed GUI shows the AI card; switching the assistant to a local model inside the GUI (Premium) was not tried.
- Validation ran on Windows x64 only; macOS and Linux were not built or tested.
- Home's Windows NSIS installer from the earlier release is under `target/release/bundle/nsis/`; rebuild with `npm run build:home`. Packaging notes: `packaging/README.md`.
