# GuardPilot Master Architecture

**One Core. Three Products.** One shared Rust security engine; three independently buildable products.

```
apps/
  home/{desktop,ui}                 GuardPilot Home — consumer desktop app (Tauri 2 + React)
  advanced/{desktop,ui}             GuardPilot Advanced — standalone professional workbench (Tauri 2 + React)
  fleet-console/{web,ui}            GuardPilot Fleet Console — self-hosted web console (React, served by fleet server)
crates/
  core  platform  database          Canonical shared engine libraries (see mapping below)
  event-engine                      Canonical event schema v1.0.0, normalization, validation
  licensing-engine                  Offline Ed25519 license verification, free/premium entitlements
  correlation-engine                Cross-device correlation rules (Fleet)
  policy-engine                     Policy validation, hashing, compliance evaluation (Fleet)
  audit-engine                      Tamper-evident hash-chained audit log
  local-ai                          Local AI provider abstraction, guarded prompts, deterministic fallback
  intelligence-engine               Custom rules, Sigma subset import, YARA subset parsing/scanning
fleet/
  server/                           axum 0.8 management API + mTLS agent API, SQLite
  agent/                            Endpoint agent: local monitoring, durable outbox, remote actions
  deployment/                       Dockerfile, docker-compose.yml, backup/restore guide
shared/
  event-schemas/                    JSON Schema for the canonical event
rules/                              Home detection rules and signed starter feeds
platforms/                          Platform notes and capability summary
tests/security/                     Static boundary checks
docs/                               Home product documentation (detailed)
```

## Shared engine mapping

| Requested engine | Implementation |
|---|---|
| Detection, Risk, Explanation, Threat Intelligence, Health | `crates/core` |
| Platform / Network / Endpoint / File Integrity | `crates/platform` |
| Storage | `crates/database` |
| Event engine | `crates/event-engine` |
| Licensing engine | `crates/licensing-engine` |
| Correlation engine | `crates/correlation-engine` |
| Policy engine | `crates/policy-engine` |
| Audit engine | `crates/audit-engine` |
| Local AI | `crates/local-ai` |
| Intelligence / rule engine | `crates/intelligence-engine` |

Thin facade crates were not created. The table above is the canonical mapping and is repeated in `CORE_MODULE_STATUS.md`.

## GuardPilot Home

- Existing v0.1.0 consumer Tauri app. Local SQLite database, five monitors, 19 detection rules, risk/confidence scoring, health score, timeline, assistant, approval-based response actions, reports, signed feed import.
- Uses `crates/core`, `crates/platform`, `crates/database`. It has no HTTP client and no account.
- Home integrates `licensing-engine` for offline license checks (Settings → License). Free keeps detection, live monitoring, protection actions and 5 report types; premium unlocks longer retention and 4 extra report types. Critical alerts are never gated. Optional local-AI wiring is **not integrated** in Home yet. See `DEVELOPMENT_STATUS.md`.

## GuardPilot Advanced

- Standalone Tauri 2 app, identifier `com.guardpilot.advanced`, own SQLite DB (`advanced.db`) in the Tauri app data directory.
- Local IPC session token from `bootstrap`; every other command checks it. The static boundary test enforces this.
- Background thread every 5 s: collects processes, connections, and executable metadata through `crates/platform`; runs Home detection rules from `crates/core`; stores canonical events and evidence references; keeps snapshots for Process Tree and Network views; evaluates enabled custom rules (`crates/intelligence-engine`) and emits inferred `rule_match` events (deduplicated per rule + source event); evaluates enabled YARA-subset rules against changed/new executables in protected paths when file data is available.
- Commands: workbench overview, hunt (`hunt_events`, `event_detail`), process tree, network snapshot, evidence explorer, saved queries, Rule Studio (CRUD, test against one event, Sigma import, YARA import/toggle/delete/scan), Cases (create, status, notes, link/unlink events, HTML report export), local AI analyst (status/config/analyze).
- Event scope in AI: selected event IDs or the newest 60 stored events. The local model can only rewrite the answer prose; facts, evidence, classifications and risk values come from the deterministic engine. Prompt injection text from events is inside a guarded data block and neutralized.
- No network client is compiled into Advanced. Telemetry is off. AI uses a locally installed `ollama` CLI or a user-configured local `llama.cpp`-compatible executable; otherwise deterministic mode.
- Known gap: no DNS source, no Home threat-intel feed import, no PDF export in Advanced 0.1.0.

## GuardPilot Fleet

### Server (`fleet/server`)

- Single Rust binary with two HTTPS listeners:
  - Admin/console API on `FLEET_ADMIN_BIND` (default `127.0.0.1:8443`): JSON API under `/api/*`, static console from `FLEET_CONSOLE_DIST` on `/`, SPA fallback.
  - Agent API on `FLEET_AGENT_BIND` (default `127.0.0.1:8444`): `POST /api/enroll` (token + CSR, no client cert) and `/agent/*` routes that require a valid client certificate.
- TLS: `rustls` 0.23 (ring provider) with a custom hyper accept loop (`fleet/server/src/serve.rs`) so the client certificate CN and SHA-256 fingerprint are available to handlers. First start generates a local CA and server certificate with `rcgen` under `<data>/tls/`.
- Agent identity: on enrollment the server validates the CSR proof-of-possession, re-signs the public key with server-chosen parameters and `CN=device_id`, stores the certificate fingerprint and expiry, and returns the certificate plus CA. The agent cannot choose its own identity.
- Auth: Argon2 password hashes, bearer session tokens stored only as SHA-256 hashes, constant-time-ish token lookup by hash, logout deletes the session. Bootstrap creates the first org/owner from environment variables on first run.
- RBAC: `viewer` < `analyst` < `admin` < `owner`, plus `is_platform_admin`. Reads are scoped to the caller's organization unless the caller is a platform admin and omits `org_id`. Writes default to the caller's org.
- Enrollment tokens: random, stored hashed, single-use (conditional update wins before device creation), expiring, per-org, revocable/listed.
- Device revocation: marks the device revoked, adds the certificate fingerprint to `revoked_certs`; the mTLS listener rejects revoked/expired/unknown certificates. Rotation: agent calls `/agent/rotate` with a new CSR; the old fingerprint is revoked and the new one replaces it.
- Policies: JSON policy document validated by `policy-engine` (interval, profile, retention, protected paths, allowed actions), versioned with a SHA-256 hash, assignable to a device; delivered on heartbeat; compliance drift is computed by `policy-engine` and shown as non-compliant.
- Events: agents push batches of canonical events; the server validates each with `event-engine` and rejects invalid items without dropping the batch silently. Cross-device correlation (`correlation-engine`, rule `CORR-CROSS-001`) creates an incident when ≥2 devices show linked SUSPICIOUS/MALICIOUS activity.
- Approved remote actions: `analyst`+ requests an action (`block_destination`, `block_app`, `disable_startup`, `quarantine_file`), `admin`+ approves or rejects, requester cannot approve their own request (403), policy allowed-actions gate applies. Approved actions are pulled by the agent and results posted back; spoofed results (wrong device) get 403.
- Audit: per-org SHA-256 hash chain (`audit-engine`); platform admins can verify every chain. Reports: JSON summary per org/all orgs and overview counts via `/api/reports/summary` and `/api/overview`.
- Storage: SQLite (`fleet.db`, WAL) via rusqlite behind a mutex. PostgreSQL is designed only in docs; no adapter exists.

### Agent (`fleet/agent`)

- Rust binary using the shared crates. Data dir via `FLEET_AGENT_DATA_DIR`.
- Enrollment via `FLEET_ENROLL_TOKEN` + `FLEET_ADMIN_URL`; agent key and CSR generated locally; certificate/key/CA saved under the data dir. Runtime config uses `FLEET_CA_CERT` and `FLEET_AGENT_URL`.
- Local monitoring cycle: processes, connections, protection for policy paths or platform default paths (file baseline check). Disabled/unavailable sensors are reported inactive. Findings become canonical events.
- Durable outbox: SQLite `outbox.db`; events are batched, sent with mTLS, deleted only after server ack; duplicate event IDs are deduped; old rows are trimmed. Agents queue events while offline and still protect locally.
- Heartbeat: sensors, compliance report, protected paths. Pulls assigned policy and approved actions.
- Actions: `block_destination` (IP only; Windows elevated firewall rule with verification) and `quarantine_file` (move into the agent quarantine directory with a manifest). `block_app`, `disable_startup` and domain blocking fail honestly as unsupported. Elevation/UAC prompts when running unelevated are not verified unattended.

### Console (`apps/fleet-console/ui`)

- React + Vite + Tailwind v4 SPA. Single fetch helper (`src/lib/api.ts`): same-origin `/api`, bearer token in memory/session storage. Pages: Overview, Endpoints (+detail/revoke), Incidents (+triage), Events, Policies (edit/save/assign), Response (request/approve/reject), Enrollment, Audit (verify), Access (orgs/users).
- Served by the Fleet server binary from `dist/`. Built successfully and visually reviewed in a browser on Windows (all nine pages, dark theme; light theme on Events), using a temporary plain-HTTP review proxy in front of the real server. Layout and behavior issues found were fixed.

## Event schema and provenance

Canonical event v1.0.0 is defined in `crates/event-engine` and documented as JSON Schema in `shared/event-schemas/canonical-event.v1.schema.json`. `provenance` is `observed` (read from the OS) or `inferred` (rule/correlation). Optional fields are nullable or omitted. Rule matches are new events that reference the observed event; they never overwrite it.

## Trust boundaries

- Home and Advanced: local-only desktop apps with a local session token between UI and Rust; no network client. CSP restricts scripts to self and blocks remote connections.
- Fleet: agents authenticate with client certificates issued by the fleet CA; the management API uses bearer sessions; the console is same-origin. Network exposure is expected for Fleet only.
- Local AI: untrusted event text is placed in a guarded, sanitized data block; the model cannot call tools, change data or trigger actions.

## Verification summary

Verified on this Windows host: shared crate unit tests; Advanced backend tests, debug Tauri build and a live Workbench smoke (sensors active, 600 events, 361 processes, 157 connections); Fleet server integration test (real spawned binary, covering enrollment through audit); Fleet agent tests; one live Fleet smoke (enroll, monitor, heartbeat, events, console 200); Home crate check, web tests/build and static boundary test. All ten Advanced pages were visually reviewed live on Windows at wide and narrow widths. All nine Fleet console pages were visually reviewed live on Windows (through a temporary plain-HTTP proxy because the preview browser rejected the self-signed certificate). Not verified: macOS/Linux builds, Docker image, unattended UAC remote actions, direct HTTPS console URL in a normal browser, live local-LLM generation, case report export from the GUI, real malware.
