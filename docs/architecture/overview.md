# GuardPilot architecture

GuardPilot is a Tauri 2 desktop application. The user interface is a React/TypeScript SPA; every security decision, OS access and database write happens in Rust.

```
┌──────────────────────────── apps/desktop (React + TypeScript) ────────────────────────────┐
│ 13 pages · Simple / Advanced / Expert modes · dark/light theme · accessibility · polling     │
└───────────────▲────────────────────────────────────────────────────────────▲─────────────┘
                │ invoke(command, args + session token)                      │ events gp://alert, gp://action, gp://file, gp://ready
┌───────────────┴──────────────────────────── src-tauri (Tauri 2 / Rust) ─────┴─────────────┐
│ commands.rs  — typed IPC surface, session auth, input validation, audit hooks                │
│ runtime.rs   — sensor loops, pipeline, correlation, health, stories, graph, assistant ctx   │
│ actions.rs   — previews, elevated/unelevated execution, rollback data                       │
│ reports.rs   — PDF / CSV / JSON builders from database rows                                  │
│ state.rs     — sessions, sensors, caches, self-protection baselines                          │
└───────────────▲─────────────────────────────▲──────────────────────────────▲───────────────┘
                │                             │                              │
┌───────────────┴─────────── crates/core ─────┴────────────┐  ┌──────────────┴──── crates/database ─┐
│ detection rules · risk + confidence · health · intel      │  │ SQLx + SQLite (WAL), migrations,    │
│ verification · explanations · assistant · PDF writer      │  │ retention, integrity, queries       │
└───────────────────────────────────────────────────────────┘  └─────────────────────────────────────┘
                │
┌───────────────┴────────── crates/platform ──────────────────────────────────────────────────┐
│ windows.rs / macos.rs / linux.rs — capabilities registry + native sensors + action helpers   │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Layers

1. **Presentation (`apps/desktop`)** — React pages under `src/pages`, shared components in `src/components`, typed IPC wrapper in `src/lib/api.ts`, polling hook in `src/hooks/useApi.ts`. It never touches the OS directly. It receives a random per-launch session token from `bootstrap` and sends it with every other command; the backend rejects calls without a valid token.
2. **IPC (`src-tauri/src/commands.rs`)** — Tauri commands with camelCase argument names. The frontend `call()` helper converts nested argument objects except the `params` payload, whose snake_case keys are part of the action contract. The window has only `core:default` capabilities: no filesystem, shell, HTTP or dialog plugins.
3. **Runtime (`src-tauri/src/runtime.rs`)** — Starts sensors, normalizes raw observations, runs detection, records alerts/events, updates posture, answers health/story/graph/assistant queries. Sensors run concurrently so monitors become active while the slower installed-software and signature scans finish.
4. **Core (`crates/core`)** — Pure, testable security logic with no OS or Tauri dependencies: detection rules and risk scoring, health scoring, threat-intel feed verification (Ed25519), explanation templates, assistant answer engine, zone-based Minimal PDF writer.
5. **Database (`crates/database`)** — SQLite with WAL, `busy_timeout(5s)`, foreign keys, migrations in `migrations/`, `PRAGMA quick_check` on startup and on demand. If startup finds a corrupt database it moves it aside, starts a fresh one and shows a recovery notice instead of failing silently.
6. **Platform adapters (`crates/platform`)** — Each OS module returns a capability list and implements the same adapter functions (`collect_network`, `scan_startup`, `scan_installed_apps`, `collect_posture`, `collect_privacy`, `signature_batch`, `run_elevated_action`, etc.). Unsupported features return explicit errors or `unavailable` capabilities, never fake data.

## Event and response flow

```
OS sensor → Raw* row → normalization (process/path/connection) → database + state caches
   → detection rules → Finding (rule id/version, severity, confidence, risk, evidence, explanation)
   → dedup/suppression → alert + security_event → gp://alert event → UI refresh
   → user opens alert → explanation / feedback / recommended actions
   → preview_action → ActionModal (what/why/affected/consequences/reversible)
   → typed confirmation → execute_action → audit + response_actions + gp://action
   → optional rollback_action → audit
```

## Self-protection

At startup the runtime records the SHA-256 of its own executable and the compiled ruleset hash. A periodic check compares the executable hash, rule metadata, database integrity, process state and configuration. A mismatch produces a `R-SELF-001` finding and is shown in Settings → Self-protection. This is integrity reporting only; it does not prevent uninstall or block administration.

## Performance choices

- Asynchronous Tokio loops, one per sensor, with configurable delays: low 6000 ms, balanced 3000 ms, intensive 1500 ms.
- Bounded result sets for every list query (`LIMIT`), batched database writes and an index on every time/filter column used by the UI.
- Snapshot polling instead of high-frequency event tracing, to keep idle CPU and disk writes low.
- Process and executable inspection results are cached in memory (`process_cache`, `exe_cache`) so hashes/signatures are not recomputed on every tick.
- A single-file local SQLite database with configurable retention (default 30 days), plus a manual "Clear security history" that preserves baselines, feeds, actions, audit and reports.

## Deliberate non-goals in this build

Cloud sync, accounts, remote telemetry, packet capture, HTTPS interception, DNS capture, kernel drivers, ETW/eBPF/auditd/Endpoint Security, external AI calls, automatic remediation, automatic file deletion and anti-uninstall behaviour are intentionally absent. See [Platform support](../platform-support/matrix.md) and [Privacy](../privacy/privacy.md).
