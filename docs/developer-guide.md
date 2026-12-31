# Developer guide

## Repository layout

```
apps/desktop/src/
  main.tsx, App.tsx, nav.ts, index.css, types.ts
  components/   ui.tsx (Badge, ScoreRing, Modal, Drawer, Toast, StatCard…), ActionModal.tsx, AlertDetail.tsx
  pages/        13 pages: CommandCenter, LiveNetwork, ThreatDetection, Applications, FileIntegrity,
                Vulnerabilities, Privacy, SecurityHealth, Timeline, Assistant, ProtectionCenter, Reports, Settings
  hooks/useApi.ts
  lib/api.ts (IPC wrapper), lib/format.ts, lib/*.test.ts (Vitest)
crates/core/src/
  models.rs, detection.rs, risk.rs, health.rs, intel.rs, correlation.rs, assistant.rs, pdf.rs
crates/database/src/lib.rs
crates/platform/src/{lib,common,windows,macos,linux}.rs
src-tauri/src/{main,lib,state,runtime,commands,actions,reports}.rs
migrations/0001_init.sql
rules/{detection-rules.json, feeds/*.json, trust/feed-public-key.txt}
scripts/{feed-keygen,sign-feed}.mjs
tests/security/verify-boundaries.mjs
```

## Commands

Run from the repository root:

```bash
cargo check --workspace            # compile check, Rust
cargo test --workspace             # 57 Rust tests
npm --prefix apps/desktop run test # 18 Vitest tests
npm --prefix apps/desktop run build # TypeScript + Vite production bundle
npm run test:security              # static security boundary test
node tests/security/verify-boundaries.mjs
npm run check                      # Rust tests + web tests + security boundary test + production web build
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --debug --no-bundle
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles nsis
```

Tauri CLI must run from the repository root with the explicit config path because the app lives in `apps/desktop` while `src-tauri` and crates are at the root. `beforeBuildCommand` and `beforeDevCommand` use `npm --prefix apps/desktop`.

## How to add a detection rule

1. Add the rule metadata to `rules/detection-rules.json`.
2. Implement the rule function and explanation fields in `crates/core/src/detection.rs`.
3. Add unit tests in the same file using synthetic evidence (no live malware).
4. If the rule needs new context, pass it through `DetectionContext` from the runtime.
5. Update `docs/detection-rules.md`.

## How to add an IPC command

1. Add a `#[tauri::command]` in `src-tauri/src/commands.rs` that calls `auth(&state, &session)?` first and validates all input.
2. Register it in `src-tauri/src/lib.rs` `invoke_handler`.
3. Add a typed wrapper call in the relevant page via `call<Type>("command_name", args)`.
4. Never return fabricated data; return `Err(String)` with a plain-language message if unsupported.
5. Add tests for pure logic in core/database where possible.

## How to add a platform capability

1. Implement the adapter function in every OS module (return an explicit unsupported error where not possible).
2. Add a capability entry to each OS `capabilities()` list with accurate state, detail and limitation.
3. Update `docs/platform-support/matrix.md`.

## How to add a feed signer/key

```bash
node scripts/feed-keygen.mjs /outside/repo/feed-key.pem
#  -> prints public key hex; put it in Settings → Trusted feed signing key
node scripts/sign-feed.mjs payload.json 2026.12.1 /outside/repo/feed-key.pem out.json
```

The built-in public key is compiled into `crates/core/src/intel.rs` (`FEED_PUBLIC_KEY_HEX`) and mirrored in `rules/trust/feed-public-key.txt`. Changing it requires rebuilding; users can override the trust key in Settings.

## Optional local LLM provider

`AssistantAnswer` and `AssistantContext` in `crates/core/src/models.rs` form the provider boundary. A provider must be optional, local/offline-capable, return the same structured fields (answer, evidence, facts, uncertainty, suggestions, intent, provider) and never execute actions. The shipped provider is deterministic and labelled `guardpilot-deterministic-v1`.

## Frontend conventions

- `call()` in `src/lib/api.ts` injects the session token and camelCases argument keys, except the `params` object passed to action commands, which keeps snake_case keys (`executable_path`, `file_path`, `startup_id`, `ip`).
- Pages poll with `usePoll` and refresh on `gp://` events where relevant.
- `mode` (`simple`/`advanced`/`expert`) hides detail progressively; it must never hide safety warnings or change what is monitored.
- Use existing CSS classes/components; keep the dark-first visual language and light theme variables.

## Testing strategy

- Unit: core rule/scoring/intel/explanation/assistant/PDF tests, database tests (migrations, dedup, feedback guard, startup sync, retention, list filters), platform parsing/signature helpers.
- Integration: runtime/command flows in Rust tests and feed signing/rejection in core; live app verification performed manually on Windows (sensors, pages, quarantine/rollback, reports, feed rejection).
- Security: static boundary check (`tests/security/verify-boundaries.mjs`), core feed tamper tests, token authentication and confirmation validation.
- End-to-end: exercise the real app on Windows; see `tests/README.md` for the current manual E2E record and what remains unverified.
