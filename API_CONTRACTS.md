# API Contracts

## 1. Canonical event (shared)

Media type: JSON. Schema: `shared/event-schemas/canonical-event.v1.schema.json`; implementation `crates/event-engine`; `SCHEMA_VERSION = "1.0.0"`.
Required: `schema_version`, `event_id`, `timestamp` (ms UTC), `event_type`, `event_category`, `severity`, `classification`, `risk_score` (0–100), `confidence` (0–100), `provenance` (`observed`|`inferred`), `sensor_id`, `evidence_references`. Optional nullable: `device_id`, `org_id`, process/network fields, `title`, `summary`, `detection_rule_id`, `related_event_ids`, `remediation_status`, `metadata`.

## 2. GuardPilot Advanced — Tauri IPC commands

Every command except `bootstrap` takes `session` and rejects a wrong token.

| Command | Arguments (JS camelCase) | Returns |
|---|---|---|
| `bootstrap` | — | `{session, version, product, data_dir}` |
| `overview` | — | counts, by_severity, top_rules, recent events, cases, monitor snapshot, event_limit |
| `hunt_events` | `filter: {q, process, destination, hash, severity, classification, category, rule_id, start, end, case_id, limit}` | `{events, returned, limit}` |
| `event_detail` | `eventId` | `{event, fields, related, evidence, cases}` |
| `process_tree` | — | `{updated_at, data: ProcessInfo[]}` |
| `network_snapshot` | — | `{updated_at, connections, top_destinations, protocols}` |
| `list_evidence` | `q?` | `{evidence}` |
| `list_rules` | — | `{rules: [{id, rule, source, updated_at}], yara_rules, supported_fields, supported_operators, yara_note}` |
| `save_rule` | `rule: CustomRule` | saved rule (version incremented on update) |
| `toggle_rule` | `id`, `enabled` | updated rule |
| `delete_rule` | `id` | — |
| `test_rule` | `rule`, `eventId` | `{matched, error, fields, event?}` |
| `import_sigma` | `yaml` | `{rule, mapped_fields, warnings, subset, enabled:false}` |
| `import_yara` | `text` | `{imported:[{id, name, rule}], note}` |
| `toggle_yara` / `delete_yara` | `id`, (`enabled`) | — |
| `scan_yara` | `path` (absolute file) | `{path, bytes, scanned_rules, matches, note}` |
| `list_cases` / `create_case` | — / `title, summary, severity` | `{cases}` / case |
| `case_detail` | `id` | `{case, notes, events}` |
| `update_case_status` | `id`, `status` | — |
| `add_case_note` | `caseId`, `body` | note |
| `link_case_event` / `unlink_case_event` | `caseId`, `eventId` | — |
| `export_case_report` | `caseId` | `{path, bytes, events, notes}` |
| `list_saved_queries` / `save_query` / `delete_saved_query` | — / `name, filter` / `id` | `{queries}` / saved / — |
| `ai_status` | — | `{config, status, guidance}` |
| `set_ai_config` | `config: {mode, runtime, model, runtime_path, max_context_chars, timeout_seconds}` | `{config, status}` |
| `ai_analyze` | `input: {question, event_ids}` | `{answer, provider, model, used_fallback, warning, facts, evidence, suggestions, uncertainty, events_considered, events_available, classifications}` |
| `settings_info` | — | product/data/system/capability report |

Errors are plain strings shown to the user.

## 3. Fleet management API (HTTPS, admin listener, `/api/*`)

Auth: `Authorization: Bearer <session token>`. JSON in/out. Errors: `{error: string}` with 400/401/403/404/409/500.

| Method & path | Role | Notes |
|---|---|---|
| `GET /api/health` | none | Liveness, no secrets |
| `POST /api/auth/login` | none | `{email, password}` → `{token, user}`; session stored hashed |
| `POST /api/auth/logout` | any | Deletes session |
| `GET /api/me` | any | Current user/org |
| `GET/POST /api/orgs` | platform admin (create) / scoped read | Create org with default policy |
| `GET/POST /api/users` | admin (create); owner creation platform admin | Creates user in caller org unless platform admin specifies |
| `GET/POST /api/enrollment-tokens` | admin | `{note?, expires_in_hours?}` → token returned once |
| `GET /api/devices?org_id=` | any (scoped) | Device list incl. cert_not_after, sensors, compliance |
| `GET /api/devices/{id}` | any (scoped) | Detail + recent events |
| `POST /api/devices/{id}/revoke` | admin | `{reason}`; adds fingerprint to revoked_certs |
| `GET/POST /api/policies` | any / admin | Save policy document (validated, version++, hash) |
| `GET /api/policies/{id}` | any (scoped) | Policy doc |
| `POST /api/policies/{id}/assign` | admin | `{device_id}`; next heartbeat delivers policy |
| `GET /api/events` | any (scoped) | Filters: device_id, severity, classification, limit |
| `GET /api/incidents`, `GET/PATCH /api/incidents/{id}` | any / analyst | Triage: status + analyst_note |
| `GET/POST /api/actions` | any / analyst | Request action: `{device_id, action_type, parameters, reason}` |
| `POST /api/actions/{id}/approve` | admin, not requester | Approve + dispatch; 403 on self-approval |
| `POST /api/actions/{id}/reject` | admin | `{note?}` |
| `GET /api/audit` | any (scoped) | Chain entries + verification result for requested scope |
| `GET /api/reports/summary` | any (scoped) | Device/event/incident/action/compliance summary |
| `GET /api/overview` | any (scoped) | Dashboard counts and online/compliance totals |

Static console is served at `/` with SPA fallback.

## 4. Fleet agent API (mTLS, agent listener)

| Method & path | Auth | Notes |
|---|---|---|
| `POST /api/enroll` | enrollment token + CSR, no client cert | Validates single-use token, re-signs CSR key with `CN=device_id`, returns `{device_id, cert_pem, ca_pem, not_after, server_time}` |
| `GET /agent/hello` | client cert | Identity, assigned policy, pending action count |
| `POST /agent/heartbeat` | client cert | Sensors, compliance, protected paths, agent version → policy + compliance result |
| `POST /agent/events` | client cert | `{events:[CanonicalEvent]}`; per-item validation; returns accepted/rejected with reasons |
| `GET /agent/actions` | client cert | Approved actions for this device |
| `POST /agent/actions/{id}/result` | client cert | Result only accepted for actions owned by this device (403 otherwise) |
| `POST /agent/rotate` | client cert | New CSR → new cert; old fingerprint revoked |

## 5. Local AI contract (`crates/local-ai`)

`AiConfig {mode: "deterministic"|"local-llm", runtime: "ollama"|"llama.cpp", model, runtime_path?, max_context_chars, timeout_seconds}`. Guarded prompt wraps event text in `BEGIN_DATA`/`END_DATA`; instruction-like lines are neutralized; model output can only replace answer prose. `verify_model_file` checks SHA-256 against a user-supplied expected digest; `discover_models` lists local Ollama models when available.
