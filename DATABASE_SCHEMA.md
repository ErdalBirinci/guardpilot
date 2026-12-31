# Database Schema

All three products use local SQLite.

## Home — `migrations/0001_init.sql` (SQLx)

Tables: `meta`, `settings`, `processes`, `apps`, `connections`, `security_events`, `alerts`, `protected_paths`, `file_snapshots`, `file_events`, `startup_entries`, `threat_intel`, `vuln_findings`, `feeds`, `response_actions`, `audit_log`, `privacy_events`, `posture_history`, `posture_current`, `assistant_messages`, `reports`.

Details: `docs/architecture/database.md`. Retention, `quick_check`, and corrupt-db recovery are implemented in `crates/database`.

## Advanced — `<app data>/advanced.db` (rusqlite, WAL)

| Table | Purpose / key columns |
|---|---|
| `events` | Canonical event JSON per `event_id`, plus indexed timestamp, category, severity, classification, risk_score, process_name, process_id, executable_path, executable_hash, destination_ip, destination_domain, destination_port, title, rule_id, provenance. Retention keeps newest `EVENT_LIMIT` (5000) rows. |
| `evidence` | `id`, `event_id`, `kind`, `label`, `value`, `collected_at` |
| `rules` | `id`, `json` (CustomRule), `source` (`custom` or `sigma`), `updated_at` |
| `yara_rules` | `id`, `name`, `text`, `parsed_json` (subset AST), `enabled`, `imported_at` |
| `cases` | `id`, `title`, `summary`, `status` (open/investigating/contained/closed), `severity`, timestamps |
| `case_notes` | `id`, `case_id`, `body`, `created_at` |
| `case_events` | `case_id`, `event_id`, `added_at` (unique pair) |
| `saved_queries` | `id`, `name`, `filter_json`, `created_at` |
| `snapshots` | `kind` (`processes`, `network`, `meta`) → latest JSON payload + `updated_at` |

AI configuration is stored in `<app data>/ai-config.json`; case reports are HTML files in `<app data>/reports/`.

## Fleet — `<FLEET_DATA_DIR>/fleet.db` (rusqlite, WAL)

| Table | Purpose / key columns |
|---|---|
| `schema_meta` | key/value schema metadata |
| `orgs` | `id`, `name`, `created_at` |
| `users` | `id`, `org_id`, `email` unique, `password_hash` (Argon2), `role` (viewer/analyst/admin/owner), `is_platform_admin`, `disabled`, `created_at` |
| `sessions` | `token_hash` (PK, SHA-256 of bearer token), `user_id`, `created_at`, `expires_at` |
| `enrollment_tokens` | `id`, `org_id`, `token_hash` unique, `created_by`, `created_at`, `expires_at`, `used_at`, `used_by_device_id`, `note` |
| `policies` | PK (`org_id`, `policy_id`), `name`, `document_json`, `version`, `updated_at`, `updated_by` |
| `devices` | `device_id`, `org_id`, `display_name`, `hostname`, `os`, `agent_version`, `cert_fingerprint`, `cert_serial`, `cert_not_after`, `enrolled_at`, `last_seen_at`, `revoked_at`, `revoked_reason`, `policy_id`, `policy_version`, `policy_hash`, `policy_applied_at`, `compliance_json`, `protected_paths_json`, `sensors_json` |
| `revoked_certs` | `fingerprint` PK, `device_id`, `revoked_at`, `reason` |
| `events` | `event_id`, `org_id`, `device_id`, `timestamp`, `category`, `severity`, `classification`, `risk_score`, `title`, `payload_json` (canonical event), `received_at`; unique per (`org_id`,`event_id`) |
| `incidents` | `id`, `org_id`, `rule_id`, `title`, `summary`, `indicator_kind`, `indicator_value`, `severity`, `classification`, `status`, `event_count`, `first_seen`, `last_seen`, timestamps, `analyst_note` |
| `incident_devices` / `incident_events` | join tables |
| `actions` | `id`, `org_id`, `device_id`, `action_type`, `parameters_json`, `reason`, `status`, `requested_by`, `requested_at`, `approved_by`, `approved_at`, `decision_note`, `dispatched_at`, `executed_at`, `result_message` |
| `audit` | `seq` autoincrement, `org_id`, `ts`, `actor`, `action`, `target`, `outcome`, `details`, `prev_hash`, `hash` |
| `device_reports` | `device_id` PK, `org_id`, `payload_json`, `updated_at` |

TLS material is in `<data>/tls/{ca-cert.pem,ca-key.pem,server-cert.pem,server-key.pem}`.

## Fleet agent

- `<agent data>/outbox.db`: durable event outbox (event id, timestamp, payload JSON, attempts, created_at); rows deleted only after server acknowledgement.
- Agent key, certificate, CA and local state live under the same agent data directory.

## Planned but not implemented

- PostgreSQL schema for Fleet (multi-node) — design only, no adapter.
- At-rest encryption, event partitioning, and archival tables — not implemented.
