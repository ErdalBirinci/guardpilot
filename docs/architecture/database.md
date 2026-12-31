# Database schema and storage

GuardPilot stores all state in one SQLite database managed by SQLx. The schema lives in `migrations/0001_init.sql` and is applied on startup through `sqlx::migrate!`.

## Location

| OS | Data directory |
|---|---|
| Windows | `%APPDATA%\com.guardpilot.desktop\` |
| macOS | `~/Library/Application Support/com.guardpilot.desktop/` |
| Linux | `~/.local/share/com.guardpilot.desktop/` |

Inside it:

- `guardpilot.db` plus WAL/SHM files
- `quarantine/` — moved files and their SHA-256 metadata records
- `reports/` — generated PDF/CSV/JSON reports

## Connection settings

- Journal mode: WAL
- `busy_timeout`: 5 seconds
- Foreign keys: on
- On startup and via Settings → Data maintenance: `PRAGMA quick_check`. If the file is unreadable/corrupt at startup, it is renamed aside, a fresh database is created and a visible recovery notice is returned via `bootstrap`.

## Domains and tables

### Metadata and preferences
- `meta` — key/value runtime metadata (heartbeat, recovery notice, rule version).
- `settings` — `interface_mode`, `theme`, `monitoring_profile`, `retention_days`, `intel_public_key`. Secrets are not stored in plain text; there are no vendor credentials.

### Endpoint
- `processes` — process snapshots (`pid`, name, executable path, SHA-256, signature status, parent pid/name, command line, start/end times, `is_running`). Indexed by `pid`, `started_at`.
- `apps` — one row per executable path (running) or installed product. Fields include publisher, version, signature status, SHA-256, `source` (`running`/`installed`), first/last seen, `is_running`, `blocked`, `last_risk`, `last_classification`. Unique partial index on `executable_path`, index on `is_running`.

### Network
- `connections` — active and historical socket records: protocol, local/remote address and port, direction, state, owning process (`pid`, name, executable path, hash, signature), risk score, classification, `first_seen`, `last_seen`, `is_active`. Indexed on `(is_active, last_seen)`, `(remote_ip, remote_port)`, `pid`.

### Events and alerts
- `security_events` — normalized events across modules (`network`, `endpoint`, `file`, `threat`, `vulnerability`, `privacy`, `posture`, `settings`), severity, classification, process, path, rule id, evidence JSON, classification/risk/confidence. Indexed by time, module and process.
- `alerts` — findings with deduplication key, rule id/version, category, severity, risk, confidence, status (`open`, `investigating`, `resolved`, `closed`), feedback, occurrence count, first/last seen, evidence and explanation JSON. Indexed by status and `(rule_id, dedup_key, last_seen)`.

### File integrity
- `protected_paths` — folder path, label, default flag, last baseline timestamp.
- `file_snapshots` — per-file baseline: path, SHA-256, size, modified time, signature status.
- `file_events` — added/modified/deleted events with old/new hash, severity, classification, explanation. Indexed by time and path.

### Startup, intelligence, vulnerabilities
- `startup_entries` — name, command, location type/location, enabled, present, signature status, first/last seen. Indexed on `present`.
- `threat_intel` — verified indicators (kind IP/domain/sha256, value, label, severity, source info, feed version).
- `vuln_findings` — matched advisories per installed app/version with severity, CVSS, summary, recommendation, source, feed version, status, detected time. Indexed on `(status, detected_at)`.
- `feeds` — active feed metadata: kind, version, source, generated/imported time, item count, payload, signature info.

### Responses and audit
- `response_actions` — id, title, action type, target, params JSON, status (`pending`, `completed`, `failed`, `rolled_back`), result message, rollback metadata, timestamps. Indexed by `created_at`.
- `audit_log` — action, actor, target, outcome, details, timestamp. Indexed by `ts`.

### Privacy, posture, assistant, reports
- `privacy_events` — observed camera/microphone last-use records per app/resource, source, timestamp. Indexed by `ts`.
- `posture_current` / `posture_history` — latest and historical security-configuration checks (firewall, Defender, updates, OS version, disk encryption where available) with verified/unknown states.
- `assistant_messages` — conversation history (question, answer, evidence, uncertainty, intent, provider).
- `reports` — metadata for each generated report file (kind, format, path, size, period, created time).

## Retention and maintenance

- Configurable retention (days, default 30) applied on a maintenance loop and from Settings.
- Retention deletes old closed alerts, events, connection history, file events, privacy records, posture history, assistant messages and audit entries, while keeping open alerts and action/feed/baseline data needed for safety and accountability.
- "Clear security history" asks for the phrase `CLEAR HISTORY` and keeps protected-folder baselines, feeds/intel, response-action history, audit records and report files.
- `VACUUM` is not run automatically to avoid large temporary disk usage.

## Integrity and corruption recovery

- `PRAGMA quick_check` runs on startup and from the Settings maintenance action; the result is recorded in the audit log.
- If the existing database fails to open or fails the startup check, it is renamed with a `.corrupt-<timestamp>` suffix, a new database is created and a recovery notice is stored in meta and shown in the UI. Data from the damaged file is not silently mixed into the new one.
