# Privacy and local-first guarantees

## What GuardPilot does

- Stores all data locally in `%APPDATA%\com.guardpilot.desktop\` (Windows) or the equivalent application-data directory on macOS/Linux.
- Runs without an account, login, subscription, activation server or cloud dependency.
- Makes **no outbound network requests**. The Rust code contains no HTTP client; the Tauri capabilities grant only `core:default`; the CSP restricts `connect-src` to Tauri IPC origins. `tests/security/verify-boundaries.mjs` checks these boundaries statically.
- Collects connection and process metadata only. It does not capture packet payloads, does not read HTTPS content, and does not capture DNS queries in this build.
- Reads privacy access records only where the OS exposes them: Windows camera/microphone last-use timestamps. It does not claim live camera/mic usage or location access.
- Records an audit trail of security-relevant user choices and system actions locally.

## What leaves the computer

Nothing, unless the user explicitly exports a report, copies text out of the app or opens a report file themselves. There are no automatic uploads, telemetry, crash reports or advertising identifiers.

## Data stored locally

- Process and application inventory, hashes, signature status, command lines.
- Network connection metadata (addresses, ports, protocol, owning process, direction, timestamps, classifications).
- Protected path list, file baselines and file-change events.
- Security events, alerts and explanations, feedback.
- Privacy access records (app, resource, last-used timestamp).
- Posture checks, health-related history, assistant conversation history.
- Threat intelligence and vulnerability feed content, feed metadata, trusted key fingerprint.
- Response actions and rollback metadata, audit log, report metadata and report files.
- Settings (interface mode, theme, monitoring intensity, retention days, optional feed public key).

## Retention and user control

- Default retention is 30 days, configurable in Settings. A maintenance loop applies it; "Apply retention now" runs it immediately.
- "Clear security history" requires typing `CLEAR HISTORY`, deletes events, alerts, connections, file events, privacy records, posture history and assistant messages, and keeps baselines, feeds/intel, action history, audit records and reports so accountability is preserved.
- The database stores no credentials or secrets. Quarantine files remain on the local disk and can be restored or removed by the user.
- Reports are plain PDF/CSV/JSON files in the local reports folder.

## Network access by GuardPilot itself

None in v0.1.0. If a future version adds an optional intelligence update mechanism, it must be explicitly configured, show the downloaded data and endpoints, verify signatures before use, and remain optional. Core monitoring, detection, scoring, reporting and explanations must keep working offline.

## Transparency of limits

The UI states where visibility is missing (inactive sensors, empty feeds, partial privacy support, simplified direction inference) instead of implying protection. Security Health gives zero weight to inactive areas, and the assistant says when it has no visibility.
