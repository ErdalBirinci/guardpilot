# Troubleshooting

## The Command Center shows fewer than 5 active monitors

- For a few seconds after launch, monitors show "Starting sensor…" while the first snapshots run. On Windows all five should become active shortly after. If one stays inactive, the Monitor status card shows the reason (for example a failed PowerShell query).
- Network sensor inactive: check that `netstat.exe` is available and not blocked; the error detail is shown in the card and Settings → Platform coverage.
- Installed applications not appearing: the first inventory scan runs in the background. Click Refresh on Applications; if the scan failed, an audit record `initial_installed_apps_scan_failed` is written with the error.
- Privacy sensor showing limited: Windows privacy data is only last-use capability timestamps; the limitation is displayed.

## The window looks narrow or the sidebar has only icons

The sidebar collapses below 1024 CSS pixels to keep content readable on smaller windows and at high Windows display scaling (100%–200% supported). Maximize the window to show full labels. The layout switches at 1180 px (content), 1024 px (sidebar) and 900 px (dense cards).

## Vulnerability page says "feed is verified but empty"

The bundled starter feed contains 0 advisories by design. Import a signed vulnerability feed in Settings → Intelligence feeds, or keep in mind that Security Health scores this area 0 because there is no coverage. GuardPilot will not invent CVEs.

## Feed import is rejected

The UI shows the specific reason. Common ones:

- "The feed signature must be 64 bytes." — signature is missing, base64 malformed or wrong length.
- Signature verification failed — package was modified after signing or signed with a different key than the active trust key.
- Payload kind mismatch — the selected feed type does not match `payload.kind`.
- Invalid IP, SHA-256 or version data — fix the payload and re-sign.

Use `scripts/sign-feed.mjs` with the matching private key. Importing a feed replaces the active set; keep old files if you want to revert by importing them again.

## An action is disabled or reports "not available for this target"

- Block IP/app actions require Windows. On macOS/Linux they are honestly reported unavailable.
- IP blocking accepts valid IP addresses only, not hostnames.
- Quarantine refuses system folders, Program Files and GuardPilot's own files.
- Startup entries outside user-writable locations or without safe restore data are refused.
- Firewall/startup entries may need UAC. If you decline the Windows prompt, the action is recorded as failed and nothing changes.

## UAC prompt never appeared or I declined it

Check Protection Center → Action history: failed attempts are recorded with the reason ("No change made"). You can retry after approving UAC.

## A quarantined file won't roll back

Rollback refuses if a file already exists at the original path or if the quarantined copy's SHA-256 no longer matches the recorded value. Move the conflicting file aside and try again; if the stored copy was modified, GuardPilot will not restore it silently.

## Reports folder is empty or a report failed

Reports are written to `<data folder>/reports/`. Check that the folder is writable. "Open reports folder" launches the system file manager; if that fails, open the path shown in the generated status panel manually. Report generation failures appear as toasts and are recorded in the audit log.

## Database integrity or recovery notice

If the SQLite file fails the startup quick_check, GuardPilot renames it aside (`.corrupt-<timestamp>`), creates a fresh database and shows a recovery notice. The old file remains in the data folder for inspection. Run Settings → Data maintenance → Check database integrity at any time; results are audited.

## App shows stale data after closing/reopening

Expected behaviour: sensors rebuild live state, historical events remain subject to retention. Newly created processes/connections since last run are evaluated against saved baselines and prior observations.

## Self-protection alert appeared

This is expected after replacing the executable manually or updating the app without letting it record the new baseline. If you did not update GuardPilot, open Settings → Self-protection, note the failing check, and obtain a fresh copy from your trusted source.

## Where to look next

- Audit history in Protection Center lists administrative and maintenance actions and outcomes.
- Settings → Platform coverage explains every unavailable or partial capability.
- `docs/platform-support/matrix.md` lists what is verified and what is not.
