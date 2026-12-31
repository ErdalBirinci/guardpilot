# Sensors and OS permissions

Every sensor is implemented in `crates/platform`. A sensor only reports active after its first successful observation. The capability registry (`capabilities()` in each OS module) is returned to the UI, which displays Supported / Active / Permission required / Unavailable / Partially supported and explains the limitation.

## Sensor architecture

| Sensor | Source | How it works | What it does not do |
|---|---|---|---|
| Network (`network`) | Windows `netstat -ano` endpoint table; macOS `lsof`; Linux `/proc/net/*` + `/proc/<pid>/fd` | Polls at the monitoring interval, attributes sockets to PIDs and process metadata, stores active/historical connections, tracks new destinations and port-scan patterns. | No packet capture, no HTTPS inspection, no DNS capture, no byte counters. Direction is inferred when the OS does not report it. |
| Endpoint (`endpoint`) | `sysinfo` process list plus platform metadata (`/proc`, Windows executable info) | Polls process snapshots, builds parent-child relationships, hashes executables with SHA-256, reads Authenticode signatures (Windows), detects new processes and suspicious parents/patterns. | No ETW, eBPF, auditd, audit of privilege changes, or short-lived processes between polls. |
| File integrity (`file`) | `notify` filesystem watcher (ReadDirectoryChangesW / FSEvents / inotify) + SHA-256 baselines | Hashes a folder once as a silent baseline. Later adds/modifies/deletes compare hashes and metadata, classify severity by location/extension and raise alerts for changes in protected locations. | Not full-disk scanning; only user-added folders and default startup folders. Changes while GuardPilot is closed are caught at the next baseline comparison/rescan. |
| Security configuration (`posture`) | Windows Firewall/Defender/hotfix/OS queries; macOS app firewall/FileVault/OS; Linux `/etc/os-release` + `ufw` | Reads actual reported state and keeps verified / not-verified flags. Re-checks at startup and periodically. | Never changes these settings; unknown is never treated as enabled. |
| Privacy (`privacy`) | Windows `CapabilityAccessManager` registry last-use timestamps for webcam and microphone | Records app, resource and last-used timestamp; marks the sensor partial. | Not live camera/mic activity; no location; macOS TCC and Linux access events are unavailable. |
| Signature (`signature`) | Windows `Get-AuthenticodeSignature` batch | Reads signer status, publisher, product version and company name for running executables. | A valid signature proves publisher identity, not safety. macOS/Linux return unknown. |

## Windows permissions

- **Normal user** is enough for monitoring, hashing, reading the endpoint table, reading registry metadata, quarantine and rollback.
- **UAC elevation** is required for firewall rules (block IP/application) and machine-wide startup registry changes. GuardPilot launches a separate elevated PowerShell helper only after the user types the confirmation phrase; Windows shows its own UAC prompt. If it is declined, nothing changes and the attempt is recorded as failed.
- **Temporary files**: signature inspection passes the file list to PowerShell through a uniquely named file in `%TEMP%`, which is deleted after the call. No scripts are persisted.
- **Firewall rules** are named `GuardPilot …` with a recorded rollback identifier so they can be removed by the rollback action.

## macOS permissions and entitlements (not tested here)

- Network Extension, Endpoint Security Framework and TCC database access require Apple entitlements and system approval; this build declares them unavailable and does not attempt to bypass them.
- Adapters use `lsof`, `sysinfo`, `notify` (FSEvents), macOS version, Application Firewall and FileVault state.
- Startup remediation targets user LaunchAgents only; `/Library/LaunchDaemons` needs admin and is refused.
- Quarantine/restore is implemented in the shared action engine; macOS paths were not compiled or run on this Windows host.

## Linux permissions and entitlements (not tested here)

- Network attribution reads `/proc`; sockets owned by other users may be skipped without root.
- Firewall response actions are unavailable in this build (no nftables code path); GuardPilot never simulates a block.
- Startup remediation targets user autostart `.desktop` entries; `/etc/xdg/autostart` is refused.
- eBPF and auditd are not connected; the capability registry declares them unavailable.
- Quarantine/restore is implemented in the shared action engine; Linux paths were not compiled or run on this Windows host.

## Capability states shown in the UI

- `active` — implemented and running (Windows network, endpoint, file, posture, signature, quarantine; endpoint/file on macOS/Linux in source).
- `partial` — available with a stated gap (Windows/macOS/Linux privacy or network/posture partials).
- `permission_required` — available only through an explicit approval prompt (Windows firewall and startup control; macOS/Linux startup control).
- `unavailable` — not implemented or blocked by OS policy; the UI shows the limitation text and an inactive sensor is never green.
