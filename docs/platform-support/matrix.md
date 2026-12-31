# Platform support matrix

Legend: **Verified** = built and exercised on this Windows host in v0.1.0. **Implemented, untested** = code exists but was not compiled/run for that OS on this host. **Unavailable** = honest gap; the UI says so and the capability registry reports it.

| Capability | Windows (verified) | macOS | Linux |
|---|---|---|---|
| Network sensor | **Active** — `netstat -ano` TCP/UDP endpoint table mapped to processes | Partial — `lsof` sockets; unattributed processes skipped. *Untested* | Partial — `/proc/net/*` + `/proc/<pid>/fd`; other users' sockets skipped. *Untested* |
| Endpoint process sensor | **Active** — snapshot polling (sysinfo + Windows metadata), parent PID, path, command line, SHA-256, Authenticode status | Active — snapshot polling (sysinfo). *Untested* | Active — snapshot polling (sysinfo + `/proc`). *Untested* |
| File integrity sensor | **Active** — filesystem notifications + SHA-256 baselines (verified live: add folder, modify file, event recorded) | Active — FSEvents via `notify`. *Untested* | Active — inotify via `notify`. *Untested* |
| Security configuration checks | **Active** — Windows Firewall profiles, Defender status, hotfix history, OS version | Partial — OS version, Application Firewall, FileVault. *Untested* | Partial — OS release, `ufw status` if available. *Untested* |
| Privacy access records | **Partial / Active sensor** — Windows camera and microphone last-use timestamps only; no live events, no location | Unavailable — TCC not read | Unavailable — no reliable unprivileged source connected |
| Digital signature inspection | **Active** — Authenticode via PowerShell batch (verified: 64 valid / 6 unsigned among running apps) | Unavailable — reported as unknown | Unavailable — reported as unknown |
| DNS query observation | Unavailable | Unavailable | Unavailable |
| Packet/payload inspection | Unavailable by design | Unavailable by design | Unavailable by design |
| ETW / Endpoint Security / eBPF / auditd | Unavailable (snapshot polling instead) | Unavailable (needs Apple entitlement) | Unavailable (no signed loader shipped) |
| Firewall block IP | **Permission required** — adds/removes a Windows Firewall rule through elevated PowerShell (UAC) | Unavailable | Unavailable (nftables actions not implemented) |
| Firewall block application | **Permission required** — Windows Firewall rules via elevated PowerShell (UAC) | Unavailable | Unavailable |
| Quarantine file / restore | **Active** — verified end-to-end (approve quarantine, file moved with SHA-256, rollback restored it) | Active in code, *untested* | Active in code, *untested* |
| Disable/restore startup entry | **Permission required** — user Run key / startup folder via file or registry; machine-wide needs UAC; verified preview/validation paths in code, not exercised with UAC in tests | Permission required (user LaunchAgents). *Untested* | Permission required (user `.desktop` autostart). *Untested* |
| Installed software inventory | **Active** — uninstall registry keys + running apps (68 installed, 69 running observed here) | Implemented, *untested* | Implemented (package databases), *untested* |
| Reports (PDF/CSV/JSON) | **Active** — verified generated PDF opens structure, 9 report kinds | Same code, *untested* | Same code, *untested* |
| Installer | NSIS `.exe` built (`target/release/bundle/nsis/`) | Not built; needs macOS host, signing/notarization | Not built; `.deb` target configured; needs Linux host |
| WebView runtime | WebView2, bootstrapper embedded in installer | System WKWebView | WebKitGTK (`libwebkit2gtk-4.1`, `libgtk-3`) |

## Important notes

- The capability registry in each `crates/platform/src/<os>.rs` is the single source for the Settings → Platform coverage list and the Command Center coverage counts. The UI never marks an inactive sensor green.
- macOS/Linux code paths have never been compiled on this Windows host. Treat them as a starting point that may need compilation fixes and native testing before release.
- Windows response actions that use UAC were verified through previews and validation, not by clicking through a real UAC prompt in the automated test run. Quarantine and its rollback were verified end to end without elevation.
- `tests/security/verify-boundaries.mjs` statically checks that the packaged app contains no HTTP client and requests no shell/fs/http Tauri permissions.
