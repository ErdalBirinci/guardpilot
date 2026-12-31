# Threat model

## Assets

- The user's security data on this device (events, alerts, connection metadata, file hashes, privacy records, audit log, reports).
- Integrity of the GuardPilot executable, compiled detection rules and local SQLite database.
- The operating system and user files that response actions could affect.
- User trust in GuardPilot's explanations and status.

## Adversaries and risks

| Threat | Mitigation in this build | Residual risk / limit |
|---|---|---|
| Malicious web content or XSS inside the webview | React escapes rendered data; CSP `default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-src 'none'`, no remote origins; no `dangerouslySetInnerHTML` usage | WebView2 is a system component and must be kept updated by the OS |
| Another local process calling Tauri commands | Every command except `bootstrap` requires the random per-launch session token; the token is generated in Rust and held only in the frontend process memory; no TCP/HTTP server is exposed | A process with full access to the user's session memory/debugging is outside this boundary |
| Unauthorised privileged action | Backend re-validates action type, target, confirmation phrase and supported capability; firewall/registry actions need UAC; UI cannot bypass Rust; no automatic actions | User-approved actions can still be harmful if the user is socially engineered; the preview explains consequences |
| Tampered threat feed | Ed25519 signature over canonical payload; exact format/kind/field/size/expiry validation; trust-key pinning with visible fingerprint; fail-closed import | User can deliberately install their own trust key; a compromised external feed remains the user's chosen trust decision |
| Tampered GuardPilot binary/rules | Startup records SHA-256 of its executable and ruleset hash; periodic self-check raises R-SELF-001 on mismatch and Settings shows the state | Detects rather than prevents tampering; a privileged attacker can modify both the app and its baseline; code signing of the binary is not configured in this build |
| Database tampering/corruption | SQLite quick_check on startup and on demand; corrupt file moved aside and a fresh DB created with a visible notice; local ACLs protect the user data folder | No encryption at rest in v0.1.0; rely on OS disk encryption for data-at-rest protection |
| False positives causing fear or bad actions | SUSPICIOUS vs MALICIOUS separation; confidence shown separately; no MALICIOUS from weak evidence; explanations state uncertainty; feedback cannot close high-confidence malicious alerts | Heuristics can still be wrong on unusual legitimate software |
| False negatives | Health marks inactive areas as zero; empty feeds say "no coverage"; assistant states visibility gaps; "no alerts" is never proof of safety | Snapshot polling, no ETW/eBPF/Endpoint Security, no DNS/payload capture, empty starter feeds |
| Malware disabling GuardPilot | Integrity checks, audit log, visible gaps; user can always uninstall as normal | No anti-tamper driver or anti-uninstall (intentional); documented in UI and docs |
| Network exfiltration by GuardPilot | No HTTP client; minimal Tauri capabilities; CSP; static boundary test | Supply-chain compromise of dependencies is a general build-time risk; verify before release |
| Misuse of response actions to damage the system | Quarantine refuses system folders, Program Files and GuardPilot's own files; startup remediation limited to restorable user/machine entries; no deletion; rollback where reversible | UAC-approved firewall blocks can disrupt connectivity until rolled back |
| Sensitive command lines in reports/UI | Command-line secrets are masked in stored/displayed command lines (password/token/secret/apikey patterns) | Other sensitive arguments that don't match those keywords are not automatically masked |

## Privilege boundaries

- Frontend: untrusted for security decisions; can only call typed commands with the session token.
- Rust app process: runs as the signed-in user; uses PowerShell/UAC only for approved elevated actions; no long-lived elevated service.
- Local database, quarantine and reports: user-writable application data; no network share assumed.
- OS sensors: read-only except within approved actions.

## Supply chain and release integrity

- Dependencies are pinned in `Cargo.lock` and `apps/desktop/package-lock.json`.
- Release artifacts are unsigned in this development build; production release must add Windows Authenticode signing and macOS notarization. SHA-256 checksums are published with artifacts (see Build and release).
- Signed feeds use Ed25519 with the private key kept outside the repository.

## Out of scope for v0.1.0

Kernel-level protection, anti-tamper, network-level blocking beyond Windows Firewall rules, encrypted database storage, remote management, multi-user administration, and formal certification (SOC 2, Common Criteria, etc.).
