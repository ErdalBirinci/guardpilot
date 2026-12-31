# Known Limitations

This list is intentional and current. Nothing here is hidden by the products.

## Whole ecosystem

- Verification happened on Windows x64 only. macOS and Linux code exists but was not compiled, packaged or run.
- No code-signing certificates were configured; installers and binaries are unsigned development builds.
- No malware samples were used. Detection quality against real malware is not measured.
- Monitoring is polling-based (Advanced 5 s, agent cycle, Home intensity-dependent). Short-lived events can be missed. No ETW, Endpoint Security, eBPF or auditd integration.
- No at-rest database encryption.

## Home

- Offline licensing is integrated, but only two entitlements change behaviour today: history retention (free cap 7 days) and report types (5 free, 9 premium). `local_ai_available` and `extended_insights` are reported by the license status but are not tied to a Home feature yet.
- The built-in license public key is a development key; no production vendor key or license-selling tooling is included.
- Optional `local-ai` is not integrated into Home yet. Free-plan users also lose nothing in detection, monitoring, critical alerts or protection actions.
- The Home license UI and premium report lock state were not visually reviewed after this change.
- macOS/Linux native paths untested.
- Starter threat-intel feeds are empty by design; an empty feed means "no coverage", not "clean".
- Feed rollback is manual (re-import the previous signed file).
- Some documentation under `docs/` still uses pre-monorepo `apps/desktop` paths.
- UAC-elevated firewall/app-block actions were not clicked through a real UAC prompt.
- Home UI unit tests (18/18) and the Home UI build pass. The installed Home 0.1.0 (Windows x64 release installer) was opened and viewed on Windows: Applications, Settings (including the AI card) and Security Assistant pages render with live data and 5/5 monitors active. A full click-through of every page and the Premium local-LLM switch in the GUI were not exercised.

## Advanced

- No threat-intel feed import into the workbench yet; custom rules can only classify as SUSPICIOUS/UNKNOWN/NORMAL, never MALICIOUS.
- No DNS event source; destinations are IP addresses unless present in event data.
- Sigma support: simple single-selection rules only; complex conditions and unmapped fields are rejected with an explanation.
- YARA support: literal text strings with `any of them` / `all of them`; regex/hex/offset/module features are rejected. File scan is limited to 20 MB and requires an absolute regular file path.
- Case reports are local HTML only; no PDF export in Advanced 0.1.0.
- Cases can be deleted from the case workspace with an inline confirmation. Deletion removes the case, its notes and its event links; stored events are kept.
- The Advanced GUI was visually reviewed live on Windows at wide and narrow widths (all ten pages: Workbench, Threat Hunt, Process Tree, Network, Evidence, Timeline, Rule Studio, Cases, AI Analyst, Settings) against real host data. Live local-model generation and case report export from the GUI were not exercised; Linux/macOS GUI rendering was not reviewed.
- Local AI requires a user-installed Ollama or llama.cpp-compatible runtime. Real local-model generation and model-file verification against a real GGUF were not exercised.
- No file-integrity watcher comparable to Home's protected-folders feature; the Advanced monitor uses process/network snapshots and rule evaluation.

## Fleet

- Single-node SQLite only; PostgreSQL is a design note, not implemented.
- Dockerfile/Compose are written but untested (Docker Client is installed, but the Docker daemon is not running on the build host).
- Server TLS is a local self-signed CA generated on first start. The server certificate renews itself at startup and on a daily check (the CA is kept); no ACME/Let's Encrypt integration.
- Console sessions use an HttpOnly, Secure, SameSite=Strict cookie set by the server. API clients can still send a bearer token; the login response still returns the token so scripts can do this. The console sets a Content-Security-Policy and other security headers; `style-src` allows inline styles because the React UI uses them.
- Five failed sign-ins for one email lock that email for a sliding 15-minute window. The lock is stored in SQLite and survives a server restart, and it is not limited per client IP.
- TOTP MFA is available (no recovery codes). No SSO. Put Fleet behind a trusted network or reverse proxy as well.
- Console UI was visually reviewed on Windows through a temporary plain-HTTP proxy (the preview browser rejected the self-signed certificate); the direct HTTPS console URL was not viewed in a browser (checked with curl only), the console was not viewed again after the switch to an HttpOnly cookie session, the device revoke inline form was not exercised, incident detail was seen only as an empty state (clean host produces no cross-device incidents), and light theme was viewed on the Events page only.
- Agent remote actions: only `block_destination` (IP, Windows elevated firewall rule) and `quarantine_file` (move to agent quarantine folder) are implemented. `block_app`, `disable_startup` and domain blocking return honest "unsupported" failures.
- Agent elevation: firewall action requires administrator rights; UAC behavior was not verified unattended.
- Windows service mode for the agent (`guardpilot-fleet-agent.exe --service`, service name `GuardPilotFleetAgent`) is implemented and documented in `fleet/deployment/README.md`. Verified live on Windows: the service started as `RUNNING`, enrolled as `dev-ccc0d4b3e04e`, sent heartbeats (`last_seen_at` advanced in `/api/devices`, device `online: true`), accepted stop, and was then removed. The test folder `C:\ProgramData\GuardPilotSvcTest` was removed later with an elevated call. The test used a demand-start test service and `--service` was not tested with policy or action execution under LocalSystem, and auto-start at boot was not checked.
- Home local AI mode is wired and unit-tested. Real Ollama run of the library function that the Home assistant calls (`generate_explanation`) with `qwen3:4b-instruct-2507-q4_K_M`: the reply came from the Ollama runtime with no fallback. The installed Home GUI shows the AI card with `Runtime found` and the Assistant page. Not exercised: switching the Home assistant to `local-llm` inside the GUI (needs the Premium `local_ai_available` entitlement).
- Fleet TOTP MFA has no recovery codes. MFA secrets are stored in plain text in the local `fleet.db` (same trust level as the rest of that file). The Account page and MFA login prompt were viewed in a browser on Windows through a temporary local HTTP proxy (the preview browser rejects the self-signed certificate): setup showed the otpauth link and secret, enabling with a real code worked, and the next sign-in asked for a code and accepted it. The direct HTTPS console URL was still not viewed in a normal browser.
- Fleet login lockout is stored in SQLite and survives restart. Fleet login has no SSO. MFA covers password login only.
- Fleet automatic backups run on a schedule when the server is running and keep the newest `FLEET_BACKUP_KEEP` folders; a stopped server makes no backup. Server certificate renewal replaces the files at startup or on the daily check; a running server keeps serving the old certificate until it is restarted.
- Event payloads and reports are not retained forever or archived; no event archival policy beyond defaults in code.
- Cross-device correlation uses rule `CORR-CROSS-001` (shared indicator across ≥2 devices for SUSPICIOUS/MALICIOUS seeds). It is one deterministic rule, not a general correlation engine.
