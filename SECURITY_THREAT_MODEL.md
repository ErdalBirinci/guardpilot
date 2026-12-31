# Security Threat Model

Scope: GuardPilot Home, Advanced and Fleet (server, agent, console) as implemented in this repository. Companion detail for Home is in `docs/threat-model/threat-model.md`.

## Assets

- Local security records (events, evidence, cases, snapshots, settings, AI config) on user computers.
- Home license and signed threat-intel feeds (Ed25519 public key in repo).
- Fleet data: user password hashes, session hashes, devices and certificates, policies, events, incidents, action requests, audit chain, CA private key.
- User consent: no action runs without explicit approval (Home), and Fleet actions need requester ≠ approver.

## Trust boundaries

1. UI ↔ Rust backend (Home, Advanced): Tauri IPC. A random per-launch session token obtained from `bootstrap` is required by every other command. CSP limits scripts to self, blocks objects/frames and remote connections.
2. Home/Advanced ↔ OS: system calls through `crates/platform`. Actions are explicit, previewed and audited.
3. Fleet agent ↔ Fleet server: mutual TLS on port 8444. Agent certificates are issued only via single-use enrollment token or rotation from a valid certificate. Identity CN is chosen by the server.
4. Operator ↔ Fleet admin API: HTTPS with bearer session token. RBAC and org scoping enforced server-side.
5. Event/evidence text ↔ local AI: untrusted data is placed inside a guarded block, sanitized, and cannot influence classifications, risk or actions.
6. Build/supply chain: dependencies declared in Cargo/npm; no private keys committed.

## Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| Rogue local web content calls Tauri commands | Strict CSP (no remote script/connect), local-only dev URL, per-launch session token in every command; static boundary test | A local process with same-user rights could scrape process memory; out of scope |
| Home/Advanced exfiltration or telemetry | No HTTP client crate or fetch in Home/Advanced; boundary test forbids network crates in those apps | None known in code |
| Agent impersonates another device | Server re-signs CSR public key with server-chosen CN = device_id; cert fingerprint bound to device row; spoofed action results return 403 | Stolen device key would allow impersonation until revoked |
| Enrollment token replay | Random token stored hashed, single-use conditional update, expiry, per-org, revocable | A leaked unused token can enroll one device before expiry |
| Revoked device keeps access | Revoked fingerprint in `revoked_certs`; mTLS listener rejects; rotation revokes old fingerprint | Server compromise would let attacker issue certs |
| Cross-tenant data access | Org scope on every read/write; platform admin override only when explicitly flagged; integration test checks 403s across orgs | Bugs in new routes could miss scope; tests must be extended |
| Privilege escalation | Role hierarchy viewer < analyst < admin < owner; admin required for approvals, revocation, policies, users; owners only by platform admin; self-approval blocked 403 | No UI-level hiding replaces server checks; server checks are authoritative |
| Password/session theft | Argon2 password hashes, session tokens stored as SHA-256 hash, logout invalidates; no plaintext in DB | No login rate limiting/lockout implemented; console stores bearer token in `localStorage` (XSS risk; console has no CSP header set by server) |
| Malicious action parameters | Policy engine validation, allowed-actions gate, typed action set, requester ≠ approver; agent refuses unsupported types honestly | `block_destination` accepts IP only; elevated firewall rule may need UAC |
| Prompt injection through event text | Guarded `BEGIN_DATA`/`END_DATA` block, sanitizer drops instruction-like lines, bounded context, model output is prose only | A local model can still be misled about wording; deterministic facts panel is authoritative |
| Tampering with audit trail | Per-org SHA-256 chain with length-prefixed fields; verify endpoint; platform admin verifies all chains | DB write access could truncate or recompute the chain; no external anchor/WORM storage |
| Malicious rules (Sigma/YARA) | Subset parsers reject unsupported constructs, regex length ≤ 400, custom rules cannot classify MALICIOUS, YARA literal strings only, no external includes, size limits | A custom rule can still create noise; review before enabling |
| Path traversal in file actions/scan | Quarantine refuses system-critical paths; YARA scan requires absolute regular non-symlink file ≤ 20 MB; reports written under app data `reports/` | Agent quarantine paths should be reviewed per policy |
| DB file or CA key disclosure at rest | SQLite and `tls/ca-key.pem` rely on OS file permissions; no at-rest encryption | Host compromise exposes data; protect backups |
| Dependency vulnerabilities | Review with `cargo audit`/`npm audit` before release; pin lockfiles | Not run in this pass |
| Docker deployment exposure | TLS listeners, mTLS for agents, env-provided bootstrap credentials | Compose file not verified; server cert is self-signed and not auto-rotated |

## Out of scope / not implemented

- Multi-factor auth, SSO, login rate limiting, account lockout.
- Encryption at rest for Fleet or Advanced databases.
- Hardware-backed keys, TPM, secure enclave for agent keys.
- Kernel drivers/ETW/eBPF; no self-protection against a local administrator on Home/Advanced.
- Denial-of-service protection on Fleet HTTP endpoints (body limits exist for some routes; no rate limiting).
