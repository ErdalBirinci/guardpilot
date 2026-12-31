# Detection rules

Rules live in `crates/core/src/detection.rs`. `rules/detection-rules.json` holds the same metadata (rule set version `2026.12.1`) and is hashed at build time as part of the self-protection ruleset fingerprint. Every finding carries: detection ID, rule ID and version, observed event, evidence references, severity, confidence, risk score, timestamp and explanation.

## Classification

- **NORMAL** — routine, observed activity with no rule hit.
- **SUSPICIOUS** — the observed behavior matches a heuristic or weak/medium indicator. It deserves a look; it is not proof of malware.
- **MALICIOUS** — used only for exact matches against verified local threat-intelligence indicators (file SHA-256, destination IP or domain) or a verified critical configuration failure rule. Never assigned from a product name, a single weak indicator or user feedback.
- **UNKNOWN** — insufficient information to attribute or judge, shown honestly instead of guessed.

## Built-in rules

| Rule | Name | Severity | Category | Main evidence |
|---|---|---|---|---|
| R-INTEL-001 | Running process hash matches malicious intelligence | critical | Known malicious file | SHA-256 exact match in verified threat feed (verdict malicious) |
| R-INTEL-002 | Running process hash matches suspicious intelligence | high | Threat intelligence match | SHA-256 exact match (verdict suspicious) |
| R-PROC-001 | Process uses a command pattern used by malware or intruders | high | Suspicious process execution | Parent/command-line heuristics (e.g. encoded PowerShell, script interpreters spawning network tools) |
| R-PROC-003 | Unsigned program started from a temporary or download folder | medium | Suspicious process execution | Signature not valid + executable under Temp/Downloads/AppData temp-like path |
| R-NET-001 | Connection to an IP or domain listed as malicious | critical | Known malicious destination | Exact remote IP/domain match, verdict malicious |
| R-NET-002 | Connection to an IP or domain listed as suspicious | high | Threat intelligence match | Exact match, verdict suspicious |
| R-NET-010 | Outbound connection to a risky remote administration or file-sharing port | medium | Suspicious outbound connection | Remote port in the risky-port set, non-listener flow |
| R-NET-011 | Unsigned program from a temporary or download folder connected to the internet | medium | Suspicious outbound connection | Unsigned exe in risky folder with public remote endpoint |
| R-NET-020 | One process contacted many ports on the same destination in a short time | high | Port scanning indicator | Distinct destination ports from one PID in a time window |
| R-PERSIST-001 | New startup entry points to an unsigned file in a temporary or download folder | high | Potential persistence mechanism | New startup entry + signature + path |
| R-PERSIST-002 | New startup entry uses a risky command pattern | high | Unexpected startup change | New entry + command-line heuristic |
| R-FILE-001 | Protected file changed after the baseline was recorded | medium | Suspicious file modification | SHA-256 difference vs stored snapshot |
| R-FILE-002 | Startup or critical configuration changed in a protected location | high | Suspicious file modification | Change inside startup folders or protected critical paths |
| R-FILE-003 | New executable appeared in a protected startup location | medium | Suspicious file modification | Added `.exe`/script/startup shortcut in protected location |
| R-POSTURE-001 | Windows Firewall profile is turned off | high | Security configuration | Verified firewall profile state off |
| R-POSTURE-002 | Operating system real-time protection is turned off | critical | Security configuration | Verified Defender real-time protection disabled |
| R-POSTURE-003 | No recent operating system security update was found | medium | Security configuration | Hotfix history check with unknown handled separately |
| R-VULN-001 | Installed software matches a high or critical vulnerability in the local feed | high | Vulnerability exposure | Verified advisory match on name + version range + publisher condition |
| R-SELF-001 | GuardPilot program or rule integrity check failed | high | Self-protection | Executable SHA-256 or compiled ruleset hash mismatch, DB integrity warning |

The exact thresholds, regex/pattern lists, risky ports, risky folders and expiry windows are in `crates/core/src/detection.rs` and `rules/detection-rules.json`. Rule tests live beside them.

## Evidence and explanation fields

Each alert stores a structured explanation with six sections: **What happened?**, **Why was it flagged?**, **What does this mean for me?**, **How serious is it?** (severity and confidence shown separately), **What should I do?**, and **Technical details** (evidence items, rule ID/version, raw metadata in Expert mode).

## Deduplication, suppression and alert fatigue

- Alerts deduplicate on `(rule_id, dedup_key)` for an active alert: repeated hits update `occurrence_count` and `last_seen` instead of flooding the list.
- High-frequency routine process starts are collapsed; a suppression window (state-tracked per source/rule) limits repeated low-value findings.
- A single weak indicator never produces a MALICIOUS verdict.
- User feedback (`expected`, `false_positive`, `unknown`, `needs_investigation`) is recorded and shown, and may close a SUSPICIOUS/UNKNOWN alert as a false positive. It cannot silently close a high-confidence MALICIOUS alert (enforced in database logic and tested).

## Attack Story correlation

Related alerts and events (same process, executable, path or destination within a bounded time window) are correlated into an ordered Attack Story: what happened first, what followed, and how the items are linked. The story states observed relationships; it does not invent attacker intent.

## "What changed?" comparison

Current observations are compared with earlier stored observations: newly seen applications, new startup entries, new remote destinations, modified protected files, new vulnerability findings and configuration changes. Each is linked to the underlying local records.

## Rule testing

- Core unit tests cover every rule family, risk/confidence separation, intel exact-match behaviour, startup feel, suppression and correlation.
- `cargo test --workspace` runs them without privileged operations or live malware; fixtures are synthetic hashes, IPs and file paths.
