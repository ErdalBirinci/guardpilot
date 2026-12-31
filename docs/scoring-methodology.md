# Security Health scoring methodology

Implemented in `crates/core/src/health.rs` (pure, unit-tested) and fed with real database/runtime data in `compute_health_report` (`src-tauri/src/runtime.rs`).

## Weights

| Component | Key | Weight | Active requirement |
|---|---|---|---|
| Network security | `network` | 20 | Network sensor success + connection/alert data |
| Endpoint security | `endpoint` | 18 | Endpoint sensor success |
| Application security | `applications` | 14 | Installed-software inventory + running apps |
| File integrity | `file` | 15 | File sensor success + at least one baseline |
| Vulnerability exposure | `vulnerability` | 13 | A verified vulnerability feed with at least one advisory |
| Privacy posture | `privacy` | 8 | Privacy sensor or verified OS privacy permission data |
| Security configuration | `configuration` | 12 | Recent posture check with verified checks |

If a component's required source is missing, the component is marked **inactive**, scores **0**, and its weight still counts in the denominator. This is intentional: a visibility gap lowers the overall score instead of being ignored. The UI shows "Not active — scores 0" and explains why.

## Factors

Each component lists factors with a positive/negative impact and a plain-language detail:

- Open alerts deduct by area: critical −30, high −20, medium −10, low −4, capped so one area cannot exceed its weight.
- Network: open network alerts, unhealthy sensor state.
- Endpoint: open endpoint alerts; baseline snapshot availability.
- Applications: flagged apps; running unsigned applications outside standard install folders (small deduction per app, because unsigned is common and not proof of harm).
- File integrity: no baseline (−45); open high/critical file alerts; open medium/low file alerts.
- Vulnerability exposure: no verified feed (−45 and **inactive**); stale feed (−25); open findings by severity (critical/high/medium/low with caps).
- Privacy: monitoring unavailable (−50 and limited); recent privacy records are informational; suggest reviewing camera/microphone permissions.
- Security configuration: verified critical item failing (−50), warning item (−25), unverifiable item (−10, unknown is not "on").

## Output fields

Every `HealthReport` includes: overall score, label, component scores, weight, status (`ok`, `limited`, `inactive`), factors with impact and detail, recommended actions, data freshness text, and a measurement-limitations statement. The Security Health page and "Explain my score" dialog render these fields directly; nothing is generated in the frontend.

## Labels

`default_health_label`: 85–100 **Good**, 65–84 **Fair**, 40–64 **Needs attention**, 0–39 **At risk**. The label is a summary of the weighted result, not an independent judgement.

## Freshness and verification

- Live sensors (network/endpoint/file) update at the monitoring interval; posture every 60 seconds and at startup; privacy every 30 seconds; installed software every 5 minutes.
- Feed freshness is derived from the signed package's `generatedAt` timestamp (stale threshold is defined in the core feed code and shown on the card).
- Tests cover healthy input (100), inactive network sensor lowering the total, missing vulnerability feed not treated as clean, firewall-off configuration impact, alert deductions with caps, and limited privacy sensor handling.
