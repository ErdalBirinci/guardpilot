# Risk scoring and confidence

Risk and confidence are separate values on every finding.

## Risk score (0–100)

Risk is computed deterministically in `crates/core/src/risk.rs` and `detection.rs` from the rule's base risk plus bounded modifiers (for example signature status, path risk, exact intel match, repeated pattern).

| Range | Label |
|---|---|
| 0–19 | Very Low |
| 20–39 | Low |
| 40–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

## Confidence (0–100%)

Confidence expresses how strongly the observed evidence supports the finding, independent of how bad it would be if true:

- Exact verified intelligence match (hash/IP/domain): 95%+.
- Verified OS configuration read: high confidence in the observation.
- Heuristic single indicator (risky port, unsigned binary in a temp folder, new startup entry): moderate confidence; the alert text states uncertainty explicitly.
- Missing/unverifiable data never increases confidence.

The UI shows both values, e.g. "Risk 72 (High) · Confidence 65%".

## Finding severity

`critical`, `high`, `medium`, `low`, `info` are assigned per rule and may be adjusted only by documented rule logic. Vulnerability severity comes from the signed advisory's CVSS/severity, never from the product name.

## Health score (overall 0–100)

The overall security posture is a weighted sum of seven component scores. The weights sum to 100:

| Component | Weight |
|---|---|
| Network security | 20 |
| Endpoint security | 18 |
| Application security | 14 |
| File integrity | 15 |
| Vulnerability exposure | 13 |
| Privacy posture | 8 |
| Security configuration | 12 |

Details, per-factor impacts and inactive-sensor handling are in [Security Health scoring](scoring-methodology.md).

## What the score is not

A score is an explanation aid, not a guarantee. GuardPilot shows the factors, freshness and limits for every component and states that missing sensors/data lower or zero the score. An inactive monitor is never treated as safe.
