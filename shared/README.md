# Shared assets

This folder holds contracts and design notes shared by GuardPilot Home, Advanced and Fleet.

## Canonical event schema

- File: `event-schemas/canonical-event.v1.schema.json`
- Rust implementation: `crates/event-engine/src/lib.rs` (`CanonicalEvent`, `normalize`, `validate`, `from_finding`, `SCHEMA_VERSION = "1.0.0"`).
- Rules: optional fields are nullable or omitted; provenance is always `observed` or `inferred`; a rule match is a new event with provenance `inferred` that links to the observed event. Consumers must not fill gaps with guesses.

## Shared engine mapping

| Requested engine | Implementation in this repository |
|---|---|
| Detection, Risk, Explanation, Threat Intelligence, Health | `crates/core` |
| Platform / Network / Endpoint / File Integrity | `crates/platform` |
| Storage / database | `crates/database` |
| Event engine | `crates/event-engine` |
| Licensing | `crates/licensing-engine` |
| Cross-device correlation | `crates/correlation-engine` |
| Policy | `crates/policy-engine` |
| Audit trail | `crates/audit-engine` |
| Local AI provider | `crates/local-ai` |
| Custom rules, Sigma/YARA subset | `crates/intelligence-engine` |

Thin facade crates (`response-engine`, `detection-engine`, etc.) are intentionally not present; the mapping above is the contract.

## Design language

- Deep navy / graphite surfaces, emerald action color, amber warning, red danger. Home uses a friendly consumer layout; Advanced uses a denser professional layout with cyan secondary accent; Fleet Console uses the same token family for monitoring.
- Tailwind CSS v4 with CSS variables in each UI (`--gp-*` in Home/Fleet, `--ap-*` in Advanced). Theme is switched by `data-theme` on `<html>`.
- No shared component package yet: each UI is independently buildable. Shared tokens are documented here instead of extracted code.
