# Fleet layout map

The requested Fleet sub-areas are implemented as modules inside two crates so the server and agent build as single binaries:

| Requested area | Implementation |
|---|---|
| `fleet/server` | axum management API + console hosting + `api.rs` routes |
| `fleet/agent` | Endpoint agent binary and libraries |
| `fleet/api` | HTTP route handlers and request/response contracts in `fleet/server/src/api.rs`; see `API_CONTRACTS.md` |
| `fleet/enrollment` | Token creation, single-use redemption, CSR re-signing in `fleet/server/src/api.rs` + `tls.rs` |
| `fleet/device-manager` | Device lifecycle, revocation, rotation, heartbeat in `fleet/server/src/api.rs` + `db.rs`; agent side in `fleet/agent/src/lib.rs` |
| `fleet/policy-manager` | Policy validation/versioning/hash in `fleet/server/src/db.rs` using `crates/policy-engine`; delivery in agent heartbeat |
| `fleet/reporting` | `/api/reports/summary`, `/api/overview`, `device_reports` table; no separate service |
| `fleet/deployment` | Dockerfile, compose, backup/restore docs |

No separate crates exist for the sub-areas; splitting them is future work and would not change behavior.
