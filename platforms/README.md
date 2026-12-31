# Platforms

Native OS code lives in `crates/platform/src/{windows,macos,linux,common}.rs` and is shared by Home, Advanced and the Fleet agent. Capability reporting is honest: every capability has a state (`active`, `partial`, `permission_required`, `unavailable`) with its limits.

| Area | Windows | macOS | Linux |
|---|---|---|---|
| Process list + executable hash/signature | Implemented; Authenticode verification | Adapter present, not compiled/tested here | Adapter present, not compiled/tested here; signatures unknown |
| Network connection table | Implemented | Adapter present, not compiled/tested here | Adapter present, not compiled/tested here |
| File integrity | Implemented | Adapter present, not compiled/tested here | Adapter present, not compiled/tested here |
| Firewall block IP | Implemented (elevated); verified in Home; Fleet agent unattended elevation not verified | Unavailable | Unavailable |
| Quarantine file | Implemented | Implemented in source, untested | Implemented in source, untested |
| Startup remediation | Implemented | Source present, untested | Source present, untested |

Verified on this host: Windows only (Windows 10/11 x64, WebView2). macOS and Linux are **not verified**; no binaries were built for them.

See `PLATFORM_COMPATIBILITY.md` at the repository root and `docs/platform-support/matrix.md` for the per-capability detail.
