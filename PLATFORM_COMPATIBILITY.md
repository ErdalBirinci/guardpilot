# Platform Compatibility

Host used for all verification: Windows (x64), Rust 1.100.1, Node 24, Git Bash. macOS and Linux were **not compiled or tested**.

| Capability | Windows | macOS | Linux | Notes |
|---|---|---|---|---|
| Process list + executable path | VERIFIED | Source only | Source only | Shared `crates/platform` |
| Executable SHA-256 | VERIFIED | Source only | Source only | |
| Executable signature | VERIFIED (Authenticode) | Source only | Source only (unknown) | Linux reports unknown, never "valid" |
| Network connection metadata | VERIFIED | Source only | Source only | No payload/DNS observation |
| File integrity baseline/watch | VERIFIED (Home) | Source only | Source only | Agent uses baseline check on protected paths |
| Firewall block IP | VERIFIED in Home; agent elevated path NOT VERIFIED unattended | Unavailable (refused) | Unavailable (refused) | Agent returns honest failure |
| Firewall block app / domain | Unsupported (honest failure in agent) | Unsupported | Unsupported | |
| Quarantine file | VERIFIED (unit test quarantine + refusal of system path) | Source only | Source only | Agent moves file to its quarantine folder + manifest |
| Startup disable | Home source verified on Windows; agent **unsupported (honest failure)** | Source only | Source only | |
| Tauri 2 desktop shell | VERIFIED (Home release; Advanced debug build) | Not built | Not built | Advanced macOS/Linux bundles configured only |
| Local AI via Ollama/llama.cpp | TESTING (code path, deterministic fallback tested) | Not tested | Not tested | Requires user-installed runtime |
| Fleet server | VERIFIED (Windows binary) | Should build (Rust only), not tested | Should build (Rust only), not tested | Linux is the Docker target; image not built |
| Fleet agent | VERIFIED (Windows) | Not built | Not built | |
| Fleet console | VERIFIED (Windows browser review) | Browser | Browser | Reviewed on Windows; macOS/Linux browser rendering not reviewed |

See `platforms/README.md` and `docs/platform-support/matrix.md` for details.
