# Build and release

## Toolchain used for v0.1.0 verification

- Windows 11 x64, Git Bash, Node.js v24.22.3, npm 11.19.1, Rust/Cargo 1.100.1 (MSVC), MSVC Build Tools + Windows SDK, WebView2 Runtime.

## Checks

```bash
cargo test --workspace
npm --prefix apps/desktop run test
npm --prefix apps/desktop run build
node tests/security/verify-boundaries.mjs
npm run check
```

Expected: 57 Rust tests pass, 18 web tests pass, frontend build succeeds, boundary checks pass.

## Debug build

```bash
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --debug --no-bundle
# -> target/debug/guardpilot.exe
```

## Release build (Windows, NSIS installer)

```bash
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles nsis
```

Artifacts from the verified v0.1.0 build (2026-12-30):

| Artifact | Path | Size | SHA-256 |
|---|---|---|---|
| NSIS installer | `target/release/bundle/nsis/GuardPilot_0.1.0_x64-setup.exe` | 4,209,152 bytes (4.01 MiB) | `3ccf470b21ab2251193512987c2959d87cddbf64d1e235443237f57b8e0235ab` |
| Release executable | `target/release/guardpilot.exe` | 6,504,448 bytes | `26c0bd117a9f170e081904e12e3459c54f4647d395dce637b5816cfa5f1763b9` |

Hashes change on every rebuild; regenerate with `sha256sum`.

Notes:

- `src-tauri/tauri.conf.json` keeps `bundle.targets: "all"`; passing `--bundles nsis` avoids requiring WiX/MSI tooling on Windows. The NSIS installer is per-user (`installMode: currentUser`) and embeds the WebView2 bootstrapper.
- The installer is **not code-signed** in this build. SmartScreen may warn. Production release must sign the exe/installer with an Authenticode certificate and timestamp.
- `bundle.resources` was removed from the config: rules and starter feeds are compiled into the binary with `include_str!`, so shipping duplicate rule files beside the executable would be misleading.

## macOS and Linux

Config includes `macOS.minimumSystemVersion: 11.0` and a Linux `deb` section. Build commands:

```bash
# macOS host
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles dmg
# or --bundles app

# Linux host (Debian/Ubuntu)
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles deb
```

These builds were **not** run on this Windows host and will need native compilation fixes and testing. macOS distribution additionally needs a Developer ID signature, hardened runtime and notarization. Linux distribution should add package metadata and signing.

## Versioning

Version is currently `0.1.0` in `package.json` (root + desktop), Cargo manifests and `src-tauri/tauri.conf.json`. Keep them in sync when releasing. The ruleset version is in `rules/detection-rules.json` and compiled into core.

## Release checklist

1. Run `npm run check` and `node tests/security/verify-boundaries.mjs`; confirm all pass.
2. Build debug and exercise the changed flows on a real system (sensors, actions, reports).
3. Build release installer(s); record sizes and SHA-256 checksums in release notes.
4. Sign installer/executable (production); verify on a clean machine/VM with and without WebView2.
5. Update documentation limitations and platform matrix honestly for anything still unverified.
6. Tag the repository version; attach artifacts and checksums; never attach private signing keys or populated user databases.
