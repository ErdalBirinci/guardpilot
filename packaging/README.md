# Packaging artifacts

Tauri generates installers from `src-tauri/tauri.conf.json`. No custom NSIS/WiX scripts are checked in.

## Verified artifact (Windows, v0.1.0)

```
target/release/bundle/nsis/GuardPilot_0.1.0_x64-setup.exe
```

- Size: 4,209,152 bytes (4.01 MiB)
- SHA-256: `3ccf470b21ab2251193512987c2959d87cddbf64d1e235443237f57b8e0235ab`
- Installer mode: per-user (`currentUser`), WebView2 bootstrapper embedded.
- Unsigned development build: no code-signing certificate was configured. Sign and timestamp before public distribution.

Standalone executable: `target/release/guardpilot.exe` (6,504,448 bytes, SHA-256 `26c0bd117a9f170e081904e12e3459c54f4647d395dce637b5816cfa5f1763b9`).

## Rebuild

```bash
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles nsis
```

## Other platforms

macOS (`.dmg`/`.app`) and Linux (`.deb`) targets are configured but were not built on this Windows host. They require native hosts, platform toolchains and signing/notarization credentials. See `docs/build-and-release.md`.

## What is inside the bundle

- Frontend assets compiled by Vite from `apps/desktop/dist`.
- Rust binary with core rules, starter feeds and public key compiled in (`include_str!`).
- Icons from `src-tauri/icons` generated from `assets/icon.svg`.
- No rule files are shipped as loose resources; there is no updater, no shell/fs/http plugin and no private key.

## Checksums

Always regenerate checksums after rebuilding:

```bash
sha256sum target/release/bundle/nsis/*.exe target/release/guardpilot.exe
```
