# Installation

## Windows (built and verified on this host)

### Option A — installer

Artifact from the release build:

```
target/release/bundle/nsis/GuardPilot_0.1.0_x64-setup.exe
```

Run it normally. It installs per-user (`installMode: currentUser`) and embeds the WebView2 bootstrapper (if WebView2 is missing, the installer supplies it). The installer is not code-signed in this development build, so Windows SmartScreen may show an "Unknown publisher" warning; verify the SHA-256 before running.

Current artifact checksum (v0.1.0, generated 2026-12-30):

```
3ccf470b21ab2251193512987c2959d87cddbf64d1e235443237f57b8e0235ab  GuardPilot_0.1.0_x64-setup.exe
```

Checksums change on every rebuild; regenerate with `sha256sum target/release/bundle/nsis/*.exe`.

### Option B — run the release binary directly

```
target/release/guardpilot.exe
```

### Option C — development run

```bash
npm install --prefix apps/desktop
npx --prefix apps/desktop tauri dev --config src-tauri/tauri.conf.json
```

Requirements: Windows 10/11 x64, WebView2 Runtime, MSVC Build Tools + Windows SDK (for building from source), Rust stable, Node.js 20+.

### Required privileges

- No administrator rights for monitoring, quarantine, reports or rollback.
- Windows shows UAC only when you approve a firewall block or a machine-wide startup change.

### First run checklist

1. The Command Center shows the monitor strip. All five monitors should become active within a few seconds on Windows; the installed-software scan finishes in the background.
2. Application signatures and running applications fill in after the first endpoint pass.
3. Settings → Data maintenance shows the data folder, database integrity result and retention.
4. Reports → Generate a report and confirm the file appears in `%APPDATA%\com.guardpilot.desktop\reports\`.
5. Optional: import a signed feed in Settings or keep the empty starter feeds and accept that Vulnerability exposure shows "no coverage".

## macOS (code included, not built or tested on this host)

Build on a macOS host with Xcode command line tools, Rust and Node.js:

```bash
npm install --prefix apps/desktop
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles dmg   # or app
```

Notes:

- The macOS adapters and capability registries exist in `crates/platform/src/macos.rs` and are compiled only on macOS. They have not been compiled or tested in this repository's verification; expect possible compilation fixes and native testing before release.
- Network Extension, Endpoint Security Framework and TCC database access need Apple entitlements that this build does not have; those capabilities are declared unavailable.
- Quarantine and user LaunchAgent disable/restore are implemented in shared action code; firewall actions are unavailable.
- Signing and notarization must be configured for distribution; this build has no Apple Developer credentials.

## Linux (code included, not built or tested on this host)

Build on a Linux host with Rust, Node.js and Tauri's Linux prerequisites (for Debian/Ubuntu: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`, `patchelf`, `build-essential`, `libssl-dev`):

```bash
npm install --prefix apps/desktop
npx --prefix apps/desktop tauri build --config src-tauri/tauri.conf.json --bundles deb
```

Notes:

- Linux adapters exist in `crates/platform/src/linux.rs` (procfs-based network, sysinfo process polling, inotify file integrity, ufw/OS-release posture, user autostart entries, quarantine) but were not compiled or tested here; expect possible fixes and native verification.
- Firewall response actions are unavailable; no block is simulated.
- Privacy access records are unavailable; signature inspection reports unknown.

## Where data is stored

- Windows: `%APPDATA%\com.guardpilot.desktop\` (`guardpilot.db`, `quarantine\`, `reports\`)
- macOS: `~/Library/Application Support/com.guardpilot.desktop/`
- Linux: `~/.local/share/com.guardpilot.desktop/`

## Uninstall

Uninstall GuardPilot the normal way for your OS. User data stays in the data folder above unless you remove it manually. GuardPilot does not implement anti-uninstall or hidden persistence. Roll back any firewall rules or startup changes you approved before removing the app so nothing is left pointing at a missing program.
