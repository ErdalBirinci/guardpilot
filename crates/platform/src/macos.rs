//! macOS adapters: lsof connection polling, FSEvents through `notify`,
//! LaunchAgent/LaunchDaemon inventory, application folders, and built-in
//! Application Firewall status. Endpoint Security and Network Extension
//! entitlements are not available to this build and are reported as such.

use crate::common::{extract_target_path, sha256_text};
use crate::{ExecutableInfo, PostureItem, PrivacyObservation, RawInstalledApp, RawNetwork, RawStartup};
use guardpilot_core::models::Capability;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn platform_name() -> &'static str {
    "macos"
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn cap(id: &str, name: &str, group: &str, state: &str, detail: &str, limitation: &str) -> Capability {
    Capability { id: id.into(), name: name.into(), group: group.into(), state: state.into(), detail: detail.into(), limitation: limitation.into(), os: "macos".into() }
}

pub fn capabilities() -> Vec<Capability> {
    vec![
        cap("network", "Network sensor", "monitoring", "partial", "Runs lsof to list TCP and UDP sockets with owning processes.", "Without root, lsof can only attribute your own processes. Per-connection byte counters, DNS queries and payload inspection are not available. Network Extension is not used. Established-flow direction is inferred."),
        cap("endpoint", "Endpoint process sensor", "monitoring", "active", "Polls processes through sysinfo.", "Snapshot polling can miss short-lived processes. The Endpoint Security Framework requires Apple entitlements that this build does not have, so it is not used. Code signatures are not verified."),
        cap("file", "File integrity sensor", "monitoring", "active", "Uses FSEvents via the notify crate for added folders and stores SHA-256 baselines.", "Only added folders are watched. Changes while GuardPilot is closed are found at the next baseline comparison."),
        cap("posture", "Security configuration checks", "monitoring", "partial", "Reads macOS version, Application Firewall state and FileVault status.", "System update state and third-party antivirus state are not verified by this build and are shown as unknown."),
        cap("privacy", "Camera and microphone access records", "monitoring", "unavailable", "The TCC database is protected by macOS and is not read.", "Camera, microphone and location access are not monitored on macOS in this build."),
        cap("signature", "Code signature inspection", "monitoring", "unavailable", "Gatekeeper/codesign verification is not connected in this build.", "Signature status is reported as unknown."),
        cap("dns", "DNS query observation", "monitoring", "unavailable", "Not implemented in this build.", "No DNS event source is connected."),
        cap("packet_capture", "Packet or payload inspection", "monitoring", "unavailable", "Not implemented by design.", "Connection metadata only."),
        cap("endpoint_security", "Endpoint Security Framework", "monitoring", "unavailable", "Requires Apple's endpoint-security entitlement and a signed system extension.", "Not available to this unsigned development build; no kernel or ES events are collected."),
        cap("network_extension", "Network Extension", "monitoring", "unavailable", "Requires Apple's Network Extension entitlement and system approval.", "Not available to this build."),
        cap("firewall_control", "Firewall response actions", "protection", "unavailable", "Application Firewall control is not implemented for macOS in this build.", "No firewall changes are attempted and no block is simulated."),
        cap("startup_control", "Startup entry remediation", "protection", "permission_required", "Disables user LaunchAgents by renaming the plist with a GuardPilot suffix and can restore it.", "System LaunchAgents and LaunchDaemons under /Library need administrator rights and are refused by this build."),
        cap("quarantine", "File quarantine", "protection", "active", "Moves an approved file into GuardPilot's local quarantine folder with a SHA-256 record and can restore it.", "System folders and GuardPilot's own files are refused."),
    ]
}

pub fn default_protected_paths() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let p = format!("{home}/Library/LaunchAgents");
        if std::path::Path::new(&p).exists() {
            out.push((p, "User LaunchAgents".into()));
        }
    }
    out
}

pub fn startup_folders() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        out.push(format!("{home}/Library/LaunchAgents"));
    }
    out.push("/Library/LaunchAgents".into());
    out.push("/Library/LaunchDaemons".into());
    out
}

fn run(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new(program).args(args).output().ok()?;
    Some((out.status.success(), String::from_utf8_lossy(&out.stdout).to_string()))
}

fn split_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() || value == "*:*" {
        return None;
    }
    let idx = value.rfind(':')?;
    let host = value[..idx].trim_matches(|c| c == '[' || c == ']').to_string();
    let port = value[idx + 1..].parse::<u16>().ok()?;
    if host == "*" {
        return Some(("0.0.0.0".into(), port));
    }
    Some((host, port))
}

fn parse_lsof(text: &str, proto: &str) -> Vec<(u32, String, u16, Option<String>, Option<u16>, String, String)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 9 {
            continue;
        }
        let Ok(pid) = parts[1].parse::<u32>() else { continue };
        let name = parts[8..].join(" ");
        if name.contains("->") {
            let mut sides = name.split("->");
            let left = sides.next().unwrap_or("");
            let right_raw = sides.next().unwrap_or("");
            let state = right_raw.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
            let right = right_raw.split_whitespace().next().unwrap_or("");
            let Some((lip, lport)) = split_host_port(left) else { continue };
            let Some((rip, rport)) = split_host_port(right) else { continue };
            out.push((pid, lip, lport, Some(rip), Some(rport), if state.is_empty() { "ESTABLISHED".into() } else { state }, proto.to_string()));
        } else {
            let state = name.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
            let addr = name.split_whitespace().next().unwrap_or("");
            let Some((lip, lport)) = split_host_port(addr) else { continue };
            out.push((pid, lip, lport, None, None, if state.is_empty() { "BOUND".into() } else { state }, proto.to_string()));
        }
    }
    out
}

pub fn collect_network() -> Result<Vec<RawNetwork>, String> {
    let mut rows: Vec<(RawNetwork, bool)> = Vec::new();
    let mut listeners: HashMap<u32, HashSet<u16>> = HashMap::new();
    for (proto, flag) in [("tcp", "-iTCP"), ("udp", "-iUDP")] {
        let Some((_, text)) = run("lsof", &["-nP", "+c", "0", flag]) else { continue };
        for (pid, lip, lport, rip, rport, state, proto) in parse_lsof(&text, proto) {
            let listening = match &state {
                s if s.contains("LISTEN") => true,
                _ => rport.is_none() || rport == Some(0),
            };
            if proto == "tcp" && listening {
                listeners.entry(pid).or_default().insert(lport);
            }
            rows.push((
                RawNetwork {
                    pid,
                    protocol: proto.clone(),
                    local_ip: lip,
                    local_port: lport,
                    remote_ip: if listening { None } else { rip },
                    remote_port: if listening { None } else { rport },
                    direction: if listening { "listening".into() } else if proto == "tcp" { "tcp_pending".into() } else { "unknown".into() },
                    state: if listening && proto == "tcp" { "LISTENING".into() } else { state },
                },
                false,
            ));
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (mut row, _) in rows {
        if row.direction == "tcp_pending" {
            let inbound = listeners.get(&row.pid).map(|p| p.contains(&row.local_port)).unwrap_or(false);
            row.direction = if inbound { "inbound".into() } else { "outbound".into() };
        }
        let key = format!("{}|{}|{}|{}|{}|{}", row.pid, row.protocol, row.local_ip, row.local_port, row.remote_ip.clone().unwrap_or_default(), row.remote_port.unwrap_or(0));
        if seen.insert(key) {
            out.push(row);
        }
    }
    Ok(out)
}

pub fn signature_batch(_paths: &[String]) -> HashMap<String, ExecutableInfo> {
    HashMap::new()
}

fn parse_plist_string(text: &str, key: &str) -> Option<String> {
    let marker = format!("<key>{}</key>", key);
    let idx = text.find(&marker)?;
    let rest = &text[idx + marker.len()..];
    let start = rest.find("<string>")? + "<string>".len();
    let end = rest[start..].find("</string>")?;
    Some(rest[start..start + end].trim().to_string())
}

fn scan_launch_folder(folder: &str, out: &mut Vec<RawStartup>) {
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.extension().map(|e| e.eq_ignore_ascii_case("plist")).unwrap_or(false) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let name = parse_plist_string(&text, "Label").unwrap_or_else(|| path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "launchd item".into()));
        let target = parse_plist_string(&text, "Program")
            .or_else(|| {
                let idx = text.find("<key>ProgramArguments</key>")?;
                let rest = &text[idx..];
                let start = rest.find("<string>")? + "<string>".len();
                let end = rest[start..].find("</string>")?;
                Some(rest[start..start + end].trim().to_string())
            });
        let location = path.to_string_lossy().to_string();
        let command = target.clone().unwrap_or_else(|| format!("launchd item in {location}"));
        let id = sha256_text(&format!("file:{}:{}", location, name));
        out.push(RawStartup { id, name, command, location_type: "file".into(), location, target_path: target });
    }
}

pub fn scan_startup() -> Result<Vec<RawStartup>, String> {
    let mut out = Vec::new();
    for folder in startup_folders() {
        scan_launch_folder(&folder, &mut out);
    }
    Ok(out)
}

pub fn scan_installed_apps() -> Result<Vec<RawInstalledApp>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut folders = vec!["/Applications".to_string()];
    if let Ok(home) = std::env::var("HOME") {
        folders.push(format!("{home}/Applications"));
    }
    for folder in folders {
        let Ok(entries) = std::fs::read_dir(&folder) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e.eq_ignore_ascii_case("app")).unwrap_or(false) {
                let name = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                if name.is_empty() || !seen.insert(name.to_ascii_lowercase()) {
                    continue;
                }
                // Version extraction from binary plists is intentionally omitted; a null version
                // is never matched against vulnerability ranges.
                out.push(RawInstalledApp { name, version: None, publisher: None, install_location: Some(path.to_string_lossy().to_string()), icon_path: None });
            }
        }
    }
    Ok(out)
}

pub fn collect_posture() -> Vec<PostureItem> {
    let now = now_ms();
    let mut items = Vec::new();
    let version = run("sw_vers", &["-productVersion"]).map(|(_, t)| t.trim().to_string()).unwrap_or_else(|| "unknown".into());
    let build = run("sw_vers", &["-buildVersion"]).map(|(_, t)| t.trim().to_string()).unwrap_or_else(|| "unknown".into());
    if version != "unknown" {
        items.push(PostureItem { key: "os_version".into(), label: "Operating system".into(), status: "ok".into(), value: format!("macOS {version}"), detail: format!("Build {build}."), checked_at: now, source: "sw_vers".into() });
    }
    match run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]) {
        Some((_, text)) => {
            let lower = text.to_ascii_lowercase();
            if lower.contains("enabled") && !lower.contains("disabled") {
                items.push(PostureItem { key: "firewall".into(), label: "macOS Application Firewall".into(), status: "ok".into(), value: "Enabled".into(), detail: text.trim().to_string(), checked_at: now, source: "socketfilterfw --getglobalstate".into() });
            } else if lower.contains("disabled") {
                items.push(PostureItem { key: "firewall".into(), label: "macOS Application Firewall".into(), status: "critical".into(), value: "Disabled".into(), detail: text.trim().to_string(), checked_at: now, source: "socketfilterfw --getglobalstate".into() });
            } else {
                items.push(PostureItem { key: "firewall".into(), label: "macOS Application Firewall".into(), status: "unknown".into(), value: "Could not verify".into(), detail: text.trim().chars().take(160).collect(), checked_at: now, source: "socketfilterfw --getglobalstate".into() });
            }
        }
        None => items.push(PostureItem { key: "firewall".into(), label: "macOS Application Firewall".into(), status: "unknown".into(), value: "Could not verify".into(), detail: "socketfilterfw could not be run.".into(), checked_at: now, source: "socketfilterfw".into() }),
    }
    if let Some((_, text)) = run("fdesetup", &["status"]) {
        if text.to_ascii_lowercase().contains("filevault is on") {
            items.push(PostureItem { key: "disk_encryption".into(), label: "FileVault disk encryption".into(), status: "ok".into(), value: "On".into(), detail: "fdesetup reports FileVault is on.".into(), checked_at: now, source: "fdesetup status".into() });
        } else if text.to_ascii_lowercase().contains("filevault is off") {
            items.push(PostureItem { key: "disk_encryption".into(), label: "FileVault disk encryption".into(), status: "warning".into(), value: "Off".into(), detail: "fdesetup reports FileVault is off.".into(), checked_at: now, source: "fdesetup status".into() });
        }
    }
    items.push(PostureItem { key: "security_updates".into(), label: "System updates".into(), status: "unknown".into(), value: "Not verified".into(), detail: "This build does not verify installed macOS security update state.".into(), checked_at: now, source: "not available".into() });
    items.push(PostureItem { key: "realtime_protection".into(), label: "Real-time antivirus protection".into(), status: "unknown".into(), value: "Not verified".into(), detail: "This build does not verify XProtect or third-party antivirus state.".into(), checked_at: now, source: "not available".into() });
    items
}

pub fn collect_privacy() -> Vec<PrivacyObservation> {
    Vec::new()
}

pub fn is_elevated() -> bool {
    run("id", &["-u"]).map(|(_, t)| t.trim() == "0").unwrap_or(false)
}

pub fn run_elevated_action(_script: &str) -> Result<String, String> {
    Err("Privileged firewall and startup actions are not available on macOS in this build. No change was made.".into())
}
