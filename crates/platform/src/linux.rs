//! Linux adapters: procfs network/process tables, inotify through `notify`,
//! autostart entries, package inventory, ufw status, and explicit unsupported
//! errors for privileged actions this build does not implement.

use crate::common::{extract_target_path, sha256_text};
use crate::{ExecutableInfo, PostureItem, PrivacyObservation, RawInstalledApp, RawNetwork, RawStartup};
use guardpilot_core::models::Capability;
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn platform_name() -> &'static str {
    "linux"
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn cap(id: &str, name: &str, group: &str, state: &str, detail: &str, limitation: &str) -> Capability {
    Capability { id: id.into(), name: name.into(), group: group.into(), state: state.into(), detail: detail.into(), limitation: limitation.into(), os: "linux".into() }
}

pub fn capabilities() -> Vec<Capability> {
    vec![
        cap("network", "Network sensor", "monitoring", "partial", "Reads /proc/net/tcp, tcp6, udp and udp6 and maps socket inodes to processes through /proc/<pid>/fd.", "Without root, sockets owned by other users may not be attributable and are skipped. Per-connection byte counters, DNS queries and payload inspection are not available. eBPF is not implemented in this build. Established-flow direction is inferred."),
        cap("endpoint", "Endpoint process sensor", "monitoring", "active", "Polls processes through sysinfo and reads /proc metadata available to the user.", "Snapshot polling can miss short-lived processes. auditd and eBPF process events are not connected. Executable signatures are not verified on Linux."),
        cap("file", "File integrity sensor", "monitoring", "active", "Uses inotify via the notify crate for added folders and stores SHA-256 baselines.", "Only added folders are watched. Changes while GuardPilot is closed are found at the next baseline comparison."),
        cap("posture", "Security configuration checks", "monitoring", "partial", "Reads OS release information and runs `ufw status` when available.", "Firewall status often needs root. OS update state and antivirus status are not verified by this build; those checks are shown as unknown. nftables is not queried directly."),
        cap("privacy", "Camera and microphone access records", "monitoring", "unavailable", "No reliable unprivileged desktop access-event source is connected.", "Camera, microphone and location access are not monitored on Linux in this build."),
        cap("signature", "Executable signature inspection", "monitoring", "unavailable", "ELF binaries do not carry Authenticode signatures and no package-owner check is connected.", "Signature status is reported as unknown. Package provenance is not verified."),
        cap("dns", "DNS query observation", "monitoring", "unavailable", "Not implemented in this build.", "No DNS event source is connected."),
        cap("packet_capture", "Packet or payload inspection", "monitoring", "unavailable", "Not implemented by design.", "Connection metadata only."),
        cap("ebpf", "eBPF kernel monitoring", "monitoring", "unavailable", "Not implemented in this build.", "Requires a signed, privileged loader that this MVP does not ship."),
        cap("firewall_control", "Firewall response actions", "protection", "unavailable", "nftables actions are not implemented for Linux in this build.", "No firewall changes are attempted. Applications can still be blocked on Windows only. GuardPilot will not simulate a block."),
        cap("startup_control", "Startup entry remediation", "protection", "permission_required", "Disables user autostart .desktop files by renaming them with a GuardPilot suffix and can restore them.", "Entries under /etc/xdg/autostart need administrator rights and are refused by this build."),
        cap("quarantine", "File quarantine", "protection", "active", "Moves an approved file into GuardPilot's local quarantine folder with a SHA-256 record and can restore it.", "System folders and GuardPilot's own files are refused."),
    ]
}

pub fn default_protected_paths() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        for (rel, label) in [(".config/autostart", "User autostart folder"), (".config/systemd/user", "User systemd units")] {
            let p = format!("{home}/{rel}");
            if std::path::Path::new(&p).exists() {
                out.push((p, label.to_string()));
            }
        }
    }
    out
}

pub fn startup_folders() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        out.push(format!("{home}/.config/autostart"));
    }
    out.push("/etc/xdg/autostart".to_string());
    out
}

fn parse_proc_addr(raw: &str, ipv6: bool) -> Option<(String, u16)> {
    let (addr, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if addr.len() != 8 {
            return None;
        }
        let mut octets = [0u8; 4];
        for i in 0..4 {
            octets[i] = u8::from_str_radix(&addr[i * 2..i * 2 + 2], 16).ok()?;
        }
        octets.reverse();
        return Some((format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]), port));
    }
    if addr.len() != 32 {
        return None;
    }
    let mut groups = [0u16; 8];
    // /proc stores IPv6 as four little-endian 32-bit words.
    for word in 0..4 {
        let chunk = &addr[word * 8..word * 8 + 8];
        let mut bytes = [0u8; 4];
        for i in 0..4 {
            bytes[i] = u8::from_str_radix(&chunk[i * 2..i * 2 + 2], 16).ok()?;
        }
        bytes.reverse();
        let hi = u16::from_be_bytes([bytes[0], bytes[1]]);
        let lo = u16::from_be_bytes([bytes[2], bytes[3]]);
        groups[word * 2] = hi;
        groups[word * 2 + 1] = lo;
    }
    Some((std::net::Ipv6Addr::new(groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7]).to_string(), port))
}

fn socket_inode_map() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return map };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                let t = target.to_string_lossy();
                if let Some(inode) = t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok()) {
                    map.insert(inode, pid);
                }
            }
        }
    }
    map
}

pub fn collect_network() -> Result<Vec<RawNetwork>, String> {
    let inodes = socket_inode_map();
    let mut rows: Vec<(RawNetwork, bool)> = Vec::new();
    let mut listeners: HashMap<u32, HashSet<u16>> = HashMap::new();
    for (file, proto, ipv6) in [("/proc/net/tcp", "tcp", false), ("/proc/net/tcp6", "tcp", true), ("/proc/net/udp", "udp", false), ("/proc/net/udp6", "udp", true)] {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 10 {
                continue;
            }
            let Some((local_ip, local_port)) = parse_proc_addr(parts[1], ipv6) else { continue };
            let Some((remote_ip, remote_port)) = parse_proc_addr(parts[2], ipv6) else { continue };
            let state_hex = parts[3].to_ascii_uppercase();
            let Ok(inode) = parts[9].parse::<u64>() else { continue };
            let Some(pid) = inodes.get(&inode).copied() else { continue };
            let unspecified = remote_ip == "0.0.0.0" || remote_ip == "::" || remote_port == 0;
            let listening = (proto == "tcp" && state_hex == "0A") || (proto == "udp" && unspecified);
            if proto == "tcp" && listening {
                listeners.entry(pid).or_default().insert(local_port);
            }
            let state = match (proto, state_hex.as_str()) {
                ("tcp", "01") => "ESTABLISHED",
                ("tcp", "02") => "SYN_SENT",
                ("tcp", "06") => "TIME_WAIT",
                ("tcp", "08") => "CLOSE_WAIT",
                ("tcp", "0A") => "LISTENING",
                ("udp", _) if unspecified => "BOUND",
                ("udp", _) => "CONNECTED",
                _ => "OTHER",
            };
            rows.push((
                RawNetwork {
                    pid,
                    protocol: proto.into(),
                    local_ip,
                    local_port,
                    remote_ip: if unspecified { None } else { Some(remote_ip) },
                    remote_port: if unspecified { None } else { Some(remote_port) },
                    direction: if listening { "listening".into() } else if proto == "tcp" { "tcp_pending".into() } else { "unknown".into() },
                    state: state.into(),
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

fn parse_desktop_file(path: &std::path::Path) -> Option<RawStartup> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut name = None;
    let mut exec = None;
    let mut hidden = false;
    let mut in_desktop = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_desktop = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop {
            continue;
        }
        if let Some(v) = line.strip_prefix("Name=") {
            if name.is_none() {
                name = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("Exec=") {
            exec = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Hidden=") {
            hidden = v.trim().eq_ignore_ascii_case("true");
        }
    }
    if hidden {
        return None;
    }
    let exec = exec?;
    let name = name.unwrap_or_else(|| path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "autostart".into()));
    let location = path.to_string_lossy().to_string();
    let id = sha256_text(&format!("file:{}:{}", location, name));
    Some(RawStartup {
        id,
        name,
        command: exec.clone(),
        location_type: "file".into(),
        location,
        target_path: extract_target_path(&exec).map(|p| p.trim_matches('"').to_string()),
    })
}

pub fn scan_startup() -> Result<Vec<RawStartup>, String> {
    let mut out = Vec::new();
    for folder in startup_folders() {
        let Ok(entries) = std::fs::read_dir(&folder) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map(|e| e.eq_ignore_ascii_case("desktop")).unwrap_or(false) {
                if let Some(item) = parse_desktop_file(&path) {
                    out.push(item);
                }
            }
        }
    }
    Ok(out)
}

pub fn scan_installed_apps() -> Result<Vec<RawInstalledApp>, String> {
    let dpkg = Command::new("dpkg-query").args(["-W", "-f=${Package}\\t${Version}\\t${Maintainer}\\n"]).output();
    if let Ok(o) = dpkg {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            return Ok(text
                .lines()
                .filter_map(|line| {
                    let mut parts = line.splitn(3, '\t');
                    let name = parts.next()?.trim();
                    if name.is_empty() {
                        return None;
                    }
                    let version = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    let publisher = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    Some(RawInstalledApp { name: name.to_string(), version, publisher, install_location: None, icon_path: None })
                })
                .collect());
        }
    }
    let rpm = Command::new("rpm").args(["-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n"]).output();
    if let Ok(o) = rpm {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            return Ok(text
                .lines()
                .filter_map(|line| {
                    let mut parts = line.splitn(3, '\t');
                    let name = parts.next()?.trim();
                    if name.is_empty() {
                        return None;
                    }
                    let version = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
                    let publisher = parts.next().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "(none)");
                    Some(RawInstalledApp { name: name.to_string(), version, publisher, install_location: None, icon_path: None })
                })
                .collect());
        }
    }
    Err("No supported package database tool (dpkg-query or rpm) was found.".into())
}

fn run(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let out = Command::new(program).args(args).output().ok()?;
    Some((out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))))
}

pub fn collect_posture() -> Vec<PostureItem> {
    let now = now_ms();
    let mut items = Vec::new();
    let os_text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let pretty = os_text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string()).unwrap_or_else(|| "Linux".into());
    items.push(PostureItem { key: "os_version".into(), label: "Operating system".into(), status: "ok".into(), value: pretty, detail: format!("Kernel {}.", std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into())), checked_at: now, source: "/etc/os-release and /proc/sys/kernel/osrelease".into() });

    match run("ufw", &["status"]) {
        Some((_, text)) => {
            if text.contains("Status: active") {
                items.push(PostureItem { key: "firewall".into(), label: "Firewall (ufw)".into(), status: "ok".into(), value: "Active".into(), detail: "ufw reported that its firewall is active.".into(), checked_at: now, source: "ufw status".into() });
            } else if text.contains("Status: inactive") {
                items.push(PostureItem { key: "firewall".into(), label: "Firewall (ufw)".into(), status: "critical".into(), value: "Inactive".into(), detail: "ufw reported that its firewall is inactive. Another firewall manager such as nftables or firewalld may still be active.".into(), checked_at: now, source: "ufw status".into() });
            } else {
                items.push(PostureItem { key: "firewall".into(), label: "Firewall (ufw)".into(), status: "unknown".into(), value: "Could not verify".into(), detail: format!("ufw did not report a clear state: {}", text.trim().chars().take(180).collect::<String>()), checked_at: now, source: "ufw status".into() });
            }
        }
        None => items.push(PostureItem { key: "firewall".into(), label: "Firewall".into(), status: "unknown".into(), value: "Could not verify".into(), detail: "ufw is not installed. This build does not verify nftables or firewalld state.".into(), checked_at: now, source: "ufw status".into() }),
    }
    items.push(PostureItem { key: "security_updates".into(), label: "System updates".into(), status: "unknown".into(), value: "Not verified".into(), detail: "This build does not verify installed OS security update state on Linux.".into(), checked_at: now, source: "not available".into() });
    items.push(PostureItem { key: "realtime_protection".into(), label: "Real-time antivirus protection".into(), status: "unknown".into(), value: "Not verified".into(), detail: "This build does not verify antivirus or endpoint protection services on Linux.".into(), checked_at: now, source: "not available".into() });
    items
}

pub fn collect_privacy() -> Vec<PrivacyObservation> {
    Vec::new()
}

pub fn is_elevated() -> bool {
    run("id", &["-u"]).map(|(_, t)| t.trim() == "0").unwrap_or(false)
}

pub fn run_elevated_action(_script: &str) -> Result<String, String> {
    Err("Privileged Windows PowerShell actions are not available on Linux. No change was made.".into())
}
