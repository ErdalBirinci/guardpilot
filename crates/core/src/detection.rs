//! Evidence-driven detection rules.
//!
//! Design constraints:
//! * A single weak indicator never produces a MALICIOUS classification.
//! * MALICIOUS is reserved for an exact match against locally verified threat
//!   intelligence, or a high-confidence combination that is explicitly documented.
//! * Every finding carries its evidence, risk score and confidence separately.

use crate::models::{AlertExplanation, EvidenceItem, Finding, PostureItem, ThreatIntelItem, VulnFindingRow};
use crate::risk::risk_level;
use serde::{Deserialize, Serialize};

pub const RULE_VERSION: &str = "2026.12.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessObservation {
    pub pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub exe_hash: Option<String>,
    pub signature_status: String,
    pub parent_name: Option<String>,
    pub parent_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkObservation {
    pub pid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub executable_hash: Option<String>,
    pub signature_status: String,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    pub protocol: String,
    pub state: String,
    /// "outbound", "inbound", "listening", or "unknown". Direction is inferred
    /// from listening sockets when the OS does not report it directly.
    pub direction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupObservation {
    pub id: String,
    pub name: String,
    pub command: String,
    pub target_path: Option<String>,
    pub signature_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileObservation {
    pub path: String,
    pub event_type: String,
    pub had_baseline: bool,
    pub in_startup_location: bool,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IntelMatch {
    pub kind: String,
    pub value: String,
    pub verdict: String,
    pub severity: String,
    pub source: String,
    pub description: String,
    pub feed_version: String,
}

pub fn signature_trusted(status: &str) -> bool {
    status.eq_ignore_ascii_case("valid")
}

/// True for folders that ordinary users and programs can write to without an installer.
/// These are not proof of malice. They are simply higher-risk locations.
pub fn is_user_writable(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    [
        "/appdata/local/temp/",
        "/windows/temp/",
        "/downloads/",
        "/users/public/",
        "/tmp/",
        "/var/tmp/",
        "/.cache/",
        "/dev/shm/",
    ]
    .iter()
    .any(|needle| p.contains(needle))
        || p.ends_with("/downloads")
        || p.ends_with("/temp")
}

pub fn is_loopback(ip: &str) -> bool {
    let ip = ip.trim_matches(|c| c == '[' || c == ']');
    ip.starts_with("127.") || ip == "::1" || ip == "0.0.0.0" || ip == "::" || ip.eq_ignore_ascii_case("localhost")
}

pub fn is_private_or_local(ip: &str) -> bool {
    let ip = ip.trim_matches(|c| c == '[' || c == ']');
    if ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("169.254.") || ip.starts_with("fe80:") || ip.starts_with("fc") || ip.starts_with("fd") {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|v| v.parse::<u8>().ok()) {
            return (16..=31).contains(&second);
        }
    }
    false
}

pub fn is_executable_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".msi", ".dll", ".sys", ".lnk", ".desktop", ".sh", ".plist", ".app",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

pub fn is_sensitive_file(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".lnk", ".ini",
        ".conf", ".cfg", ".plist", ".service", ".desktop", ".reg", ".xml",
    ]
    .iter()
    .any(|ext| p.ends_with(ext))
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Find the strongest active local intelligence match for an IP, domain or file hash.
pub fn match_intel(
    items: &[ThreatIntelItem],
    ip: Option<&str>,
    domain: Option<&str>,
    sha256: Option<&str>,
    now: i64,
) -> Option<IntelMatch> {
    let ip = ip.map(|v| v.trim().to_string());
    let domain = domain.map(normalize_domain);
    let hash = sha256.map(|v| v.to_ascii_lowercase());
    let mut candidates: Vec<IntelMatch> = Vec::new();

    for item in items {
        if let Some(exp) = item.expires_at {
            if exp <= now {
                continue;
            }
        }
        let value = item.value.trim();
        let hit = match item.kind.as_str() {
            "ip" => ip.as_deref().map(|v| v.eq_ignore_ascii_case(value)).unwrap_or(false),
            "domain" => {
                let entry = normalize_domain(value);
                domain
                    .as_deref()
                    .map(|d| d == entry || d.ends_with(&format!(".{entry}")))
                    .unwrap_or(false)
            }
            "sha256" => hash.as_deref().map(|h| h.eq_ignore_ascii_case(value)).unwrap_or(false),
            _ => false,
        };
        if hit {
            candidates.push(IntelMatch {
                kind: item.kind.clone(),
                value: item.value.clone(),
                verdict: item.verdict.to_ascii_lowercase(),
                severity: item.severity.to_ascii_lowercase(),
                source: item.source.clone(),
                description: item.description.clone(),
                feed_version: item.feed_version.clone(),
            });
        }
    }

    candidates.sort_by_key(|m| match m.verdict.as_str() {
        "malicious" => 0,
        "suspicious" => 1,
        _ => 2,
    });
    candidates.into_iter().next()
}

fn serious_text(severity: &str, confidence: u8) -> String {
    format!(
        "Severity: {}. Confidence: {}%. Severity describes the possible impact. Confidence describes how strongly the evidence supports this finding. They are separate measures.",
        capitalize(severity),
        confidence
    )
}

fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn explanation(
    what: &str,
    why: &str,
    means: &str,
    severity: &str,
    confidence: u8,
    actions: Vec<&str>,
    details: Vec<EvidenceItem>,
) -> AlertExplanation {
    AlertExplanation {
        what_happened: what.to_string(),
        why_flagged: why.to_string(),
        what_it_means: means.to_string(),
        how_serious: serious_text(severity, confidence),
        severity: severity.to_string(),
        confidence,
        what_to_do: actions.into_iter().map(String::from).collect(),
        technical_details: details,
    }
}

fn finding(
    rule_id: &str,
    title: &str,
    category: &str,
    module: &str,
    event_type: &str,
    event_title: &str,
    event_summary: &str,
    severity: &str,
    classification: &str,
    risk_score: u8,
    confidence: u8,
    explanation: AlertExplanation,
    dedup_key: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        rule_version: RULE_VERSION.to_string(),
        title: title.to_string(),
        category: category.to_string(),
        module: module.to_string(),
        event_type: event_type.to_string(),
        event_title: event_title.to_string(),
        event_summary: event_summary.to_string(),
        severity: severity.to_string(),
        classification: classification.to_string(),
        risk_score,
        confidence,
        explanation,
        dedup_key: dedup_key.to_string(),
        action_kind: None,
        action_target: None,
        pid: None,
        process_name: None,
        executable_path: None,
        remote_ip: None,
        remote_domain: None,
        file_path: None,
        file_hash: None,
    }
}

/// Return a matched risky command pattern with a short label.
pub fn suspicious_command_pattern(command_line: &str) -> Option<&'static str> {
    let c = command_line.to_ascii_lowercase();
    let has = |needle: &str| c.contains(needle);
    let is_ps = has("powershell") || has("pwsh");

    if has("vssadmin") && (has("delete shadows") || has("resize shadowstorage")) {
        return Some("Deletes or resizes Windows volume shadow copies, a common ransomware step");
    }
    if has("bcdedit") && (has("recoveryenabled no") || has("bootstatuspolicy ignoreallfailures")) {
        return Some("Turns off Windows recovery options");
    }
    if has("wbadmin") && has("delete") && (has("catalog") || has("backup")) {
        return Some("Deletes Windows backup copies");
    }
    if is_ps && (has("-enc") || has("-encodedcommand") || has("frombase64string")) && (has("downloadstring") || has("invoke-webrequest") || has("iwr ") || has("iex") || has("invoke-expression") || has("net.webclient") || has("start-bitstransfer") || has("-enc")) {
        return Some("Uses PowerShell with encoded or downloaded commands");
    }
    if is_ps && (has("-w hidden") || has("-windowstyle hidden")) && (has("-executionpolicy bypass") || has("-ep bypass") || has("-nop") || has("-noprofile")) {
        return Some("Runs PowerShell hidden with security checks bypassed");
    }
    if has("certutil") && (has("-urlcache") || has("-decode")) && has("http") {
        return Some("Uses certutil, a certificate tool, to download or decode a file");
    }
    if has("mshta") && (has("http") || has("javascript:")) {
        return Some("Uses mshta to open remote or script content");
    }
    if has("regsvr32") && has("scrobj") {
        return Some("Uses regsvr32 to run a remote scriptlet");
    }
    if has("rundll32") && (has("javascript:") || has("http")) {
        return Some("Uses rundll32 to run remote or script content");
    }
    if has("wmic") && has("process") && has("call") && has("create") {
        return Some("Uses WMI to start another process indirectly");
    }
    if has("bitsadmin") && has("/transfer") {
        return Some("Uses BITS to transfer a file in the background");
    }
    if (has("net user") || has("net.exe user")) && has("/add") {
        return Some("Creates a local user account");
    }
    if (has("net localgroup administrators") || has("net.exe localgroup administrators")) && has("/add") {
        return Some("Adds an account to the local administrators group");
    }
    if has("| powershell") || has("|powershell") || has("| sh") || has("| bash") || has("|sh") || has("|bash") {
        return Some("Pipes downloaded content directly into a command interpreter");
    }
    if has("schtasks") && has("/create") {
        return Some("Creates a scheduled task");
    }
    None
}

/// Evaluate a newly observed process.
pub fn evaluate_process(obs: &ProcessObservation, intel: &[ThreatIntelItem], now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    let path = obs.executable_path.clone().unwrap_or_default();
    let cmd = obs.command_line.clone().unwrap_or_default();
    let base_details = vec![
        EvidenceItem::new("Process", format!("{} (PID {})", obs.name, obs.pid)),
        EvidenceItem::new("Executable", if path.is_empty() { "Not available" } else { &path }),
        EvidenceItem::new("Parent process", obs.parent_name.clone().unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Command line", if cmd.is_empty() { "Not available" } else { &cmd }),
        EvidenceItem::new("SHA-256", obs.exe_hash.clone().unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Digital signature", obs.signature_status.clone()),
    ];

    if let Some(m) = match_intel(intel, None, None, obs.exe_hash.as_deref(), now) {
        let malicious = m.verdict == "malicious";
        let (rule, title, category, severity, classification, risk, confidence) = if malicious {
            ("R-INTEL-001", "This running program matches a known malicious file", "Known malicious file", "critical", "MALICIOUS", 95u8, 98u8)
        } else {
            ("R-INTEL-002", "This running program matches a suspicious file in local intelligence", "Threat intelligence match", "high", "SUSPICIOUS", 62u8, 82u8)
        };
        let severity_text = if malicious { "malicious" } else { "suspicious" };
        let what = format!("The program {} is running, and its file fingerprint is listed as {} in your local threat intelligence.", obs.name, severity_text);
        let why = format!("The SHA-256 fingerprint of {} matches an entry from {} (feed version {}). {}", path_or_name(&path, &obs.name), m.source, m.feed_version, m.description).trim().to_string();
        let means = if malicious {
            "This exact file is listed as harmful. Files can be renamed easily, so the fingerprint is stronger evidence than a file name. Threat intelligence can occasionally be wrong or out of date.".to_string()
        } else {
            "This exact file has been flagged as suspicious by a source you imported. It is not proof that the file is harmful, but you should review it.".to_string()
        };
        let mut exp = explanation(&what, &why, &means, severity, confidence, vec![
            "Open Protection Center and review the recommended quarantine action.",
            "GuardPilot will not move or delete the file until you approve the action.",
            "If this is a program you trust, mark the alert as a false positive and check the file with another security tool.",
        ], base_details.clone());
        exp.technical_details.push(EvidenceItem::new("Intelligence source", format!("{} / {} / {}", m.source, m.kind, m.value)));
        let mut f = finding(rule, title, category, "endpoint", "process_started", &format!("{} started", obs.name), &what, severity, classification, risk, confidence, exp, &format!("hash:{}", obs.exe_hash.clone().unwrap_or_default()));
        f.pid = Some(obs.pid);
        f.process_name = Some(obs.name.clone());
        f.executable_path = obs.executable_path.clone();
        f.file_path = obs.executable_path.clone();
        f.file_hash = obs.exe_hash.clone();
        f.action_kind = if !path.is_empty() { Some("quarantine_file".into()) } else { None };
        f.action_target = if !path.is_empty() { Some(path.clone()) } else { None };
        out.push(f);
    }

    if let Some(pattern) = suspicious_command_pattern(&cmd) {
        let confidence = if pattern.contains("PowerShell with encoded") || pattern.contains("regsvr32") || pattern.contains("mshta") { 78u8 } else { 64u8 };
        let risk = if confidence >= 75 { 72u8 } else { 56u8 };
        let what = format!("The program {} started with a command pattern that security tools often see in harmful activity.", obs.name);
        let why = format!("GuardPilot rule R-PROC-001 matched the command line: {}. This is a pattern match, not proof of intent. Some legitimate administration tools use similar commands.", pattern);
        let means = "Commands like this can download or run code, change accounts, or remove recovery options. The same commands also have legitimate uses, so context matters.".to_string();
        let details = base_details.clone();
        let exp = explanation(&what, &why, &means, "high", confidence, vec![
            "Check whether you or an administrator started this program.",
            "If you do not recognize it, do not approve any further prompts it shows.",
            "Review the process tree and related events in the Security Timeline.",
        ], details);
        let mut f = finding("R-PROC-001", "A program started with a risky command pattern", "Suspicious process execution", "endpoint", "process_started", &format!("Risky command: {}", obs.name), &what, "high", "SUSPICIOUS", risk, confidence, exp, &format!("{}:{}", obs.name.to_ascii_lowercase(), pattern_key(&cmd)));
        f.pid = Some(obs.pid);
        f.process_name = Some(obs.name.clone());
        f.executable_path = obs.executable_path.clone();
        f.file_path = obs.executable_path.clone();
        f.file_hash = obs.exe_hash.clone();
        f.action_kind = if !path.is_empty() { Some("quarantine_file".into()) } else { None };
        f.action_target = if !path.is_empty() { Some(path.clone()) } else { None };
        out.push(f);
    }

    let writable = !path.is_empty() && is_user_writable(&path);
    let trusted = signature_trusted(&obs.signature_status);
    if out.is_empty() && writable && !trusted {
        let what = format!("An unsigned program, {}, started from a temporary or download folder.", obs.name);
        let why = format!("The file is in a folder that any program can write to ({}), and its digital signature is {}. Unsigned programs are common, and many are harmless.", path, obs.signature_status);
        let means = "Programs in these folders are not always installed through the normal installer process. This does not mean the program is malicious. It means the file deserves a quick check.".to_string();
        let exp = explanation(&what, &why, &means, "medium", 45, vec![
            "Confirm that you downloaded and started this program yourself.",
            "If you do not recognize it, review its network connections in Live Network.",
            "You can quarantine the file in Protection Center if you do not trust it.",
        ], base_details);
        let mut f = finding("R-PROC-003", "Unsigned program started from a temporary or download folder", "Suspicious process execution", "endpoint", "process_started", &format!("{} started from {}", obs.name, if path.is_empty() { "an unknown location" } else { &path }), &what, "medium", "SUSPICIOUS", 40, 45, exp, &format!("path:{}", path.to_ascii_lowercase()));
        f.pid = Some(obs.pid);
        f.process_name = Some(obs.name.clone());
        f.executable_path = obs.executable_path.clone();
        f.file_path = obs.executable_path.clone();
        f.file_hash = obs.exe_hash.clone();
        f.action_kind = Some("quarantine_file".into());
        f.action_target = Some(path);
        out.push(f);
    }

    out
}

fn path_or_name(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_string() } else { path.to_string() }
}

fn pattern_key(command: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(command.as_bytes());
    hex::encode(&h.finalize()[..8])
}

/// Evaluate a new network observation. Listening sockets are not treated as outbound connections.
pub fn evaluate_network(obs: &NetworkObservation, intel: &[ThreatIntelItem], now: i64) -> Vec<Finding> {
    let mut out = Vec::new();
    if obs.direction == "listening" {
        return out;
    }
    let ip = obs.remote_ip.as_deref();
    let path = obs.executable_path.clone().unwrap_or_default();
    let endpoint = match (ip, obs.remote_domain.as_deref(), obs.remote_port) {
        (Some(ip), _, Some(port)) => format!("{}:{}", ip, port),
        (Some(ip), _, None) => ip.to_string(),
        (None, Some(domain), Some(port)) => format!("{}:{}", domain, port),
        (None, Some(domain), None) => domain.to_string(),
        _ => "an unknown destination".to_string(),
    };
    let details = vec![
        EvidenceItem::new("Process", format!("{} (PID {})", obs.process_name, obs.pid)),
        EvidenceItem::new("Executable", if path.is_empty() { "Not available".into() } else { path.clone() }),
        EvidenceItem::new("Executable SHA-256", obs.executable_hash.clone().unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Destination", endpoint.clone()),
        EvidenceItem::new("Protocol", obs.protocol.to_ascii_uppercase()),
        EvidenceItem::new("Local port", obs.local_port.map(|p| p.to_string()).unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Direction", format!("{} (inferred from local listening sockets where needed)", obs.direction)),
        EvidenceItem::new("Connection state", obs.state.clone()),
        EvidenceItem::new("Digital signature of process", obs.signature_status.clone()),
    ];

    if let Some(m) = match_intel(intel, ip, obs.remote_domain.as_deref(), None, now) {
        let malicious = m.verdict == "malicious";
        let (rule, title, category, severity, classification, risk, confidence) = if malicious {
            ("R-NET-001", "A program connected to a destination listed as malicious", "Known malicious destination", "critical", "MALICIOUS", 92u8, 95u8)
        } else {
            ("R-NET-002", "A program connected to a destination listed as suspicious", "Threat intelligence match", "high", "SUSPICIOUS", 60u8, 80u8)
        };
        let state_word = if malicious { "malicious" } else { "suspicious" };
        let what = format!("{} connected to {}, a destination listed as {} in your local threat intelligence.", obs.process_name, endpoint, state_word);
        let why = format!("Your local feed from {} lists the exact {} {} as {} (feed version {}). {}", m.source, m.kind, m.value, state_word, m.feed_version, m.description).trim().to_string();
        let means = if malicious {
            "If this connection is real and the listed destination is current, data sent there could be controlled or collected by an attacker. Intelligence can be wrong or out of date. GuardPilot does not inspect the content of the connection, so it cannot tell what was sent."
        } else {
            "The destination has been marked as suspicious by a source you imported. Many suspicious addresses are shared hosting and can also run harmless services. This is a reason to look closer, not proof of harm."
        };
        let mut exp = explanation(&what, &why, &means, severity, confidence, vec![
            "Block this destination in Protection Center if you do not recognize it.",
            "If the program is unfamiliar, block the program's network access instead.",
            "If you expected this connection, mark the alert as a false positive.",
        ], details.clone());
        exp.technical_details.push(EvidenceItem::new("Intelligence source", format!("{} / {} / {} / {}", m.source, m.kind, m.value, m.feed_version)));
        let mut f = finding(rule, title, category, "network", "connection_flagged", &format!("{} connected to a flagged destination", obs.process_name), &what, severity, classification, risk, confidence, exp, &format!("{}:{}:{}", obs.process_name.to_ascii_lowercase(), obs.kind_key(), m.value.to_ascii_lowercase()));
        f.pid = Some(obs.pid);
        f.process_name = Some(obs.process_name.clone());
        f.executable_path = obs.executable_path.clone();
        f.remote_ip = obs.remote_ip.clone();
        f.remote_domain = obs.remote_domain.clone();
        f.action_kind = if ip.is_some() { Some("block_destination".into()) } else { Some("block_app".into()) };
        f.action_target = if ip.is_some() { obs.remote_ip.clone() } else if !path.is_empty() { Some(path.clone()) } else { None };
        out.push(f);
    }

    let writable = !path.is_empty() && is_user_writable(&path);
    let trusted = signature_trusted(&obs.signature_status);
    if out.is_empty() && writable && !trusted && !is_private_or_local(ip.unwrap_or("")) && !is_loopback(ip.unwrap_or("")) {
        let what = format!("An unsigned program from a temporary or download folder, {}, connected to {}.", obs.process_name, endpoint);
        let why = format!("The program file is in {} and its digital signature is {}. Programs that are not installed normally often run from these folders. The destination has no local intelligence match.", if path.is_empty() { "a temporary or download folder" } else { &path }, obs.signature_status);
        let means = "This connection does not mean the program is harmful. It means an unverified program made an internet connection, which is worth a quick review.".to_string();
        let exp = explanation(&what, &why, &means, "medium", 48, vec![
            "Check whether you started this program yourself.",
            "If it is unfamiliar, inspect its other connections and block the program's network access.",
            "If you trust the program, mark this alert as a false positive.",
        ], details.clone());
        let mut f = finding("R-NET-011", "Unsigned program from a temporary folder connected to the internet", "Suspicious outbound connection", "network", "connection_flagged", &format!("{} connected to {}", obs.process_name, endpoint), &what, "medium", "SUSPICIOUS", 44, 48, exp, &format!("path:{}", path.to_ascii_lowercase()));
        f.pid = Some(obs.pid);
        f.process_name = Some(obs.process_name.clone());
        f.executable_path = obs.executable_path.clone();
        f.remote_ip = obs.remote_ip.clone();
        f.remote_domain = obs.remote_domain.clone();
        f.action_kind = Some("block_app".into());
        f.action_target = Some(path);
        out.push(f);
    }

    if out.is_empty() && obs.direction == "outbound" {
        let port = obs.remote_port.unwrap_or(0);
        let remote = ip.unwrap_or("");
        let risky = matches!(port, 23 | 445 | 3389 | 512 | 513 | 514) && !is_loopback(remote) && !is_private_or_local(remote);
        let systemish = matches!(obs.pid, 4) || obs.process_name.eq_ignore_ascii_case("system");
        if risky && !systemish {
            let service = match port {
                23 => "Telnet, an unencrypted remote login service",
                445 => "SMB file sharing, which should rarely be contacted directly over the internet",
                3389 => "Remote Desktop, a remote control service",
                _ => "a legacy remote command service",
            };
            let what = format!("{} connected outbound to {} on port {}, used by {}.", obs.process_name, remote, port, service);
            let why = format!("Rule R-NET-010 flags outbound traffic to port {} because this service is commonly abused and is not usually contacted on the public internet. This is a weak indicator on its own.", port);
            let means = "If you use this service on purpose, the connection can be normal. If you did not expect it, ask why this program is contacting a remote file-sharing or remote-control service.".to_string();
            let exp = explanation(&what, &why, &means, "medium", 38, vec![
                "Confirm whether you or your workplace use this remote service.",
                "If you do not recognize the destination, block it in Protection Center.",
                "Look at which other destinations this program contacts.",
            ], details);
            let mut f = finding("R-NET-010", "Program connected to a remote administration or file-sharing port", "Suspicious outbound connection", "network", "connection_flagged", &format!("{} connected to port {}", obs.process_name, port), &what, "medium", "SUSPICIOUS", 34, 38, exp, &format!("port:{}:{}", obs.process_name.to_ascii_lowercase(), port));
            f.pid = Some(obs.pid);
            f.process_name = Some(obs.process_name.clone());
            f.executable_path = obs.executable_path.clone();
            f.remote_ip = obs.remote_ip.clone();
            f.action_kind = if ip.is_some() { Some("block_destination".into()) } else { None };
            f.action_target = obs.remote_ip.clone();
            out.push(f);
        }
    }

    out
}

impl NetworkObservation {
    fn kind_key(&self) -> String {
        match (&self.remote_domain, &self.remote_ip) {
            (Some(d), _) => d.to_ascii_lowercase(),
            (None, Some(ip)) => ip.to_ascii_lowercase(),
            _ => "unknown".into(),
        }
    }
}

/// Evaluate a port-scan indicator from pre-aggregated counts.
pub fn evaluate_port_scan(
    pid: u32,
    process_name: &str,
    executable_path: Option<&str>,
    remote_ip: &str,
    distinct_ports: usize,
    window_secs: i64,
) -> Option<Finding> {
    if distinct_ports < 10 {
        return None;
    }
    let high = distinct_ports >= 20;
    let (risk, confidence) = if high { (66u8, 70u8) } else { (48u8, 55u8) };
    let severity = if high { "high" } else { "medium" };
    let what = format!("{} tried to connect to {} different ports on {} within {} seconds.", process_name, distinct_ports, remote_ip, window_secs);
    let why = format!("Rule R-NET-020 groups outbound connection attempts by process and destination. A normal program usually contacts one or a few service ports. Many different ports in a short time is a port-scanning indicator.");
    let means = "Port scanning is used to discover which services a computer offers. It can also be a sign of a security scanner or a misbehaving program. This pattern alone does not prove harmful intent.".to_string();
    let exp = explanation(&what, &why, &means, severity, confidence, vec![
        "Check whether you started a network scanner or diagnostic tool.",
        "If the program is unfamiliar, block its network access in Protection Center.",
        "Review which ports it tried to reach in the technical details.",
    ], vec![
        EvidenceItem::new("Process", format!("{} (PID {})", process_name, pid)),
        EvidenceItem::new("Executable", executable_path.unwrap_or("Not available")),
        EvidenceItem::new("Destination IP", remote_ip),
        EvidenceItem::new("Distinct destination ports", distinct_ports.to_string()),
        EvidenceItem::new("Time window", format!("{} seconds", window_secs)),
    ]);
    let mut f = finding("R-NET-020", "A program contacted many ports on one destination", "Port scanning indicator", "network", "port_scan_indicator", &format!("Possible port scan by {}", process_name), &what, severity, "SUSPICIOUS", risk, confidence, exp, &format!("{}:{}", pid, remote_ip));
    f.pid = Some(pid);
    f.process_name = Some(process_name.to_string());
    f.executable_path = executable_path.map(String::from);
    f.remote_ip = Some(remote_ip.to_string());
    f.action_kind = executable_path.map(|_| "block_app".into());
    f.action_target = executable_path.map(String::from);
    Some(f)
}

/// Evaluate a newly discovered startup entry. Existing baseline entries must not be passed here.
pub fn evaluate_startup(entry: &StartupObservation) -> Vec<Finding> {
    let mut out = Vec::new();
    let cmd = entry.command.clone();
    let target = entry.target_path.clone().unwrap_or_default();
    let details = vec![
        EvidenceItem::new("Startup entry", entry.name.clone()),
        EvidenceItem::new("Location", entry.id.clone()),
        EvidenceItem::new("Command", cmd.clone()),
        EvidenceItem::new("Target file", if target.is_empty() { "Not resolved".into() } else { target.clone() }),
        EvidenceItem::new("Digital signature", entry.signature_status.clone()),
    ];
    let details = if details.len() < 4 { details } else { details };

    let writable_unsigned = !target.is_empty() && is_user_writable(&target) && !signature_trusted(&entry.signature_status);
    if writable_unsigned {
        let what = format!("A new startup entry named \"{}\" was added. It points to a file in a temporary or download folder.", entry.name);
        let why = format!("The entry was not present during the previous startup scan. It starts {} from {}, and the file's signature is {}.", cmd, target, entry.signature_status);
        let means = "Startup entries make programs run when you sign in. Many legitimate programs add them. An unsigned file in a download or temporary folder is a higher-risk location, but this is not proof of harm.".to_string();
        let exp = explanation(&what, &why, &means, "high", 60, vec![
            "Review the entry in Applications or Protection Center.",
            "If you did not install this program, disable the startup entry. GuardPilot can restore it later.",
            "Do not delete the target file unless you are sure you do not need it.",
        ], details.clone());
        let mut f = finding("R-PERSIST-001", "New startup entry points to an unsigned file in a risky folder", "Potential persistence mechanism", "endpoint", "startup_changed", &format!("New startup entry: {}", entry.name), &what, "high", "SUSPICIOUS", 58, 60, exp, &format!("startup:{}", entry.id));
        f.process_name = None;
        f.file_path = if target.is_empty() { None } else { Some(target.clone()) };
        f.action_kind = Some("disable_startup".into());
        f.action_target = Some(entry.id.clone());
        out.push(f);
    }

    if let Some(pattern) = suspicious_command_pattern(&cmd) {
        let what = format!("A new startup entry named \"{}\" uses a command pattern that security tools often see in harmful activity.", entry.name);
        let why = format!("Rule R-PERSIST-002 matched the startup command against: {}. Pattern matches can also come from legitimate administration scripts.", pattern);
        let means = "This entry would run the command each time you sign in. Confirm that you or an administrator added it on purpose.".to_string();
        let exp = explanation(&what, &why, &means, "high", 68, vec![
            "Confirm that you recognize this startup entry and its publisher.",
            "If you do not, disable it in Protection Center. You can restore it later.",
        ], details);
        let mut f = finding("R-PERSIST-002", "New startup entry uses a risky command pattern", "Unexpected startup change", "endpoint", "startup_changed", &format!("New startup entry uses a risky command: {}", entry.name), &what, "high", "SUSPICIOUS", 66, 68, exp, &format!("startup:{}", entry.id));
        f.file_path = if target.is_empty() { None } else { Some(target) };
        f.action_kind = Some("disable_startup".into());
        f.action_target = Some(entry.id.clone());
        out.push(f);
    }

    out
}

/// Evaluate a file integrity change. Informational changes still return `None` here;
/// the pipeline records them as informational file events.
pub fn evaluate_file(obs: &FileObservation) -> Option<Finding> {
    if !obs.had_baseline && obs.event_type != "created" {
        return None;
    }
    let exe = is_executable_path(&obs.path);
    let sensitive = is_sensitive_file(&obs.path);
    let details = vec![
        EvidenceItem::new("File", obs.path.clone()),
        EvidenceItem::new("Change", obs.event_type.clone()),
        EvidenceItem::new("Previous SHA-256", obs.old_hash.clone().unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Current SHA-256", obs.new_hash.clone().unwrap_or_else(|| "Not available".into())),
        EvidenceItem::new("Startup location", if obs.in_startup_location { "Yes" } else { "No" }),
    ];

    if obs.event_type == "created" && obs.in_startup_location && exe {
        let what = format!("A new executable file appeared in a protected startup location: {}", obs.path);
        let why = "GuardPilot keeps a hash baseline of protected startup folders. This file was not in the baseline. New executables in these folders can be added by installers, but they are also a common way to make a program start automatically.";
        let means = "A new startup program will not run until the next sign-in (or until something starts it). It may be harmless. Review it before you decide.".to_string();
        let exp = explanation(&what, why, &means, "medium", 55, vec![
            "Check whether you installed a program just before this file appeared.",
            "If you do not recognize the file, quarantine it in Protection Center. Quarantine moves the file and can restore it.",
        ], details);
        let mut f = finding("R-FILE-003", "New executable appeared in a protected startup location", "Suspicious file modification", "file", "file_created", &format!("New executable in startup folder: {}", file_name(&obs.path)), &what, "medium", "SUSPICIOUS", 48, 55, exp, &format!("file:{}", obs.path.to_ascii_lowercase()));
        f.file_path = Some(obs.path.clone());
        f.file_hash = obs.new_hash.clone();
        f.action_kind = Some("quarantine_file".into());
        f.action_target = Some(obs.path.clone());
        return Some(f);
    }

    if obs.event_type == "modified" && obs.had_baseline && (obs.in_startup_location && (exe || sensitive)) {
        let what = format!("A protected startup or configuration file changed after its baseline was recorded: {}", obs.path);
        let why = "The file's SHA-256 fingerprint no longer matches the trusted baseline. GuardPilot cannot tell from the hash alone whether the change came from a legitimate update or from unwanted software.";
        let means = "Changes to startup or configuration files can change how programs run when you sign in. If you just installed or updated software, this may be expected.".to_string();
        let exp = explanation(&what, why, &means, "high", 65, vec![
            "Check whether you installed or updated software just before this change.",
            "If the change was not expected, inspect the file and run a scan with your operating system's security tool.",
            "Open File Integrity to review the before and after fingerprints.",
        ], details);
        let mut f = finding("R-FILE-002", "Startup or configuration file changed after the baseline", "Suspicious file modification", "file", "file_modified", &format!("Protected startup file changed: {}", file_name(&obs.path)), &what, "high", "SUSPICIOUS", 58, 65, exp, &format!("file:{}", obs.path.to_ascii_lowercase()));
        f.file_path = Some(obs.path.clone());
        f.file_hash = obs.new_hash.clone();
        return Some(f);
    }

    if obs.event_type == "modified" && obs.had_baseline && exe {
        let what = format!("A protected executable file changed after its baseline was recorded: {}", obs.path);
        let why = "GuardPilot compares file fingerprints with the baseline from the protected folder. This executable's SHA-256 hash changed. Software updates can cause the same change.";
        let means = "If this was not an update you expected, the change deserves review. A changed executable can behave differently from the version you trusted.".to_string();
        let exp = explanation(&what, why, &means, "medium", 58, vec![
            "Confirm that this program was updated recently.",
            "If not, check the publisher's signature on the file and review when it changed.",
        ], details);
        let mut f = finding("R-FILE-001", "Protected executable changed after the baseline", "Suspicious file modification", "file", "file_modified", &format!("Protected executable changed: {}", file_name(&obs.path)), &what, "medium", "SUSPICIOUS", 38, 58, exp, &format!("file:{}", obs.path.to_ascii_lowercase()));
        f.file_path = Some(obs.path.clone());
        f.file_hash = obs.new_hash.clone();
        return Some(f);
    }

    None
}

pub fn file_name(path: &str) -> String {
    path.replace('\\', "/").rsplit('/').next().unwrap_or(path).to_string()
}

/// Text used for every normal connection. It describes only what was observed.
pub fn normal_connection_explanation(process_name: &str, obs: &NetworkObservation, intel_checked: bool) -> String {
    let dest = match (&obs.remote_domain, &obs.remote_ip, obs.remote_port) {
        (_, Some(ip), Some(port)) => format!("{} on port {}", ip, port),
        (_, Some(ip), None) => ip.clone(),
        (Some(d), _, Some(port)) => format!("{} on port {}", d, port),
        _ => "a remote address".to_string(),
    };
    if obs.direction == "listening" {
        format!("{} is waiting for incoming connections on local port {}. This socket is not sending data by itself.", process_name, obs.local_port.map(|p| p.to_string()).unwrap_or_else(|| "unknown".into()))
    } else if !intel_checked {
        format!("{} is connected to {}. GuardPilot has not finished checking this destination against local intelligence.", process_name, dest)
    } else {
        format!("{} is connected to {}. No local threat-intelligence entry matched this destination, and no built-in suspicious pattern fired. GuardPilot does not inspect encrypted content, so this is not a guarantee that the traffic is safe.", process_name, dest)
    }
}

/// Translate a verified negative security setting into an alert. Unknown checks
/// never produce an alert and are never treated as enabled.
pub fn evaluate_posture(item: &PostureItem) -> Option<Finding> {
    if item.status != "critical" && item.status != "warning" {
        return None;
    }
    let (rule, severity, risk, confidence, title, what, why, means, action) = match item.key.as_str() {
        "firewall" if item.status == "critical" => (
            "R-POSTURE-001", "high", 70u8, 92u8,
            "The firewall is turned off",
            format!("The operating system reports that the firewall is off ({}).", item.value),
            format!("This is not a guess: GuardPilot checked the active firewall profiles. Result: {}. Source: {}.", item.value, item.source),
            "Without a firewall, other devices and programs on a network can reach services on this computer more easily. This does not mean your computer is already compromised.".to_string(),
            "Turn the firewall back on in Windows Security or your operating system settings.",
        ),
        "realtime_protection" if item.status == "critical" => (
            "R-POSTURE-002", "critical", 82u8, 92u8,
            "Real-time antivirus protection is turned off",
            format!("The operating system reports that real-time protection is off ({}).", item.value),
            format!("Microsoft Defender reported that antivirus or real-time protection is disabled. Result: {}. Source: {}.", item.value, item.source),
            "Real-time protection checks files and programs as they are opened. With it off, harmful software may run without being checked.".to_string(),
            "Turn real-time protection back on in Windows Security. If another antivirus product is installed on purpose, confirm that it is active and up to date.",
        ),
        "security_updates" if item.status == "warning" => (
            "R-POSTURE-003", "medium", 40u8, 55u8,
            "No recent Windows security update was found",
            format!("The newest update recorded on this computer is old ({}).", item.value),
            format!("GuardPilot checked the installed hotfix history. Result: {}. Source: {}. Some update mechanisms are not listed there, so this is a moderate-confidence indicator.", item.value, item.source),
            "Security updates close known weaknesses. An old update date can mean updates are missing, or simply that this list does not show them. Check Windows Update directly.".to_string(),
            "Open Windows Update and install any available updates.",
        ),
        _ => return None,
    };
    let exp = explanation(
        &what, &why, &means, severity, confidence,
        vec![action, "GuardPilot never changes security settings automatically."],
        vec![
            EvidenceItem::new("Check", item.label.clone()),
            EvidenceItem::new("Verified value", item.value.clone()),
            EvidenceItem::new("Detail", item.detail.clone()),
            EvidenceItem::new("Source", item.source.clone()),
        ],
    );
    let mut f = finding(rule, title, "Security configuration", "posture", "config_issue", title, &what, severity, "SUSPICIOUS", risk, confidence, exp, &format!("posture:{}", item.key));
    f.process_name = None;
    Some(f)
}

/// Turn a high or critical verified vulnerability match into an alert.
/// The alert says "vulnerable version", not "malware" or "attacked".
pub fn evaluate_vulnerability(v: &VulnFindingRow) -> Option<Finding> {
    if v.status != "open" || !matches!(v.severity.as_str(), "high" | "critical") {
        return None;
    }
    let critical = v.severity == "critical";
    let (risk, confidence) = if critical { (74u8, 82u8) } else { (60u8, 80u8) };
    let what = format!("The installed application {} version {} matches {} in the local vulnerability feed.", v.app_name, v.app_version, v.cve_id);
    let why = format!(
        "The product name, publisher and installed version fall inside an affected version range stated by the feed (source: {}, feed version {}). {} {}",
        v.source, v.feed_version, v.summary,
        v.cvss.map(|c| format!("CVSS base score: {:.1}.", c)).unwrap_or_default()
    );
    let means = "This means the software may contain a known weakness. It does not mean the weakness has been used against this computer. The risk depends on whether the affected feature is used and whether an attacker can reach it.".to_string();
    let exp = explanation(&what, &why, &means, &v.severity, confidence, vec![
        &v.recommendation,
        "Check the publisher's official site for the fixed version before you update.",
        "If you no longer use this application, uninstalling it removes the exposure.",
    ], vec![
        EvidenceItem::new("CVE", v.cve_id.clone()),
        EvidenceItem::new("Application", format!("{} {}", v.app_name, v.app_version)),
        EvidenceItem::new("CVSS base score", v.cvss.map(|c| format!("{:.1}", c)).unwrap_or_else(|| "Not provided".into())),
        EvidenceItem::new("Feed", format!("{} (version {})", v.source, v.feed_version)),
        EvidenceItem::new("Matched by", "Product identity and a comparable version inside an affected range"),
    ]);
    let mut f = finding("R-VULN-001", "Installed software matches a known vulnerability", "Vulnerability exposure", "vulnerability", "vulnerability_match", &format!("{} {} is affected by {}", v.app_name, v.app_version, v.cve_id), &what, &v.severity, "SUSPICIOUS", risk, confidence, exp, &format!("vuln:{}:{}:{}", v.cve_id, v.app_name.to_ascii_lowercase(), v.app_version));
    f.process_name = Some(v.app_name.clone());
    f.action_kind = None;
    f.action_target = None;
    Some(f)
}

pub fn risk_label(score: u8) -> &'static str {
    risk_level(score)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intel(kind: &str, value: &str, verdict: &str) -> ThreatIntelItem {
        ThreatIntelItem {
            id: "i1".into(),
            kind: kind.into(),
            value: value.into(),
            verdict: verdict.into(),
            severity: "critical".into(),
            source: "test-feed".into(),
            description: "Test entry".into(),
            expires_at: None,
            feed_version: "test-1".into(),
            imported_at: 0,
        }
    }

    fn net(process: &str, path: &str, ip: &str, port: u16) -> NetworkObservation {
        NetworkObservation {
            pid: 4242,
            process_name: process.into(),
            executable_path: Some(path.into()),
            executable_hash: Some("abc".into()),
            signature_status: "valid".into(),
            remote_ip: Some(ip.into()),
            remote_domain: None,
            remote_port: Some(port),
            local_port: Some(51000),
            protocol: "tcp".into(),
            state: "ESTABLISHED".into(),
            direction: "outbound".into(),
        }
    }

    #[test]
    fn normal_connection_produces_no_finding() {
        let obs = net("chrome.exe", "C:/Program Files/Google/Chrome/chrome.exe", "142.250.1.1", 443);
        assert!(evaluate_network(&obs, &[], 1000).is_empty());
    }

    #[test]
    fn malicious_intel_match_is_malicious_with_strong_confidence() {
        let obs = net("unknown.exe", "C:/Users/a/Downloads/unknown.exe", "203.0.113.9", 443);
        let fs = evaluate_network(&obs, &[intel("ip", "203.0.113.9", "malicious")], 1000);
        let f = fs.iter().find(|f| f.rule_id == "R-NET-001").expect("intel rule");
        assert_eq!(f.classification, "MALICIOUS");
        assert!(f.risk_score >= 80);
        assert!(f.confidence >= 90);
        assert_eq!(f.action_kind.as_deref(), Some("block_destination"));
    }

    #[test]
    fn suspicious_intel_never_becomes_malicious() {
        let obs = net("tool.exe", "C:/Program Files/Tool/tool.exe", "198.51.100.4", 443);
        let fs = evaluate_network(&obs, &[intel("ip", "198.51.100.4", "suspicious")], 1000);
        let f = fs.iter().find(|f| f.rule_id == "R-NET-002").expect("suspicious intel rule");
        assert_eq!(f.classification, "SUSPICIOUS");
        assert!(f.confidence < 90);
    }

    #[test]
    fn expired_intel_is_ignored() {
        let mut item = intel("ip", "203.0.113.9", "malicious");
        item.expires_at = Some(999);
        let obs = net("unknown.exe", "C:/Program Files/Tool/tool.exe", "203.0.113.9", 443);
        assert!(evaluate_network(&obs, &[item], 1000).iter().all(|f| f.rule_id != "R-NET-001"));
    }

    #[test]
    fn domain_intel_matches_subdomains_only_on_label_boundary() {
        let items = [intel("domain", "evil.example", "malicious")];
        assert!(match_intel(&items, None, Some("cdn.evil.example"), None, 10).is_some());
        assert!(match_intel(&items, None, Some("notevil.example"), None, 10).is_none());
    }

    #[test]
    fn listening_socket_is_not_flagged() {
        let mut obs = net("server.exe", "C:/srv/server.exe", "0.0.0.0", 8080);
        obs.direction = "listening".into();
        assert!(evaluate_network(&obs, &[intel("ip", "0.0.0.0", "malicious")], 10).is_empty());
    }

    #[test]
    fn risky_remote_port_is_low_confidence_suspicious() {
        let obs = net("tool.exe", "C:/Program Files/Tool/tool.exe", "198.51.100.10", 445);
        let fs = evaluate_network(&obs, &[], 10);
        let f = fs.iter().find(|f| f.rule_id == "R-NET-010").expect("port rule");
        assert_eq!(f.classification, "SUSPICIOUS");
        assert!(f.confidence <= 45);
        assert!(f.risk_score < 40);
    }

    #[test]
    fn private_smb_traffic_is_not_flagged() {
        let obs = net("explorer.exe", "C:/Windows/explorer.exe", "192.168.1.20", 445);
        assert!(evaluate_network(&obs, &[], 10).iter().all(|f| f.rule_id != "R-NET-010"));
    }

    #[test]
    fn encoded_powershell_download_is_detected() {
        let obs = ProcessObservation {
            pid: 10,
            name: "powershell.exe".into(),
            executable_path: Some("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe".into()),
            command_line: Some("powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA".into()),
            exe_hash: Some("h".into()),
            signature_status: "valid".into(),
            parent_name: Some("cmd.exe".into()),
            parent_pid: Some(5),
        };
        let fs = evaluate_process(&obs, &[], 10);
        assert!(fs.iter().any(|f| f.rule_id == "R-PROC-001"));
        assert!(fs.iter().all(|f| f.classification == "SUSPICIOUS"));
    }

    #[test]
    fn signed_installer_in_downloads_produces_no_process_finding() {
        let obs = ProcessObservation {
            pid: 11,
            name: "setup.exe".into(),
            executable_path: Some("C:/Users/me/Downloads/setup.exe".into()),
            command_line: Some("setup.exe".into()),
            exe_hash: Some("h".into()),
            signature_status: "valid".into(),
            parent_name: Some("explorer.exe".into()),
            parent_pid: Some(1),
        };
        assert!(evaluate_process(&obs, &[], 10).is_empty());
    }

    #[test]
    fn unsigned_binary_in_downloads_is_suspicious_but_not_malicious() {
        let obs = ProcessObservation {
            pid: 12,
            name: "helper.exe".into(),
            executable_path: Some("C:/Users/me/Downloads/helper.exe".into()),
            command_line: Some("helper.exe".into()),
            exe_hash: Some("h".into()),
            signature_status: "unsigned".into(),
            parent_name: None,
            parent_pid: None,
        };
        let fs = evaluate_process(&obs, &[], 10);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].rule_id, "R-PROC-003");
        assert_eq!(fs[0].classification, "SUSPICIOUS");
    }

    #[test]
    fn port_scan_threshold() {
        assert!(evaluate_port_scan(1, "scan.exe", Some("C:/scan.exe"), "198.51.100.2", 9, 60).is_none());
        let f = evaluate_port_scan(1, "scan.exe", Some("C:/scan.exe"), "198.51.100.2", 10, 60).expect("finding");
        assert_eq!(f.rule_id, "R-NET-020");
        let f2 = evaluate_port_scan(1, "scan.exe", Some("C:/scan.exe"), "198.51.100.2", 25, 60).expect("finding");
        assert!(f2.risk_score > f.risk_score);
    }

    #[test]
    fn startup_unsigned_temp_is_flagged_but_signed_system_is_not() {
        let bad = StartupObservation {
            id: "startup:x".into(),
            name: "Updater".into(),
            command: "C:/Users/me/Downloads/updater.exe".into(),
            target_path: Some("C:/Users/me/Downloads/updater.exe".into()),
            signature_status: "unsigned".into(),
        };
        assert!(evaluate_startup(&bad).iter().any(|f| f.rule_id == "R-PERSIST-001"));
        let good = StartupObservation {
            id: "startup:y".into(),
            name: "OneDrive".into(),
            command: "C:/Program Files/OneDrive/OneDrive.exe".into(),
            target_path: Some("C:/Program Files/OneDrive/OneDrive.exe".into()),
            signature_status: "valid".into(),
        };
        assert!(evaluate_startup(&good).is_empty());
    }

    #[test]
    fn new_executable_in_startup_is_detected_and_suggests_quarantine() {
        let obs = FileObservation {
            path: "C:/Users/me/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/drop.exe".into(),
            event_type: "created".into(),
            had_baseline: false,
            in_startup_location: true,
            old_hash: None,
            new_hash: Some("abc".into()),
        };
        let f = evaluate_file(&obs).expect("finding");
        assert_eq!(f.rule_id, "R-FILE-003");
        assert_eq!(f.action_kind.as_deref(), Some("quarantine_file"));
    }

    #[test]
    fn ordinary_document_change_is_recorded_but_not_an_alert() {
        let obs = FileObservation {
            path: "C:/Users/me/Documents/notes.txt".into(),
            event_type: "modified".into(),
            had_baseline: true,
            in_startup_location: false,
            old_hash: Some("a".into()),
            new_hash: Some("b".into()),
        };
        assert!(evaluate_file(&obs).is_none());
    }
}
