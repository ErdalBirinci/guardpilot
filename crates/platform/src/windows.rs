//! Windows adapters: netstat endpoint table, PowerShell security configuration
//! queries, Authenticode inspection, startup and uninstall registry inventory,
//! and an elevated helper for approved response actions.

use crate::common::{extract_target_path, normalize_signature_status, sha256_text};
use crate::{
    CommandOutput, ExecutableInfo, PostureItem, PrivacyObservation, RawInstalledApp, RawNetwork, RawStartup,
};
use guardpilot_core::models::Capability;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn platform_name() -> &'static str {
    "windows"
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn temp_path(ext: &str) -> std::path::PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("guardpilot-{}-{}-{}.{}", std::process::id(), now_ms(), n, ext))
}

fn run_powershell(script: &str) -> Result<String, String> {
    let wrapped = format!(
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {}",
        script
    );
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &wrapped]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| format!("Could not start PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().trim_start_matches('\u{feff}').to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else if !stderr.is_empty() {
        Err(stderr)
    } else if !stdout.is_empty() {
        Err(stdout)
    } else {
        Err(format!("PowerShell command failed with exit code {:?}", output.status.code()))
    }
}

fn parse_json_array<T: for<'de> Deserialize<'de>>(text: &str) -> Result<Vec<T>, String> {
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| format!("Unexpected PowerShell JSON: {e}"))?;
    match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| serde_json::from_value::<T>(v).map_err(|e| format!("Unexpected PowerShell item: {e}")))
            .collect(),
        serde_json::Value::Object(_) => Ok(vec![serde_json::from_value::<T>(value).map_err(|e| format!("Unexpected PowerShell item: {e}"))?]),
        _ => Ok(Vec::new()),
    }
}

pub fn capabilities() -> Vec<Capability> {
    let os = "windows".to_string();
    let cap = |id: &str, name: &str, group: &str, state: &str, detail: &str, limitation: &str| Capability {
        id: id.into(), name: name.into(), group: group.into(), state: state.into(), detail: detail.into(), limitation: limitation.into(), os: os.clone(),
    };
    vec![
        cap("network", "Network sensor", "monitoring", "active", "Polls the Windows TCP and UDP endpoint table (netstat -ano) every few seconds and maps each socket to its process.", "Per-connection byte counters are not available through this source. Encrypted content is never inspected. DNS queries are not captured. Established flow direction is inferred from local listening sockets."),
        cap("endpoint", "Endpoint process sensor", "monitoring", "active", "Polls running processes with parent PID, executable path, command line, SHA-256 and Authenticode status.", "This build uses snapshot polling, not ETW. Processes shorter than the poll interval can be missed. Privilege changes are not observed."),
        cap("file", "File integrity sensor", "monitoring", "active", "Uses ReadDirectoryChangesW-style filesystem notifications for protected folders and stores SHA-256 baselines.", "Only folders added to File Integrity are watched. Changes made while GuardPilot is closed are reported at the next baseline comparison."),
        cap("posture", "Security configuration checks", "monitoring", "active", "Queries Windows Firewall profiles, Microsoft Defender status, installed hotfix history and OS version.", "Third-party antivirus tools can make Defender status unavailable; that check is then shown as unknown, never as on."),
        cap("privacy", "Camera and microphone access records", "monitoring", "partial", "Reads Windows CapabilityAccessManager last-use timestamps for webcam and microphone.", "This is a last-use indicator, not a live event. Location access is not available. Apps appear after Windows records their use, and packaged app names can be technical."),
        cap("signature", "Authenticode signature inspection", "monitoring", "active", "Checks executable signatures with Get-AuthenticodeSignature and reads version information.", "A valid signature proves who signed the file, not that the software is safe."),
        cap("dns", "DNS query observation", "monitoring", "unavailable", "Not implemented in this build.", "No DNS event source is connected. Connections show IP addresses; domain names are only present when supplied by verified local intelligence matches."),
        cap("packet_capture", "Packet or payload inspection", "monitoring", "unavailable", "Not implemented by design.", "GuardPilot collects connection metadata only and does not capture payloads or inspect HTTPS content."),
        cap("etw", "ETW kernel event tracing", "monitoring", "unavailable", "Not implemented in this build; process monitoring uses snapshots.", "Very short-lived process and network events can be missed."),
        cap("firewall_control", "Firewall response actions", "protection", "permission_required", "Adds or removes Windows Firewall rules through an elevated PowerShell helper.", "Windows shows a UAC approval prompt for each action. Declining leaves the system unchanged. GuardPilot never changes firewall rules without your confirmation."),
        cap("startup_control", "Startup entry remediation", "protection", "permission_required", "Backs up and disables a startup registry value or startup-folder file, then can restore it.", "Machine-wide startup entries need UAC approval. Only entries GuardPilot can safely restore are offered."),
        cap("quarantine", "File quarantine", "protection", "active", "Moves an approved file into GuardPilot's local quarantine folder with a SHA-256 record and can restore it.", "System folders, Program Files and GuardPilot's own files are refused to prevent system damage."),
    ]
}

pub fn default_protected_paths() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        out.push((format!("{appdata}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), "User startup folder".into()));
    }
    if let Ok(programdata) = std::env::var("PROGRAMDATA") {
        out.push((format!("{programdata}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), "Shared startup folder".into()));
    }
    out
}

pub fn startup_folders() -> Vec<String> {
    default_protected_paths().into_iter().map(|(p, _)| p).collect()
}

fn split_endpoint(value: &str) -> Option<(String, u16)> {
    if value == "*:*" {
        return None;
    }
    let idx = value.rfind(':')?;
    let host = value[..idx].trim_matches(|c| c == '[' || c == ']').to_string();
    let port = value[idx + 1..].parse::<u16>().ok()?;
    Some((host, port))
}

fn is_unspecified(host: &str) -> bool {
    matches!(host, "" | "*" | "0.0.0.0" | "::")
}

pub fn collect_network() -> Result<Vec<RawNetwork>, String> {
    let mut cmd = Command::new("netstat.exe");
    cmd.args(["-ano"]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| format!("Could not run netstat: {e}"))?;
    if !output.status.success() {
        return Err(format!("netstat failed: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_netstat(&text))
}

/// Parse `netstat -ano` output. Kept pure for unit testing.
pub fn parse_netstat(text: &str) -> Vec<RawNetwork> {
    let mut rows: Vec<(RawNetwork, bool)> = Vec::new();
    let mut listeners_by_pid: HashMap<u32, HashSet<u16>> = HashMap::new();

    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto = parts[0].to_ascii_lowercase();
        if proto != "tcp" && proto != "udp" && proto != "tcpv6" && proto != "udpv6" {
            continue;
        }
        let Some((local_ip, local_port)) = split_endpoint(parts[1]) else { continue };
        let remote = split_endpoint(parts[2]);
        let (state_raw, pid_raw) = if proto.starts_with("tcp") {
            if parts.len() < 5 {
                continue;
            }
            (parts[3].to_ascii_uppercase(), parts[4])
        } else {
            ("BOUND".to_string(), parts[3])
        };
        let Ok(pid) = pid_raw.parse::<u32>() else { continue };
        // TIME_WAIT / CLOSE_WAIT rows with PID 0 are kernel leftovers, not attributable flows.
        if pid == 0 {
            continue;
        }
        let remote_ip = remote.as_ref().map(|(h, _)| h.clone()).filter(|h| !is_unspecified(h));
        let remote_port = remote.as_ref().map(|(_, p)| *p).filter(|p| *p != 0);
        let is_listener = proto.starts_with("tcp") && (remote_ip.is_none() || state_raw == "LISTENING");
        let is_bound_udp = proto.starts_with("udp") && remote_ip.is_none();
        let effective_remote_ip = if is_listener || is_bound_udp { None } else { remote_ip };
        let effective_remote_port = if is_listener || is_bound_udp { None } else { remote_port };

        if proto.starts_with("tcp") && is_listener {
            listeners_by_pid.entry(pid).or_default().insert(local_port);
        }
        let direction = if is_listener || is_bound_udp {
            "listening".to_string()
        } else if proto.starts_with("tcp") {
            "tcp_pending".to_string()
        } else {
            "unknown".to_string()
        };
        let state = if is_listener { "LISTENING".to_string() } else if is_bound_udp { "BOUND".to_string() } else { state_raw };
        rows.push((
            RawNetwork {
                pid,
                protocol: if proto.starts_with("tcp") { "tcp".into() } else { "udp".into() },
                local_ip: if is_unspecified(&local_ip) { "0.0.0.0".into() } else { local_ip },
                local_port,
                remote_ip: effective_remote_ip,
                remote_port: effective_remote_port,
                direction,
                state,
            },
            false,
        ));
    }

    let mut out: Vec<RawNetwork> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (mut row, _) in rows {
        if row.direction == "tcp_pending" {
            let pid_listeners = listeners_by_pid.get(&row.pid);
            let has_listener = pid_listeners.map(|p| !p.is_empty()).unwrap_or(false);
            let remote_port = row.remote_port.unwrap_or(0);
            // netstat does not report flow direction for established TCP. Infer it from
            // listening sockets owned by the same process, then from port roles: a local
            // service port lower than the remote ephemeral port is most likely inbound.
            let inbound = row.remote_port.is_none()
                || pid_listeners.map(|ports| ports.contains(&row.local_port)).unwrap_or(false)
                || (has_listener && row.local_port < remote_port)
                || (row.local_port < 1024 && remote_port >= 1024);
            row.direction = if inbound { "inbound".to_string() } else { "outbound".to_string() };
        }
        if row.direction == "outbound" && row.remote_ip.is_none() {
            row.direction = "unknown".to_string();
        }
        let key = format!("{}|{}|{}|{}|{}|{}", row.pid, row.protocol, row.local_ip, row.local_port, row.remote_ip.clone().unwrap_or_default(), row.remote_port.unwrap_or(0));
        if seen.insert(key) {
            out.push(row);
        }
    }
    out.sort_by(|a, b| (a.pid, a.protocol.clone(), a.local_port, a.remote_port.unwrap_or(0)).cmp(&(b.pid, b.protocol.clone(), b.local_port, b.remote_port.unwrap_or(0))));
    out
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsSignature {
    path: String,
    status: String,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    product: Option<String>,
}

pub fn signature_batch(paths: &[String]) -> HashMap<String, ExecutableInfo> {
    let mut out = HashMap::new();
    if paths.is_empty() {
        return out;
    }
    let input_path = temp_path("json");
    let json = match serde_json::to_string(paths) {
        Ok(v) => v,
        Err(_) => return out,
    };
    if std::fs::write(&input_path, json).is_err() {
        return out;
    }
    let script = format!(
        r#"$parsed = Get-Content -Raw -Encoding UTF8 -LiteralPath '{p}' | ConvertFrom-Json
$paths = @($parsed)
$out = @()
foreach ($p in $paths) {{
  try {{
    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    $item = Get-Item -LiteralPath $p -ErrorAction Stop
    $vi = $item.VersionInfo
    $publisher = [string]$vi.CompanyName
    if ([string]::IsNullOrWhiteSpace($publisher) -and $sig.SignerCertificate) {{
      if ($sig.SignerCertificate.Subject -match 'CN=([^,]+)') {{ $publisher = $Matches[1] }}
    }}
    $out += [pscustomobject]@{{ path = [string]$p; status = $sig.Status.ToString(); publisher = $publisher.Trim(); version = ([string]$vi.ProductVersion).Trim(); product = ([string]$vi.ProductName).Trim() }}
  }} catch {{
    $out += [pscustomobject]@{{ path = [string]$p; status = 'UnknownError'; publisher = ''; version = ''; product = '' }}
  }}
}}
ConvertTo-Json -InputObject @($out) -Compress -Depth 3"#,
        p = ps_quote(&input_path.to_string_lossy())
    );
    let result = run_powershell(&script);
    let _ = std::fs::remove_file(&input_path);
    let Ok(text) = result else { return out };
    if let Ok(items) = parse_json_array::<PsSignature>(&text) {
        for item in items {
            out.insert(
                item.path.clone(),
                ExecutableInfo {
                    sha256: None, // caller already computed the hash
                    signature_status: normalize_signature_status(&item.status).to_string(),
                    publisher: item.publisher.filter(|v| !v.trim().is_empty()),
                    version: item.version.filter(|v| !v.trim().is_empty()),
                    product_name: item.product.filter(|v| !v.trim().is_empty()),
                },
            );
        }
    }
    out
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsStartup {
    name: String,
    command: String,
    location_type: String,
    location: String,
}

pub fn scan_startup() -> Result<Vec<RawStartup>, String> {
    let script = r#"
$items = @()
$keys = @(
  @{ Hive = 'HKCU'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' },
  @{ Hive = 'HKLM'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' },
  @{ Hive = 'HKLM'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
)
foreach ($k in $keys) {
  if (Test-Path -LiteralPath $k.Path) {
    $props = Get-ItemProperty -LiteralPath $k.Path -ErrorAction SilentlyContinue
    if ($props) {
      $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
        $loc = $k.Hive + '\' + $k.Path.Substring($k.Path.IndexOf('\') + 1)
        $items += [pscustomobject]@{ name = [string]$_.Name; command = [string]$_.Value; locationType = 'registry'; location = $loc }
      }
    }
  }
}
$folders = @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
$wsh = New-Object -ComObject WScript.Shell
foreach ($f in $folders) {
  if (Test-Path -LiteralPath $f) {
    Get-ChildItem -LiteralPath $f -File -ErrorAction SilentlyContinue | ForEach-Object {
      $cmd = $_.FullName
      if ($_.Extension -ieq '.lnk') {
        try { $sc = $wsh.CreateShortcut($_.FullName); if ($sc.TargetPath) { $cmd = $sc.TargetPath } } catch {}
      }
      $items += [pscustomobject]@{ name = $_.Name; command = [string]$cmd; locationType = 'file'; location = $_.FullName }
    }
  }
}
ConvertTo-Json -InputObject @($items) -Compress -Depth 3
"#;
    let text = run_powershell(script)?;
    let items: Vec<PsStartup> = parse_json_array(&text)?;
    Ok(items
        .into_iter()
        .map(|i| {
            let id = sha256_text(&format!("{}:{}:{}", i.location_type, i.location, i.name));
            let target_path = if i.location_type == "file" && i.command.starts_with(|c: char| c.is_ascii_alphabetic()) && i.command.contains(":\\") {
                Some(i.command.clone())
            } else {
                extract_target_path(&i.command).map(|p| p.trim_matches('"').to_string())
            };
            RawStartup { id, name: i.name, command: i.command, location_type: i.location_type, location: i.location, target_path }
        })
        .collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsInstalledApp {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    install_location: Option<String>,
    #[serde(default)]
    icon_path: Option<String>,
}

fn clean_optional(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

pub fn scan_installed_apps() -> Result<Vec<RawInstalledApp>, String> {
    let script = r#"
$roots = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$apps = @()
foreach ($r in $roots) {
  Get-ItemProperty -Path $r -ErrorAction SilentlyContinue | Where-Object {
    $_.DisplayName -and -not $_.SystemComponent -and -not $_.ReleaseType -and $_.ParentKeyName -ne 'OperatingSystem' -and $_.DisplayName -notlike 'Update for*' -and $_.DisplayName -notlike 'Security Update*' -and $_.DisplayName -notlike 'KB*'
  } | ForEach-Object {
    $apps += [pscustomobject]@{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; publisher = [string]$_.Publisher; installLocation = [string]$_.InstallLocation; iconPath = [string]$_.DisplayIcon }
  }
}
ConvertTo-Json -InputObject @($apps | Sort-Object name, version -Unique) -Compress -Depth 3
"#;
    let text = run_powershell(script)?;
    let items: Vec<PsInstalledApp> = parse_json_array(&text)?;
    Ok(items
        .into_iter()
        .map(|i| RawInstalledApp {
            name: i.name.trim().to_string(),
            version: clean_optional(i.version),
            publisher: clean_optional(i.publisher),
            install_location: clean_optional(i.install_location),
            icon_path: clean_optional(i.icon_path),
        })
        .filter(|a| !a.name.is_empty())
        .collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsFwProfile {
    name: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsDefender {
    antivirus: bool,
    realtime: bool,
    #[serde(default)]
    signature_version: String,
    #[serde(default)]
    signature_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsHotfix {
    id: String,
    installed_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsOs {
    #[serde(default)]
    caption: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    build: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsPosture {
    firewall_ok: bool,
    #[serde(default)]
    firewall_error: String,
    #[serde(default)]
    firewall: Vec<PsFwProfile>,
    defender: Option<PsDefender>,
    #[serde(default)]
    defender_error: String,
    hotfix: Option<PsHotfix>,
    os: Option<PsOs>,
}

fn posture_script() -> &'static str {
    r#"
$firewallOk = $true
$firewallError = ''
$firewall = @()
try {
  $firewall = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enabled = (([int]$_.Enabled) -eq 1) } })
} catch { $firewallOk = $false; $firewallError = $_.Exception.Message }

$defender = $null
$defenderError = ''
try {
  $m = Get-MpComputerStatus -ErrorAction Stop
  $sigAt = [int64]0
  if ($m.AntivirusSignatureLastUpdated) { $sigAt = ([DateTimeOffset]$m.AntivirusSignatureLastUpdated).ToUnixTimeMilliseconds() }
  $defender = [pscustomobject]@{ antivirus = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled; signatureVersion = [string]$m.AntivirusSignatureVersion; signatureAt = $sigAt }
} catch { $defenderError = $_.Exception.Message }

$hotfix = $null
try {
  $h = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
  if ($h) { $hotfix = [pscustomobject]@{ id = [string]$h.HotFixID; installedAt = ([DateTimeOffset]$h.InstalledOn).ToUnixTimeMilliseconds() } }
} catch {}

$os = $null
try {
  $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  $os = [pscustomobject]@{ caption = [string]$o.Caption; version = [string]$o.Version; build = [string]$o.BuildNumber }
} catch {}

[pscustomobject]@{ firewallOk = $firewallOk; firewallError = $firewallError; firewall = @($firewall); defender = $defender; defenderError = $defenderError; hotfix = $hotfix; os = $os } | ConvertTo-Json -Compress -Depth 6
"#
}

pub fn collect_posture() -> Vec<PostureItem> {
    let mut items = Vec::new();
    let checked_at = now_ms();
    let source = "Windows PowerShell: Get-NetFirewallProfile, Get-MpComputerStatus, Get-HotFix, Win32_OperatingSystem";
    let text = match run_powershell(posture_script()) {
        Ok(t) => t,
        Err(e) => {
            return vec![PostureItem {
                key: "posture_query".into(), label: "Security settings".into(), status: "unknown".into(), value: "Could not verify".into(),
                detail: format!("The Windows security configuration query failed: {e}"), checked_at, source: source.into(),
            }];
        }
    };
    let parsed: PsPosture = match serde_json::from_str(text.trim()) {
        Ok(p) => p,
        Err(e) => {
            return vec![PostureItem {
                key: "posture_query".into(), label: "Security settings".into(), status: "unknown".into(), value: "Could not verify".into(),
                detail: format!("The Windows security configuration result could not be read: {e}"), checked_at, source: source.into(),
            }];
        }
    };

    // Firewall
    if parsed.firewall_ok && !parsed.firewall.is_empty() {
        let off: Vec<&str> = parsed.firewall.iter().filter(|p| !p.enabled).map(|p| p.name.as_str()).collect();
        let on: Vec<&str> = parsed.firewall.iter().filter(|p| p.enabled).map(|p| p.name.as_str()).collect();
        if off.is_empty() {
            items.push(PostureItem { key: "firewall".into(), label: "Windows Firewall".into(), status: "ok".into(), value: "On for all profiles".into(), detail: format!("Verified on profiles: {}.", on.join(", ")), checked_at, source: "Get-NetFirewallProfile -PolicyStore ActiveStore".into() });
        } else {
            items.push(PostureItem { key: "firewall".into(), label: "Windows Firewall".into(), status: "critical".into(), value: format!("Off for: {}", off.join(", ")), detail: format!("Verified on profiles: {}. Turn the firewall back on in Windows Security.", if on.is_empty() { "none".into() } else { on.join(", ") }), checked_at, source: "Get-NetFirewallProfile -PolicyStore ActiveStore".into() });
        }
    } else {
        items.push(PostureItem { key: "firewall".into(), label: "Windows Firewall".into(), status: "unknown".into(), value: "Could not verify".into(), detail: if parsed.firewall_error.is_empty() { "No firewall profile was returned.".into() } else { format!("Query error: {}", parsed.firewall_error) }, checked_at, source: "Get-NetFirewallProfile -PolicyStore ActiveStore".into() });
    }

    // Defender / antivirus
    match &parsed.defender {
        Some(d) if d.antivirus && d.realtime => {
            items.push(PostureItem { key: "realtime_protection".into(), label: "Real-time antivirus protection".into(), status: "ok".into(), value: "On".into(), detail: format!("Microsoft Defender reports antivirus and real-time protection enabled. Security intelligence version {}.", d.signature_version), checked_at, source: "Get-MpComputerStatus".into() });
            if d.signature_at > 0 {
                let age_days = ((checked_at - d.signature_at).max(0)) / 86_400_000;
                if age_days > 7 {
                    items.push(PostureItem { key: "antivirus_signatures".into(), label: "Antivirus definitions".into(), status: "warning".into(), value: format!("{} days old", age_days), detail: format!("Last signature update was {age_days} days ago (version {}).", d.signature_version), checked_at, source: "Get-MpComputerStatus".into() });
                } else {
                    items.push(PostureItem { key: "antivirus_signatures".into(), label: "Antivirus definitions".into(), status: "ok".into(), value: format!("Updated {} day(s) ago", age_days), detail: format!("Security intelligence version {}.", d.signature_version), checked_at, source: "Get-MpComputerStatus".into() });
                }
            }
        }
        Some(d) => {
            items.push(PostureItem { key: "realtime_protection".into(), label: "Real-time antivirus protection".into(), status: "critical".into(), value: "Off".into(), detail: format!("Microsoft Defender reports antivirus enabled = {}, real-time protection enabled = {}. Turn protection back on in Windows Security.", d.antivirus, d.realtime), checked_at, source: "Get-MpComputerStatus".into() });
        }
        None => {
            items.push(PostureItem { key: "realtime_protection".into(), label: "Real-time antivirus protection".into(), status: "unknown".into(), value: "Could not verify".into(), detail: if parsed.defender_error.is_empty() { "Microsoft Defender status was not returned. Another antivirus product may be installed.".into() } else { format!("Get-MpComputerStatus failed: {}. Another antivirus product may be installed.", parsed.defender_error) }, checked_at, source: "Get-MpComputerStatus".into() });
        }
    }

    // Updates
    match &parsed.hotfix {
        Some(h) if h.installed_at > 0 => {
            let age_days = ((checked_at - h.installed_at).max(0)) / 86_400_000;
            if age_days > 35 {
                items.push(PostureItem { key: "security_updates".into(), label: "Windows security updates".into(), status: "warning".into(), value: format!("Latest hotfix {} is {} days old", h.id, age_days), detail: "No newer hotfix is recorded by Get-HotFix. Feature updates or other update mechanisms may not appear in this list. Check Windows Update.".into(), checked_at, source: "Get-HotFix".into() });
            } else {
                items.push(PostureItem { key: "security_updates".into(), label: "Windows security updates".into(), status: "ok".into(), value: format!("Latest hotfix {} ({} days ago)", h.id, age_days), detail: "Based on the most recent update date reported by Get-HotFix.".into(), checked_at, source: "Get-HotFix".into() });
            }
        }
        _ => items.push(PostureItem { key: "security_updates".into(), label: "Windows security updates".into(), status: "unknown".into(), value: "Could not verify".into(), detail: "Get-HotFix returned no dated update. Check Windows Update directly.".into(), checked_at, source: "Get-HotFix".into() }),
    }

    if let Some(os) = &parsed.os {
        if !os.caption.is_empty() {
            items.push(PostureItem { key: "os_version".into(), label: "Operating system".into(), status: "ok".into(), value: os.caption.clone(), detail: format!("Version {}, build {}.", os.version, os.build), checked_at, source: "Win32_OperatingSystem".into() });
        }
    }
    items
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PsPrivacy {
    resource: String,
    app: String,
    file_time: i64,
}

pub fn collect_privacy() -> Vec<PrivacyObservation> {
    let script = r#"
$out = @()
$base = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
foreach ($res in @('webcam', 'microphone')) {
  $root = Join-Path $base $res
  if (Test-Path -LiteralPath $root) {
    $entries = @(Get-ChildItem -LiteralPath $root -Recurse -Depth 2 -ErrorAction SilentlyContinue)
    foreach ($e in $entries) {
      $p = Get-ItemProperty -LiteralPath $e.PSPath -ErrorAction SilentlyContinue
      if ($null -eq $p) { continue }
      $last = [int64]0
      if ($p.PSObject.Properties.Name -contains 'LastUsedTimeStart' -and $p.LastUsedTimeStart) { $start = [int64]$p.LastUsedTimeStart; if ($start -gt $last) { $last = $start } }
      if ($p.PSObject.Properties.Name -contains 'LastUsedTimeStop' -and $p.LastUsedTimeStop) { $stop = [int64]$p.LastUsedTimeStop; if ($stop -gt $last) { $last = $stop } }
      if ($last -gt 0) {
        $name = ($e.PSChildName -replace '#', '\')
        $out += [pscustomobject]@{ resource = $res; app = $name; fileTime = $last }
      }
    }
  }
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 3
"#;
    let Ok(text) = run_powershell(script) else { return Vec::new() };
    let Ok(items) = parse_json_array::<PsPrivacy>(&text) else { return Vec::new() };
    const EPOCH_DIFF_MS: i64 = 11_644_473_600_000;
    let mut map: HashMap<(String, String), i64> = HashMap::new();
    for i in items {
        let unix_ms = (i.file_time / 10_000) - EPOCH_DIFF_MS;
        if unix_ms <= 0 {
            continue;
        }
        let key = (i.app, i.resource);
        let entry = map.entry(key).or_insert(0);
        if unix_ms > *entry {
            *entry = unix_ms;
        }
    }
    map.into_iter()
        .map(|((app_name, resource), last_used)| PrivacyObservation {
            app_name,
            resource,
            last_used,
            source: "Windows CapabilityAccessManager last-use record".into(),
        })
        .collect()
}

pub fn is_elevated() -> bool {
    let script = "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)";
    run_powershell(script).map(|v| v.trim().eq_ignore_ascii_case("true")).unwrap_or(false)
}

fn encode_powershell(script: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

/// Run an approved action in an elevated PowerShell process. The returned string
/// is the action's own output. A declined UAC prompt returns an error and changes nothing.
pub fn run_elevated_action(script: &str) -> Result<String, String> {
    let out_path = temp_path("txt");
    let out_ps = ps_quote(&out_path.to_string_lossy());
    let action = format!(
        r#"$ErrorActionPreference = 'Stop'
try {{
  $gpResult = & {{
{script}
  }} 2>&1 | Out-String
  if ([string]::IsNullOrWhiteSpace($gpResult)) {{ $gpResult = 'Action completed.' }}
  Set-Content -LiteralPath '{out}' -Value ('OK:' + $gpResult.Trim()) -Encoding UTF8
}} catch {{
  Set-Content -LiteralPath '{out}' -Value ('ERROR:' + $_.Exception.Message) -Encoding UTF8
  exit 1
}}"#,
        script = script,
        out = out_ps
    );
    let encoded_action = encode_powershell(&action);
    let wrapper = format!(
        r#"try {{
  $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand','{enc}')
  exit $p.ExitCode
}} catch {{
  Set-Content -LiteralPath '{out}' -Value ('ERROR:' + $_.Exception.Message) -Encoding UTF8
  exit 1
}}"#,
        enc = encoded_action,
        out = out_ps
    );
    let encoded_wrapper = encode_powershell(&wrapper);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded_wrapper]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd.output().map_err(|e| format!("Could not start the elevation helper: {e}"))?;
    let result_text = std::fs::read_to_string(&out_path).ok();
    let _ = std::fs::remove_file(&out_path);

    let stderr = String::from_utf8_lossy(&output.stderr);
    if let Some(text) = result_text {
        let clean = text.trim().trim_start_matches('\u{feff}');
        if let Some(ok) = clean.strip_prefix("OK:") {
            if output.status.success() {
                return Ok(ok.trim().to_string());
            }
            return Err(format!("The elevated helper reported success but exited with {:?}. The result was not trusted.", output.status.code()));
        }
        if let Some(err) = clean.strip_prefix("ERROR:") {
            return Err(format_action_error(err.trim()));
        }
        return Err(format!("The elevated helper returned an unexpected result: {}", clean.chars().take(300).collect::<String>()));
    }
    if output.status.success() {
        Err("The elevated helper exited without reporting a result. Check Windows Firewall or startup entries before you try again.".into())
    } else {
        Err(format_action_error(stderr.trim()))
    }
}

fn format_action_error(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("canceled by the user") || lower.contains("cancelled by the user") || lower.contains("operation was canceled") {
        "Administrator approval was declined or canceled. No change was made.".to_string()
    } else if lower.contains("access is denied") || lower.contains("access denied") {
        "Windows denied the action. No change was confirmed. Check permissions and try again.".to_string()
    } else if message.is_empty() {
        "The action failed without an error message. No change was confirmed.".to_string()
    } else {
        format!("The action failed: {message}")
    }
}

/// Parse test output from `CommandOutput` helper; not exposed to the frontend.
#[allow(dead_code)]
pub fn command_output(success: bool, stdout: &str, stderr: &str) -> CommandOutput {
    CommandOutput { success, stdout: stdout.into(), stderr: stderr.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_parser_maps_established_outbound_and_listening() {
        let sample = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       2800\r\n  TCP    192.168.1.5:51000      142.250.1.1:443        ESTABLISHED     4242\r\n  TCP    192.168.1.5:5000       192.168.1.9:52000      ESTABLISHED     2800\r\n  TCP    127.0.0.1:49671        127.0.0.1:55371        TIME_WAIT       0\r\n  UDP    0.0.0.0:5353           *:*                                    3333\r\n";
        let rows = parse_netstat(sample);
        assert_eq!(rows.len(), 4, "TIME_WAIT row with PID 0 must be skipped");
        let listener = rows.iter().find(|r| r.local_port == 135).unwrap();
        assert_eq!(listener.direction, "listening");
        assert!(listener.remote_ip.is_none());
        let outbound = rows.iter().find(|r| r.local_port == 51000).unwrap();
        assert_eq!(outbound.direction, "outbound");
        assert_eq!(outbound.remote_ip.as_deref(), Some("142.250.1.1"));
        assert_eq!(outbound.remote_port, Some(443));
        let inbound = rows.iter().find(|r| r.local_port == 5000).unwrap();
        assert_eq!(inbound.direction, "inbound");
        let udp = rows.iter().find(|r| r.protocol == "udp").unwrap();
        assert_eq!(udp.direction, "listening");
    }

    #[test]
    fn netstat_parser_handles_ipv6() {
        let sample = "  TCP    [::]:445               [::]:0                 LISTENING       4\n  TCP    [fe80::1%12]:51000     [2606:4700::1111]:443  ESTABLISHED     99\n";
        let rows = parse_netstat(sample);
        assert_eq!(rows.len(), 2);
        let outbound = rows.iter().find(|r| r.local_port == 51000).unwrap();
        assert_eq!(outbound.direction, "outbound");
        assert_eq!(outbound.remote_ip.as_deref(), Some("2606:4700::1111"));
    }

    #[test]
    fn target_path_is_extracted() {
        assert_eq!(extract_target_path("\"C:\\Program Files\\App\\a.exe\" /min").as_deref(), Some("C:\\Program Files\\App\\a.exe"));
    }
}
