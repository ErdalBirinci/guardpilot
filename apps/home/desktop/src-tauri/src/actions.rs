//! Approval-based response actions with previews, rollback and audit logging.
//!
//! The frontend cannot execute raw scripts. It sends an action type and typed
//! parameters; the backend validates them, builds every script itself, and
//! requires the exact confirmation phrase returned by its own preview.

use crate::runtime;
use crate::state::{now_ms, AppState};
use guardpilot_core::intel::sha256_hex;
use guardpilot_core::models::{ActionPreview, ResponseActionRow};
use guardpilot_platform as platform;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResult {
    pub action: Option<ResponseActionRow>,
    pub success: bool,
    pub message: String,
}

fn path_key(path: &str) -> String {
    let s = path.replace('\\', "/");
    if cfg!(windows) { s.to_ascii_lowercase() } else { s }
}

fn under_root(path: &str, root: &str) -> bool {
    let p = path_key(path);
    let r = path_key(root);
    let r = r.trim_end_matches('/');
    if r.is_empty() {
        return p.starts_with('/');
    }
    p == r || p.starts_with(&format!("{r}/"))
}

fn clean_path(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    if let Some(stripped) = s.strip_prefix("\\\\?\\") {
        if stripped.len() > 2 && stripped.as_bytes()[1] == b':' {
            return stripped.to_string();
        }
    }
    s
}

fn string_param(params: &Value, key: &str) -> Result<String, String> {
    let v = params.get(key).and_then(|v| v.as_str()).map(|s| s.trim().to_string()).unwrap_or_default();
    if v.is_empty() {
        return Err(format!("Missing required value \"{key}\"."));
    }
    if v.contains('\0') || v.contains('\n') || v.contains('\r') {
        return Err(format!("The value \"{key}\" contains characters that are not allowed."));
    }
    Ok(v)
}

fn ps_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn firewall_available(cap: &guardpilot_core::models::Capability) -> bool {
    cap.state == "permission_required" || cap.state == "active" || cap.state == "partial"
}

fn unsupported(base: ActionPreview, reason: impl Into<String>) -> ActionPreview {
    ActionPreview { can_execute: false, unsupported_reason: Some(reason.into()), ..base }
}

fn preview_base(action_type: &str, title: &str, phrase: &str, params: Value, target_label: &str) -> ActionPreview {
    ActionPreview {
        action_type: action_type.into(), title: title.into(), what_will_happen: String::new(), why_recommended: String::new(), affected: String::new(),
        consequences: vec![], reversible: true, rollback_note: String::new(), requires_elevation: false, confirmation_phrase: phrase.into(),
        confirmation_hint: format!("Type {phrase} to approve this action."), can_execute: true, unsupported_reason: None, params, target_label: target_label.into(),
    }
}

fn firewall_rule_base(exe: &str) -> String {
    format!("GuardPilot App Block {}", &sha256_hex(format!("appblock:{}", exe.to_ascii_lowercase()).as_bytes())[..16])
}

fn firewall_script_block_ip(ip: &str) -> String {
    format!(
        r#"$gpName = 'GuardPilot Block IP {ip}'
$gpOld = Get-NetFirewallRule -DisplayName $gpName -ErrorAction SilentlyContinue
if ($gpOld) {{ $gpOld | Remove-NetFirewallRule -ErrorAction Stop }}
New-NetFirewallRule -DisplayName $gpName -Description 'Created by GuardPilot with user approval' -Direction Outbound -Action Block -RemoteAddress '{ip}' -Profile Any | Out-Null
"Blocked outbound traffic to {ip}. Windows Firewall rule: $gpName""#,
        ip = ps_quote(ip)
    )
}

fn firewall_script_unblock_ip(ip: &str) -> String {
    format!(
        r#"$gpName = 'GuardPilot Block IP {ip}'
$gpOld = Get-NetFirewallRule -DisplayName $gpName -ErrorAction SilentlyContinue
if ($gpOld) {{ $gpOld | Remove-NetFirewallRule -ErrorAction Stop; "Removed Windows Firewall rule: $gpName" }} else {{ "No GuardPilot rule for {ip} was present. Nothing needed to be removed; the address is not blocked by GuardPilot." }}"#,
        ip = ps_quote(ip)
    )
}

fn firewall_script_block_app(exe: &str) -> String {
    let base = firewall_rule_base(exe);
    format!(
        r#"$gpBase = '{base}'
$gpProgram = '{program}'
foreach ($gpName in @("$gpBase Out", "$gpBase In")) {{
  $gpOld = Get-NetFirewallRule -DisplayName $gpName -ErrorAction SilentlyContinue
  if ($gpOld) {{ $gpOld | Remove-NetFirewallRule -ErrorAction Stop }}
}}
New-NetFirewallRule -DisplayName "$gpBase Out" -Description 'Created by GuardPilot with user approval' -Direction Outbound -Action Block -Program $gpProgram -Profile Any | Out-Null
New-NetFirewallRule -DisplayName "$gpBase In" -Description 'Created by GuardPilot with user approval' -Direction Inbound -Action Block -Program $gpProgram -Profile Any | Out-Null
"Blocked inbound and outbound network traffic for $gpProgram. Windows Firewall rules: $gpBase Out, $gpBase In""#,
        base = base,
        program = ps_quote(exe)
    )
}

fn firewall_script_unblock_app(exe: &str) -> String {
    let base = firewall_rule_base(exe);
    format!(
        r#"$gpBase = '{base}'
$gpRemoved = @()
foreach ($gpName in @("$gpBase Out", "$gpBase In")) {{
  $gpOld = Get-NetFirewallRule -DisplayName $gpName -ErrorAction SilentlyContinue
  if ($gpOld) {{ $gpOld | Remove-NetFirewallRule -ErrorAction Stop; $gpRemoved += $gpName }}
}}
if ($gpRemoved.Count -eq 0) {{ "No GuardPilot firewall rules for this application were present. Nothing needed to be removed." }} else {{ "Removed Windows Firewall rules: " + ($gpRemoved -join ', ') }}"#
    )
}

fn allowed_registry_locations() -> [(&'static str, &'static str); 3] {
    [
        ("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        ("HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
    ]
}

fn registry_key_for(location: &str) -> Option<&'static str> {
    allowed_registry_locations().iter().find(|(plain, _)| plain.eq_ignore_ascii_case(location)).map(|(_, ps)| *ps)
}

fn forbidden_quarantine_root(path: &str, state: &AppState) -> Option<String> {
    let mut roots: Vec<String> = vec![
        state.data_dir.to_string_lossy().to_string(),
        state.quarantine_dir.to_string_lossy().to_string(),
        state.reports_dir.to_string_lossy().to_string(),
        "/bin".into(), "/sbin".into(), "/usr".into(), "/etc".into(), "/lib".into(), "/lib64".into(), "/boot".into(), "/dev".into(), "/proc".into(), "/sys".into(), "/System".into(), "/Applications".into(),
    ];
    for key in ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                roots.push(v);
            }
        }
    }
    roots.into_iter().find(|root| under_root(path, root))
}

fn validate_quarantine_path(state: &AppState, file_path: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(file_path);
    if !p.is_absolute() {
        return Err("Quarantine needs an absolute file path.".into());
    }
    let md = std::fs::symlink_metadata(&p).map_err(|_| "The file no longer exists. Nothing can be quarantined.".to_string())?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("Only regular files can be quarantined. Folders and symbolic links are refused.".into());
    }
    let canonical = std::fs::canonicalize(&p).map_err(|e| format!("Could not resolve the file path: {e}"))?;
    let clean = clean_path(&canonical);
    if let Some(root) = forbidden_quarantine_root(&clean, state) {
        return Err(format!("GuardPilot refuses to quarantine files in a protected system or application location ({root}). No change was made."));
    }
    Ok(PathBuf::from(clean))
}

pub async fn preview_action(state: &Arc<AppState>, action_type: &str, params: &Value) -> Result<ActionPreview, String> {
    match action_type {
        "block_destination" => {
            let ip_raw = string_param(params, "ip")?;
            let ip = ip_raw.parse::<std::net::IpAddr>().map_err(|_| "The destination is not a valid IP address. Only IP addresses from a finding can be blocked.")?.to_string();
            let title = format!("Block outbound traffic to {ip}");
            let mut p = preview_base(action_type, &title, "BLOCK", json!({"ip": ip}), &ip);
            p.what_will_happen = format!("Windows Firewall will block new outbound IPv4/IPv6 traffic to {ip} on all profiles. An existing connection may stay open until it closes on its own.");
            p.why_recommended = "GuardPilot recommends this when a finding lists this exact destination as suspicious or malicious. Confirm the evidence in the alert before you approve.".into();
            p.affected = format!("Outbound traffic from this computer to {ip}, for every application. Other destinations are not blocked.");
            p.consequences = vec![
                "Any program that needs to reach this exact IP address will fail to connect while the rule exists.".into(),
                "If the address hosts other services you use, those services become unreachable too.".into(),
                "Encrypted traffic is not inspected; the rule blocks the destination, not specific content.".into(),
            ];
            p.rollback_note = "You can undo this in Protection Center > Action history. GuardPilot removes only the firewall rule it created by name.".into();
            p.requires_elevation = true;
            let cap = state.capability("firewall_control");
            let available = cap.as_ref().map(firewall_available).unwrap_or(false);
            if !available {
                return Ok(unsupported(p, cap.map(|c| format!("{} {}", c.detail, c.limitation)).unwrap_or_else(|| "Firewall control is not available on this platform in this build.".into())));
            }
            Ok(p)
        }
        "block_app" => {
            let raw = string_param(params, "executable_path")?;
            let p = PathBuf::from(&raw);
            if !p.is_absolute() {
                return Err("An application block needs an absolute executable path.".into());
            }
            let md = std::fs::metadata(&p).map_err(|_| "The application executable no longer exists. The block cannot be created.".to_string())?;
            if !md.is_file() {
                return Err("The application path is not a file.".into());
            }
            let canonical = clean_path(&std::fs::canonicalize(&p).map_err(|e| format!("Could not resolve the application path: {e}"))?);
            let title = format!("Block network access for {}", guardpilot_core::detection::file_name(&canonical));
            let mut pv = preview_base(action_type, &title, "BLOCK", json!({"executable_path": canonical}), &canonical);
            pv.what_will_happen = format!("Windows Firewall will block inbound and outbound network traffic for the program at {canonical} on all profiles.");
            pv.why_recommended = "GuardPilot recommends this when a finding links this program to a suspicious destination or behavior. Blocking the program stops all of its network traffic, not only the flagged connection.".into();
            pv.affected = format!("The executable {canonical}. Other programs and other copies of this program at different paths are not affected.");
            pv.consequences = vec![
                "The application cannot reach the internet or your local network while the rule exists. Updates, syncing and online features may fail.".into(),
                "Inbound connections to this program are also blocked, which can affect server or peer-to-peer features.".into(),
                "The rule matches this exact file path. Moving or reinstalling the application can change the path.".into(),
            ];
            pv.rollback_note = "You can undo this in Protection Center > Action history. GuardPilot removes only its two firewall rules for this executable.".into();
            pv.requires_elevation = true;
            if let Some(app) = state.db.list_apps("all", None, 2000).await.into_iter().find(|a| a.executable_path.as_deref().map(|e| path_key(e) == path_key(&canonical)).unwrap_or(false)) {
                if app.blocked {
                    return Ok(unsupported(pv, "GuardPilot already has an active block for this application. Use Action history to restore access first."));
                }
            }
            let cap = state.capability("firewall_control");
            let available = cap.as_ref().map(firewall_available).unwrap_or(false);
            if !available {
                return Ok(unsupported(pv, cap.map(|c| format!("{} {}", c.detail, c.limitation)).unwrap_or_else(|| "Application network blocking is not available on this platform in this build.".into())));
            }
            Ok(pv)
        }
        "quarantine_file" => {
            let raw = string_param(params, "file_path")?;
            let canonical = validate_quarantine_path(state, &raw)?;
            let clean = canonical.to_string_lossy().to_string();
            let name = guardpilot_core::detection::file_name(&clean);
            let title = format!("Quarantine {name}");
            let mut p = preview_base(action_type, &title, "QUARANTINE", json!({"file_path": clean.clone()}), &clean);
            p.what_will_happen = format!("GuardPilot will move {clean} into its local quarantine folder at {} and record its SHA-256 fingerprint. The file is kept, not deleted.", state.quarantine_dir.to_string_lossy());
            p.why_recommended = "GuardPilot recommends quarantine when a finding shows a file in a risky location, a changed startup file, or a match with suspicious or malicious intelligence. Review the alert evidence before you approve.".into();
            p.affected = format!("The file {clean}. Nothing else is moved.");
            p.consequences = vec![
                "The program or file will no longer be at its original path. A running program may keep running in memory, and Windows may refuse to move a file that is in use.".into(),
                "Shortcuts or startup entries that point to this file will stop working until it is restored.".into(),
                "Quarantine is reversible from Action history while the saved copy exists. Your file is not deleted automatically.".into(),
            ];
            p.rollback_note = "You can restore the file from Protection Center > Action history. Restore fails safely if a new file already exists at the original path.".into();
            p.requires_elevation = false;
            Ok(p)
        }
        "disable_startup" => {
            let id = string_param(params, "startup_id")?;
            let Some(entry) = state.db.get_startup(&id).await else {
                return Err("That startup entry no longer exists in the local inventory.".into());
            };
            let title = format!("Disable startup entry \"{}\"", entry.name);
            let target_label = format!("{} — {}", entry.name, entry.command);
            if !entry.present || !entry.enabled {
                let base = preview_base(action_type, &title, "DISABLE", json!({"startup_id": id}), &target_label);
                return Ok(unsupported(base, "This startup entry is already missing or disabled. Refresh Applications to see its current state."));
            }
            if entry.location_type == "registry" {
                let key_ps = registry_key_for(&entry.location);
                let Some(key_ps) = key_ps else {
                    let base = preview_base(action_type, &title, "DISABLE", json!({"startup_id": id}), &target_label);
                    return Ok(unsupported(base, "GuardPilot only changes startup values in the current-user or machine Run keys. This location is not supported."));
                };
                let mut p = preview_base(action_type, &title, "DISABLE", json!({"startup_id": id}), &target_label);
                p.what_will_happen = format!("GuardPilot will remove the startup value \"{}\" from {} and save its command so it can be restored. It will not run at your next sign-in.", entry.name, entry.location);
                p.why_recommended = "GuardPilot recommends this when a new startup entry uses a risky command pattern or points to an unsigned file in a temporary or download folder. Many legitimate programs also add startup entries, so confirm that you recognize it.".into();
                p.affected = format!("The registry startup value \"{}\" in {}. The program itself is not deleted.", entry.name, entry.location);
                p.consequences = vec![
                    "The program will not start automatically when you sign in. You can still start it manually.".into(),
                    "If the program depends on startup to sync or protect your computer, that function stops until it is restored or started manually.".into(),
                    if entry.location.starts_with("HKCU") { "Windows may ask for administrator approval even though this value is in your user account.".into() } else { "This value applies to all users of this computer, so Windows will ask for administrator approval.".into() },
                ];
                p.rollback_note = "You can restore the value from Protection Center > Action history. GuardPilot saved the original name and command in its local database. The original registry value type is restored as a string value.".into();
                p.requires_elevation = true;
                p.params = json!({"startup_id": id, "registry_location": entry.location, "registry_key": key_ps, "name": entry.name, "command": entry.command});
                let cap = state.capability("startup_control");
                let available = cap.as_ref().map(|c| c.state != "unavailable").unwrap_or(false);
                if !available {
                    return Ok(unsupported(p, cap.map(|c| format!("{} {}", c.detail, c.limitation)).unwrap_or_else(|| "Startup remediation is not available on this platform in this build.".into())));
                }
                Ok(p)
            } else if entry.location_type == "file" {
                let allowed = platform::startup_folders().iter().any(|root| under_root(&entry.location, root));
                let base = preview_base(action_type, &title, "DISABLE", json!({"startup_id": id, "file_location": entry.location}), &target_label);
                if !allowed {
                    return Ok(unsupported(base, "This startup file is outside the user startup folders GuardPilot can safely change. No change is offered."));
                }
                if !Path::new(&entry.location).exists() {
                    return Ok(unsupported(base, "The startup file is no longer present. Refresh Applications to see the current state."));
                }
                let disabled = format!("{}.guardpilot-disabled", entry.location);
                if Path::new(&disabled).exists() {
                    return Ok(unsupported(base, format!("A previously disabled copy already exists at {disabled}. Restore or remove it before you disable this entry again.")));
                }
                let mut p = preview_base(action_type, &title, "DISABLE", json!({"startup_id": id, "file_location": entry.location, "disabled_path": disabled}), &target_label);
                p.what_will_happen = format!("GuardPilot will rename the startup file {} to {}. It will no longer be loaded from that startup folder.", entry.location, disabled);
                p.why_recommended = "GuardPilot recommends this when a new startup entry uses a risky command pattern or points to an unsigned file in a temporary or download folder. Confirm that you recognize the entry before you disable it.".into();
                p.affected = format!("The startup file {}. The program itself is not deleted.", entry.location);
                p.consequences = vec![
                    "The program will not start automatically from this startup folder. The file is kept under a new name.".into(),
                    "If this entry was needed for sync, updates or protection, that function stops until the entry is restored or the program is started manually.".into(),
                ];
                p.rollback_note = "You can rename the file back from Protection Center > Action history. If GuardPilot cannot complete the rollback, the disabled file remains at its renamed path and the message shows where it is.".into();
                p.requires_elevation = false;
                Ok(p)
            } else {
                Err("Unsupported startup entry type.".into())
            }
        }
        other => Err(format!("Unknown action type \"{other}\".")),
    }
}

async fn finish(state: &Arc<AppState>, app: &AppHandle, id: &str, ok: bool, rollback: Option<&Value>, message: String, target: &str, action_type: &str) -> ActionResult {
    let status = if ok { "completed" } else { "failed" };
    state.db.complete_action(id, status, rollback, &message).await;
    state.db.audit(&format!("action:{action_type}"), target, if ok { "success" } else { "failed" }, &message).await;
    let _ = app.emit("gp://action", json!({"id": id, "status": status}));
    let action = state.db.get_action_raw(id).await.map(|(mut a, _)| { a.can_rollback = ok && a.reversible && a.rollback.is_some(); a });
    ActionResult { action, success: ok, message }
}

pub async fn execute_action(app: &AppHandle, state: &Arc<AppState>, action_type: &str, params: &Value, confirmation: &str) -> Result<ActionResult, String> {
    let preview = preview_action(state, action_type, params).await?;
    if !preview.can_execute {
        return Err(preview.unsupported_reason.unwrap_or_else(|| "This action cannot be executed on this system.".into()));
    }
    if confirmation.trim() != preview.confirmation_phrase {
        return Err(format!("Confirmation does not match. Type {} exactly to approve this action. Nothing was changed.", preview.confirmation_phrase));
    }
    let now = now_ms();
    let target = preview.target_label.clone();
    let action_id = state.db.insert_action(&preview.action_type, &target, &preview.title, "pending", preview.reversible, &preview.params).await?;
    state.db.audit(&format!("action_requested:{action_type}"), &target, "approved", "The user typed the confirmation phrase. GuardPilot started the action.").await;

    match action_type {
        "block_destination" => {
            let ip = preview.params.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let result = platform::run_elevated_action(&firewall_script_block_ip(&ip));
            match result {
                Ok(msg) => {
                    let rb = json!({"kind": "ip_block", "ip": ip});
                    Ok(finish(state, app, &action_id, true, Some(&rb), msg, &ip, action_type).await)
                }
                Err(e) => Ok(finish(state, app, &action_id, false, None, e, &ip, action_type).await),
            }
        }
        "block_app" => {
            let exe = preview.params.get("executable_path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let result = platform::run_elevated_action(&firewall_script_block_app(&exe));
            match result {
                Ok(msg) => {
                    state.db.set_app_blocked(&exe, true).await;
                    let rb = json!({"kind": "app_block", "executable_path": exe});
                    Ok(finish(state, app, &action_id, true, Some(&rb), msg, &exe, action_type).await)
                }
                Err(e) => Ok(finish(state, app, &action_id, false, None, e, &exe, action_type).await),
            }
        }
        "quarantine_file" => {
            let src = PathBuf::from(preview.params.get("file_path").and_then(|v| v.as_str()).unwrap_or(""));
            let hash = match guardpilot_platform::common::hash_file(&src.to_string_lossy()) {
                Ok((h, _, _)) => h,
                Err(e) => return Ok(finish(state, app, &action_id, false, None, format!("The file could not be read before quarantine: {e}"), &src.to_string_lossy(), action_type).await),
            };
            if let Err(e) = std::fs::create_dir_all(&state.quarantine_dir) {
                return Ok(finish(state, app, &action_id, false, None, format!("The quarantine folder could not be created: {e}"), &src.to_string_lossy(), action_type).await);
            }
            let name = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
            let dest = state.quarantine_dir.join(format!("{}_{}", uuid::Uuid::new_v4(), name));
            let moved = match std::fs::rename(&src, &dest) {
                Ok(()) => Ok(()),
                Err(rename_err) => {
                    // Fallback across volumes: copy, verify the hash, then remove the source.
                    match std::fs::copy(&src, &dest) {
                        Ok(_) => match guardpilot_platform::common::hash_file(&dest.to_string_lossy()) {
                            Ok((dest_hash, _, _)) if dest_hash == hash => match std::fs::remove_file(&src) {
                                Ok(()) => Ok(()),
                                Err(remove_err) => {
                                    let _ = std::fs::remove_file(&dest);
                                    Err(format!("The file was copied but the original could not be removed ({remove_err}); the copy was deleted. Original move error: {rename_err}"))
                                }
                            },
                            Ok(_) => {
                                let _ = std::fs::remove_file(&dest);
                                Err("The copied file did not match the original SHA-256 fingerprint. Quarantine was canceled and the copy was removed.".into())
                            }
                            Err(e) => {
                                let _ = std::fs::remove_file(&dest);
                                Err(format!("The copied file could not be verified: {e}"))
                            }
                        },
                        Err(copy_err) => Err(format!("The file could not be moved ({rename_err}) or copied ({copy_err}). It may be in use by a running program.")),
                    }
                }
            };
            match moved {
                Ok(()) => {
                    let meta = json!({"original_name": name, "sha256": hash, "quarantined_at": now, "quarantined_path": dest.to_string_lossy()});
                    let _ = std::fs::write(dest.with_extension("guardpilot.json"), serde_json::to_string_pretty(&meta).unwrap_or_default());
                    let rb = json!({"kind": "quarantine_file", "original_path": src.to_string_lossy(), "quarantine_path": dest.to_string_lossy(), "sha256": hash});
                    let msg = format!("Moved {} to {} and recorded SHA-256 {}. The file can be restored from Action history.", src.to_string_lossy(), dest.to_string_lossy(), hash);
                    Ok(finish(state, app, &action_id, true, Some(&rb), msg, &src.to_string_lossy(), action_type).await)
                }
                Err(e) => Ok(finish(state, app, &action_id, false, None, e, &src.to_string_lossy(), action_type).await),
            }
        }
        "disable_startup" => {
            let startup_id = preview.params.get("startup_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let Some(entry) = state.db.get_startup(&startup_id).await else {
                return Ok(finish(state, app, &action_id, false, None, "The startup entry disappeared before the action ran.".into(), &target, action_type).await);
            };
            if entry.location_type == "registry" {
                let key_ps = preview.params.get("registry_key").and_then(|v| v.as_str()).unwrap_or("");
                let name = &entry.name;
                let script = format!(
                    r#"$gpKey = '{key}'
$gpName = '{name}'
$gpExisting = Get-ItemProperty -LiteralPath $gpKey -Name $gpName -ErrorAction SilentlyContinue
if (-not $gpExisting) {{ throw "The startup value was not found. It may already be removed." }}
Remove-ItemProperty -LiteralPath $gpKey -Name $gpName -ErrorAction Stop
"Disabled startup value '$gpName' in $gpKey. The saved command can be restored from GuardPilot Action history.""#,
                    key = ps_quote(key_ps), name = ps_quote(name)
                );
                match platform::run_elevated_action(&script) {
                    Ok(msg) => {
                        let rb = json!({"kind": "startup_registry", "registry_key": key_ps, "registry_location": entry.location, "name": entry.name, "command": entry.command});
                        let _ = runtime::refresh_startup_now(state, app).await;
                        Ok(finish(state, app, &action_id, true, Some(&rb), msg, &target, action_type).await)
                    }
                    Err(e) => Ok(finish(state, app, &action_id, false, None, e, &target, action_type).await),
                }
            } else {
                let location = entry.location.clone();
                let disabled = format!("{location}.guardpilot-disabled");
                if Path::new(&disabled).exists() {
                    return Ok(finish(state, app, &action_id, false, None, format!("A disabled copy already exists at {disabled}. Nothing was changed."), &target, action_type).await);
                }
                match std::fs::rename(&location, &disabled) {
                    Ok(()) => {
                        let rb = json!({"kind": "startup_file", "location": location, "disabled_path": disabled});
                        let _ = runtime::refresh_startup_now(state, app).await;
                        let msg = format!("Renamed {location} to {disabled}. The startup entry is disabled and the file is kept. Restore it from Action history.");
                        Ok(finish(state, app, &action_id, true, Some(&rb), msg, &target, action_type).await)
                    }
                    Err(e) => Ok(finish(state, app, &action_id, false, None, format!("The startup file could not be renamed: {e}"), &target, action_type).await),
                }
            }
        }
        _ => Ok(finish(state, app, &action_id, false, None, "Unsupported action type.".into(), &target, action_type).await),
    }
}

pub async fn rollback_action(app: &AppHandle, state: &Arc<AppState>, action_id: &str, confirmation: &str) -> Result<ActionResult, String> {
    if confirmation.trim() != "ROLLBACK" {
        return Err("Type ROLLBACK exactly to confirm this rollback. Nothing was changed.".into());
    }
    let Some((action, _raw_rb)) = state.db.get_action_raw(action_id).await else {
        return Err("Action not found.".into());
    };
    if action.status != "completed" {
        return Err(format!("This action has status \"{}\" and cannot be rolled back.", action.status));
    }
    if !action.reversible {
        return Err("This action is marked as not reversible.".into());
    }
    let Some(rb) = action.rollback.clone() else {
        return Err("No rollback information was saved for this action. Nothing was changed.".into());
    };
    let kind = rb.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let outcome: Result<String, String> = match kind {
        "ip_block" => {
            let ip = rb.get("ip").and_then(|v| v.as_str()).unwrap_or("");
            if ip.parse::<std::net::IpAddr>().is_err() {
                Err("The saved rollback data for this firewall rule is invalid. Nothing was changed.".into())
            } else {
                platform::run_elevated_action(&firewall_script_unblock_ip(ip))
            }
        }
        "app_block" => {
            let exe = rb.get("executable_path").and_then(|v| v.as_str()).unwrap_or("");
            if exe.is_empty() {
                Err("The saved rollback data for this application block is invalid. Nothing was changed.".into())
            } else {
                platform::run_elevated_action(&firewall_script_unblock_app(exe))
            }
        }
        "quarantine_file" => {
            let original = PathBuf::from(rb.get("original_path").and_then(|v| v.as_str()).unwrap_or(""));
            let quarantined = PathBuf::from(rb.get("quarantine_path").and_then(|v| v.as_str()).unwrap_or(""));
            let expected_hash = rb.get("sha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !quarantined.is_file() {
                Err(format!("The quarantined copy is no longer at {}. Nothing was changed.", quarantined.to_string_lossy()))
            } else if original.exists() {
                Err(format!("A file already exists at {}. GuardPilot will not overwrite it. Move that file first, then try again.", original.to_string_lossy()))
            } else {
                match guardpilot_platform::common::hash_file(&quarantined.to_string_lossy()) {
                    Ok((hash, _, _)) if hash == expected_hash => {
                        if let Some(parent) = original.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        // Standard restore: rename back, with a verified copy fallback across volumes.
                        let res = match std::fs::rename(&quarantined, &original) {
                            Ok(()) => Ok(format!("Restored {} to its original location.", original.to_string_lossy())),
                            Err(rename_err) => match std::fs::copy(&quarantined, &original) {
                                Ok(_) => match guardpilot_platform::common::hash_file(&original.to_string_lossy()) {
                                    Ok((h, _, _)) if h == expected_hash => {
                                        let _ = std::fs::remove_file(&quarantined);
                                        Ok(format!("Restored {} from the quarantined copy (cross-volume restore).", original.to_string_lossy()))
                                    }
                                    _ => {
                                        let _ = std::fs::remove_file(&original);
                                        Err(format!("The restored copy could not be verified; it was removed. Move error: {rename_err}"))
                                    }
                                },
                                Err(copy_err) => Err(format!("The file could not be moved back ({rename_err}) or copied back ({copy_err}).")),
                            },
                        };
                        res
                    }
                    Ok(_) => Err("The quarantined file's SHA-256 no longer matches the fingerprint recorded at quarantine. GuardPilot will not restore an altered file. Nothing was changed.".into()),
                    Err(e) => Err(format!("The quarantined file could not be read for verification: {e}")),
                }
            }
        }
        "startup_registry" => {
            let key_ps = rb.get("registry_key").and_then(|v| v.as_str()).unwrap_or("");
            let name = rb.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let command = rb.get("command").and_then(|v| v.as_str()).unwrap_or("");
            if registry_key_for(rb.get("registry_location").and_then(|v| v.as_str()).unwrap_or("")).is_none() || name.is_empty() {
                Err("The saved rollback data for this startup entry is invalid. Nothing was changed.".into())
            } else {
                let script = format!(
                    r#"$gpKey = '{key}'
$gpName = '{name}'
$gpValue = '{value}'
if (-not (Test-Path -LiteralPath $gpKey)) {{ New-Item -Path $gpKey -Force | Out-Null }}
New-ItemProperty -LiteralPath $gpKey -Name $gpName -Value $gpValue -PropertyType String -Force | Out-Null
"Restored startup value '$gpName' in $gpKey.""#,
                    key = ps_quote(key_ps), name = ps_quote(name), value = ps_quote(command)
                );
                platform::run_elevated_action(&script)
            }
        }
        "startup_file" => {
            let location = rb.get("location").and_then(|v| v.as_str()).unwrap_or("");
            let disabled = rb.get("disabled_path").and_then(|v| v.as_str()).unwrap_or("");
            let allowed = platform::startup_folders().iter().any(|root| under_root(location, root));
            if !allowed || location.is_empty() || disabled.is_empty() {
                Err("The saved rollback data for this startup file is outside the allowed startup folders. Nothing was changed.".into())
            } else if Path::new(location).exists() {
                Err("A file already exists at the original startup path. GuardPilot will not overwrite it. Nothing was changed.".into())
            } else if !Path::new(disabled).is_file() {
                Err(format!("The disabled startup file is missing from {disabled}. Nothing was changed."))
            } else {
                match std::fs::rename(disabled, location) {
                    Ok(()) => Ok(format!("Restored startup file {location}.")),
                    Err(e) => Err(format!("The startup file could not be restored: {e}")),
                }
            }
        }
        other => Err(format!("Rollback for action kind \"{other}\" is not supported.")),
    };

    match outcome {
        Ok(msg) => {
            state.db.mark_action_rolled_back(action_id, &msg).await;
            if kind == "app_block" {
                if let Some(exe) = rb.get("executable_path").and_then(|v| v.as_str()) {
                    state.db.set_app_blocked(exe, false).await;
                }
            }
            if kind == "startup_registry" || kind == "startup_file" {
                let _ = runtime::refresh_startup_now(state, app).await;
            }
            state.db.audit(&format!("action_rollback:{}", action.action_type), &action.target, "success", &msg).await;
            let _ = app.emit("gp://action", json!({"id": action_id, "status": "rolled_back"}));
            let updated = state.db.get_action_raw(action_id).await.map(|(a, _)| a);
            Ok(ActionResult { action: updated, success: true, message: msg })
        }
        Err(e) => {
            state.db.audit(&format!("action_rollback:{}", action.action_type), &action.target, "failed", &e).await;
            Err(e)
        }
    }
}
