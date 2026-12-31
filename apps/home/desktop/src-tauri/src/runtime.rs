use crate::state::{now_ms, AppState, CachedExe, CachedProcess};
use guardpilot_platform::ExecutableInfo;
use guardpilot_core::detection::{
    self, evaluate_network, evaluate_port_scan, evaluate_posture, evaluate_process, evaluate_startup, evaluate_vulnerability,
    normal_connection_explanation, FileObservation, NetworkObservation, ProcessObservation, StartupObservation,
};
use guardpilot_core::health::{compute_health, HealthInput, OpenAlertSummary, SensorState};
use guardpilot_core::intel::{self, match_vulnerabilities, parse_threat_items, parse_vulnerability_items, verify_feed};
use guardpilot_core::models::*;
use guardpilot_core::risk::{risk_level, severity_rank};
use guardpilot_database::privacy::PrivacyObservationRow;
use guardpilot_platform as platform;
use notify::{RecursiveMode, Watcher};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};

const MAX_HASH_FILE_BYTES: u64 = 128 * 1024 * 1024;
const PORT_SCAN_WINDOW_MS: i64 = 60_000;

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

fn in_startup_folder(path: &str) -> bool {
    platform::startup_folders().iter().any(|root| under_root(path, root))
}

pub fn monitoring_delay_ms(profile: &str) -> u64 {
    match profile {
        "low" => 6_000,
        "intensive" => 1_500,
        _ => 3_000,
    }
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ------------------------------------------------------------------ event emit helpers

fn emit_alert(app: &AppHandle, alert: &AlertRow, created: bool) {
    let _ = app.emit(
        "gp://alert",
        json!({"id": alert.id, "created": created, "title": alert.title, "severity": alert.severity, "classification": alert.classification}),
    );
    if created {
        if let Some(ev) = &alert.event {
            let _ = app.emit("gp://event", ev);
        }
    }
}

pub async fn ingest_finding(app: &AppHandle, state: &Arc<AppState>, f: &Finding) -> Result<(AlertRow, bool), String> {
    let (alert, created) = state.db.record_finding(f, now_ms()).await?;
    state.db.update_app_risk(f.executable_path.as_deref(), f.risk_score, &f.classification).await;
    emit_alert(app, &alert, created);
    Ok((alert, created))
}

async fn info_event(
    app: &AppHandle, state: &Arc<AppState>, module: &str, event_type: &str, title: &str, summary: &str,
    pid: Option<u32>, process_name: Option<&str>, executable_path: Option<&str>, file_path: Option<&str>,
    file_hash: Option<&str>, evidence: &[EvidenceItem],
) {
    if let Ok(id) = state
        .db
        .record_info_event(module, event_type, "info", title, summary, pid, process_name, executable_path, file_path, file_hash, evidence)
        .await
    {
        if let Some(ev) = state.db.get_event(&id).await {
            let _ = app.emit("gp://event", ev);
        }
    }
}

// ------------------------------------------------------------------ executable inspection cache

fn file_mtime_ms(path: &str) -> i64 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

async fn lookup_exe_infos(state: &Arc<AppState>, paths: Vec<String>) -> HashMap<String, ExecutableInfo> {
    let mut out: HashMap<String, ExecutableInfo> = HashMap::new();
    let mut missing: Vec<(String, i64)> = Vec::new();
    {
        let cache = state.exe_cache.lock().unwrap_or_else(|e| e.into_inner());
        for p in &paths {
            if p.trim().is_empty() || out.contains_key(p) {
                continue;
            }
            let mt = file_mtime_ms(p);
            if let Some(c) = cache.get(p) {
                if c.modified_at == mt && mt != 0 {
                    out.insert(p.clone(), c.info.clone());
                    continue;
                }
            }
            missing.push((p.clone(), mt));
        }
    }
    if missing.is_empty() {
        return out;
    }
    let just_paths: Vec<String> = missing.iter().map(|(p, _)| p.clone()).collect();
    let inspected = tokio::task::spawn_blocking(move || platform::inspect_executables(&just_paths)).await.unwrap_or_default();
    let mut cache = state.exe_cache.lock().unwrap_or_else(|e| e.into_inner());
    for (p, mt) in missing {
        let info = inspected.get(&p).cloned().unwrap_or_default();
        out.insert(p.clone(), info.clone());
        cache.insert(p, CachedExe { modified_at: mt, info });
    }
    out
}

// ------------------------------------------------------------------ app upsert

async fn upsert_running_app(state: &Arc<AppState>, raw: &platform::RawProcess, info: Option<&ExecutableInfo>, now: i64) {
    let Some(exe) = raw.executable_path.as_deref().filter(|p| !p.is_empty()) else { return };
    let id = intel::sha256_hex(format!("exe:{}", exe.to_ascii_lowercase()).as_bytes());
    let name = info
        .and_then(|i| i.product_name.clone())
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| raw.name.trim_end_matches(".exe").trim_end_matches(".EXE").to_string());
    let signature = info.map(|i| i.signature_status.as_str()).unwrap_or("unknown");
    let sha = info.and_then(|i| i.sha256.as_deref());
    let _ = state
        .db
        .upsert_running_app(&id, &name, exe, info.and_then(|i| i.publisher.as_deref()), info.and_then(|i| i.version.as_deref()), signature, sha, now)
        .await;
}

// ------------------------------------------------------------------ endpoint sensor

fn process_record(cp: &CachedProcess, running: bool, ended_at: Option<i64>) -> ProcessRecord {
    ProcessRecord {
        id: cp.id.clone(), pid: cp.pid, name: cp.name.clone(), executable_path: cp.executable_path.clone(), exe_hash: cp.exe_hash.clone(),
        signature_status: cp.signature_status.clone(), parent_pid: cp.parent_pid, parent_name: cp.parent_name.clone(),
        command_line: cp.command_line.clone(), started_at: cp.started_at, ended_at, is_running: running,
    }
}

async fn take_process_snapshot(state: &Arc<AppState>) -> Result<(Vec<platform::RawProcess>, HashMap<String, ExecutableInfo>), String> {
    let raws = tokio::task::spawn_blocking(platform::list_processes).await.map_err(|e| format!("Process snapshot task failed: {e}"))??;
    let mut paths: Vec<String> = raws.iter().filter_map(|r| r.executable_path.clone()).collect();
    paths.sort();
    paths.dedup();
    let infos = lookup_exe_infos(state, paths).await;
    Ok((raws, infos))
}

async fn endpoint_baseline(state: &Arc<AppState>) -> Result<(), String> {
    let now = now_ms();
    let (raws, infos) = take_process_snapshot(state).await?;
    let mut new_cache = HashMap::new();
    state.db.mark_running_apps_offline().await;
    for raw in &raws {
        let info = raw.executable_path.as_ref().and_then(|p| infos.get(p));
        let cp = CachedProcess::from_raw(raw, info);
        state.db.insert_process(&process_record(&cp, true, None)).await?;
        upsert_running_app(state, raw, info, now).await;
        new_cache.insert(raw.pid, cp);
    }
    let count = new_cache.len();
    *state.process_cache.lock().unwrap_or_else(|e| e.into_inner()) = new_cache;
    state.set_sensor("endpoint", true, format!("Watching {count} running process(es) through snapshot polling."));
    Ok(())
}

async fn endpoint_tick(state: &Arc<AppState>, app: &AppHandle) -> Result<(), String> {
    let now = now_ms();
    let (raws, infos) = take_process_snapshot(state).await?;
    let old = state.process_cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut new_cache: HashMap<u32, CachedProcess> = HashMap::new();
    for raw in &raws {
        let info = raw.executable_path.as_ref().and_then(|p| infos.get(p));
        new_cache.insert(raw.pid, CachedProcess::from_raw(raw, info));
    }
    let new_ids: HashSet<String> = new_cache.values().map(|p| p.id.clone()).collect();
    let running_exes: HashSet<String> = new_cache.values().filter_map(|p| p.executable_path.clone()).collect();

    for cp in old.values().filter(|p| !new_ids.contains(&p.id)) {
        state.db.mark_process_ended(&cp.id, now).await;
        if let Some(exe) = &cp.executable_path {
            if !running_exes.contains(exe) {
                state.db.set_app_running(exe, false).await;
            }
        }
    }

    for (pid, cp) in &new_cache {
        let is_new = old.get(pid).map(|o| o.id != cp.id).unwrap_or(true);
        if !is_new {
            continue;
        }
        let Some(raw) = raws.iter().find(|r| r.pid == *pid) else { continue };
        let info = raw.executable_path.as_ref().and_then(|p| infos.get(p));
        state.db.insert_process(&process_record(cp, true, None)).await?;
        upsert_running_app(state, raw, info, now).await;

        let obs = ProcessObservation {
            pid: cp.pid, name: cp.name.clone(), executable_path: cp.executable_path.clone(),
            command_line: raw.command_line.clone(), exe_hash: cp.exe_hash.clone(), signature_status: cp.signature_status.clone(),
            parent_name: cp.parent_name.clone(), parent_pid: cp.parent_pid,
        };
        let intel_items = state.intel.read().unwrap_or_else(|e| e.into_inner()).clone();
        let findings = evaluate_process(&obs, &intel_items, now);
        if findings.is_empty() {
            let summary = format!(
                "{} (PID {}) started{}. GuardPilot recorded its path, parent process and fingerprint. No built-in rule matched this process start.",
                cp.name, cp.pid,
                cp.parent_name.as_ref().map(|p| format!(" from parent {p}")).unwrap_or_default()
            );
            info_event(
                app, state, "endpoint", "process_started", &format!("{} started", cp.name), &summary, Some(cp.pid), Some(&cp.name),
                cp.executable_path.as_deref(), None, cp.exe_hash.as_deref(),
                &[
                    EvidenceItem::new("PID", cp.pid.to_string()),
                    EvidenceItem::new("Parent", cp.parent_name.clone().unwrap_or_else(|| "Not available".into())),
                    EvidenceItem::new("Executable", cp.executable_path.clone().unwrap_or_else(|| "Not available".into())),
                    EvidenceItem::new("Command line", cp.command_line.clone().unwrap_or_else(|| "Not available".into())),
                    EvidenceItem::new("Signature", cp.signature_status.clone()),
                ],
            ).await;
        } else {
            for f in &findings {
                if let Err(e) = ingest_finding(app, state, f).await {
                    let _ = state.db.audit("alert_record_failed", &f.rule_id, "error", &e).await;
                }
            }
        }
    }

    let count = new_cache.len();
    *state.process_cache.lock().unwrap_or_else(|e| e.into_inner()) = new_cache;
    state.sensor_heartbeat("endpoint", format!("Watching {count} running process(es) through snapshot polling."));
    Ok(())
}

async fn endpoint_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        let profile = state.db.get_setting("monitoring_profile", "balanced").await;
        tokio::time::sleep(Duration::from_millis(monitoring_delay_ms(&profile))).await;
        if let Err(e) = endpoint_tick(&state, &app).await {
            state.set_sensor_inactive("endpoint", format!("Process snapshot failed: {e}"));
        }
    }
}

// ------------------------------------------------------------------ network sensor

struct ActiveConn {
    id: String,
}

async fn network_tick(app: &AppHandle, state: &Arc<AppState>, active: &mut HashMap<String, ActiveConn>, port_scan: &mut HashMap<(u32, String), Vec<(u16, i64)>>, scan_alerted: &mut HashMap<(u32, String), i64>) -> Result<(), String> {
    let now = now_ms();
    let rows = tokio::task::spawn_blocking(platform::collect_network).await.map_err(|e| format!("Network poll task failed: {e}"))??;
    let cache = state.process_cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let intel_items = state.intel.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut current_keys: HashSet<String> = HashSet::new();

    for raw in &rows {
        let key = format!("{}|{}|{}|{}|{}|{}", raw.pid, raw.protocol, raw.local_ip, raw.local_port, raw.remote_ip.clone().unwrap_or_default(), raw.remote_port.unwrap_or(0));
        current_keys.insert(key.clone());
        if let Some(existing) = active.get(&key) {
            state.db.touch_connection(&existing.id, now, &raw.state).await;
            if let (Some(ip), Some(port)) = (&raw.remote_ip, raw.remote_port) {
                if raw.protocol == "tcp" && raw.direction == "outbound" && !detection::is_loopback(ip) {
                    let entry = port_scan.entry((raw.pid, ip.clone())).or_default();
                    entry.push((port, now));
                }
            }
            continue;
        }

        let cp = cache.get(&raw.pid);
        let known_process = cp.is_some();
        let process_name = cp.map(|p| p.name.clone()).unwrap_or_else(|| format!("Unknown process (PID {})", raw.pid));
        let executable_path = cp.and_then(|p| p.executable_path.clone());
        let executable_hash = cp.and_then(|p| p.exe_hash.clone());
        let signature_status = cp.map(|p| p.signature_status.clone()).unwrap_or_else(|| "unknown".into());

        let obs = NetworkObservation {
            pid: raw.pid, process_name: process_name.clone(), executable_path: executable_path.clone(), executable_hash: executable_hash.clone(),
            signature_status: signature_status.clone(), remote_ip: raw.remote_ip.clone(), remote_domain: None, remote_port: raw.remote_port,
            local_port: Some(raw.local_port), protocol: raw.protocol.clone(), state: raw.state.clone(), direction: raw.direction.clone(),
        };

        let explanation = normal_connection_explanation(&process_name, &obs, true);
        let findings = evaluate_network(&obs, &intel_items, now);
        let primary = findings.iter().max_by_key(|f| f.risk_score);
        let (classification, risk, confidence, expl, alert_id): (String, u8, u8, String, Option<String>) = match primary {
            Some(f) => (f.classification.clone(), f.risk_score, f.confidence, format!("{} {}", f.explanation.what_happened, f.explanation.why_flagged), None),
            None if !known_process => ("UNKNOWN".to_string(), 0u8, 0u8, format!("A socket owned by PID {} is active, but GuardPilot could not attribute it to a known process in its latest process snapshot. It was not matched to local intelligence.", raw.pid), None),
            None => ("NORMAL".to_string(), 0u8, 0u8, explanation, None),
        };

        let id = new_id();
        let conn = ConnectionRow {
            id: id.clone(), first_seen: now, last_seen: now, pid: raw.pid, process_name: process_name.clone(), executable_path: executable_path.clone(),
            executable_hash: executable_hash.clone(), signature_status: signature_status.clone(), remote_ip: raw.remote_ip.clone(), remote_domain: None,
            remote_port: raw.remote_port, local_port: Some(raw.local_port), protocol: raw.protocol.clone(), direction: raw.direction.clone(), state: raw.state.clone(),
            bytes_sent: None, bytes_recv: None, classification: classification.clone(), risk_score: risk, confidence, explanation: expl.clone(), is_active: true, alert_id: None,
        };
        state.db.insert_connection(&conn).await?;
        active.insert(key, ActiveConn { id: id.clone() });

        if findings.is_empty() {
            state.db.set_connection_finding(&id, &classification, risk, confidence, &expl, None).await?;
            let _ = app.emit("gp://connection", json!({"id": id, "classification": classification}));
        } else {
            let mut first_alert: Option<AlertRow> = None;
            for f in &findings {
                match ingest_finding(app, state, f).await {
                    Ok((alert, _)) => {
                        if first_alert.is_none() || alert.risk_score > first_alert.as_ref().map(|a| a.risk_score).unwrap_or(0) {
                            first_alert = Some(alert);
                        }
                    }
                    Err(e) => {
                        let _ = state.db.audit("alert_record_failed", &f.rule_id, "error", &e).await;
                    }
                }
            }
            if let Some(alert) = first_alert {
                if findings.len() == 1 {
                    let text = format!("{} {}", alert.explanation.what_happened, alert.explanation.why_flagged);
                    state.db.set_connection_finding(&id, &alert.classification, alert.risk_score, alert.confidence, &text, Some(&alert.id)).await?;
                } else if let Some(p) = primary {
                    state.db.set_connection_finding(&id, &p.classification, p.risk_score, p.confidence, &format!("{} {}", p.explanation.what_happened, p.explanation.why_flagged), Some(&alert.id)).await?;
                }
                let _ = app.emit("gp://connection", json!({"id": id, "classification": alert.classification}));
            }
        }

        if raw.protocol == "tcp" && raw.direction == "outbound" {
            if let (Some(ip), Some(port)) = (&raw.remote_ip, raw.remote_port) {
                if !detection::is_loopback(ip) {
                    let entry = port_scan.entry((raw.pid, ip.clone())).or_default();
                    entry.push((port, now));
                }
            }
        }
    }

    // Aggregate distinct destination ports in the rolling window for port-scan detection.
    let cutoff = now - PORT_SCAN_WINDOW_MS;
    let scan_keys: Vec<(u32, String)> = port_scan.keys().cloned().collect();
    for key in scan_keys {
        let Some(list) = port_scan.get_mut(&key) else { continue };
        list.retain(|(_, ts)| *ts >= cutoff);
        let distinct: HashSet<u16> = list.iter().map(|(p, _)| *p).collect();
        let recently_alerted = scan_alerted.get(&key).map(|ts| now - *ts < 300_000).unwrap_or(false);
        if distinct.len() >= 10 && !recently_alerted {
            let (pid, ip) = &key;
            if let Some(cp) = cache.get(pid) {
                if let Some(f) = evaluate_port_scan(*pid, &cp.name, cp.executable_path.as_deref(), ip, distinct.len(), PORT_SCAN_WINDOW_MS / 1000) {
                    match ingest_finding(app, state, &f).await {
                        Ok(_) => {
                            scan_alerted.insert(key.clone(), now);
                        }
                        Err(e) => {
                            let _ = state.db.audit("alert_record_failed", &f.rule_id, "error", &e).await;
                        }
                    }
                }
            }
        }
    }
    port_scan.retain(|_, list| list.iter().any(|(_, ts)| *ts >= cutoff));
    scan_alerted.retain(|_, ts| now - *ts < 600_000);

    let gone: Vec<String> = active.keys().filter(|k| !current_keys.contains(*k)).cloned().collect();
    if !gone.is_empty() {
        let ids: Vec<String> = gone.iter().filter_map(|k| active.get(k).map(|c| c.id.clone())).collect();
        state.db.mark_connections_inactive(&ids).await;
        for k in gone {
            active.remove(&k);
        }
    }
    state.sensor_heartbeat("network", format!("Monitoring {} active socket(s); direction is inferred from listening sockets where needed.", current_keys.len()));
    Ok(())
}

async fn network_loop(app: AppHandle, state: Arc<AppState>) {
    let mut active: HashMap<String, ActiveConn> = HashMap::new();
    let mut port_scan: HashMap<(u32, String), Vec<(u16, i64)>> = HashMap::new();
    let mut scan_alerted: HashMap<(u32, String), i64> = HashMap::new();
    loop {
        let profile = state.db.get_setting("monitoring_profile", "balanced").await;
        tokio::time::sleep(Duration::from_millis(monitoring_delay_ms(&profile))).await;
        if let Err(e) = network_tick(&app, &state, &mut active, &mut port_scan, &mut scan_alerted).await {
            state.set_sensor_inactive("network", format!("Network poll failed: {e}"));
        }
    }
}

// ------------------------------------------------------------------ file integrity sensor

struct ScannedFile {
    path: String,
    sha256: String,
    size: i64,
    modified_at: i64,
}

fn scan_folder_sync(root: &str) -> Result<Vec<ScannedFile>, String> {
    let meta = std::fs::symlink_metadata(root).map_err(|e| format!("Cannot read {}: {e}", root))?;
    if !meta.is_dir() {
        return Err(format!("{root} is not a folder."));
    }
    let mut stack = vec![PathBuf::from(root)];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let Ok(md) = entry.metadata() else { continue };
                if md.len() > MAX_HASH_FILE_BYTES {
                    continue;
                }
                let p = path.to_string_lossy().to_string();
                let Ok((sha256, size, modified_at)) = platform::common::hash_file(&p) else { continue };
                files.push(ScannedFile { path: p, sha256, size: size as i64, modified_at });
            }
        }
    }
    files.sort_by(|a, b| path_key(&a.path).cmp(&path_key(&b.path)));
    Ok(files)
}

/// Record a file change event and, when a built-in rule fires, an alert.
async fn record_file_change(
    app: &AppHandle, state: &Arc<AppState>, path: &str, event_type: &str, old_hash: Option<&str>, new_hash: Option<&str>,
    size: Option<i64>, in_startup: bool,
) -> Result<Option<AlertRow>, String> {
    let now = now_ms();
    let obs = FileObservation {
        path: path.to_string(), event_type: event_type.to_string(), had_baseline: old_hash.is_some(),
        in_startup_location: in_startup, old_hash: old_hash.map(String::from), new_hash: new_hash.map(String::from),
    };
    let finding = detection::evaluate_file(&obs);
    let event_id = new_id();
    let info_explanation = match event_type {
        "created" => format!("A new file appeared in a protected folder: {path}. GuardPilot stored its SHA-256 fingerprint. No built-in alert rule treats this file type and location as high risk."),
        "modified" => format!("A file in a protected folder changed: {path}. The new SHA-256 fingerprint was stored. This file type is not covered by a high-risk file rule; the change is recorded for your review."),
        _ => format!("A file that was present in the baseline is no longer in the protected folder: {path}. GuardPilot kept the earlier fingerprint in this event."),
    };
    let explanation = finding.as_ref().map(|f| f.explanation.what_happened.clone()).unwrap_or(info_explanation);
    let severity = finding.as_ref().map(|f| f.severity.clone()).unwrap_or_else(|| "info".to_string());
    state
        .db
        .insert_file_event(&event_id, now, path, event_type, old_hash, new_hash, size, &severity, &explanation, None)
        .await?;
    let mut alert_out = None;
    if let Some(f) = finding {
        let (alert, _created) = ingest_finding(app, state, &f).await?;
        state.db.update_file_event_alert(&event_id, &alert.id).await;
        alert_out = Some(alert);
    }
    let _ = app.emit("gp://file", json!({"id": event_id, "path": path, "eventType": event_type, "severity": severity}));
    Ok(alert_out)
}

/// Compare a protected folder with its stored baseline. On the first scan
/// (`initial = true`) files are stored silently. On later scans differences become events.
pub async fn reconcile_folder(state: &Arc<AppState>, app: &AppHandle, row: &ProtectedPathRow, initial: bool) -> Result<usize, String> {
    let root = row.path.clone();
    let scanned = tokio::task::spawn_blocking(move || scan_folder_sync(&root)).await.map_err(|e| format!("Folder scan task failed: {e}"))??;
    let old_list = state.db.list_snapshots_under(&row.path).await;
    let mut old: HashMap<String, (String, String)> = HashMap::new();
    for (p, h) in old_list {
        old.insert(path_key(&p), (p, h));
    }
    let mut new_keys: HashSet<String> = HashSet::new();
    let mut events = 0usize;
    for f in &scanned {
        let key = path_key(&f.path);
        new_keys.insert(key.clone());
        let in_startup = in_startup_folder(&f.path);
        let old_entry = old.get(&key).cloned();
        match old_entry {
            Some((_, old_hash)) if old_hash == f.sha256 => {}
            Some((_, old_hash)) => {
                state.db.upsert_snapshot(&f.path, &f.sha256, f.size, f.modified_at, "unknown", initial, now_ms()).await?;
                if !initial {
                    record_file_change(app, state, &f.path, "modified", Some(&old_hash), Some(&f.sha256), Some(f.size), in_startup).await?;
                    events += 1;
                }
            }
            None => {
                state.db.upsert_snapshot(&f.path, &f.sha256, f.size, f.modified_at, "unknown", initial, now_ms()).await?;
                if !initial {
                    record_file_change(app, state, &f.path, "created", None, Some(&f.sha256), Some(f.size), in_startup).await?;
                    events += 1;
                }
            }
        }
    }
    for (key, (old_path, old_hash)) in &old {
        if !new_keys.contains(key) {
            state.db.delete_snapshot(old_path).await;
            if !initial {
                let in_startup = in_startup_folder(old_path);
                record_file_change(app, state, old_path, "deleted", Some(old_hash), None, None, in_startup).await?;
                events += 1;
            }
        }
    }
    state.db.touch_protected_path_scan(&row.id, now_ms()).await;
    Ok(events)
}

pub fn rebuild_watcher(state: &Arc<AppState>, rows: &[ProtectedPathRow]) -> Result<usize, String> {
    let tx = state.sensor_tx.clone();
    let mut watcher = notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
        if let Ok(event) = res {
            for p in event.paths {
                let _ = tx.send(p);
            }
        }
    })
    .map_err(|e| format!("Could not start the filesystem watcher: {e}"))?;
    let mut watched = 0usize;
    let mut errors = Vec::new();
    for row in rows.iter().filter(|r| r.enabled) {
        let path = Path::new(&row.path);
        if !path.is_dir() {
            errors.push(format!("{} is missing or not a folder", row.path));
            continue;
        }
        match watcher.watch(path, RecursiveMode::Recursive) {
            Ok(()) => watched += 1,
            Err(e) => errors.push(format!("{}: {e}", row.path)),
        }
    }
    *state.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(watcher);
    if watched == 0 && !errors.is_empty() {
        return Err(format!("No protected folder could be watched: {}", errors.join("; ")));
    }
    Ok(watched)
}

async fn baseline_and_watch(state: &Arc<AppState>, app: &AppHandle) {
    let rows = state.db.list_protected_paths().await;
    for row in rows.iter().filter(|r| r.enabled) {
        let initial = row.last_scan_at.is_none();
        if let Err(e) = reconcile_folder(state, app, row, initial).await {
            let _ = state.db.audit("file_baseline_failed", &row.path, "error", &e).await;
        }
    }
    let rows = state.db.list_protected_paths().await;
    match rebuild_watcher(state, &rows) {
        Ok(n) => state.set_sensor("file", true, format!("Watching {n} protected folder(s) for file changes.")),
        Err(e) => state.set_sensor_inactive("file", e),
    }
}

async fn handle_watch_path(state: &Arc<AppState>, app: &AppHandle, path: PathBuf) {
    let p = path.to_string_lossy().to_string();
    if p.is_empty() || under_root(&p, &state.data_dir.to_string_lossy()) || under_root(&p, &state.quarantine_dir.to_string_lossy()) || under_root(&p, &state.reports_dir.to_string_lossy()) {
        return;
    }
    let Ok(md) = std::fs::metadata(&p) else {
        if let Some((old_hash, _size, _mt)) = state.db.get_snapshot(&p).await {
            state.db.delete_snapshot(&p).await;
            let in_startup = in_startup_folder(&p);
            let _ = record_file_change(app, state, &p, "deleted", Some(&old_hash), None, None, in_startup).await;
        }
        return;
    };
    if !md.is_file() || md.len() > MAX_HASH_FILE_BYTES {
        return;
    }
    let p_clone = p.clone();
    let Ok(Ok((sha256, size, modified_at))) = tokio::task::spawn_blocking(move || platform::common::hash_file(&p_clone)).await else { return };
    let old = state.db.get_snapshot(&p).await;
    if old.as_ref().map(|(h, _, _)| h == &sha256).unwrap_or(false) {
        return;
    }
    let initial = old.is_none();
    let _ = state.db.upsert_snapshot(&p, &sha256, size as i64, modified_at, "unknown", initial, now_ms()).await;
    let in_startup = in_startup_folder(&p);
    if initial {
        let _ = record_file_change(app, state, &p, "created", None, Some(&sha256), Some(size as i64), in_startup).await;
    } else {
        let (old_hash, _, _) = old.unwrap();
        let _ = record_file_change(app, state, &p, "modified", Some(&old_hash), Some(&sha256), Some(size as i64), in_startup).await;
    }
}

async fn file_consumer_loop(app: AppHandle, state: Arc<AppState>) {
    let Some(mut rx) = state.sensor_rx.lock().await.take() else { return };
    loop {
        let Some(first) = rx.recv().await else { break };
        let mut paths = vec![first];
        tokio::time::sleep(Duration::from_millis(220)).await;
        while let Ok(p) = rx.try_recv() {
            paths.push(p);
        }
        let mut seen = HashSet::new();
        for p in paths {
            let s = p.to_string_lossy().to_string();
            if s.is_empty() || !seen.insert(path_key(&s)) {
                continue;
            }
            handle_watch_path(&state, &app, p).await;
        }
        let detail = format!("Watching {} protected folder(s) for file changes.", state.db.list_protected_paths().await.iter().filter(|p| p.enabled).count());
        state.sensor_heartbeat("file", detail);
    }
}

// ------------------------------------------------------------------ startup inventory

pub async fn refresh_startup(state: &Arc<AppState>, app: &AppHandle, emit_alerts: bool) -> Result<usize, String> {
    let raw = tokio::task::spawn_blocking(platform::scan_startup).await.map_err(|e| format!("Startup scan task failed: {e}"))??;
    let mut targets: Vec<String> = raw.iter().filter_map(|r| r.target_path.clone()).collect();
    targets.sort();
    targets.dedup();
    let infos = lookup_exe_infos(state, targets).await;
    let now = now_ms();
    let rows: Vec<StartupEntryRow> = raw
        .iter()
        .map(|r| {
            let info = r.target_path.as_ref().and_then(|p| infos.get(p));
            StartupEntryRow {
                id: r.id.clone(), name: r.name.clone(), command: r.command.clone(), location_type: r.location_type.clone(), location: r.location.clone(),
                enabled: true, present: true, signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                first_seen: 0, last_seen: 0,
            }
        })
        .collect();
    let newly = state.db.sync_startup_entries(&rows, now).await?;
    if emit_alerts && state.startup_ready() {
        for e in &newly {
            let target = raw.iter().find(|r| r.id == e.id).and_then(|r| r.target_path.clone());
            let obs = StartupObservation { id: e.id.clone(), name: e.name.clone(), command: e.command.clone(), target_path: target, signature_status: e.signature_status.clone() };
            for f in evaluate_startup(&obs) {
                let _ = ingest_finding(app, state, &f).await;
            }
        }
    }
    if !state.startup_ready() {
        state.startup_ready.store(true, Ordering::SeqCst);
    }
    Ok(rows.len())
}

pub async fn refresh_startup_now(state: &Arc<AppState>, app: &AppHandle) -> Result<usize, String> {
    refresh_startup(state, app, false).await
}

async fn startup_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        if let Err(e) = refresh_startup(&state, &app, true).await {
            let _ = state.db.audit("startup_scan_failed", "startup", "error", &e).await;
        }
    }
}

// ------------------------------------------------------------------ installed applications and vulnerabilities

async fn recompute_vulnerabilities(state: &Arc<AppState>, app: &AppHandle, reset: bool, emit_alerts: bool) -> Result<usize, String> {
    let Some(feed) = state.db.latest_feed("vulnerability").await else { return Ok(0) };
    let items = parse_vulnerability_items(&feed)?;
    let apps = state.db.apps_for_vuln_matching().await;
    let now = now_ms();
    let (findings, skipped) = match_vulnerabilities(&feed, &items, &apps, now);
    let existing_ids: HashSet<String> = if reset {
        HashSet::new()
    } else {
        state.db.list_vuln_findings("all").await.into_iter().map(|f| f.id).collect()
    };
    let new_findings: Vec<VulnFindingRow> = findings.iter().filter(|f| !existing_ids.contains(&f.id)).cloned().collect();
    if reset {
        state.db.replace_vulnerability_findings(&feed, &findings, items.len() as i64, now).await?;
    } else {
        state.db.apply_vulnerability_findings(&feed, &findings, now).await?;
    }
    if emit_alerts {
        for v in &new_findings {
            if let Some(f) = evaluate_vulnerability(v) {
                let _ = ingest_finding(app, state, &f).await;
            }
        }
    }
    if !skipped.is_empty() {
        let detail: Vec<String> = skipped.iter().take(8).map(|s| format!("{}: {}", s.label, s.value)).collect();
        let _ = state.db.audit("vulnerability_versions_skipped", "vulnerability", "info", &detail.join(" | ")).await;
    }
    let _ = app.emit("gp://vuln", json!({"count": findings.len(), "reset": reset}));
    Ok(findings.len())
}

async fn refresh_installed_apps(state: &Arc<AppState>, app: &AppHandle) -> Result<usize, String> {
    let scan_started = now_ms();
    let raw = tokio::task::spawn_blocking(platform::scan_installed_apps).await.map_err(|e| format!("Installed-software scan task failed: {e}"))??;
    for a in &raw {
        let ver = a.version.as_deref().unwrap_or("");
        let id = intel::sha256_hex(format!("installed:{}|{}", a.name.to_ascii_lowercase(), ver).as_bytes());
        let _ = state.db.upsert_installed_app(&id, &a.name, a.version.as_deref(), a.publisher.as_deref(), scan_started).await;
    }
    state.db.remove_missing_installed_apps(scan_started).await;
    state.installed_inventory_ok.store(true, Ordering::SeqCst);
    let _ = recompute_vulnerabilities(state, app, false, true).await;
    Ok(raw.len())
}

async fn installed_apps_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(300)).await;
        if let Err(e) = refresh_installed_apps(&state, &app).await {
            let _ = state.db.audit("installed_apps_scan_failed", "applications", "error", &e).await;
        }
    }
}

// ------------------------------------------------------------------ posture sensor

async fn run_posture_check(state: &Arc<AppState>, app: &AppHandle, initial: bool) {
    let items = tokio::task::spawn_blocking(platform::collect_posture).await.unwrap_or_default();
    if items.is_empty() {
        state.set_sensor_inactive("posture", "The operating system returned no security configuration data.");
        return;
    }
    let changed = state.db.save_posture(&items).await;
    let to_evaluate: Vec<PostureItem> = if initial { items.clone() } else { changed.clone() };
    for item in &to_evaluate {
        if let Some(f) = evaluate_posture(item) {
            let _ = ingest_finding(app, state, &f).await;
        } else if !initial && item.status == "ok" {
            info_event(
                app, state, "posture", "config_changed", &format!("{}: {}", item.label, item.value),
                &format!("A security setting GuardPilot checks is now reported as healthy. {}", item.detail),
                None, None, None, None, None,
                &[EvidenceItem::new("Check", item.label.clone()), EvidenceItem::new("Verified value", item.value.clone()), EvidenceItem::new("Source", item.source.clone())],
            ).await;
        }
    }
    if let Ok(mut p) = state.posture.write() {
        *p = items.clone();
    }
    state.sensor_heartbeat("posture", format!("{} security configuration check(s) verified.", items.len()));
    if !changed.is_empty() {
        let _ = app.emit("gp://posture", json!({"changed": changed.len()}));
    }
}

async fn posture_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        run_posture_check(&state, &app, false).await;
    }
}

// ------------------------------------------------------------------ privacy sensor

fn privacy_supported(state: &Arc<AppState>) -> bool {
    state.capability("privacy").map(|c| c.state != "unavailable").unwrap_or(false)
}

async fn run_privacy_check(state: &Arc<AppState>, app: &AppHandle, initial: bool) {
    if !privacy_supported(state) {
        let detail = state.capability("privacy").map(|c| format!("{} {}", c.detail, c.limitation)).unwrap_or_else(|| "Not available on this platform.".into());
        state.set_sensor_inactive("privacy", detail);
        return;
    }
    let observations = tokio::task::spawn_blocking(platform::collect_privacy).await.unwrap_or_default();
    for o in observations {
        let row = PrivacyObservationRow { app_name: o.app_name.clone(), resource: o.resource.clone(), last_used: o.last_used, source: o.source.clone() };
        let inserted = state.db.insert_privacy_observation(&row).await;
        if inserted && !initial && o.last_used >= state.started_at - 60_000 {
            let resource_label = if o.resource == "webcam" { "Camera" } else { "Microphone" };
            let title = format!("{resource_label} use recorded for {}", o.app_name);
            let summary = format!(
                "Windows recorded that {} last used the {}. This is a last-use indicator from the operating system, not a live event and not a sign of misuse. Review it if you do not recognize the app.",
                o.app_name, if o.resource == "webcam" { "camera" } else { "microphone" }
            );
            info_event(
                app, state, "privacy", "privacy_access", &title, &summary, None, Some(&o.app_name), None, None, None,
                &[EvidenceItem::new("Application", o.app_name.clone()), EvidenceItem::new("Resource", o.resource.clone()), EvidenceItem::new("Last used (Unix ms)", o.last_used.to_string()), EvidenceItem::new("Source", o.source.clone())],
            ).await;
        }
    }
    let count = state.db.list_privacy_events(1000).await.len();
    state.sensor_heartbeat("privacy", format!("{count} camera/microphone last-use record(s) available from operating-system data."));
}

async fn privacy_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        run_privacy_check(&state, &app, false).await;
    }
}

// ------------------------------------------------------------------ self-protection

fn self_finding(what: &str, why: &str, dedup: &str) -> Finding {
    let exp = AlertExplanation {
        what_happened: what.to_string(),
        why_flagged: why.to_string(),
        what_it_means: "GuardPilot's own program or rule files look different from the baseline recorded on this computer. This can happen after a legitimate update, or if something changed the files without your knowledge.".to_string(),
        how_serious: "Severity: High. Confidence: 80%. The baseline mismatch is observed directly. Intent is not known.".to_string(),
        severity: "high".into(),
        confidence: 80,
        what_to_do: vec![
            "If you just installed a GuardPilot update, this alert is expected.".to_string(),
            "If you did not update GuardPilot, download a fresh copy from the official source and check your computer with your operating system's security tool.".to_string(),
            "Open Settings > Self-protection to see which check changed.".to_string(),
        ],
        technical_details: vec![EvidenceItem::new("Executable", what.to_string()), EvidenceItem::new("Change", why.to_string())],
    };
    Finding {
        rule_id: "R-SELF-001".into(), rule_version: detection::RULE_VERSION.into(), title: "GuardPilot integrity check failed".into(), category: "Self-protection".into(),
        module: "posture".into(), event_type: "self_integrity".to_string(), event_title: "GuardPilot integrity check failed".into(), event_summary: what.to_string(),
        severity: "high".into(), classification: "SUSPICIOUS".into(), risk_score: 64, confidence: 80, explanation: exp, dedup_key: dedup.to_string(),
        action_kind: None, action_target: None, pid: None, process_name: Some("GuardPilot".into()), executable_path: Some(std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()),
        remote_ip: None, remote_domain: None, file_path: None, file_hash: None,
    }
}

async fn run_self_check(state: &Arc<AppState>, app: &AppHandle, initial: bool) -> SelfProtectionStatus {
    let now = now_ms();
    let exe = state.self_bin_path.clone();
    let exe_for_hash = exe.clone();
    let current_hash = if exe_for_hash.is_empty() { String::new() } else { tokio::task::spawn_blocking(move || platform::common::hash_file(&exe_for_hash).map(|(h, _, _)| h).unwrap_or_default()).await.unwrap_or_default() };
    let stored_binary = state.db.get_meta("self_binary_hash").await;
    let stored_rules = state.db.get_meta("ruleset_hash").await;
    let baseline_at = state.db.get_meta("self_baseline_ts").await.and_then(|s| s.parse::<i64>().ok());
    let db_check = state.db.quick_check().await;
    let db_ok = db_check.as_deref().map(|v| v.eq_ignore_ascii_case("ok")).unwrap_or(false);
    let binary_unchanged = match &stored_binary {
        Some(h) => !current_hash.is_empty() && *h == current_hash,
        None => true,
    };
    let ruleset_ok = match &stored_rules {
        Some(h) => *h == state.ruleset_hash,
        None => true,
    };
    if !initial {
        if let Some(old) = &stored_binary {
            if !binary_unchanged {
                let f = self_finding(
                    "The GuardPilot program file has a different SHA-256 fingerprint than the baseline stored on this computer.",
                    &format!("Stored baseline: {}. Current file: {}. The baseline was updated to the current file after this alert was recorded.", old, if current_hash.is_empty() { "unreadable" } else { &current_hash }),
                    "self:binary",
                );
                let _ = ingest_finding(app, state, &f).await;
            }
        }
        if let Some(old) = &stored_rules {
            if !ruleset_ok {
                let f = self_finding(
                    "The GuardPilot detection ruleset baseline does not match the compiled ruleset.",
                    &format!("Stored baseline: {}. Compiled ruleset (version {}): {}.", old, state.ruleset_version, state.ruleset_hash),
                    "self:ruleset",
                );
                let _ = ingest_finding(app, state, &f).await;
            }
        }
    }
    if stored_binary.is_none() || !binary_unchanged {
        let _ = state.db.set_meta("self_binary_hash", &current_hash).await;
    }
    if stored_rules.is_none() || !ruleset_ok {
        let _ = state.db.set_meta("ruleset_hash", &state.ruleset_hash).await;
    }
    if baseline_at.is_none() || !binary_unchanged || !ruleset_ok {
        let _ = state.db.set_meta("self_baseline_ts", &now.to_string()).await;
    }
    let heartbeat = state.db.get_meta("heartbeat_ts").await.and_then(|s| s.parse::<i64>().ok()).unwrap_or(state.started_at);
    let status = SelfProtectionStatus {
        binary_path: exe,
        binary_hash: current_hash,
        binary_unchanged,
        baseline_recorded_at: baseline_at.or(Some(now)),
        ruleset_version: state.ruleset_version.clone(),
        ruleset_hash: state.ruleset_hash.clone(),
        ruleset_ok,
        database_ok: db_ok,
        database_detail: db_check.clone().unwrap_or_else(|e| format!("quick_check failed: {e}")),
        heartbeat_age_seconds: ((now - heartbeat) / 1000).max(0),
        checked_at: now,
    };
    if let Ok(mut s) = state.self_status.write() {
        *s = Some(status.clone());
    }
    let _ = app.emit("gp://self", json!({"binaryUnchanged": binary_unchanged, "rulesetOk": ruleset_ok, "databaseOk": db_ok}));
    status
}

async fn self_check_loop(app: AppHandle, state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(300)).await;
        run_self_check(&state, &app, false).await;
    }
}

// ------------------------------------------------------------------ maintenance

async fn maintenance_loop(state: Arc<AppState>) {
    let mut ticks = 0u64;
    loop {
        let _ = state.db.set_meta("heartbeat_ts", &now_ms().to_string()).await;
        if ticks % 60 == 0 {
            let days = state.db.get_setting("retention_days", "30").await.parse::<u32>().unwrap_or(30).clamp(1, 3650);
            let now = now_ms();
            match state.db.apply_retention(days, now).await {
                Ok(removed) => {
                    if removed > 0 {
                        let _ = state.db.audit("retention_applied", "local-history", "success", &format!("Removed {removed} old record(s) using a {days}-day retention setting.")).await;
                    }
                    let _ = state.db.set_meta("last_retention_ts", &now.to_string()).await;
                }
                Err(e) => {
                    let _ = state.db.audit("retention_failed", "local-history", "error", &e).await;
                }
            }
        }
        ticks += 1;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

// ------------------------------------------------------------------ bootstrap feeds & initialization

async fn ensure_bootstrap_feeds(state: &Arc<AppState>) {
    let now = now_ms();
    if state.db.latest_feed("threat-intel").await.is_none() {
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../rules/feeds/threat-intel-bootstrap.json"));
        match verify_feed(raw, "threat-intel", None) {
            Ok(feed) => match parse_threat_items(&feed) {
                Ok(items) => {
                    let count = items.len();
                    if let Err(e) = state.db.replace_threat_intel(&feed, &items, now).await {
                        let _ = state.db.audit("bootstrap_threat_feed_failed", "threat-intel", "error", &e).await;
                    } else {
                        let _ = state.db.audit("bootstrap_threat_feed_imported", "threat-intel", "success", &format!("Verified starter package version {} with {count} indicator(s).", feed.version)).await;
                    }
                }
                Err(e) => {
                    let _ = state.db.audit("bootstrap_threat_feed_invalid", "threat-intel", "error", &e).await;
                }
            },
            Err(e) => {
                let _ = state.db.audit("bootstrap_threat_feed_rejected", "threat-intel", "error", &e).await;
            }
        }
    }
    if state.db.latest_feed("vulnerability").await.is_none() {
        let raw = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../rules/feeds/vulnerability-bootstrap.json"));
        match verify_feed(raw, "vulnerability", None) {
            Ok(feed) => match parse_vulnerability_items(&feed) {
                Ok(items) => {
                    if let Err(e) = state.db.replace_vulnerability_findings(&feed, &[], items.len() as i64, now).await {
                        let _ = state.db.audit("bootstrap_vuln_feed_failed", "vulnerability", "error", &e).await;
                    } else {
                        let _ = state.db.audit("bootstrap_vuln_feed_imported", "vulnerability", "success", &format!("Verified starter package version {} with {} advisory item(s).", feed.version, items.len())).await;
                    }
                }
                Err(e) => {
                    let _ = state.db.audit("bootstrap_vuln_feed_invalid", "vulnerability", "error", &e).await;
                }
            },
            Err(e) => {
                let _ = state.db.audit("bootstrap_vuln_feed_rejected", "vulnerability", "error", &e).await;
            }
        }
    }
}

async fn seed_default_paths(state: &Arc<AppState>) {
    let now = now_ms();
    for (path, label) in platform::default_protected_paths() {
        if Path::new(&path).is_dir() {
            let _ = state.db.ensure_protected_path(&path, &label, true, now).await;
        }
    }
}

pub async fn load_intel(state: &Arc<AppState>) {
    let items = state.db.list_threat_intel().await;
    if let Ok(mut intel) = state.intel.write() {
        *intel = items;
    }
}

pub async fn initialize(app: AppHandle, state: Arc<AppState>) {
    let _ = state.db.mark_all_processes_offline().await;
    let _ = state.db.mark_all_connections_inactive().await;
    let _ = state.db.set_meta("heartbeat_ts", &now_ms().to_string()).await;
    seed_default_paths(&state).await;
    ensure_bootstrap_feeds(&state).await;
    load_intel(&state).await;

    // Start the file event consumer before the watcher.
    tokio::spawn(file_consumer_loop(app.clone(), state.clone()));

    // Start the periodic sensors right away so monitors become active while the heavier
    // initial inventory scans (installed software, signatures) finish in parallel.
    tokio::spawn(network_loop(app.clone(), state.clone()));
    tokio::spawn(posture_loop(app.clone(), state.clone()));
    tokio::spawn(privacy_loop(app.clone(), state.clone()));
    tokio::spawn(startup_loop(app.clone(), state.clone()));
    tokio::spawn(installed_apps_loop(app.clone(), state.clone()));
    tokio::spawn(self_check_loop(app.clone(), state.clone()));
    tokio::spawn(maintenance_loop(state.clone()));

    let endpoint_task = async {
        if let Err(e) = endpoint_baseline(&state).await {
            state.set_sensor_inactive("endpoint", format!("Initial process snapshot failed: {e}"));
        }
        tokio::spawn(endpoint_loop(app.clone(), state.clone()));
        baseline_and_watch(&state, &app).await;
    };
    let startup_task = async {
        if let Err(e) = refresh_startup(&state, &app, false).await {
            let _ = state.db.audit("initial_startup_scan_failed", "startup", "error", &e).await;
        }
    };
    let installed_task = async {
        if let Err(e) = refresh_installed_apps(&state, &app).await {
            state.installed_inventory_ok.store(false, Ordering::SeqCst);
            let _ = state.db.audit("initial_installed_apps_scan_failed", "applications", "error", &e).await;
        }
    };
    let posture_task = async { run_posture_check(&state, &app, true).await };
    let privacy_task = async { run_privacy_check(&state, &app, true).await };
    let self_task = async { run_self_check(&state, &app, true).await };
    tokio::join!(endpoint_task, startup_task, installed_task, posture_task, privacy_task, self_task);
    let _ = app.emit("gp://ready", json!({"ready": true}));
}

// ------------------------------------------------------------------ health, changes, stories, graph, assistant context

fn module_for_alert(a: &AlertRow) -> String {
    if let Some(ev) = &a.event {
        return ev.module.clone();
    }
    match a.rule_id.as_str() {
        "R-NET-001" | "R-NET-002" | "R-NET-010" | "R-NET-011" | "R-NET-020" => "network".into(),
        "R-FILE-001" | "R-FILE-002" | "R-FILE-003" => "file".into(),
        "R-VULN-001" => "vulnerability".into(),
        "R-POSTURE-001" | "R-POSTURE-002" | "R-POSTURE-003" => "posture".into(),
        _ => "endpoint".into(),
    }
}

async fn unresolved_alerts(state: &Arc<AppState>) -> Vec<AlertRow> {
    let mut alerts = state.db.open_alerts().await;
    alerts.extend(state.db.list_alerts("investigating", 500).await);
    alerts
}

pub async fn compute_health_report(state: &Arc<AppState>) -> HealthReport {
    let now = now_ms();
    let alerts = unresolved_alerts(state).await;
    let summaries: Vec<OpenAlertSummary> = alerts
        .iter()
        .map(|a| OpenAlertSummary { module: module_for_alert(a), severity: a.severity.clone(), rule_id: a.rule_id.clone() })
        .collect();
    let (apps_running, apps_installed, _new, apps_unsigned) = state.db.app_stats().await;
    let (file_high_7d, file_medium_7d) = state.db.file_event_counts_since(now - 7 * 86_400_000).await;
    let (_vc, v_critical, v_high, v_medium, v_low) = state.db.vuln_counts_open().await;
    let feeds = state.db.list_feeds(now).await;
    let vfeed = feeds.iter().find(|f| f.kind == "vulnerability");
    let vuln_loaded = vfeed.map(|f| f.item_count > 0).unwrap_or(false);
    let sensors = state.sensors_list();
    let sensor_states: Vec<SensorState> = sensors.iter().map(|s| SensorState { id: s.id.clone(), name: s.name.clone(), active: s.state == "active", detail: s.detail.clone() }).collect();
    let heartbeat = |id: &str| sensors.iter().find(|s| s.id == id).map(|s| s.last_heartbeat).filter(|v| *v > 0);
    let posture = state.db.list_posture().await;
    let posture_checked = posture.iter().map(|p| p.checked_at).max();
    let privacy_active = state.sensor_active("privacy");
    let input = HealthInput {
        now,
        sensors: sensor_states,
        open_alerts: summaries,
        apps_total: apps_installed,
        apps_unsigned_user_dirs: apps_unsigned,
        apps_running,
        file_monitored: state.db.count_snapshots().await,
        file_events_high_7d: file_high_7d,
        file_events_medium_7d: file_medium_7d,
        vuln_feed_loaded: vuln_loaded,
        vuln_feed_stale: vfeed.map(|f| f.stale).unwrap_or(false),
        vuln_feed_age_hours: vfeed.map(|f| f.age_hours).unwrap_or(0),
        vuln_feed_version: vfeed.map(|f| format!("{} ({}, {} item(s))", f.version, f.source, f.item_count)).unwrap_or_else(|| "none".into()),
        vuln_critical: v_critical,
        vuln_high: v_high,
        vuln_medium: v_medium,
        vuln_low: v_low,
        posture,
        posture_checked_at: posture_checked,
        privacy_events_24h: state.db.count_privacy_since(now - 86_400_000).await,
        privacy_sensor_active: privacy_active,
        privacy_sensor_detail: state.sensor_detail("privacy"),
        last_network_heartbeat: heartbeat("network"),
        last_endpoint_heartbeat: heartbeat("endpoint"),
        last_file_heartbeat: heartbeat("file"),
        last_posture_heartbeat: heartbeat("posture"),
    };
    compute_health(&input)
}

pub async fn build_changes(state: &Arc<AppState>, hours: i64) -> ChangeReport {
    build_changes_from_db(&state.db, hours).await
}

pub async fn build_changes_from_db(db: &guardpilot_database::Db, hours: i64) -> ChangeReport {
    let now = now_ms();
    let hours = hours.clamp(1, 24 * 90);
    let since = now - hours * 3_600_000;
    let new_apps = db.new_apps_since(since).await;
    let new_startup_entries = db.new_startup_since(since).await;
    let new_destinations = db.new_destinations_since(since).await;
    let modified_files = db.file_events_since(since).await;
    let new_vulnerabilities = db.new_vulns_since(since).await;
    let configuration_changes = db.posture_changes_since(since).await;
    let total = new_apps.len() + new_startup_entries.len() + new_destinations.len() + modified_files.len() + new_vulnerabilities.len() + configuration_changes.len();
    ChangeReport { since, generated_at: now, new_apps, new_startup_entries, new_destinations, modified_files, new_vulnerabilities, configuration_changes, total_changes: total }
}

pub async fn build_attack_stories(state: &Arc<AppState>) -> Vec<AttackStory> {
    build_attack_stories_from(&state.db, now_ms()).await
}

pub async fn build_attack_stories_from(db: &guardpilot_database::Db, now: i64) -> Vec<AttackStory> {
    let events = db.recent_events(1500).await;
    let alerts = db.alerts_since(now - 7 * 86_400_000).await;
    guardpilot_core::correlation::build_attack_stories(&events, &alerts, now)
}

pub async fn build_network_graph(state: &Arc<AppState>, filter: &str) -> NetworkGraph {
    let all = state.db.active_connections().await;
    let conns: Vec<ConnectionRow> = match filter {
        "flagged" => all.into_iter().filter(|c| matches!(c.classification.as_str(), "SUSPICIOUS" | "MALICIOUS")).collect(),
        "outgoing" => all.into_iter().filter(|c| c.direction == "outbound").collect(),
        "incoming" => all.into_iter().filter(|c| c.direction == "inbound").collect(),
        _ => all,
    };
    fn class_rank(c: &str) -> u8 {
        match c { "MALICIOUS" => 3, "SUSPICIOUS" => 2, "UNKNOWN" => 1, _ => 0 }
    }
    fn worse(a: &str, b: &str) -> String {
        if class_rank(b) > class_rank(a) { b.to_string() } else { a.to_string() }
    }
    let mut nodes: HashMap<String, GraphNode> = HashMap::new();
    let mut links: HashMap<(String, String), (GraphLink, i64)> = HashMap::new();
    for c in conns.iter().filter(|c| c.direction != "listening") {
        let app_id = format!("app:{}", c.process_name.to_ascii_lowercase());
        let app_entry = nodes.entry(app_id.clone()).or_insert_with(|| GraphNode {
            id: app_id.clone(), label: c.process_name.clone(), kind: "app".into(), classification: "NORMAL".into(),
            detail: c.executable_path.clone().unwrap_or_else(|| format!("PID {}", c.pid)), risk_score: 0,
        });
        app_entry.classification = worse(&app_entry.classification, &c.classification);
        app_entry.risk_score = app_entry.risk_score.max(c.risk_score);
        let dest_host = match (&c.remote_domain, &c.remote_ip) {
            (Some(d), _) => d.clone(),
            (None, Some(ip)) => ip.clone(),
            _ => continue,
        };
        // Include the port so two services on the same address (for example 127.0.0.1) are separate, unambiguous nodes.
        let dest_label = format!("{}:{}", dest_host, c.remote_port.unwrap_or(0));
        let dest_id = format!("dest:{}:{}", c.protocol, format!("{}:{}", dest_host, c.remote_port.unwrap_or(0)).to_ascii_lowercase());
        let dest_entry = nodes.entry(dest_id.clone()).or_insert_with(|| GraphNode {
            id: dest_id.clone(), label: dest_label.clone(), kind: "destination".into(), classification: "NORMAL".into(),
            detail: format!("{} port {} via {}", dest_label, c.remote_port.unwrap_or(0), c.protocol.to_ascii_uppercase()), risk_score: 0,
        });
        dest_entry.classification = worse(&dest_entry.classification, &c.classification);
        dest_entry.risk_score = dest_entry.risk_score.max(c.risk_score);
        let key = (app_id.clone(), dest_id.clone());
        let entry = links.entry(key.clone()).or_insert_with(|| (GraphLink { source: app_id, target: dest_id, label: String::new(), classification: "NORMAL".into() }, 0));
        entry.0.classification = worse(&entry.0.classification, &c.classification);
        entry.1 += 1;
    }
    let links: Vec<GraphLink> = links.into_values().map(|(mut l, count)| { l.label = format!("{count} connection{}", if count == 1 { "" } else { "s" }); l }).collect();
    let mut nodes: Vec<GraphNode> = nodes.into_values().collect();
    nodes.sort_by(|a, b| class_rank(&b.classification).cmp(&class_rank(&a.classification)).then(a.label.cmp(&b.label)));
    NetworkGraph { generated_at: now_ms(), nodes, links }
}

pub async fn build_assistant_context(state: &Arc<AppState>, focus_alert_id: Option<&str>) -> AssistantContext {
    let now = now_ms();
    let health = compute_health_report(state).await;
    let changes = build_changes(state, 24).await;
    let alerts = unresolved_alerts(state).await;
    let mut open_sorted = alerts.clone();
    open_sorted.sort_by(|a, b| severity_rank(&b.severity).cmp(&severity_rank(&a.severity)).then(b.risk_score.cmp(&a.risk_score)));
    let all_feeds = state.db.list_feeds(now).await;
    let vfeed = all_feeds.iter().find(|f| f.kind == "vulnerability");
    let posture = state.posture.read().map(|p| p.clone()).unwrap_or_default();
    let off = |key: &str| posture.iter().any(|p| p.key == key && p.status == "critical");
    let focus = match focus_alert_id {
        Some(id) if !id.is_empty() => state.db.get_alert(id).await,
        _ => None,
    };
    AssistantContext {
        now,
        overall_score: health.overall_score,
        overall_label: health.overall_label.clone(),
        open_alerts: open_sorted,
        resolved_24h: state.db.count_resolved_since(now - 86_400_000).await,
        events_24h: state.db.count_events_since(now - 86_400_000).await,
        active_connections: state.db.connection_stats().await.0,
        flagged_connections: state.db.connection_stats().await.1,
        top_traffic_apps: state.db.top_traffic_apps(12).await,
        recent_events: state.db.recent_events(24).await,
        health: Some(health.clone()),
        changes: Some(changes),
        vulnerabilities: state.db.list_vuln_findings("open").await,
        vuln_feed_loaded: vfeed.map(|f| f.item_count > 0).unwrap_or(false),
        vuln_feed_stale: vfeed.map(|f| f.stale).unwrap_or(false),
        focus_alert: focus,
        sensors_inactive: health.components.iter().filter(|c| c.status == "inactive").map(|c| c.label.clone()).collect(),
        firewall_off: off("firewall"),
        realtime_off: off("realtime_protection"),
        total_malicious_alerts: state.db.count_malicious_alerts().await,
        total_open_alerts: alerts.len() as i64,
    }
}

pub fn default_health_label(score: u8) -> &'static str {
    risk_level(score)
}
