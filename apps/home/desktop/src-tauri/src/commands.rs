use crate::actions::{self, ActionResult};
use crate::license::{self, LicenseInfo};
use crate::reports;
use crate::runtime;
use crate::state::{now_ms, AppState};
use chrono::TimeZone;
use guardpilot_core::assistant::answer_question;
use guardpilot_core::intel::{self, match_vulnerabilities, parse_threat_items, parse_vulnerability_items, verify_feed};
use guardpilot_core::models::*;
use guardpilot_local_ai::{AiConfig, AiResponse};
use guardpilot_platform as platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

type Shared<'a> = State<'a, Arc<AppState>>;

fn auth(state: &AppState, session: &str) -> Result<(), String> {
    // Length-independent comparison is not security-critical here, but avoid early exit.
    let a = state.session.as_bytes();
    let b = session.as_bytes();
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err("This IPC session is not authorized. Reload the GuardPilot window.".into())
    }
}

fn clean_abs_path(p: &std::path::Path) -> String {
    let s = p.to_string_lossy().to_string();
    if let Some(stripped) = s.strip_prefix("\\\\?\\") {
        if stripped.len() > 2 && stripped.as_bytes()[1] == b':' {
            return stripped.to_string();
        }
    }
    s
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackResult {
    pub alert: AlertRow,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceResult {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub kind: String,
    pub version: String,
    pub item_count: usize,
    pub matched_findings: usize,
    pub signer_fingerprint: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyData {
    pub events: Vec<PrivacyEventRow>,
    pub sensor_active: bool,
    pub sensor_detail: String,
    pub capability: Option<Capability>,
    pub events_24h: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnData {
    pub findings: Vec<VulnFindingRow>,
    pub feeds: Vec<FeedInfo>,
    pub installed_inventory_ok: bool,
    pub feed_stale: bool,
    pub feed_present: bool,
    pub feed_has_items: bool,
}

// ------------------------------------------------------------------ bootstrap & dashboard

#[tauri::command]
pub fn bootstrap(state: Shared<'_>) -> BootstrapInfo {
    let caps = state.capabilities.read().map(|c| c.clone()).unwrap_or_default();
    BootstrapInfo {
        token: state.session.clone(),
        version: state.version.clone(),
        os: platform::platform_name().to_string(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        db_path: state.db_path.to_string_lossy().to_string(),
        reports_dir: state.reports_dir.to_string_lossy().to_string(),
        quarantine_dir: state.quarantine_dir.to_string_lossy().to_string(),
        capabilities: caps,
        recovery_notice: state.recovery_notice.clone(),
        public_key_fingerprint: state.public_key_fingerprint(),
        ruleset_version: state.ruleset_version.clone(),
        ruleset_hash: state.ruleset_hash.clone(),
    }
}

#[tauri::command]
pub async fn get_dashboard(state: Shared<'_>, session: String) -> Result<DashboardData, String> {
    auth(&state, &session)?;
    let now = now_ms();
    let health = runtime::compute_health_report(&state).await;
    let (active_alerts, critical_alerts, high_alerts, _medium) = state.db.alert_counts().await;
    let (active_connections, flagged_connections) = state.db.connection_stats().await;
    let (running_apps, installed_apps, new_apps_24h, _unsigned) = state.db.app_stats().await;
    let (vuln_open, ..) = state.db.vuln_counts_open().await;
    let open = state.db.open_alerts().await;
    let recent_events = state.db.recent_events(10).await;
    let sensors = state.sensors_list();
    let posture = state.posture.read().map(|p| p.clone()).unwrap_or_default();
    let capabilities = state.capabilities.read().map(|c| c.clone()).unwrap_or_default();
    let sensors_healthy = sensors.iter().filter(|s| s.state == "active").count() as i64;
    let sensors_total = sensors.len() as i64;
    let monitoring_active = sensors_healthy > 0;
    let unhealthy_sensors: Vec<String> = sensors.iter().filter(|s| s.state != "active").map(|s| s.name.clone()).collect();

    let mut recommendations: Vec<String> = Vec::new();
    for a in open.iter().take(2) {
        if let Some(first) = a.explanation.what_to_do.first() {
            recommendations.push(first.clone());
        }
    }
    for c in health.components.iter().filter(|c| c.status == "inactive" || c.score < 80) {
        for action in &c.actions {
            if action.starts_with("No action") {
                continue;
            }
            let text = format!("{}: {}", c.label, action);
            if !recommendations.contains(&text) && recommendations.len() < 5 {
                recommendations.push(text);
            }
        }
    }
    recommendations.truncate(5);
    if recommendations.is_empty() && open.is_empty() && !monitoring_active {
        recommendations.push("Wait for GuardPilot sensors to finish starting, or check sensor status in Settings.".into());
    }

    let bucket_ms = 300_000i64;
    let start = now - bucket_ms * 12;
    let raw_buckets = state.db.activity_buckets(start, bucket_ms, 12).await;
    let activity: Vec<DashboardActivityBucket> = raw_buckets
        .into_iter()
        .map(|(bstart, normal, suspicious, malicious)| DashboardActivityBucket {
            label: chrono::Local.timestamp_millis_opt(bstart).single().map(|d| d.format("%H:%M").to_string()).unwrap_or_default(),
            start: bstart, normal, suspicious, malicious,
        })
        .collect();

    Ok(DashboardData {
        generated_at: now,
        overall_score: health.overall_score,
        overall_label: health.overall_label.clone(),
        active_alerts,
        critical_alerts,
        suspicious_alerts: high_alerts,
        active_connections,
        flagged_connections,
        running_apps,
        installed_apps,
        new_apps_24h,
        events_24h: state.db.count_events_since(now - 86_400_000).await,
        monitored_files: state.db.count_snapshots().await,
        vuln_open,
        monitoring_active,
        sensors,
        sensors_healthy,
        sensors_total,
        capabilities,
        top_alerts: open.into_iter().take(4).collect(),
        recent_events,
        recommendations,
        activity,
        posture,
        unhealthy_sensors,
    })
}

#[tauri::command]
pub async fn get_health(state: Shared<'_>, session: String) -> Result<HealthReport, String> {
    auth(&state, &session)?;
    Ok(runtime::compute_health_report(&state).await)
}

#[tauri::command]
pub async fn get_changes(state: Shared<'_>, session: String, hours: Option<i64>) -> Result<ChangeReport, String> {
    auth(&state, &session)?;
    Ok(runtime::build_changes(&state, hours.unwrap_or(24)).await)
}

// ------------------------------------------------------------------ network, events, alerts

#[tauri::command]
pub async fn list_connections(state: Shared<'_>, session: String, filter: String, search: Option<String>) -> Result<Vec<ConnectionRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_connections(&filter, search.as_deref().filter(|s| !s.trim().is_empty()), 500).await)
}

#[tauri::command]
pub async fn get_connection(state: Shared<'_>, session: String, id: String) -> Result<Option<ConnectionRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.get_connection(&id).await)
}

#[tauri::command]
pub async fn list_events(
    state: Shared<'_>, session: String, module: Option<String>, severity: Option<String>, classification: Option<String>,
    search: Option<String>, from: Option<i64>, to: Option<i64>, limit: Option<i64>, offset: Option<i64>,
) -> Result<TimelineData, String> {
    auth(&state, &session)?;
    let now = now_ms();
    let to = to.unwrap_or(now);
    let from = from.unwrap_or(to - 24 * 3_600_000);
    if from > to {
        return Err("The start of the time range is after its end.".into());
    }
    let limit = limit.unwrap_or(150).clamp(1, 1000);
    let offset = offset.unwrap_or(0).max(0);
    let clean = |v: Option<String>| v.filter(|s| !s.trim().is_empty() && s != "all");
    let search_clean = search.filter(|s| !s.trim().is_empty());
    let (events, total) = state.db.list_events(clean(module).as_deref(), clean(severity).as_deref(), clean(classification).as_deref(), search_clean.as_deref(), from, to, limit, offset).await;
    Ok(TimelineData { events, total, generated_at: now })
}

#[tauri::command]
pub async fn list_alerts(state: Shared<'_>, session: String, status: String, limit: Option<i64>) -> Result<Vec<AlertRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_alerts(&status, limit.unwrap_or(200).clamp(1, 500)).await)
}

#[tauri::command]
pub async fn get_alert(state: Shared<'_>, session: String, id: String) -> Result<Option<AlertRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.get_alert(&id).await)
}

#[tauri::command]
pub async fn get_attack_stories(state: Shared<'_>, session: String) -> Result<Vec<AttackStory>, String> {
    auth(&state, &session)?;
    Ok(runtime::build_attack_stories(&state).await)
}

#[tauri::command]
pub async fn set_alert_status(app: AppHandle, state: Shared<'_>, session: String, id: String, status: String) -> Result<AlertRow, String> {
    auth(&state, &session)?;
    state.db.set_alert_status(&id, &status).await?;
    state.db.audit("alert_status_changed", &id, "success", &format!("Status set to {status} by the user.")).await;
    let alert = state.db.get_alert(&id).await.ok_or_else(|| "Alert not found.".to_string())?;
    let _ = app.emit("gp://alert", json!({"id": id, "status": status}));
    Ok(alert)
}

#[tauri::command]
pub async fn submit_feedback(app: AppHandle, state: Shared<'_>, session: String, id: String, feedback: String) -> Result<FeedbackResult, String> {
    auth(&state, &session)?;
    let (alert, message) = state.db.apply_feedback(&id, &feedback, now_ms()).await?;
    state.db.audit("alert_feedback", &id, "success", &format!("Feedback \"{feedback}\" recorded. {message}")).await;
    let _ = app.emit("gp://alert", json!({"id": id, "status": alert.status, "feedback": alert.feedback}));
    Ok(FeedbackResult { alert, message })
}

#[tauri::command]
pub async fn get_network_graph(state: Shared<'_>, session: String, filter: Option<String>) -> Result<NetworkGraph, String> {
    auth(&state, &session)?;
    Ok(runtime::build_network_graph(&state, filter.as_deref().unwrap_or("all")).await)
}

// ------------------------------------------------------------------ applications & startup

#[tauri::command]
pub async fn list_apps(state: Shared<'_>, session: String, filter: String, search: Option<String>) -> Result<Vec<AppRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_apps(&filter, search.as_deref().filter(|s| !s.trim().is_empty()), 600).await)
}

#[tauri::command]
pub async fn get_app(state: Shared<'_>, session: String, id: String) -> Result<Option<AppRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.get_app(&id).await)
}

#[tauri::command]
pub async fn list_processes(state: Shared<'_>, session: String, running_only: Option<bool>, limit: Option<i64>) -> Result<Vec<ProcessRecord>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_processes(running_only.unwrap_or(true), limit.unwrap_or(250).clamp(1, 500)).await)
}

#[tauri::command]
pub async fn list_startup(state: Shared<'_>, session: String) -> Result<Vec<StartupEntryRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_startup().await)
}

// ------------------------------------------------------------------ privacy

#[tauri::command]
pub async fn get_privacy(state: Shared<'_>, session: String) -> Result<PrivacyData, String> {
    auth(&state, &session)?;
    let events = state.db.list_privacy_events(500).await;
    Ok(PrivacyData {
        events,
        sensor_active: state.sensor_active("privacy"),
        sensor_detail: state.sensor_detail("privacy"),
        capability: state.capability("privacy"),
        events_24h: state.db.count_privacy_since(now_ms() - 86_400_000).await,
    })
}

// ------------------------------------------------------------------ file integrity

#[tauri::command]
pub async fn list_protected_paths(state: Shared<'_>, session: String) -> Result<Vec<ProtectedPathRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_protected_paths().await)
}

async fn refresh_watcher(state: &Arc<AppState>) -> Result<Vec<ProtectedPathRow>, String> {
    let rows = state.db.list_protected_paths().await;
    match runtime::rebuild_watcher(state, &rows) {
        Ok(n) => state.set_sensor("file", true, format!("Watching {n} protected folder(s) for file changes.")),
        Err(e) => state.set_sensor_inactive("file", e),
    }
    Ok(rows)
}

#[tauri::command]
pub async fn add_protected_path(app: AppHandle, state: Shared<'_>, session: String, path: String, label: Option<String>) -> Result<Vec<ProtectedPathRow>, String> {
    auth(&state, &session)?;
    let raw = path.trim().to_string();
    if raw.is_empty() {
        return Err("Enter a folder path.".into());
    }
    let p = PathBuf::from(&raw);
    if !p.is_absolute() {
        return Err("Enter a full folder path, not a relative path.".into());
    }
    let md = std::fs::symlink_metadata(&p).map_err(|_| "That folder does not exist or cannot be read.".to_string())?;
    if !md.is_dir() {
        return Err("Only an existing folder can be protected.".into());
    }
    let canonical = std::fs::canonicalize(&p).map_err(|e| format!("Could not resolve the folder path: {e}"))?;
    let clean = clean_abs_path(&canonical);
    let cp = PathBuf::from(&clean);
    if cp.parent().is_none() {
        return Err("GuardPilot will not protect an entire drive root. Choose a specific folder.".into());
    }
    let data_dir = state.data_dir.to_string_lossy().to_ascii_lowercase();
    let clean_lower = clean.replace('\\', "/").to_ascii_lowercase();
    if clean_lower.starts_with(&format!("{}/", data_dir.replace('\\', "/").trim_end_matches('/'))) || clean_lower == data_dir.replace('\\', "/").trim_end_matches('/') {
        return Err("GuardPilot will not protect its own data folder.".into());
    }
    let now = now_ms();
    let id = state.db.ensure_protected_path(&clean, label.as_deref().unwrap_or(""), false, now).await?;
    let rows = state.db.list_protected_paths().await;
    let Some(row) = rows.iter().find(|r| r.id == id).cloned() else {
        return Err("The protected folder could not be read back.".into());
    };
    let events = runtime::reconcile_folder(&state, &app, &row, true).await?;
    let out = refresh_watcher(&state).await?;
    state.db.audit("protected_path_added", &clean, "success", &format!("Folder added with a silent baseline scan ({} change event(s) suppressed during baseline).", events)).await;
    Ok(out)
}

#[tauri::command]
pub async fn remove_protected_path(state: Shared<'_>, session: String, id: String) -> Result<Vec<ProtectedPathRow>, String> {
    auth(&state, &session)?;
    let Some(row) = state.db.get_protected_path(&id).await else {
        return Err("Protected folder not found.".into());
    };
    state.db.remove_protected_path(&id).await?;
    let rows = refresh_watcher(&state).await?;
    state.db.audit("protected_path_removed", &row.path, "success", "Folder removed from monitoring and its baseline snapshots were deleted.").await;
    Ok(rows)
}

#[tauri::command]
pub async fn rescan_baseline(app: AppHandle, state: Shared<'_>, session: String, id: String) -> Result<Vec<ProtectedPathRow>, String> {
    auth(&state, &session)?;
    let Some(row) = state.db.get_protected_path(&id).await else {
        return Err("Protected folder not found.".into());
    };
    let count = runtime::reconcile_folder(&state, &app, &row, true).await?;
    let out = refresh_watcher(&state).await?;
    state.db.audit("file_baseline_reset", &row.path, "success", "The user requested a new baseline. Current files were hashed silently and no alerts were generated for changes since the last baseline.").await;
    let _ = count;
    Ok(out)
}

#[tauri::command]
pub async fn list_file_events(state: Shared<'_>, session: String, limit: Option<i64>) -> Result<Vec<FileEventRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_file_events(limit.unwrap_or(200).clamp(1, 500)).await)
}

// ------------------------------------------------------------------ intelligence & vulnerabilities

#[tauri::command]
pub async fn list_vulnerabilities(state: Shared<'_>, session: String, status: Option<String>) -> Result<VulnData, String> {
    auth(&state, &session)?;
    let findings = state.db.list_vuln_findings(status.as_deref().unwrap_or("all")).await;
    let now = now_ms();
    let feeds = state.db.list_feeds(now).await;
    let (feed_stale, feed_present, feed_has_items) = feeds
        .iter()
        .find(|f| f.kind == "vulnerability")
        .map(|f| (f.stale, true, f.item_count > 0))
        .unwrap_or((false, false, false));
    Ok(VulnData {
        findings,
        feeds,
        installed_inventory_ok: state.installed_inventory_ok.load(std::sync::atomic::Ordering::SeqCst),
        feed_stale,
        feed_present,
        feed_has_items,
    })
}

#[tauri::command]
pub async fn set_vulnerability_status(state: Shared<'_>, session: String, id: String, status: String) -> Result<MaintenanceResult, String> {
    auth(&state, &session)?;
    if !matches!(status.as_str(), "open" | "resolved") {
        return Err("Unsupported vulnerability status.".into());
    }
    state.db.set_vuln_status(&id, &status).await?;
    state.db.audit("vulnerability_status_changed", &id, "success", &format!("Finding marked {status} by the user.")).await;
    Ok(MaintenanceResult { success: true, message: format!("Finding marked {status}.") })
}

#[tauri::command]
pub async fn list_intel(state: Shared<'_>, session: String, limit: Option<i64>) -> Result<Vec<ThreatIntelItem>, String> {
    auth(&state, &session)?;
    let mut items = state.db.list_threat_intel().await;
    items.truncate(limit.unwrap_or(500).clamp(1, 2000) as usize);
    Ok(items)
}

#[tauri::command]
pub async fn list_feeds(state: Shared<'_>, session: String) -> Result<Vec<FeedInfo>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_feeds(now_ms()).await)
}

#[tauri::command]
pub async fn import_feed(app: AppHandle, state: Shared<'_>, session: String, kind: String, raw_json: String) -> Result<ImportResult, String> {
    auth(&state, &session)?;
    if raw_json.len() > 25 * 1024 * 1024 {
        return Err("The feed file is larger than the 25 MB import limit. Nothing was imported.".into());
    }
    if !matches!(kind.as_str(), "threat-intel" | "vulnerability") {
        return Err("Unsupported feed kind. Use threat-intel or vulnerability.".into());
    }
    let configured = state.db.get_setting("intel_public_key", "").await;
    let configured = if configured.trim().is_empty() { None } else { Some(configured.as_str()) };
    let now = now_ms();
    let feed = verify_feed(&raw_json, &kind, configured).map_err(|e| format!("{e} Nothing was imported."))?;
    if kind == "threat-intel" {
        let items = parse_threat_items(&feed).map_err(|e| format!("{e} Nothing was imported."))?;
        let count = state.db.replace_threat_intel(&feed, &items, now).await?;
        runtime::load_intel(&state).await;
        let msg = format!(
            "Verified and imported threat intelligence version {} from {} ({} indicator(s), signer {}). The package replaced the previous local intelligence set.",
            feed.version, feed.source, count, feed.signer_fingerprint
        );
        state.db.audit("threat_intel_imported", &feed.version, "success", &msg).await;
        let _ = app.emit("gp://intel", json!({"kind": "threat-intel", "version": feed.version, "count": count}));
        Ok(ImportResult { kind: "threat-intel".into(), version: feed.version, item_count: count, matched_findings: 0, signer_fingerprint: feed.signer_fingerprint, message: msg })
    } else {
        let items = parse_vulnerability_items(&feed).map_err(|e| format!("{e} Nothing was imported."))?;
        let apps = state.db.apps_for_vuln_matching().await;
        let (findings, skipped) = match_vulnerabilities(&feed, &items, &apps, now);
        let count = state.db.replace_vulnerability_findings(&feed, &findings, items.len() as i64, now).await?;
        let mut alerted = 0usize;
        for v in &findings {
            if let Some(f) = guardpilot_core::detection::evaluate_vulnerability(v) {
                if let Ok((_, created)) = runtime::ingest_finding(&app, &state, &f).await {
                    if created {
                        alerted += 1;
                    }
                }
            }
        }
        let stale_note = if intel::feed_is_stale("vulnerability", feed.generated_at, now) { " The package is already stale by GuardPilot's 30-day freshness rule; treat its coverage as out of date." } else { "" };
        let skipped_note = if skipped.is_empty() { String::new() } else { format!(" {} installed application version(s) could not be compared safely and were skipped.", skipped.len()) };
        let msg = format!(
            "Verified and imported vulnerability feed version {} from {} ({} advisory item(s), signer {}). {} finding(s) matched installed software; {} high or critical alert(s) were created.{} {}{}",
            feed.version, feed.source, count, feed.signer_fingerprint, findings.len(), alerted, "", skipped_note, stale_note
        ).replace("  ", " ");
        state.db.audit("vulnerability_feed_imported", &feed.version, "success", &msg).await;
        let _ = app.emit("gp://vuln", json!({"kind": "vulnerability", "version": feed.version, "count": count, "findings": findings.len()}));
        Ok(ImportResult { kind: "vulnerability".into(), version: feed.version, item_count: items.len(), matched_findings: findings.len(), signer_fingerprint: feed.signer_fingerprint, message: msg })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_config_building_trims_and_drops_empty_runtime_path() {
        let cfg = build_ai_config(" local-llm ", " llama.cpp ", " model.gguf ", Some("   "), 12_000, 60);
        assert_eq!(cfg.mode, "local-llm");
        assert_eq!(cfg.runtime, "llama.cpp");
        assert_eq!(cfg.model, "model.gguf");
        assert!(cfg.runtime_path.is_none());
        cfg.validate().unwrap();
    }

    #[test]
    fn invalid_ai_settings_fail_validation() {
        assert!(build_ai_config("cloud", "ollama", "", None, 12_000, 60).validate().is_err());
        assert!(build_ai_config("deterministic", "ollama", "", None, 10, 60).validate().is_err());
        assert!(build_ai_config("deterministic", "ollama", "", None, 12_000, 1).validate().is_err());
        assert!(build_ai_config("deterministic", "remote-api", "", None, 12_000, 60).validate().is_err());
    }

    #[test]
    fn deterministic_mode_reply_has_no_fallback_and_keeps_intent() {
        let ctx = AssistantContext::default();
        let cfg = AiConfig::default();
        let ai = guardpilot_local_ai::generate_explanation(&cfg, "Is my computer safe right now?", &ctx, "{}");
        let reply = reply_from_ai("Is my computer safe right now?", &ctx, &ai);
        assert_eq!(reply.answer.provider, "deterministic");
        assert!(!reply.used_fallback);
        assert!(reply.model.is_none());
        assert!(reply.warning.is_none());
        assert!(!reply.answer.answer.trim().is_empty());
        assert_eq!(reply.answer.intent, answer_question("Is my computer safe right now?", &ctx).intent);
    }

    #[test]
    fn local_mode_without_model_falls_back_with_honest_warning() {
        let ctx = AssistantContext::default();
        let cfg = build_ai_config("local-llm", "ollama", "", None, 12_000, 60);
        let ai = guardpilot_local_ai::generate_explanation(&cfg, "What changed?", &ctx, "{}");
        let reply = reply_from_ai("What changed?", &ctx, &ai);
        assert_eq!(reply.answer.provider, "deterministic");
        assert!(reply.used_fallback);
        assert!(reply.warning.unwrap_or_default().contains("Deterministic explanation used"));
        assert!(reply.model.is_none());
    }
}

// ------------------------------------------------------------------ assistant

#[tauri::command]
pub async fn assistant_history(state: Shared<'_>, session: String) -> Result<Vec<AssistantMessageRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_assistant_messages(100).await)
}

/// Assistant reply returned to the UI. The deterministic fields keep the same shape as before;
/// `model`, `usedFallback` and `warning` describe whether a local model was used or skipped.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssistantReply {
    #[serde(flatten)]
    pub answer: AssistantAnswer,
    pub model: Option<String>,
    pub used_fallback: bool,
    pub warning: Option<String>,
}

fn reply_from_ai(question: &str, ctx: &AssistantContext, ai: &AiResponse) -> AssistantReply {
    // Intent comes from the deterministic engine; the local model only changes answer prose.
    let intent = answer_question(question, ctx).intent;
    AssistantReply {
        answer: AssistantAnswer {
            answer: ai.answer.clone(),
            facts: ai.facts.clone(),
            evidence: ai.evidence.clone(),
            suggestions: ai.suggestions.clone(),
            uncertainty: ai.uncertainty.clone(),
            intent,
            provider: ai.provider.clone(),
        },
        model: ai.model.clone(),
        used_fallback: ai.used_fallback,
        warning: ai.warning.clone(),
    }
}

#[tauri::command]
pub async fn assistant_ask(state: Shared<'_>, session: String, question: String, focus_alert_id: Option<String>) -> Result<AssistantReply, String> {
    auth(&state, &session)?;
    let q = question.trim().to_string();
    if q.len() > 2000 {
        return Err("Please keep the question under 2000 characters.".into());
    }
    let focus = focus_alert_id.filter(|s| !s.trim().is_empty());
    let ctx = runtime::build_assistant_context(&state, focus.as_deref()).await;
    let cfg = read_ai_config(&state).await;
    if cfg.mode == "local-llm" && !license::entitlements(&state).local_ai_available {
        // A configured local model never runs without the Premium entitlement that covers it.
        let mut answer = answer_question(&q, &ctx);
        answer.provider = "deterministic".into();
        let reply = AssistantReply {
            answer,
            model: None,
            used_fallback: true,
            warning: Some("Local AI explanations need a valid GuardPilot Home Premium license. Deterministic explanation used.".into()),
        };
        if !q.is_empty() {
            state.db.add_assistant_message("user", &q, &[]).await;
            state.db.add_assistant_message("assistant", &reply.answer.answer, &reply.answer.evidence).await;
        }
        return Ok(reply);
    }
    let context_json = serde_json::to_string(&ctx).unwrap_or_else(|_| "{}".into());
    let cfg_task = cfg.clone();
    let q_task = q.clone();
    let ctx_task = ctx.clone();
    // The local runtime is an external process with a timeout, so keep it off the async workers.
    let ai = tokio::task::spawn_blocking(move || {
        guardpilot_local_ai::generate_explanation(&cfg_task, &q_task, &ctx_task, &context_json)
    })
    .await
    .map_err(|e| format!("The local assistant task failed: {e}"))?;
    let reply = reply_from_ai(&q, &ctx, &ai);
    if !q.is_empty() {
        state.db.add_assistant_message("user", &q, &[]).await;
        state.db.add_assistant_message("assistant", &reply.answer.answer, &reply.answer.evidence).await;
    }
    Ok(reply)
}

// ------------------------------------------------------------------ local AI settings

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiSettingsInput {
    pub mode: String,
    pub runtime: String,
    pub model: String,
    pub runtime_path: Option<String>,
    pub max_context_chars: usize,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiSettingsView {
    pub mode: String,
    pub runtime: String,
    pub model: String,
    pub runtime_path: Option<String>,
    pub max_context_chars: usize,
    pub timeout_seconds: u64,
    pub runtime_found: bool,
    pub runtime_note: String,
    pub guidance: Vec<String>,
    /// True only when local mode is selected, the runtime was found and a model is set.
    pub local_model_ready: bool,
    /// Local AI explanations need a valid Premium license.
    pub local_ai_entitled: bool,
}

fn build_ai_config(mode: &str, runtime: &str, model: &str, runtime_path: Option<&str>, max_context_chars: usize, timeout_seconds: u64) -> AiConfig {
    AiConfig {
        mode: mode.trim().to_string(),
        runtime: runtime.trim().to_string(),
        model: model.trim().to_string(),
        runtime_path: runtime_path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        max_context_chars,
        timeout_seconds,
    }
}

fn ai_view(cfg: &AiConfig, local_ai_entitled: bool) -> AiSettingsView {
    let status = guardpilot_local_ai::runtime_status(cfg);
    AiSettingsView {
        mode: cfg.mode.clone(),
        runtime: cfg.runtime.clone(),
        model: cfg.model.clone(),
        runtime_path: cfg.runtime_path.clone(),
        max_context_chars: cfg.max_context_chars,
        timeout_seconds: cfg.timeout_seconds,
        runtime_found: status.local_runtime_found,
        runtime_note: status.note,
        guidance: guardpilot_local_ai::model_install_guidance().into_iter().map(|s| s.to_string()).collect(),
        local_model_ready: cfg.mode == "local-llm" && status.local_runtime_found && !cfg.model.trim().is_empty(),
        local_ai_entitled,
    }
}

async fn read_ai_config(state: &Arc<AppState>) -> AiConfig {
    let d = AiConfig::default();
    let runtime_path = state.db.get_setting("ai_runtime_path", "").await;
    build_ai_config(
        &state.db.get_setting("ai_mode", &d.mode).await,
        &state.db.get_setting("ai_runtime", &d.runtime).await,
        &state.db.get_setting("ai_model", &d.model).await,
        if runtime_path.is_empty() { None } else { Some(runtime_path.as_str()) },
        state.db.get_setting("ai_max_context_chars", &d.max_context_chars.to_string()).await.parse::<usize>().unwrap_or(d.max_context_chars),
        state.db.get_setting("ai_timeout_seconds", &d.timeout_seconds.to_string()).await.parse::<u64>().unwrap_or(d.timeout_seconds),
    )
}

#[tauri::command]
pub async fn get_ai_settings(state: Shared<'_>, session: String) -> Result<AiSettingsView, String> {
    auth(&state, &session)?;
    let cfg = read_ai_config(&state).await;
    let entitled = license::entitlements(&state).local_ai_available;
    tokio::task::spawn_blocking(move || ai_view(&cfg, entitled)).await.map_err(|e| format!("Could not read the local AI status: {e}"))
}

#[tauri::command]
pub async fn set_ai_settings(state: Shared<'_>, session: String, settings: AiSettingsInput) -> Result<AiSettingsView, String> {
    auth(&state, &session)?;
    let cfg = build_ai_config(&settings.mode, &settings.runtime, &settings.model, settings.runtime_path.as_deref(), settings.max_context_chars, settings.timeout_seconds);
    cfg.validate().map_err(|e| format!("{e} AI settings were not changed."))?;
    let entitled = license::entitlements(&state).local_ai_available;
    if cfg.mode == "local-llm" && !entitled {
        return Err("Local AI explanations need a valid GuardPilot Home Premium license. The deterministic engine stays active. AI settings were not changed.".into());
    }
    state.db.set_setting("ai_mode", &cfg.mode).await?;
    state.db.set_setting("ai_runtime", &cfg.runtime).await?;
    state.db.set_setting("ai_model", &cfg.model).await?;
    state.db.set_setting("ai_runtime_path", cfg.runtime_path.as_deref().unwrap_or("")).await?;
    state.db.set_setting("ai_max_context_chars", &cfg.max_context_chars.to_string()).await?;
    state.db.set_setting("ai_timeout_seconds", &cfg.timeout_seconds.to_string()).await?;
    let view = tokio::task::spawn_blocking({ let cfg = cfg.clone(); move || ai_view(&cfg, entitled) }).await.map_err(|e| format!("Could not read the local AI status: {e}"))?;
    state.db.audit("ai_settings_updated", "local-settings", "success", &format!(
        "Assistant mode {}, runtime {}, model {}; local model {}. No data leaves this computer.",
        cfg.mode, cfg.runtime, if cfg.model.is_empty() { "(none)" } else { cfg.model.as_str() }, if view.local_model_ready { "ready" } else { "not ready" }
    )).await;
    Ok(view)
}

// ------------------------------------------------------------------ protection center

#[tauri::command]
pub async fn preview_action(state: Shared<'_>, session: String, action_type: String, params: Value) -> Result<ActionPreview, String> {
    auth(&state, &session)?;
    actions::preview_action(&state, &action_type, &params).await
}

#[tauri::command]
pub async fn execute_action(app: AppHandle, state: Shared<'_>, session: String, action_type: String, params: Value, confirmation: String) -> Result<ActionResult, String> {
    auth(&state, &session)?;
    actions::execute_action(&app, &state, &action_type, &params, &confirmation).await
}

#[tauri::command]
pub async fn rollback_action(app: AppHandle, state: Shared<'_>, session: String, action_id: String, confirmation: String) -> Result<ActionResult, String> {
    auth(&state, &session)?;
    actions::rollback_action(&app, &state, &action_id, &confirmation).await
}

#[tauri::command]
pub async fn list_actions(state: Shared<'_>, session: String, limit: Option<i64>) -> Result<Vec<ResponseActionRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_actions(limit.unwrap_or(200).clamp(1, 500)).await)
}

// ------------------------------------------------------------------ settings, self-protection, maintenance

async fn read_settings(state: &Arc<AppState>) -> SettingsData {
    let configured = state.db.get_setting("intel_public_key", "").await;
    let fingerprint = intel::effective_public_key(if configured.trim().is_empty() { None } else { Some(configured.as_str()) })
        .map(|(k, _)| intel::key_fingerprint(&k))
        .unwrap_or_else(|_| "not configured".into());
    SettingsData {
        ui_mode: state.db.get_setting("ui_mode", "simple").await,
        theme: state.db.get_setting("theme", "dark").await,
        monitoring_profile: state.db.get_setting("monitoring_profile", "balanced").await,
        retention_days: license::effective_retention_days(
            state.db.get_setting("retention_days", "30").await.parse::<u32>().unwrap_or(30),
            &license::entitlements(state),
        ),
        notify_desktop: false,
        intel_public_key: configured,
        intel_public_key_fingerprint: fingerprint,
    }
}

#[tauri::command]
pub async fn get_settings(state: Shared<'_>, session: String) -> Result<SettingsData, String> {
    auth(&state, &session)?;
    Ok(read_settings(&state).await)
}

#[tauri::command]
pub async fn update_settings(state: Shared<'_>, session: String, settings: SettingsData) -> Result<SettingsData, String> {
    auth(&state, &session)?;
    if !matches!(settings.ui_mode.as_str(), "simple" | "advanced" | "expert") {
        return Err("Unsupported interface mode.".into());
    }
    if !matches!(settings.theme.as_str(), "dark" | "light") {
        return Err("Unsupported theme.".into());
    }
    if !matches!(settings.monitoring_profile.as_str(), "low" | "balanced" | "intensive") {
        return Err("Unsupported monitoring profile.".into());
    }
    if !(1..=3650).contains(&settings.retention_days) {
        return Err("Retention must be between 1 and 3650 days.".into());
    }
    let ent = license::entitlements(&state);
    if settings.retention_days > ent.max_retention_days {
        return Err(format!(
            "The {} plan keeps history for up to {} day(s). Choose {} or fewer days, or install a Premium license for longer retention. Settings were not changed.",
            ent.edition, ent.max_retention_days, ent.max_retention_days
        ));
    }
    let key = settings.intel_public_key.trim().to_string();
    if !key.is_empty() {
        intel::parse_public_key(&key).map_err(|e| format!("{e} Settings were not changed."))?;
    }
    state.db.set_setting("ui_mode", &settings.ui_mode).await?;
    state.db.set_setting("theme", &settings.theme).await?;
    state.db.set_setting("monitoring_profile", &settings.monitoring_profile).await?;
    state.db.set_setting("retention_days", &settings.retention_days.to_string()).await?;
    state.db.set_setting("intel_public_key", &key).await?;
    state.db.set_setting("notify_desktop", "false").await?;
    let configured = if key.is_empty() { None } else { Some(key.as_str()) };
    state.refresh_public_key_fingerprint(configured);
    let updated = read_settings(&state).await;
    state.db.audit("settings_updated", "local-settings", "success", &format!("Interface mode {}, theme {}, monitoring profile {}, retention {} days; feed verification key fingerprint {}.", updated.ui_mode, updated.theme, updated.monitoring_profile, updated.retention_days, updated.intel_public_key_fingerprint)).await;
    Ok(updated)
}

#[tauri::command]
pub async fn get_license(state: Shared<'_>, session: String) -> Result<LicenseInfo, String> {
    auth(&state, &session)?;
    Ok(license::info(&state))
}

#[tauri::command]
pub async fn install_license(state: Shared<'_>, session: String, license_text: String) -> Result<LicenseInfo, String> {
    auth(&state, &session)?;
    let text = license_text.trim().to_string();
    if text.is_empty() {
        return Err("Paste the contents of your GuardPilot license file first.".into());
    }
    if text.len() > 64 * 1024 {
        return Err("The license text is too large (maximum 64 KB). Nothing was changed.".into());
    }
    let status = guardpilot_licensing_engine::verify_license(&text, None, guardpilot_licensing_engine::PRODUCT_HOME, now_ms());
    if !status.valid {
        return Err(format!("{} Nothing was changed.", status.reason));
    }
    std::fs::write(license::license_path(&state), &text).map_err(|e| format!("Could not save the license locally: {e}"))?;
    let msg = format!(
        "GuardPilot Home edition {} activated offline (license {}, expires {}).",
        status.edition,
        status.license_id.clone().unwrap_or_default(),
        status.expires_at.map(|e| e.to_string()).unwrap_or_else(|| "never".into())
    );
    state.db.audit("license_installed", &status.license_id.clone().unwrap_or_default(), "success", &msg).await;
    Ok(license::info(&state))
}

#[tauri::command]
pub async fn remove_license(state: Shared<'_>, session: String) -> Result<LicenseInfo, String> {
    auth(&state, &session)?;
    let path = license::license_path(&state);
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("Could not remove the license file: {e}"))?;
    }
    state.db.audit("license_removed", "local-license", "success", "The local GuardPilot Home license was removed. The free plan is active.").await;
    Ok(license::info(&state))
}

#[tauri::command]
pub async fn get_self_protection(state: Shared<'_>, session: String) -> Result<Option<SelfProtectionStatus>, String> {
    auth(&state, &session)?;
    Ok(state.self_status.read().map(|s| s.clone()).unwrap_or(None))
}

#[tauri::command]
pub async fn list_audit(state: Shared<'_>, session: String, limit: Option<i64>) -> Result<Vec<AuditRow>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_audit(limit.unwrap_or(200).clamp(1, 1000)).await)
}

#[tauri::command]
pub async fn check_integrity(state: Shared<'_>, session: String) -> Result<MaintenanceResult, String> {
    auth(&state, &session)?;
    let result = state.db.quick_check().await?;
    let ok = result.eq_ignore_ascii_case("ok");
    let message = if ok { "SQLite quick_check returned ok. The local database passed its structural integrity check.".to_string() } else { format!("SQLite quick_check reported a problem: {result}. Export important reports and back up the database before you continue.") };
    state.db.audit("database_integrity_check", &state.db_path.to_string_lossy(), if ok { "success" } else { "warning" }, &message).await;
    Ok(MaintenanceResult { success: ok, message })
}

#[tauri::command]
pub async fn run_retention(state: Shared<'_>, session: String) -> Result<MaintenanceResult, String> {
    auth(&state, &session)?;
    let requested = state.db.get_setting("retention_days", "30").await.parse::<u32>().unwrap_or(30).clamp(1, 3650);
    let ent = license::entitlements(&state);
    let days = license::effective_retention_days(requested, &ent);
    let now = now_ms();
    let removed = state.db.apply_retention(days, now).await?;
    state.db.set_meta("last_retention_ts", &now.to_string()).await?;
    let limit_note = if days < requested {
        format!(" The saved limit is {requested} days, but the {} plan keeps history for {days} days.", ent.edition)
    } else {
        String::new()
    };
    let message = format!("Retention rule applied with a {days}-day limit. Removed {removed} old record(s).{limit_note} Open alerts, response actions newer than 365 days and audit records newer than 365 days were kept.");
    state.db.audit("retention_applied", "local-history", "success", &message).await;
    Ok(MaintenanceResult { success: true, message })
}

#[tauri::command]
pub async fn clear_history(state: Shared<'_>, session: String, confirmation: String) -> Result<MaintenanceResult, String> {
    auth(&state, &session)?;
    if confirmation.trim() != "CLEAR HISTORY" {
        return Err("Type CLEAR HISTORY exactly to confirm. Nothing was deleted.".into());
    }
    state.db.clear_history().await?;
    let message = "Cleared security events, alerts, connection records, file-integrity events, privacy records, configuration history and assistant messages. Protected-folder baselines, threat intelligence, response-action history, audit records and reports were kept.".to_string();
    state.db.audit("history_cleared", "local-history", "success", &message).await;
    let _ = state.db.record_info_event("settings", "history_cleared", "info", "Security history was cleared", &message, None, None, None, None, None, &[]).await;
    Ok(MaintenanceResult { success: true, message })
}

// ------------------------------------------------------------------ reports

#[tauri::command]
pub async fn list_reports(state: Shared<'_>, session: String) -> Result<Vec<ReportFile>, String> {
    auth(&state, &session)?;
    Ok(state.db.list_reports(200).await)
}

#[tauri::command]
pub async fn generate_report(app: AppHandle, state: Shared<'_>, session: String, kind: String, format: String) -> Result<ReportFile, String> {
    auth(&state, &session)?;
    let ent = license::entitlements(&state);
    if !license::report_kind_allowed(&ent, &kind) {
        let free = license::free_report_kinds().join(", ");
        return Err(format!(
            "The {kind} report type is included in GuardPilot Home Premium. The free plan includes these report types: {free}. Nothing was generated."
        ));
    }
    reports::generate(&app, &state.db, &state.reports_dir, &kind, &format).await
}

#[tauri::command]
pub async fn open_reports_folder(state: Shared<'_>, session: String) -> Result<String, String> {
    auth(&state, &session)?;
    let dir = state.reports_dir.clone();
    std::fs::create_dir_all(&dir).map_err(|e| format!("Could not create the reports folder: {e}"))?;
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer.exe").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(&dir).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(&dir).spawn();
    state.db.audit("reports_folder_opened", &dir.to_string_lossy(), "success", "The local reports folder was opened in the system file manager.").await;
    Ok(dir.to_string_lossy().to_string())
}
