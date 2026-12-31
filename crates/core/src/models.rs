use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceItem {
    pub label: String,
    pub value: String,
}

impl EvidenceItem {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self { label: label.into(), value: value.into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AlertExplanation {
    pub what_happened: String,
    pub why_flagged: String,
    pub what_it_means: String,
    pub how_serious: String,
    pub severity: String,
    pub confidence: u8,
    pub what_to_do: Vec<String>,
    pub technical_details: Vec<EvidenceItem>,
}

/// A rule result. Rules never write to the database directly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule_id: String,
    pub rule_version: String,
    pub title: String,
    pub category: String,
    pub module: String,
    pub event_type: String,
    pub event_title: String,
    pub event_summary: String,
    pub severity: String,
    pub classification: String,
    pub risk_score: u8,
    pub confidence: u8,
    pub explanation: AlertExplanation,
    pub dedup_key: String,
    pub action_kind: Option<String>,
    pub action_target: Option<String>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub file_path: Option<String>,
    pub file_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityEventRow {
    pub id: String,
    pub ts: i64,
    pub module: String,
    pub event_type: String,
    pub severity: String,
    pub classification: String,
    pub title: String,
    pub summary: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub local_port: Option<u16>,
    pub protocol: Option<String>,
    pub direction: Option<String>,
    pub file_path: Option<String>,
    pub file_hash: Option<String>,
    pub rule_id: Option<String>,
    pub risk_score: u8,
    pub confidence: u8,
    pub alert_id: Option<String>,
    pub evidence: Vec<EvidenceItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRow {
    pub id: String,
    pub event_id: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub classification: String,
    pub risk_score: u8,
    pub confidence: u8,
    pub status: String,
    pub feedback: Option<String>,
    pub explanation: AlertExplanation,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub remote_ip: Option<String>,
    pub file_path: Option<String>,
    pub created_at: i64,
    pub last_seen: i64,
    pub occurrences: u32,
    pub risk_level: String,
    pub event: Option<SecurityEventRow>,
    pub recommended_action: Option<String>,
    pub recommended_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRow {
    pub id: String,
    pub first_seen: i64,
    pub last_seen: i64,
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
    pub direction: String,
    pub state: String,
    pub bytes_sent: Option<u64>,
    pub bytes_recv: Option<u64>,
    pub classification: String,
    pub risk_score: u8,
    pub confidence: u8,
    pub explanation: String,
    pub is_active: bool,
    pub alert_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRow {
    pub id: String,
    pub name: String,
    pub executable_path: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub signature_status: String,
    pub sha256: Option<String>,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub is_running: bool,
    pub blocked: bool,
    pub last_risk: u8,
    pub last_classification: String,
    pub active_connections: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRecord {
    pub id: String,
    pub pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub exe_hash: Option<String>,
    pub signature_status: String,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub command_line: Option<String>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub is_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntryRow {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location_type: String,
    pub location: String,
    pub enabled: bool,
    pub present: bool,
    pub signature_status: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEventRow {
    pub id: String,
    pub ts: i64,
    pub path: String,
    pub event_type: String,
    pub old_hash: Option<String>,
    pub new_hash: Option<String>,
    pub size: Option<i64>,
    pub severity: String,
    pub explanation: String,
    pub alert_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedPathRow {
    pub id: String,
    pub path: String,
    pub label: String,
    pub enabled: bool,
    pub builtin: bool,
    pub added_at: i64,
    pub last_scan_at: Option<i64>,
    pub file_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelItem {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub verdict: String,
    pub severity: String,
    pub source: String,
    pub description: String,
    pub expires_at: Option<i64>,
    pub feed_version: String,
    pub imported_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VulnFindingRow {
    pub id: String,
    pub cve_id: String,
    pub app_id: Option<String>,
    pub app_name: String,
    pub app_version: String,
    pub severity: String,
    pub cvss: Option<f64>,
    pub summary: String,
    pub recommendation: String,
    pub source: String,
    pub feed_version: String,
    pub status: String,
    pub detected_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FeedInfo {
    pub kind: String,
    pub version: String,
    pub generated_at: i64,
    pub imported_at: i64,
    pub item_count: i64,
    pub sha256: String,
    pub signer_fingerprint: String,
    pub source: String,
    pub stale: bool,
    pub age_hours: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionPreview {
    pub action_type: String,
    pub title: String,
    pub what_will_happen: String,
    pub why_recommended: String,
    pub affected: String,
    pub consequences: Vec<String>,
    pub reversible: bool,
    pub rollback_note: String,
    pub requires_elevation: bool,
    pub confirmation_phrase: String,
    pub confirmation_hint: String,
    pub can_execute: bool,
    pub unsupported_reason: Option<String>,
    pub params: Value,
    pub target_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResponseActionRow {
    pub id: String,
    pub action_type: String,
    pub target: String,
    pub title: String,
    pub status: String,
    pub reversible: bool,
    pub params: Value,
    pub rollback: Option<Value>,
    pub result_message: String,
    pub created_at: i64,
    pub completed_at: Option<i64>,
    pub can_rollback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    pub id: String,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyEventRow {
    pub id: String,
    pub ts: i64,
    pub app_name: String,
    pub resource: String,
    pub last_used: i64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    pub id: String,
    pub name: String,
    pub group: String,
    pub state: String,
    pub detail: String,
    pub limitation: String,
    pub os: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureItem {
    pub key: String,
    pub label: String,
    pub status: String,
    pub value: String,
    pub detail: String,
    pub checked_at: i64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SensorHealth {
    pub id: String,
    pub name: String,
    pub state: String,
    pub last_heartbeat: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapInfo {
    pub token: String,
    pub version: String,
    pub os: String,
    pub data_dir: String,
    pub db_path: String,
    pub reports_dir: String,
    pub quarantine_dir: String,
    pub capabilities: Vec<Capability>,
    pub recovery_notice: Option<String>,
    pub public_key_fingerprint: String,
    pub ruleset_version: String,
    pub ruleset_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DashboardActivityBucket {
    pub label: String,
    pub start: i64,
    pub normal: i64,
    pub suspicious: i64,
    pub malicious: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DashboardData {
    pub generated_at: i64,
    pub overall_score: u8,
    pub overall_label: String,
    pub active_alerts: i64,
    pub critical_alerts: i64,
    pub suspicious_alerts: i64,
    pub active_connections: i64,
    pub flagged_connections: i64,
    pub running_apps: i64,
    pub installed_apps: i64,
    pub new_apps_24h: i64,
    pub events_24h: i64,
    pub monitored_files: i64,
    pub vuln_open: i64,
    pub monitoring_active: bool,
    pub sensors: Vec<SensorHealth>,
    pub sensors_healthy: i64,
    pub sensors_total: i64,
    pub capabilities: Vec<Capability>,
    pub top_alerts: Vec<AlertRow>,
    pub recent_events: Vec<SecurityEventRow>,
    pub recommendations: Vec<String>,
    pub activity: Vec<DashboardActivityBucket>,
    pub posture: Vec<PostureItem>,
    pub unhealthy_sensors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreFactor {
    pub label: String,
    pub impact: i32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreComponent {
    pub key: String,
    pub label: String,
    pub score: u8,
    pub weight: u8,
    pub status: String,
    pub summary: String,
    pub factors: Vec<ScoreFactor>,
    pub actions: Vec<String>,
    pub data_freshness: String,
    pub limitations: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    pub generated_at: i64,
    pub overall_score: u8,
    pub overall_label: String,
    pub summary: String,
    pub components: Vec<ScoreComponent>,
    pub methodology: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ChangeReport {
    pub since: i64,
    pub generated_at: i64,
    pub new_apps: Vec<AppRow>,
    pub new_startup_entries: Vec<StartupEntryRow>,
    pub new_destinations: Vec<DestinationChange>,
    pub modified_files: Vec<FileEventRow>,
    pub new_vulnerabilities: Vec<VulnFindingRow>,
    pub configuration_changes: Vec<PostureChange>,
    pub total_changes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DestinationChange {
    pub remote_ip: Option<String>,
    pub remote_domain: Option<String>,
    pub remote_port: Option<u16>,
    pub process_name: String,
    pub first_seen: i64,
    pub connections: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureChange {
    pub ts: i64,
    pub check_key: String,
    pub status: String,
    pub value: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AttackStory {
    pub id: String,
    pub title: String,
    pub process_name: Option<String>,
    pub started_at: i64,
    pub ended_at: i64,
    pub severity: String,
    pub summary: String,
    pub steps: Vec<AttackStoryStep>,
    pub caveat: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackStoryStep {
    pub ts: i64,
    pub title: String,
    pub detail: String,
    pub module: String,
    pub severity: String,
    pub event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetworkGraph {
    pub generated_at: i64,
    pub nodes: Vec<GraphNode>,
    pub links: Vec<GraphLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub classification: String,
    pub detail: String,
    pub risk_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphLink {
    pub source: String,
    pub target: String,
    pub label: String,
    pub classification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssistantAnswer {
    pub answer: String,
    pub facts: Vec<String>,
    pub evidence: Vec<String>,
    pub suggestions: Vec<String>,
    pub uncertainty: String,
    pub intent: String,
    pub provider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssistantMessageRow {
    pub id: String,
    pub role: String,
    pub content: String,
    pub evidence: Vec<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssistantContext {
    pub now: i64,
    pub overall_score: u8,
    pub overall_label: String,
    pub open_alerts: Vec<AlertRow>,
    pub resolved_24h: i64,
    pub events_24h: i64,
    pub active_connections: i64,
    pub flagged_connections: i64,
    pub top_traffic_apps: Vec<AppTraffic>,
    pub recent_events: Vec<SecurityEventRow>,
    pub health: Option<HealthReport>,
    pub changes: Option<ChangeReport>,
    pub vulnerabilities: Vec<VulnFindingRow>,
    pub vuln_feed_loaded: bool,
    pub vuln_feed_stale: bool,
    pub focus_alert: Option<AlertRow>,
    pub sensors_inactive: Vec<String>,
    pub firewall_off: bool,
    pub realtime_off: bool,
    pub total_malicious_alerts: i64,
    pub total_open_alerts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppTraffic {
    pub process_name: String,
    pub executable_path: Option<String>,
    pub destinations: i64,
    pub connections: i64,
    pub flagged: i64,
    pub max_risk: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFile {
    pub id: String,
    pub kind: String,
    pub format: String,
    pub path: String,
    pub created_at: i64,
    pub period_start: i64,
    pub period_end: i64,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfProtectionStatus {
    pub binary_path: String,
    pub binary_hash: String,
    pub binary_unchanged: bool,
    pub baseline_recorded_at: Option<i64>,
    pub ruleset_version: String,
    pub ruleset_hash: String,
    pub ruleset_ok: bool,
    pub database_ok: bool,
    pub database_detail: String,
    pub heartbeat_age_seconds: i64,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsData {
    pub ui_mode: String,
    pub theme: String,
    pub monitoring_profile: String,
    pub retention_days: u32,
    pub notify_desktop: bool,
    pub intel_public_key: String,
    pub intel_public_key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TimelineData {
    pub events: Vec<SecurityEventRow>,
    pub total: i64,
    pub generated_at: i64,
}
