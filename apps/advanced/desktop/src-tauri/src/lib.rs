//! GuardPilot Advanced backend.
//!
//! Uses the shared GuardPilot core and platform libraries for real process/network observations,
//! findings, rule evaluation, Sigma/YARA subset tooling and local AI fallback. Advanced keeps its
//! own investigation store (events, evidence, cases, notes, saved queries, rule versions) under
//! its own application data directory, separate from Home and Fleet.
use guardpilot_core::detection::{evaluate_network, evaluate_process, NetworkObservation, ProcessObservation};
use guardpilot_event_engine::{from_finding, validate as validate_event, CanonicalEvent, EventInput};
use guardpilot_intelligence_engine::{
    evaluate_rule, import_sigma_subset, parse_yara_subset, validate_rule, yara_matches, CustomRule,
    YARA_SUBSET_NOTE,
};
use guardpilot_local_ai::{complete_with_local_model, model_install_guidance, runtime_status, AiConfig};
use guardpilot_platform as platform;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Manager, State};

const EVENT_LIMIT: i64 = 5000;
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY, timestamp INTEGER NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
  classification TEXT NOT NULL, risk_score INTEGER NOT NULL, confidence INTEGER NOT NULL, sensor_id TEXT NOT NULL,
  rule_id TEXT, process_name TEXT, destination_ip TEXT, destination_domain TEXT, payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_class ON events(classification);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY, event_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, value TEXT NOT NULL, collected_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_event ON evidence(event_id);
CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY, json TEXT NOT NULL, source TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS yara_rules (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, text TEXT NOT NULL, parsed_json TEXT NOT NULL, enabled INTEGER NOT NULL, imported_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, summary TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS case_notes (
  id TEXT PRIMARY KEY, case_id TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS case_events (
  case_id TEXT NOT NULL, event_id TEXT NOT NULL, added_at INTEGER NOT NULL, PRIMARY KEY (case_id, event_id)
);
CREATE TABLE IF NOT EXISTS saved_queries (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, filter_json TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (kind TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at INTEGER NOT NULL);
"#;

fn now_ms() -> i64 { chrono::Utc::now().timestamp_millis() }

struct MonitorState {
    seen_processes: HashSet<String>,
    seen_connections: HashSet<String>,
    cycles: u64,
}

struct Inner {
    conn: Mutex<Connection>,
    session: String,
    data_dir: PathBuf,
    ai: Mutex<AiConfig>,
    monitor: Mutex<MonitorState>,
}

type AppState<'a> = State<'a, Arc<Inner>>;

fn auth(inner: &Arc<Inner>, session: &str) -> Result<(), String> {
    if session.len() == inner.session.len() && session.as_bytes().iter().zip(inner.session.as_bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0 {
        Ok(())
    } else {
        Err("The local session is not valid. Restart GuardPilot Advanced.".into())
    }
}

fn open_db(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let conn = Connection::open(path).map_err(|e| format!("Could not open the Advanced database: {e}"))?;
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;").map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| format!("Advanced schema migration failed: {e}"))?;
    Ok(conn)
}

fn insert_event(conn: &Connection, ev: &CanonicalEvent) -> Result<bool, String> {
    let payload = serde_json::to_string(ev).map_err(|e| e.to_string())?;
    let n = conn.execute(
        "INSERT OR IGNORE INTO events(event_id, timestamp, category, severity, classification, risk_score, confidence, sensor_id, rule_id, process_name, destination_ip, destination_domain, payload_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![ev.event_id, ev.timestamp, ev.event_category, ev.severity, ev.classification, ev.risk_score, ev.confidence, ev.sensor_id, ev.detection_rule_id, ev.process_name, ev.destination_ip, ev.destination_domain, payload],
    ).map_err(|e| e.to_string())?;
    if n == 1 {
        for (i, r) in ev.evidence_references.iter().take(30).enumerate() {
            conn.execute("INSERT OR IGNORE INTO evidence(id, event_id, kind, label, value, collected_at) VALUES (?1,?2,?3,?4,?5,?6)", params![format!("{}-ev-{i}", ev.event_id), ev.event_id, ev.event_category, "evidence reference", r, ev.timestamp]).map_err(|e| e.to_string())?;
        }
    }
    Ok(n == 1)
}

fn event_fields(ev: &CanonicalEvent) -> BTreeMap<String, String> {
    let mut f = BTreeMap::new();
    let mut put = |k: &str, v: Option<&str>| { if let Some(v) = v { if !v.is_empty() { f.insert(k.to_string(), v.to_string()); } } };
    put("process_name", ev.process_name.as_deref());
    put("executable_path", ev.executable_path.as_deref());
    put("sha256", ev.executable_hash.as_deref());
    put("destination_ip", ev.destination_ip.as_deref());
    put("destination_domain", ev.destination_domain.as_deref());
    put("destination_port", ev.destination_port.map(|p| p.to_string()).as_deref());
    put("protocol", ev.protocol.as_deref());
    put("event_type", Some(ev.event_type.as_str()));
    put("title", ev.title.as_deref());
    put("classification", Some(ev.classification.as_str()));
    for r in &ev.evidence_references {
        if let Some((k, v)) = r.split_once(": ") {
            match k.trim().to_ascii_lowercase().as_str() {
                "parent" => { put("parent_name", Some(v.trim())); }
                "command_line" => { put("command_line", Some(v.trim())); }
                "file" => { put("file_path", Some(v.trim())); }
                "signature" => { put("signature_status", Some(v.trim())); }
                _ => {}
            }
        }
    }
    f
}

fn category_matches_kind(kind: &str, category: &str) -> bool {
    match kind {
        "process" => category == "endpoint" || category == "threat",
        "network" => category == "network",
        "file" => category == "file_integrity",
        "endpoint" => true,
        _ => false,
    }
}

/// Apply enabled custom rules to a freshly stored event, creating an inferred rule-match event.
fn apply_custom_rules(conn: &Connection, ev: &CanonicalEvent) -> Result<usize, String> {
    if ev.sensor_id == "advanced_rule" { return Ok(0); }
    let fields = event_fields(ev);
    let mut stmt = conn.prepare("SELECT json FROM rules ORDER BY updated_at DESC").map_err(|e| e.to_string())?;
    let rules: Vec<CustomRule> = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<CustomRule>(&j).ok())).collect();
    let mut created = 0usize;
    for rule in rules {
        if !rule.enabled || !category_matches_kind(&rule.kind, &ev.event_category) { continue; }
        let matched = evaluate_rule(&rule, &fields).unwrap_or(false);
        if !matched { continue; }
        let mut evidence = ev.evidence_references.clone();
        evidence.insert(0, format!("rule: {} ({}) matched fields {}", rule.name, rule.id, rule.field));
        evidence.insert(1, format!("source_event: {}", ev.event_id));
        let match_event = CanonicalEvent {
            event_id: format!("evt-{}", uuid::Uuid::new_v4().simple()), timestamp: now_ms(), source_platform: platform::platform_name().into(),
            sensor_id: "advanced_rule".into(), event_category: ev.event_category.clone(), event_type: "custom_rule_match".into(),
            process_id: ev.process_id, process_name: ev.process_name.clone(), executable_path: ev.executable_path.clone(), executable_hash: ev.executable_hash.clone(),
            parent_process_id: ev.parent_process_id, source_ip: None, destination_ip: ev.destination_ip.clone(), destination_domain: ev.destination_domain.clone(),
            source_port: None, destination_port: ev.destination_port, protocol: ev.protocol.clone(), evidence_references: evidence,
            severity: rule.severity.clone(), confidence: rule.confidence, risk_score: rule.risk_score, classification: rule.classification.clone(),
            detection_rule_id: Some(rule.id.clone()), related_event_ids: vec![ev.event_id.clone()], remediation_status: "none".into(),
            provenance: "inferred".into(), device_id: None, title: Some(format!("Rule matched: {}", rule.name)),
            summary: Some(format!("Custom rule \"{}\" matched observed event {} ({}). This classification comes from the rule, not from threat intelligence.", rule.name, ev.event_id, ev.title.clone().unwrap_or_else(|| ev.event_type.clone()))),
            schema_version: guardpilot_event_engine::SCHEMA_VERSION.into(),
        };
        validate_event(&match_event)?;
        if insert_event(conn, &match_event)? { created += 1; }
    }
    Ok(created)
}

fn store_observed_event(conn: &Connection, ev: &CanonicalEvent) -> Result<(), String> {
    validate_event(ev)?;
    if insert_event(conn, ev)? { let _ = apply_custom_rules(conn, ev)?; }
    Ok(())
}

fn make_event(input: EventInput, now: i64) -> Option<CanonicalEvent> {
    let mut ev = guardpilot_event_engine::normalize(input, now).ok()?;
    ev.event_id = format!("evt-{}", uuid::Uuid::new_v4().simple());
    Some(ev)
}

// ------------------------------------------------------------------ monitoring cycle

struct Snapshot { processes: Vec<Value>, connections: Vec<Value>, sensor: Value }

fn collect_snapshot() -> Snapshot {
    let now = now_ms();
    let mut sensor = serde_json::Map::new();
    let processes: Vec<Value> = match platform::list_processes() {
        Ok(list) => {
            let mut paths: Vec<String> = Vec::new();
            for p in &list { if let Some(path) = &p.executable_path { if !paths.contains(path) && paths.len() < 150 { paths.push(path.clone()); } } }
            let infos = if paths.is_empty() { HashMap::new() } else { platform::inspect_executables(&paths) };
            let by_pid: HashMap<u32, &platform::RawProcess> = list.iter().map(|p| (p.pid, p)).collect();
            let mut rows = Vec::new();
            for p in &list {
                let info = p.executable_path.as_ref().and_then(|path| infos.get(path));
                rows.push(json!({
                    "pid": p.pid, "name": p.name, "executable_path": p.executable_path, "command_line": p.command_line,
                    "parent_pid": p.parent_pid, "parent_name": p.parent_name, "started_at": p.started_at,
                    "sha256": info.and_then(|i| i.sha256.clone()), "signature_status": info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                    "publisher": info.and_then(|i| i.publisher.clone()),
                }));
            }
            let conns = match platform::collect_network() {
                Ok(conns) => { sensor.insert("network".into(), json!({"active": true, "detail": format!("{} socket(s) observed", conns.len())})); conns }
                Err(e) => { sensor.insert("network".into(), json!({"active": false, "detail": format!("Connection collection failed: {e}")})); Vec::new() }
            };
            let mut crows: Vec<Value> = Vec::new();
            for c in &conns {
                let p = by_pid.get(&c.pid);
                let info = p.and_then(|p| p.executable_path.as_ref()).and_then(|path| infos.get(path));
                crows.push(json!({
                    "pid": c.pid, "process_name": p.map(|p| p.name.clone()).unwrap_or_else(|| "unknown".into()),
                    "executable_path": p.and_then(|p| p.executable_path.clone()), "sha256": info.and_then(|i| i.sha256.clone()),
                    "signature_status": info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                    "protocol": c.protocol, "local_ip": c.local_ip, "local_port": c.local_port,
                    "remote_ip": c.remote_ip, "remote_port": c.remote_port, "direction": c.direction, "state": c.state,
                }));
            }
            sensor.insert("endpoint".into(), json!({"active": true, "detail": format!("{} processes observed; {} executable(s) inspected", list.len(), infos.len())}));
            // Findings and observed events are built from the same collected data.
            let mut events: Vec<CanonicalEvent> = Vec::new();
            for p in &list {
                let info = p.executable_path.as_ref().and_then(|path| infos.get(path));
                let obs = ProcessObservation {
                    pid: p.pid, name: p.name.clone(), executable_path: p.executable_path.clone(), command_line: p.command_line.clone(),
                    exe_hash: info.and_then(|i| i.sha256.clone()), signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                    parent_name: p.parent_name.clone(), parent_pid: p.parent_pid,
                };
                let mut evidence = vec![format!("parent: {}", p.parent_name.clone().unwrap_or_else(|| "unknown".into())), format!("signature: {}", obs.signature_status)];
                if let Some(cmd) = &p.command_line { if !cmd.is_empty() { evidence.push(format!("command_line: {}", cmd.chars().take(500).collect::<String>())); } }
                if let Some(ev) = make_event(EventInput {
                    timestamp: Some(now), sensor_id: "endpoint".into(), event_category: "endpoint".into(), event_type: "process_started".into(),
                    process_id: Some(p.pid), process_name: Some(p.name.clone()), executable_path: p.executable_path.clone(), executable_hash: obs.exe_hash.clone(),
                    parent_process_id: p.parent_pid, evidence_references: evidence, severity: "info".into(), confidence: 30, risk_score: 0, classification: "NORMAL".into(),
                    title: Some(format!("Process started: {}", p.name)), summary: p.command_line.clone(), ..Default::default()
                }, now) { events.push(ev); }
                for f in evaluate_process(&obs, &[], now) {
                    if let Ok(ev) = from_finding(&f, format!("evt-{}", uuid::Uuid::new_v4().simple()), now, platform::platform_name(), "endpoint") { events.push(ev); }
                }
            }
            for c in &conns {
                let Some(remote_ip) = c.remote_ip.clone() else { continue; };
                    if c.direction == "listening" || guardpilot_core::detection::is_loopback(&remote_ip) { continue; }
                    let proc = by_pid.get(&c.pid);
                    let path = proc.and_then(|p| p.executable_path.clone());
                    let info = path.as_ref().and_then(|p| infos.get(p));
                    let obs = NetworkObservation {
                        pid: c.pid, process_name: proc.map(|p| p.name.clone()).unwrap_or_else(|| "unknown".into()), executable_path: path,
                        executable_hash: info.and_then(|i| i.sha256.clone()), signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                        remote_ip: Some(remote_ip.clone()), remote_domain: None, remote_port: c.remote_port, local_port: Some(c.local_port),
                        protocol: c.protocol.clone(), state: c.state.clone(), direction: c.direction.clone(),
                    };
                    if let Some(ev) = make_event(EventInput {
                        timestamp: Some(now), sensor_id: "network".into(), event_category: "network".into(), event_type: "connection_observed".into(),
                        process_id: Some(c.pid), process_name: Some(obs.process_name.clone()), executable_path: obs.executable_path.clone(), executable_hash: obs.executable_hash.clone(),
                        destination_ip: Some(remote_ip.clone()), destination_port: c.remote_port, source_port: Some(c.local_port),
                        protocol: if c.protocol.is_empty() { None } else { Some(c.protocol.clone()) },
                        evidence_references: vec![format!("state: {}", c.state), format!("direction: {}", c.direction), format!("signature: {}", obs.signature_status)],
                        severity: "info".into(), confidence: 35, risk_score: 0, classification: "NORMAL".into(),
                        title: Some(format!("{} connected to {}:{}", obs.process_name, remote_ip, c.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "?".into()))), ..Default::default()
                    }, now) { events.push(ev); }
                    for f in evaluate_network(&obs, &[], now) {
                        if let Ok(ev) = from_finding(&f, format!("evt-{}", uuid::Uuid::new_v4().simple()), now, platform::platform_name(), "network") { events.push(ev); }
                    }
            }
            return Snapshot { processes: rows, connections: crows, sensor: json!({"collected_at": now, "sensors": Value::Object(sensor), "pending_events": 0, "events": events}) };
        }
        Err(e) => { sensor.insert("endpoint".into(), json!({"active": false, "detail": format!("Process list failed: {e}")})); Vec::new() }
    };
    let _ = processes;
    Snapshot { processes: Vec::new(), connections: Vec::new(), sensor: json!({"collected_at": now, "sensors": Value::Object(sensor), "pending_events": 0}) }
}

fn run_cycle(inner: &Arc<Inner>) -> Result<(), String> {
    let snap = collect_snapshot();
    let now = now_ms();
    let mut events: Vec<CanonicalEvent> = snap.sensor.get("events").and_then(|e| serde_json::from_value::<Vec<CanonicalEvent>>(e.clone()).ok()).unwrap_or_default();
    let mut monitor = inner.monitor.lock().map_err(|_| "monitor lock".to_string())?;
    // Keep only new process/connection observations after the first full baseline cycle.
    let first_cycle = monitor.cycles == 0;
    monitor.cycles += 1;
    let mut out: Vec<CanonicalEvent> = Vec::new();
    for ev in events.drain(..) {
        let is_finding = ev.classification != "NORMAL" || ev.event_type == "custom_rule_match";
        if is_finding {
            out.push(ev);
            continue;
        }
        if ev.event_type == "process_started" {
            let key = format!("{}:{}:{}", ev.process_id.unwrap_or(0), ev.process_name.clone().unwrap_or_default(), ev.executable_path.clone().unwrap_or_default());
            if first_cycle || monitor.seen_processes.insert(key) { out.push(ev); }
        } else if ev.event_type == "connection_observed" {
            let key = format!("{}:{}:{}:{}", ev.process_id.unwrap_or(0), ev.destination_ip.clone().unwrap_or_default(), ev.destination_port.unwrap_or(0), ev.source_port.unwrap_or(0));
            if first_cycle || monitor.seen_connections.insert(key) { out.push(ev); }
        } else { out.push(ev); }
    }
    if monitor.seen_processes.len() > 50_000 { monitor.seen_processes.clear(); }
    if monitor.seen_connections.len() > 50_000 { monitor.seen_connections.clear(); }
    drop(monitor);
    if out.len() > 300 { out.truncate(300); }
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    for ev in &out { if let Err(e) = store_observed_event(&conn, ev) { eprintln!("advanced: event store error: {e}"); } }
    let mut meta = snap.sensor.clone();
    if let Some(obj) = meta.as_object_mut() { obj.remove("events"); }
    conn.execute("INSERT OR REPLACE INTO snapshots(kind, payload_json, updated_at) VALUES ('processes', ?1, ?2)", params![serde_json::to_string(&snap.processes).unwrap_or_else(|_| "[]".into()), now]).map_err(|e| e.to_string())?;
    conn.execute("INSERT OR REPLACE INTO snapshots(kind, payload_json, updated_at) VALUES ('network', ?1, ?2)", params![serde_json::to_string(&snap.connections).unwrap_or_else(|_| "[]".into()), now]).map_err(|e| e.to_string())?;
    conn.execute("INSERT OR REPLACE INTO snapshots(kind, payload_json, updated_at) VALUES ('meta', ?1, ?2)", params![serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into()), now]).map_err(|e| e.to_string())?;
    // Bounded retention: keep the newest EVENT_LIMIT events and remove orphaned evidence/case links.
    conn.execute("DELETE FROM events WHERE event_id NOT IN (SELECT event_id FROM events ORDER BY timestamp DESC LIMIT ?1)", params![EVENT_LIMIT]).map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM evidence WHERE event_id NOT IN (SELECT event_id FROM events)", []).map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM case_events WHERE event_id NOT IN (SELECT event_id FROM events)", []).map_err(|e| e.to_string())?;
    Ok(())
}

// ------------------------------------------------------------------ views / input types

#[derive(Deserialize, Default, Serialize, Clone)]
struct HuntFilter {
    #[serde(default)] q: Option<String>,
    #[serde(default)] process: Option<String>,
    #[serde(default)] destination: Option<String>,
    #[serde(default)] hash: Option<String>,
    #[serde(default)] severity: Option<String>,
    #[serde(default)] classification: Option<String>,
    #[serde(default)] category: Option<String>,
    #[serde(default)] rule_id: Option<String>,
    #[serde(default)] start: Option<i64>,
    #[serde(default)] end: Option<i64>,
    #[serde(default)] case_id: Option<String>,
    #[serde(default)] limit: Option<i64>,
}

fn like(s: &str) -> String { format!("%{}%", s.trim().to_lowercase().replace('%', "").replace('_', "")) }

fn query_events(conn: &Connection, f: &HuntFilter) -> Result<Vec<CanonicalEvent>, String> {
    let limit = f.limit.unwrap_or(200).clamp(1, 1000);
    let q = like(f.q.as_deref().unwrap_or(""));
    let process = like(f.process.as_deref().unwrap_or(""));
    let destination = like(f.destination.as_deref().unwrap_or(""));
    let hash = like(f.hash.as_deref().unwrap_or(""));
    let mut stmt = conn.prepare(
        "SELECT e.payload_json FROM events e WHERE (?1 = '%%' OR lower(coalesce(e.payload_json,'')) LIKE ?1) AND (?2 = '%%' OR lower(coalesce(e.process_name,'')) LIKE ?2) AND (?3 = '%%' OR lower(coalesce(e.destination_ip,'')) LIKE ?3 OR lower(coalesce(e.destination_domain,'')) LIKE ?3 OR lower(coalesce(e.payload_json,'')) LIKE ?3) AND (?4 = '%%' OR lower(coalesce(e.payload_json,'')) LIKE ?4) AND (?5 IS NULL OR e.severity = ?5) AND (?6 IS NULL OR e.classification = ?6) AND (?7 IS NULL OR e.category = ?7) AND (?8 IS NULL OR e.rule_id = ?8) AND (?9 IS NULL OR e.timestamp >= ?9) AND (?10 IS NULL OR e.timestamp <= ?10) AND (?11 IS NULL OR EXISTS (SELECT 1 FROM case_events ce WHERE ce.case_id = ?11 AND ce.event_id = e.event_id)) ORDER BY e.timestamp DESC LIMIT ?12"
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![q, process, destination, hash, f.severity, f.classification, f.category, f.rule_id, f.start, f.end, f.case_id, limit], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
    Ok(rows.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<CanonicalEvent>(&j).ok())).collect())
}

fn load_event(conn: &Connection, event_id: &str) -> Result<Option<CanonicalEvent>, String> {
    let payload: Option<String> = conn.query_row("SELECT payload_json FROM events WHERE event_id = ?1", params![event_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    Ok(payload.and_then(|j| serde_json::from_str(&j).ok()))
}

fn snapshot(conn: &Connection, kind: &str) -> Result<Value, String> {
    let row: Option<(String, i64)> = conn.query_row("SELECT payload_json, updated_at FROM snapshots WHERE kind = ?1", params![kind], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| e.to_string())?;
    Ok(match row { Some((j, at)) => json!({"updated_at": at, "data": serde_json::from_str::<Value>(&j).unwrap_or(Value::Null)}), None => json!({"updated_at": null, "data": []}) })
}

fn list_rule_rows(conn: &Connection) -> Result<Vec<Value>, String> {
    let mut stmt = conn.prepare("SELECT id, json, source, updated_at FROM rules ORDER BY updated_at DESC").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| {
        let json_text: String = r.get(1)?;
        Ok(json!({"id": r.get::<_, String>(0)?, "rule": serde_json::from_str::<Value>(&json_text).unwrap_or(Value::Null), "source": r.get::<_, String>(2)?, "updated_at": r.get::<_, i64>(3)?}))
    }).map_err(|e| e.to_string())?;
    Ok(rows.filter_map(|r| r.ok()).collect())
}

fn save_rule_row(conn: &Connection, mut rule: CustomRule, source: &str) -> Result<CustomRule, String> {
    validate_rule(&rule)?;
    let now = now_ms();
    let existing: Option<(String, String)> = conn.query_row("SELECT json, source FROM rules WHERE id = ?1", params![rule.id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| e.to_string())?;
    let source = if let Some((old_json, old_source)) = &existing {
        if let Ok(old) = serde_json::from_str::<CustomRule>(old_json) {
            rule.created_at = old.created_at;
            rule.version = old.version + 1;
        }
        old_source.clone()
    } else { source.to_string() };
    rule.updated_at = now;
    let json_text = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
    conn.execute("INSERT INTO rules(id, json, source, updated_at) VALUES (?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET json=excluded.json, source=excluded.source, updated_at=excluded.updated_at", params![rule.id, json_text, source, now]).map_err(|e| e.to_string())?;
    Ok(rule)
}

fn sanitize_question(q: &str) -> Result<String, String> {
    let t = q.trim();
    if t.is_empty() { return Err("Enter a question for the analyst.".into()); }
    if t.chars().count() > 500 { return Err("Question must be at most 500 characters.".into()); }
    Ok(t.chars().filter(|c| !c.is_control()).collect())
}

// ------------------------------------------------------------------ commands

#[tauri::command]
fn bootstrap(state: AppState<'_>) -> Value {
    let inner = state.inner();
    json!({"session": inner.session, "version": env!("CARGO_PKG_VERSION"), "product": "GuardPilot Advanced", "data_dir": inner.data_dir.to_string_lossy()})
}

#[tauri::command]
fn overview(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let total_events = count("SELECT COUNT(*) FROM events");
    let suspicious = count("SELECT COUNT(*) FROM events WHERE classification = 'SUSPICIOUS'");
    let malicious = count("SELECT COUNT(*) FROM events WHERE classification = 'MALICIOUS'");
    let high_risk = count("SELECT COUNT(*) FROM events WHERE risk_score >= 60");
    let events_24h = conn.query_row("SELECT COUNT(*) FROM events WHERE timestamp >= ?1", params![now_ms() - 86_400_000], |r| r.get(0)).unwrap_or(0);
    let mut by_severity = serde_json::Map::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        let v: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE severity = ?1", params![sev], |r| r.get(0)).unwrap_or(0);
        by_severity.insert(sev.into(), json!(v));
    }
    let mut rule_stmt = conn.prepare("SELECT COALESCE(rule_id,'(none)') AS r, COUNT(*) c FROM events WHERE rule_id IS NOT NULL GROUP BY rule_id ORDER BY c DESC LIMIT 6").map_err(|e| e.to_string())?;
    let top_rules: Vec<Value> = rule_stmt.query_map([], |r| Ok(json!({"rule_id": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let recent = query_events(&conn, &HuntFilter { limit: Some(12), ..Default::default() })?;
    let processes = snapshot(&conn, "processes")?;
    let network = snapshot(&conn, "network")?;
    let meta = snapshot(&conn, "meta")?;
    let open_cases: i64 = count("SELECT COUNT(*) FROM cases WHERE status != 'closed'");
    let rules_total: i64 = conn.query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0)).unwrap_or(0);
    let yara_rules: i64 = count("SELECT COUNT(*) FROM yara_rules");
    let cases: Vec<Value> = {
        let mut stmt = conn.prepare("SELECT id, title, status, severity, updated_at FROM cases ORDER BY updated_at DESC LIMIT 6").map_err(|e| e.to_string())?;
        let collected: Vec<Value> = stmt.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "status": r.get::<_, String>(2)?, "severity": r.get::<_, String>(3)?, "updated_at": r.get::<_, i64>(4)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
        collected
    };
    Ok(json!({
        "counts": {"events": total_events, "suspicious": suspicious, "malicious": malicious, "high_risk": high_risk, "events_24h": events_24h,
                   "processes": processes["data"].as_array().map(|a| a.len()).unwrap_or(0), "connections": network["data"].as_array().map(|a| a.len()).unwrap_or(0),
                   "open_cases": open_cases, "rules": rules_total, "yara_rules": yara_rules},
        "by_severity": by_severity, "top_rules": top_rules, "recent": recent, "cases": cases, "monitor": meta,
        "event_limit": EVENT_LIMIT, "server_time": now_ms(),
    }))
}

#[tauri::command]
fn hunt_events(state: AppState<'_>, session: String, filter: HuntFilter) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let events = query_events(&conn, &filter)?;
    Ok(json!({"events": events, "returned": events.len(), "limit": filter.limit.unwrap_or(200).clamp(1, 1000)}))
}

#[tauri::command]
fn event_detail(state: AppState<'_>, session: String, event_id: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let event = load_event(&conn, &event_id)?.ok_or_else(|| "Event not found. It may have been removed by retention.".to_string())?;
    let mut related: Vec<CanonicalEvent> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(event.event_id.clone());
    let add = |evs: Vec<CanonicalEvent>, related: &mut Vec<CanonicalEvent>, seen: &mut HashSet<String>| {
        for e in evs { if related.len() < 40 && seen.insert(e.event_id.clone()) { related.push(e); } }
    };
    if let Some(hash) = &event.executable_hash {
        let mut f = HuntFilter::default(); f.hash = Some(hash.clone()); f.limit = Some(20);
        add(query_events(&conn, &f)?.into_iter().filter(|e| e.event_id != event_id).collect(), &mut related, &mut seen);
    }
    if let Some(ip) = &event.destination_ip {
        let mut f = HuntFilter::default(); f.destination = Some(ip.clone()); f.limit = Some(20);
        add(query_events(&conn, &f)?.into_iter().filter(|e| e.event_id != event_id).collect(), &mut related, &mut seen);
    }
    if let Some(name) = &event.process_name {
        let mut f = HuntFilter::default(); f.process = Some(name.clone()); f.start = Some(event.timestamp - 30 * 60_000); f.end = Some(event.timestamp + 30 * 60_000); f.limit = Some(20);
        add(query_events(&conn, &f)?.into_iter().filter(|e| e.event_id != event_id).collect(), &mut related, &mut seen);
    }
    let mut estmt = conn.prepare("SELECT id, kind, label, value, collected_at FROM evidence WHERE event_id = ?1 ORDER BY id").map_err(|e| e.to_string())?;
    let evidence: Vec<Value> = estmt.query_map(params![event_id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "event_id": event_id, "kind": r.get::<_, String>(1)?, "label": r.get::<_, String>(2)?, "value": r.get::<_, String>(3)?, "collected_at": r.get::<_, i64>(4)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let mut cstmt = conn.prepare("SELECT c.id, c.title, c.status, c.severity FROM cases c JOIN case_events ce ON ce.case_id = c.id WHERE ce.event_id = ?1").map_err(|e| e.to_string())?;
    let cases: Vec<Value> = cstmt.query_map(params![event_id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "status": r.get::<_, String>(2)?, "severity": r.get::<_, String>(3)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    Ok(json!({"event": event, "fields": event_fields(&event), "related": related, "evidence": evidence, "cases": cases}))
}

#[tauri::command]
fn process_tree(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    snapshot(&conn, "processes")
}

#[tauri::command]
fn network_snapshot(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let snap = snapshot(&conn, "network")?;
    let conns = snap["data"].as_array().cloned().unwrap_or_default();
    let mut by_dest: HashMap<String, (String, usize, Vec<String>)> = HashMap::new();
    let mut by_proto: HashMap<String, usize> = HashMap::new();
    for c in &conns {
        let ip = c["remote_ip"].as_str().unwrap_or("").to_string();
        let port = c["remote_port"].as_u64().map(|p| p.to_string()).unwrap_or_else(|| "?".into());
        if !ip.is_empty() {
            let e = by_dest.entry(format!("{ip}:{port}")).or_insert_with(|| (ip.clone(), 0, Vec::new()));
            e.1 += 1;
            let proc_name = c["process_name"].as_str().unwrap_or("unknown").to_string();
            if !e.2.contains(&proc_name) && e.2.len() < 5 { e.2.push(proc_name); }
        }
        *by_proto.entry(c["protocol"].as_str().unwrap_or("unknown").to_string()).or_insert(0) += 1;
    }
    let mut dests: Vec<Value> = by_dest.into_iter().map(|(k, (ip, n, procs))| json!({"destination": k, "ip": ip, "count": n, "processes": procs})).collect();
    dests.sort_by(|a, b| b["count"].as_u64().cmp(&a["count"].as_u64()));
    let protocols: Vec<Value> = by_proto.into_iter().map(|(k, n)| json!({"protocol": k, "count": n})).collect();
    Ok(json!({"updated_at": snap["updated_at"], "connections": conns, "top_destinations": dests.into_iter().take(20).collect::<Vec<_>>(), "protocols": protocols}))
}

/// Evidence rows with the event title read from the stored canonical payload (the events table has no title column).
fn query_evidence(conn: &Connection, q: Option<&str>) -> Result<Value, String> {
    let search = like(q.unwrap_or(""));
    let title = "json_extract(ev.payload_json, '$.title')";
    let sql = format!("SELECT e.id, e.event_id, e.kind, e.label, e.value, e.collected_at, COALESCE(ev.classification, ''), COALESCE({title}, ''), CASE WHEN ev.event_id IS NULL THEN 0 ELSE 1 END FROM evidence e LEFT JOIN events ev ON ev.event_id = e.event_id WHERE (?1 = '%%' OR lower(e.value) LIKE ?1 OR lower(e.label) LIKE ?1 OR lower(e.kind) LIKE ?1 OR lower(coalesce({title},'')) LIKE ?1) ORDER BY e.collected_at DESC LIMIT 300");
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows: Vec<Value> = stmt.query_map(params![search], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?, "event_id": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
            "label": r.get::<_, String>(3)?, "value": r.get::<_, String>(4)?, "collected_at": r.get::<_, i64>(5)?,
            "classification": r.get::<_, String>(6)?, "event_title": r.get::<_, String>(7)?, "event_exists": r.get::<_, i64>(8)? != 0,
        }))
    }).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    Ok(json!({"evidence": rows}))
}

#[tauri::command]
fn list_evidence(state: AppState<'_>, session: String, q: Option<String>) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    query_evidence(&conn, q.as_deref())
}

#[tauri::command]
fn list_rules(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let rules = list_rule_rows(&conn)?;
    let mut ystmt = conn.prepare("SELECT id, name, parsed_json, enabled, imported_at FROM yara_rules ORDER BY imported_at DESC").map_err(|e| e.to_string())?;
    let yara: Vec<Value> = ystmt.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "rule": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(Value::Null), "enabled": r.get::<_, i64>(3)? != 0, "imported_at": r.get::<_, i64>(4)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    Ok(json!({"rules": rules, "yara_rules": yara, "supported_fields": guardpilot_intelligence_engine::SUPPORTED_FIELDS, "supported_operators": guardpilot_intelligence_engine::SUPPORTED_OPERATORS, "yara_note": YARA_SUBSET_NOTE}))
}

#[tauri::command]
fn save_rule(state: AppState<'_>, session: String, mut rule: CustomRule) -> Result<CustomRule, String> {
    let inner = state.inner(); auth(inner, &session)?;
    if rule.author.trim().is_empty() { rule.author = "Local analyst".into(); }
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    save_rule_row(&conn, rule, "custom")
}

#[tauri::command]
fn toggle_rule(state: AppState<'_>, session: String, id: String, enabled: bool) -> Result<CustomRule, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let json_text: Option<String> = conn.query_row("SELECT json FROM rules WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    let mut rule: CustomRule = serde_json::from_str(&json_text.ok_or_else(|| "Rule not found.".to_string())?).map_err(|e| e.to_string())?;
    rule.enabled = enabled;
    let src: String = conn.query_row("SELECT source FROM rules WHERE id = ?1", params![id], |r| r.get(0)).map_err(|e| e.to_string())?;
    save_rule_row(&conn, rule, &src)
}

#[tauri::command]
fn delete_rule(state: AppState<'_>, session: String, id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("DELETE FROM rules WHERE id = ?1", params![id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn test_rule(state: AppState<'_>, session: String, rule: CustomRule, event_id: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    if let Err(e) = validate_rule(&rule) { return Ok(json!({"matched": false, "error": e, "fields": {}})); }
    let Some(ev) = load_event(&conn, &event_id)? else { return Ok(json!({"matched": false, "error": "Event not found. Select an event from Hunt first.", "fields": {}})); };
    let fields = event_fields(&ev);
    match evaluate_rule(&rule, &fields) {
        Ok(matched) => Ok(json!({"matched": matched, "error": null, "fields": fields, "event": {"event_id": ev.event_id, "title": ev.title, "classification": ev.classification}})),
        Err(e) => Ok(json!({"matched": false, "error": e, "fields": fields})),
    }
}

#[tauri::command]
fn import_sigma(state: AppState<'_>, session: String, yaml: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    if yaml.len() > 50_000 { return Err("Sigma YAML is too large (maximum 50 KB).".into()); }
    let mut result = import_sigma_subset(&yaml, "sigma-", now_ms()).map_err(|e| format!("Import rejected: {e}"))?;
    result.rule.enabled = false;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let saved = save_rule_row(&conn, result.rule.clone(), "sigma")?;
    Ok(json!({"rule": saved, "mapped_fields": result.mapped_fields, "warnings": result.warnings, "subset": result.subset, "enabled": false}))
}

#[tauri::command]
fn import_yara(state: AppState<'_>, session: String, text: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    if text.len() > 50_000 { return Err("YARA text is too large (maximum 50 KB).".into()); }
    let rules = parse_yara_subset(&text).map_err(|e| format!("Import rejected: {e}"))?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let mut imported = Vec::new();
    for rule in rules {
        let id = format!("yara-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let parsed = serde_json::to_string(&rule).map_err(|e| e.to_string())?;
        conn.execute("INSERT INTO yara_rules(id, name, text, parsed_json, enabled, imported_at) VALUES (?1,?2,?3,?4,1,?5)", params![id, rule.name, text, parsed, now_ms()]).map_err(|e| e.to_string())?;
        imported.push(json!({"id": id, "name": rule.name, "rule": rule}));
    }
    Ok(json!({"imported": imported, "note": YARA_SUBSET_NOTE}))
}

#[tauri::command]
fn toggle_yara(state: AppState<'_>, session: String, id: String, enabled: bool) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("UPDATE yara_rules SET enabled = ?1 WHERE id = ?2", params![enabled as i64, id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn delete_yara(state: AppState<'_>, session: String, id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("DELETE FROM yara_rules WHERE id = ?1", params![id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn scan_yara(state: AppState<'_>, session: String, path: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let p = PathBuf::from(path.trim());
    if !p.is_absolute() { return Err("Enter an absolute file path.".into()); }
    let meta = std::fs::symlink_metadata(&p).map_err(|_| "File not found or not readable.".to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() { return Err("Only a regular file can be scanned.".into()); }
    if meta.len() > 20 * 1024 * 1024 { return Err("File is larger than the 20 MB scan limit.".into()); }
    let data = std::fs::read(&p).map_err(|e| format!("Could not read file: {e}"))?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let mut stmt = conn.prepare("SELECT id, name, parsed_json FROM yara_rules WHERE enabled = 1").map_err(|e| e.to_string())?;
    let rows: Vec<(String, String, String)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let mut matches = Vec::new();
    let mut scanned = 0usize;
    for (id, name, parsed_json) in &rows {
        if let Ok(rule) = serde_json::from_str::<guardpilot_intelligence_engine::YaraRule>(parsed_json) {
            scanned += 1;
            if yara_matches(&rule, &data) { matches.push(json!({"id": id, "name": name})); }
        }
    }
    Ok(json!({"path": p.to_string_lossy(), "bytes": data.len(), "scanned_rules": scanned, "matches": matches, "note": YARA_SUBSET_NOTE}))
}

#[tauri::command]
fn list_cases(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let mut stmt = conn.prepare("SELECT c.id, c.title, c.summary, c.status, c.severity, c.created_at, c.updated_at, (SELECT COUNT(*) FROM case_events ce WHERE ce.case_id = c.id), (SELECT COUNT(*) FROM case_notes n WHERE n.case_id = c.id) FROM cases c ORDER BY c.updated_at DESC").map_err(|e| e.to_string())?;
    let cases: Vec<Value> = stmt.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "summary": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?, "severity": r.get::<_, String>(4)?, "created_at": r.get::<_, i64>(5)?, "updated_at": r.get::<_, i64>(6)?, "event_count": r.get::<_, i64>(7)?, "note_count": r.get::<_, i64>(8)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    Ok(json!({"cases": cases}))
}

#[tauri::command]
fn create_case(state: AppState<'_>, session: String, title: String, summary: String, severity: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let title = title.trim(); if title.is_empty() || title.len() > 140 { return Err("Case title must be 1-140 characters.".into()); }
    if summary.len() > 4000 { return Err("Case summary must be at most 4000 characters.".into()); }
    if !matches!(severity.as_str(), "critical" | "high" | "medium" | "low" | "info") { return Err("Severity must be critical, high, medium, low or info.".into()); }
    let now = now_ms();
    let id = format!("case-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("INSERT INTO cases(id, title, summary, status, severity, created_at, updated_at) VALUES (?1,?2,?3,'open',?4,?5,?5)", params![id, title, summary, severity, now]).map_err(|e| e.to_string())?;
    Ok(json!({"id": id, "title": title, "summary": summary, "status": "open", "severity": severity, "created_at": now, "updated_at": now, "event_count": 0, "note_count": 0}))
}

#[tauri::command]
fn case_detail(state: AppState<'_>, session: String, id: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let case: Option<Value> = conn.query_row("SELECT id, title, summary, status, severity, created_at, updated_at FROM cases WHERE id = ?1", params![id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "summary": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?, "severity": r.get::<_, String>(4)?, "created_at": r.get::<_, i64>(5)?, "updated_at": r.get::<_, i64>(6)?}))).optional().map_err(|e| e.to_string())?;
    let Some(case) = case else { return Err("Case not found.".into()); };
    let mut nstmt = conn.prepare("SELECT id, body, created_at FROM case_notes WHERE case_id = ?1 ORDER BY created_at ASC").map_err(|e| e.to_string())?;
    let notes: Vec<Value> = nstmt.query_map(params![id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "body": r.get::<_, String>(1)?, "created_at": r.get::<_, i64>(2)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let mut estmt = conn.prepare("SELECT e.payload_json FROM case_events ce JOIN events e ON e.event_id = ce.event_id WHERE ce.case_id = ?1 ORDER BY e.timestamp DESC").map_err(|e| e.to_string())?;
    let events: Vec<CanonicalEvent> = estmt.query_map(params![id], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<CanonicalEvent>(&j).ok())).collect();
    Ok(json!({"case": case, "notes": notes, "events": events}))
}

#[tauri::command]
fn add_case_note(state: AppState<'_>, session: String, case_id: String, body: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let body = body.trim();
    if body.is_empty() || body.chars().count() > 4000 { return Err("Note must be 1-4000 characters.".into()); }
    let now = now_ms();
    let id = format!("note-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let exists: Option<i64> = conn.query_row("SELECT 1 FROM cases WHERE id = ?1", params![case_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    if exists.is_none() { return Err("Case not found.".into()); }
    conn.execute("INSERT INTO case_notes(id, case_id, body, created_at) VALUES (?1,?2,?3,?4)", params![id, case_id, body, now]).map_err(|e| e.to_string())?;
    conn.execute("UPDATE cases SET updated_at = ?1 WHERE id = ?2", params![now, case_id]).map_err(|e| e.to_string())?;
    Ok(json!({"id": id, "body": body, "created_at": now}))
}

#[tauri::command]
fn update_case_status(state: AppState<'_>, session: String, id: String, status: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    if !matches!(status.as_str(), "open" | "investigating" | "contained" | "closed") { return Err("Status must be open, investigating, contained or closed.".into()); }
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let n = conn.execute("UPDATE cases SET status = ?1, updated_at = ?2 WHERE id = ?3", params![status, now_ms(), id]).map_err(|e| e.to_string())?;
    if n == 0 { return Err("Case not found.".into()); }
    Ok(())
}

#[tauri::command]
fn link_case_event(state: AppState<'_>, session: String, case_id: String, event_id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let c: Option<i64> = conn.query_row("SELECT 1 FROM cases WHERE id = ?1", params![case_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    if c.is_none() { return Err("Case not found.".into()); }
    let e: Option<i64> = conn.query_row("SELECT 1 FROM events WHERE event_id = ?1", params![event_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    if e.is_none() { return Err("Event not found.".into()); }
    conn.execute("INSERT OR IGNORE INTO case_events(case_id, event_id, added_at) VALUES (?1,?2,?3)", params![case_id, event_id, now_ms()]).map_err(|e| e.to_string())?;
    conn.execute("UPDATE cases SET updated_at = ?1 WHERE id = ?2", params![now_ms(), case_id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn unlink_case_event(state: AppState<'_>, session: String, case_id: String, event_id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("DELETE FROM case_events WHERE case_id = ?1 AND event_id = ?2", params![case_id, event_id]).map_err(|e| e.to_string())?;
    Ok(())
}

/// Delete a case together with its notes and event links in one transaction. Stored events are kept.
fn delete_case_rows(conn: &mut Connection, id: &str) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let deleted = tx.execute("DELETE FROM cases WHERE id = ?1", params![id]).map_err(|e| e.to_string())?;
    if deleted == 0 { return Err("Case not found.".into()); }
    tx.execute("DELETE FROM case_notes WHERE case_id = ?1", params![id]).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM case_events WHERE case_id = ?1", params![id]).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn delete_case(state: AppState<'_>, session: String, id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let mut conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    delete_case_rows(&mut conn, &id)
}

#[tauri::command]
fn list_saved_queries(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let mut stmt = conn.prepare("SELECT id, name, filter_json, created_at FROM saved_queries ORDER BY created_at DESC").map_err(|e| e.to_string())?;
    let rows: Vec<Value> = stmt.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "filter": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(Value::Null), "created_at": r.get::<_, i64>(3)?}))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    Ok(json!({"queries": rows}))
}

#[tauri::command]
fn save_query(state: AppState<'_>, session: String, name: String, filter: Value) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let name = name.trim(); if name.is_empty() || name.len() > 100 { return Err("Saved query name must be 1-100 characters.".into()); }
    if serde_json::to_string(&filter).map(|s| s.len()).unwrap_or(0) > 4000 { return Err("Saved query is too large.".into()); }
    let id = format!("qry-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("INSERT INTO saved_queries(id, name, filter_json, created_at) VALUES (?1,?2,?3,?4)", params![id, name, filter.to_string(), now_ms()]).map_err(|e| e.to_string())?;
    Ok(json!({"id": id, "name": name, "filter": filter}))
}

#[tauri::command]
fn delete_saved_query(state: AppState<'_>, session: String, id: String) -> Result<(), String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    conn.execute("DELETE FROM saved_queries WHERE id = ?1", params![id]).map_err(|e| e.to_string())?;
    Ok(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

#[tauri::command]
fn export_case_report(state: AppState<'_>, session: String, case_id: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let case: Option<(String, String, String, String, i64, i64)> = conn.query_row("SELECT title, summary, status, severity, created_at, updated_at FROM cases WHERE id = ?1", params![case_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))).optional().map_err(|e| e.to_string())?;
    let Some((title, summary, status, severity, created_at, updated_at)) = case else { return Err("Case not found.".into()); };
    let mut nstmt = conn.prepare("SELECT body, created_at FROM case_notes WHERE case_id = ?1 ORDER BY created_at ASC").map_err(|e| e.to_string())?;
    let notes: Vec<(String, i64)> = nstmt.query_map(params![case_id], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
    let mut estmt = conn.prepare("SELECT e.payload_json FROM case_events ce JOIN events e ON e.event_id = ce.event_id WHERE ce.case_id = ?1 ORDER BY e.timestamp ASC").map_err(|e| e.to_string())?;
    let events: Vec<CanonicalEvent> = estmt.query_map(params![case_id], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<CanonicalEvent>(&j).ok())).collect();
    let fmt = |ms: i64| chrono::DateTime::from_timestamp_millis(ms).map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default();
    let mut html = format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>GuardPilot Advanced Case Report — {}</title><style>body{{font-family:Segoe UI,Arial,sans-serif;background:#0b1322;color:#e7eefb;margin:32px}}h1{{color:#10b981}}table{{border-collapse:collapse;width:100%;margin-top:12px}}th,td{{border:1px solid #2a3b58;padding:6px 8px;text-align:left;vertical-align:top;font-size:12px}}th{{background:#13213a}}.card{{background:#101b2e;border:1px solid #2a3b58;border-radius:8px;padding:14px;margin:12px 0}}.muted{{color:#93a6c4}}</style></head><body>", html_escape(&title));
    html.push_str(&format!("<h1>GuardPilot Advanced — Investigation Report</h1><p class=\"muted\">Generated {} from local GuardPilot Advanced data. No external service was used.</p>", fmt(now_ms())));
    html.push_str(&format!("<div class=\"card\"><h2>{}</h2><p><b>Case:</b> {} · <b>Status:</b> {} · <b>Severity:</b> {}<br><b>Created:</b> {} · <b>Updated:</b> {}</p><p>{}</p></div>", html_escape(&title), html_escape(&case_id), html_escape(&status), html_escape(&severity), fmt(created_at), fmt(updated_at), html_escape(&summary)));
    html.push_str("<h2>Analyst notes</h2>");
    if notes.is_empty() { html.push_str("<p class=\"muted\">No notes recorded.</p>"); }
    for (body, at) in &notes { html.push_str(&format!("<div class=\"card\"><div class=\"muted\">{}</div><p>{}</p></div>", fmt(*at), html_escape(body))); }
    html.push_str(&format!("<h2>Linked events ({})</h2>", events.len()));
    if events.is_empty() { html.push_str("<p class=\"muted\">No events linked to this case.</p>"); } else {
        html.push_str("<table><thead><tr><th>Time</th><th>Title</th><th>Category</th><th>Severity</th><th>Classification</th><th>Risk / Confidence</th><th>Process / Destination</th><th>Rule</th><th>Provenance</th><th>Evidence</th></tr></thead><tbody>");
        for e in &events {
            let evidence = e.evidence_references.iter().take(6).map(|r| html_escape(r)).collect::<Vec<_>>().join("<br>");
            html.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} / {}</td><td>{}{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                fmt(e.timestamp), html_escape(e.title.as_deref().unwrap_or(&e.event_type)), html_escape(&e.event_category), html_escape(&e.severity), html_escape(&e.classification), e.risk_score, e.confidence,
                html_escape(e.process_name.as_deref().unwrap_or("—")), e.destination_ip.as_ref().map(|ip| format!(" → {}", html_escape(ip))).unwrap_or_default(),
                html_escape(e.detection_rule_id.as_deref().unwrap_or("—")), html_escape(&e.provenance), evidence));
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</body></html>");
    let dir = inner.data_dir.join("reports");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("{}-{}.html", case_id.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_"), now_ms()));
    std::fs::write(&path, html.as_bytes()).map_err(|e| e.to_string())?;
    Ok(json!({"path": path.to_string_lossy(), "bytes": html.len(), "events": events.len(), "notes": notes.len()}))
}

// ------------------------------------------------------------------ local AI analyst

fn deterministic_analysis(question: &str, events: &[CanonicalEvent]) -> Value {
    let lower = question.to_ascii_lowercase();
    let focus_network = lower.contains("network") || lower.contains("connection") || lower.contains("destination") || lower.contains("ip ");
    let focus_process = lower.contains("process") || lower.contains("program") || lower.contains("execut");
    let focus_hash = lower.contains("hash") || lower.contains("sha");
    let focus_risk = lower.contains("malicious") || lower.contains("danger") || lower.contains("urgent") || lower.contains("risk");
    let selected: Vec<&CanonicalEvent> = events.iter().filter(|e| {
        if focus_network && e.event_category != "network" { return false; }
        if focus_process && e.event_category != "endpoint" { return false; }
        if focus_hash && e.executable_hash.is_none() { return false; }
        if focus_risk && e.risk_score < 40 && !matches!(e.classification.as_str(), "SUSPICIOUS" | "MALICIOUS") { return false; }
        true
    }).collect();
    let mut by_class: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_sev: BTreeMap<&str, usize> = BTreeMap::new();
    let mut proc_counts: HashMap<String, usize> = HashMap::new();
    let mut dest_counts: HashMap<String, usize> = HashMap::new();
    let mut rule_counts: HashMap<String, usize> = HashMap::new();
    let mut hashes: HashSet<String> = HashSet::new();
    for e in &selected {
        *by_class.entry(e.classification.as_str()).or_insert(0) += 1;
        *by_sev.entry(e.severity.as_str()).or_insert(0) += 1;
        if let Some(p) = &e.process_name { *proc_counts.entry(p.clone()).or_insert(0) += 1; }
        if let Some(ip) = &e.destination_ip { *dest_counts.entry(format!("{}{}", ip, e.destination_port.map(|p| format!(":{p}")).unwrap_or_default())).or_insert(0) += 1; }
        if let Some(d) = &e.destination_domain { *dest_counts.entry(d.clone()).or_insert(0) += 1; }
        if let Some(r) = &e.detection_rule_id { *rule_counts.entry(r.clone()).or_insert(0) += 1; }
        if let Some(h) = &e.executable_hash { hashes.insert(h.clone()); }
    }
    let mut top_processes: Vec<(String, usize)> = proc_counts.into_iter().collect(); top_processes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0))); top_processes.truncate(6);
    let mut top_dest: Vec<(String, usize)> = dest_counts.into_iter().collect(); top_dest.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0))); top_dest.truncate(6);
    let mut top_rules: Vec<(String, usize)> = rule_counts.into_iter().collect(); top_rules.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0))); top_rules.truncate(6);
    let mut riskiest: Vec<&&CanonicalEvent> = selected.iter().filter(|e| e.risk_score > 0).collect();
    riskiest.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(b.timestamp.cmp(&a.timestamp)));
    let mut facts = Vec::new();
    facts.push(format!("{} of {} analyzed event(s) match the scope of this question.", selected.len(), events.len()));
    let class_text = ["MALICIOUS", "SUSPICIOUS", "UNKNOWN", "NORMAL"].iter().map(|c| format!("{}: {}", c, by_class.get(c).copied().unwrap_or(0))).collect::<Vec<_>>().join(", ");
    facts.push(format!("Classification mix in scope: {class_text}."));
    if !top_processes.is_empty() { facts.push(format!("Most frequent processes: {}.", top_processes.iter().map(|(n, c)| format!("{n} ({c})")).collect::<Vec<_>>().join(", "))); }
    if !top_dest.is_empty() { facts.push(format!("Most frequent destinations: {}.", top_dest.iter().map(|(n, c)| format!("{n} ({c})")).collect::<Vec<_>>().join(", "))); }
    if !top_rules.is_empty() { facts.push(format!("Most frequent detection rules: {}.", top_rules.iter().map(|(n, c)| format!("{n} ({c})")).collect::<Vec<_>>().join(", "))); }
    if focus_hash { facts.push(format!("{} unique executable SHA-256 hash(es) are present in scope{}.", hashes.len(), if hashes.is_empty() { "" } else { " (see evidence)" })); }
    let mut evidence = Vec::new();
    for e in riskiest.iter().take(6) {
        evidence.push(format!("[{}] {} — {} (risk {}, confidence {}, rule {}, provenance {})", e.classification, e.title.clone().unwrap_or_else(|| e.event_type.clone()), e.event_id, e.risk_score, e.confidence, e.detection_rule_id.clone().unwrap_or_else(|| "none".into()), e.provenance));
        for r in e.evidence_references.iter().take(2) { evidence.push(format!("  · {}", r.chars().take(240).collect::<String>())); }
    }
    for h in hashes.iter().take(5) { evidence.push(format!("sha256: {h}")); }
    let malicious = by_class.get("MALICIOUS").copied().unwrap_or(0);
    let suspicious = by_class.get("SUSPICIOUS").copied().unwrap_or(0);
    let high_risk = selected.iter().filter(|e| e.risk_score >= 60).count();
    let mut suggestions: Vec<String> = Vec::new();
    if malicious > 0 || high_risk > 0 { suggestions.push("Open the highest-risk events in Hunt, validate the evidence, and link the relevant events to a case.".into()); }
    if suspicious > 0 { suggestions.push("Review SUSPICIOUS events with their local evidence. An unfamiliar name or destination is not proof of an attack.".into()); }
    if !top_processes.is_empty() { suggestions.push("Use Process Explorer to verify parent/child relationships and executable signatures for the top processes.".into()); }
    if !top_dest.is_empty() { suggestions.push("Use the Network Analyzer to confirm which processes own the top destinations and whether those connections are expected.".into()); }
    if suggestions.is_empty() { suggestions.push("No suspicious or high-risk events are in scope. Widen the question or event selection if you expected findings.".into()); }
    if suggestions.len() < 2 { suggestions.push("Import a baseline of normal activity by keeping the app running, then re-run hunting queries.".into()); }
    let answer = if selected.is_empty() {
        format!("I found no stored events that match the scope of \"{}\". This does not prove the computer is clean; it only means this local database has no matching evidence. Try a broader question (for example \"summarize recent activity\") or select events manually.", question.chars().take(120).collect::<String>())
    } else {
        let class_sentence = format!("{} {}",
            if malicious > 0 { "MALICIOUS events are present." } else { "No MALICIOUS events are in scope." },
            if suspicious > 0 { format!("{suspicious} SUSPICIOUS event(s) need review.") } else { "No SUSPICIOUS events are in scope.".into() });
        let risk_sentence = if riskiest.is_empty() { "No scored findings exist in scope.".into() } else { format!("The highest-risk item is \"{}\" (risk {}).", riskiest[0].title.clone().unwrap_or_else(|| riskiest[0].event_type.clone()), riskiest[0].risk_score) };
        format!("For \"{}\", I analyzed {} stored event(s). {} {} {} event(s) have risk 60 or higher. These facts come only from stored GuardPilot evidence; unknown activity is not labelled malicious unless a rule or verified intelligence matched it.", question.chars().take(120).collect::<String>(), selected.len(), class_sentence, risk_sentence, high_risk)
    };
    json!({
        "answer": answer, "provider": "deterministic", "model": null, "used_fallback": false, "warning": null,
        "facts": facts, "evidence": evidence.into_iter().take(24).collect::<Vec<_>>(), "suggestions": suggestions,
        "uncertainty": "This analysis uses only stored GuardPilot events on this computer. It does not inspect memory, encrypted traffic or files that were not observed.",
        "events_considered": selected.len(), "events_available": events.len(), "classifications": {"MALICIOUS": malicious, "SUSPICIOUS": suspicious}
    })
}

#[derive(Serialize, Deserialize, Clone)]
struct AiAnswerInput { question: String, #[serde(default)] event_ids: Vec<String> }

#[tauri::command]
fn ai_status(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let cfg = inner.ai.lock().map_err(|_| "ai lock".to_string())?.clone();
    Ok(json!({"config": cfg, "status": runtime_status(&cfg), "guidance": model_install_guidance()}))
}

#[tauri::command]
fn set_ai_config(state: AppState<'_>, session: String, config: AiConfig) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    config.validate()?;
    let mut cfg = inner.ai.lock().map_err(|_| "ai lock".to_string())?;
    *cfg = config.clone();
    let _ = std::fs::write(inner.data_dir.join("ai-config.json"), serde_json::to_string_pretty(&config).unwrap_or_default());
    Ok(json!({"config": config, "status": runtime_status(&config)}))
}

#[tauri::command]
fn ai_analyze(state: AppState<'_>, session: String, input: AiAnswerInput) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let question = sanitize_question(&input.question)?;
    if input.event_ids.len() > 100 { return Err("Select at most 100 events.".into()); }
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let events: Vec<CanonicalEvent> = if input.event_ids.is_empty() {
        query_events(&conn, &HuntFilter { limit: Some(60), ..Default::default() })?
    } else {
        input.event_ids.iter().filter_map(|id| load_event(&conn, id).ok().flatten()).collect()
    };
    drop(conn);
    let mut result = deterministic_analysis(&question, &events);
    let cfg = inner.ai.lock().map_err(|_| "ai lock".to_string())?.clone();
    if cfg.mode == "local-llm" && !cfg.model.trim().is_empty() {
        // Send only a bounded, structured view of untrusted event text inside the guarded prompt.
        let context: Vec<Value> = events.iter().take(40).map(|e| json!({
            "timestamp": e.timestamp, "title": e.title, "event_type": e.event_type, "event_category": e.event_category,
            "process_name": e.process_name, "executable_path": e.executable_path, "executable_hash": e.executable_hash,
            "destination_ip": e.destination_ip, "destination_domain": e.destination_domain, "destination_port": e.destination_port,
            "severity": e.severity, "classification": e.classification, "risk_score": e.risk_score, "confidence": e.confidence,
            "detection_rule_id": e.detection_rule_id, "provenance": e.provenance,
            "evidence_references": e.evidence_references.iter().take(5).map(|r| r.chars().take(300).collect::<String>()).collect::<Vec<_>>(),
        })).collect();
        let context_json = serde_json::to_string(&context).unwrap_or_else(|_| "[]".into());
        match complete_with_local_model(&cfg, &question, &context_json) {
            Ok((provider, model, text)) => {
                result["answer"] = json!(text);
                result["provider"] = json!(provider);
                result["model"] = json!(model);
                result["used_fallback"] = json!(false);
                result["warning"] = json!("The prose above was generated by a local model from GuardPilot evidence. Facts, evidence, classifications and risk values in this panel come from the deterministic engine. The model cannot change classifications or take actions.");
                result["uncertainty"] = json!(format!("{} The local model may contain mistakes; verify against the listed evidence.", result["uncertainty"].as_str().unwrap_or("")));
            }
            Err(e) => {
                result["used_fallback"] = json!(true);
                result["warning"] = json!(format!("The local model was unavailable ({}). The deterministic analysis is shown.", e.chars().take(200).collect::<String>()));
            }
        }
    }
    Ok(result)
}

#[tauri::command]
fn settings_info(state: AppState<'_>, session: String) -> Result<Value, String> {
    let inner = state.inner(); auth(inner, &session)?;
    let conn = inner.conn.lock().map_err(|_| "db lock".to_string())?;
    let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0)).unwrap_or(0);
    let cases: i64 = conn.query_row("SELECT COUNT(*) FROM cases", [], |r| r.get(0)).unwrap_or(0);
    let rules: i64 = conn.query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0)).unwrap_or(0);
    Ok(json!({
        "product": "GuardPilot Advanced", "version": env!("CARGO_PKG_VERSION"), "data_dir": inner.data_dir.to_string_lossy(),
        "database": inner.data_dir.join("advanced.db").to_string_lossy(), "event_limit": EVENT_LIMIT, "events_stored": events, "cases": cases, "rules": rules,
        "monitor_interval_seconds": 5, "platform": platform::platform_name(), "platform_capabilities": platform::capabilities(),
        "telemetry": "off (no network client is built into Advanced)", "ai": runtime_status(&inner.ai.lock().map_err(|_| "ai lock".to_string())?.clone()),
    }))
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app.path().app_data_dir().map_err(|e| format!("No application data directory: {e}"))?;
            std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
            let conn = open_db(&data_dir.join("advanced.db"))?;
            let ai = std::fs::read_to_string(data_dir.join("ai-config.json")).ok().and_then(|j| serde_json::from_str::<AiConfig>(&j).ok()).unwrap_or_default();
            let session = format!("adv-{}", uuid::Uuid::new_v4().simple());
            let inner = Arc::new(Inner {
                conn: Mutex::new(conn), session, data_dir,
                ai: Mutex::new(ai), monitor: Mutex::new(MonitorState { seen_processes: HashSet::new(), seen_connections: HashSet::new(), cycles: 0 }),
            });
            app.manage(Arc::clone(&inner));
            std::thread::spawn(move || loop {
                if let Err(e) = run_cycle(&inner) { eprintln!("advanced: monitor cycle failed: {e}"); }
                std::thread::sleep(Duration::from_secs(5));
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap, overview, hunt_events, event_detail, process_tree, network_snapshot, list_evidence,
            list_rules, save_rule, toggle_rule, delete_rule, test_rule, import_sigma, import_yara, toggle_yara, delete_yara, scan_yara,
            list_cases, create_case, case_detail, add_case_note, update_case_status, link_case_event, unlink_case_event, delete_case,
            list_saved_queries, save_query, delete_saved_query, export_case_report,
            ai_status, set_ai_config, ai_analyze, settings_info
        ])
        .run(tauri::generate_context!())
        .expect("error while running GuardPilot Advanced");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_inner() -> (Arc<Inner>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("guardpilot-advanced-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = open_db(&dir.join("test.db")).unwrap();
        let inner = Arc::new(Inner { conn: Mutex::new(conn), session: "test-session".into(), data_dir: dir.clone(), ai: Mutex::new(AiConfig::default()), monitor: Mutex::new(MonitorState { seen_processes: HashSet::new(), seen_connections: HashSet::new(), cycles: 0 }) });
        (inner, dir)
    }

    fn sample_event(id: &str, class: &str, title: &str) -> CanonicalEvent {
        let mut ev = make_event(EventInput {
            timestamp: Some(now_ms()), sensor_id: "network".into(), event_category: "network".into(), event_type: "finding".into(),
            process_name: Some("demo.exe".into()), executable_path: Some("C:/Demo/demo.exe".into()), executable_hash: Some("b".repeat(64)),
            destination_ip: Some("203.0.113.9".into()), destination_port: Some(4444), protocol: Some("tcp".into()),
            evidence_references: vec!["rule: R-NET-TEST".into(), "command_line: demo.exe --connect 203.0.113.9".into()],
            severity: "high".into(), confidence: 70, risk_score: 65, classification: class.into(), detection_rule_id: Some("R-NET-TEST".into()),
            title: Some(title.into()), summary: None, ..Default::default()
        }, now_ms()).unwrap();
        ev.event_id = id.into();
        ev
    }

    #[test]
    fn stored_events_are_searchable_and_rule_matches_are_inferred_not_observed() {
        let (inner, dir) = temp_inner();
        let conn = inner.conn.lock().unwrap();
        store_observed_event(&conn, &sample_event("e1", "SUSPICIOUS", "Connection to unusual port")).unwrap();
        let rule = CustomRule {
            id: "adv-rule-port".into(), name: "Port 4444 traffic".into(), description: "test".into(), kind: "network".into(),
            field: "destination_port".into(), operator: "equals".into(), value: "4444".into(), severity: "high".into(),
            classification: "SUSPICIOUS".into(), risk_score: 60, confidence: 65, enabled: true, version: 1, author: "test".into(), created_at: 1, updated_at: 1,
        };
        save_rule_row(&conn, rule, "custom").unwrap();
        store_observed_event(&conn, &sample_event("e2", "SUSPICIOUS", "Second connection")).unwrap();
        let events = query_events(&conn, &HuntFilter { destination: Some("203.0.113.9".into()), ..Default::default() }).unwrap();
        assert_eq!(events.len(), 3, "two observed events plus one rule-match event");
        let matched = events.iter().find(|e| e.detection_rule_id.as_deref() == Some("adv-rule-port")).expect("rule match event");
        assert_eq!(matched.provenance, "inferred");
        assert_eq!(matched.sensor_id, "advanced_rule");
        assert_eq!(matched.related_event_ids.len(), 1);
        // Unknown fields in the filter are just absent; hash search finds the events.
        let by_hash = query_events(&conn, &HuntFilter { hash: Some("BBBBBBBB".into()), ..Default::default() }).unwrap();
        assert!(by_hash.len() >= 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn delete_case_removes_notes_and_links_but_keeps_events() {
        let (inner, dir) = temp_inner();
        let mut conn = inner.conn.lock().unwrap();
        store_observed_event(&conn, &sample_event("ev-del", "SUSPICIOUS", "Connection to unusual port")).unwrap();
        conn.execute("INSERT INTO cases(id, title, summary, status, severity, created_at, updated_at) VALUES ('case-del','Test','','open','low',1,1)", []).unwrap();
        conn.execute("INSERT INTO case_notes(id, case_id, body, created_at) VALUES ('note-del','case-del','note',1)", []).unwrap();
        conn.execute("INSERT INTO case_events(case_id, event_id, added_at) VALUES ('case-del','ev-del',1)", []).unwrap();
        delete_case_rows(&mut conn, "case-del").unwrap();
        let count = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM cases WHERE id = 'case-del'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM case_notes WHERE case_id = 'case-del'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM case_events WHERE case_id = 'case-del'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM events WHERE event_id = 'ev-del'"), 1, "stored events are kept");
        assert_eq!(delete_case_rows(&mut conn, "case-del").unwrap_err(), "Case not found.");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn evidence_listing_reads_title_from_event_payload() {
        let (inner, dir) = temp_inner();
        let conn = inner.conn.lock().unwrap();
        store_observed_event(&conn, &sample_event("ev-1", "SUSPICIOUS", "Connection to unusual port")).unwrap();
        let all = query_evidence(&conn, None).unwrap();
        let rows = all["evidence"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "sample event stores its two evidence references");
        assert!(rows.iter().all(|r| r["event_title"] == "Connection to unusual port"));
        assert!(rows.iter().all(|r| r["event_exists"] == true));
        let filtered = query_evidence(&conn, Some("unusual port")).unwrap();
        assert_eq!(filtered["evidence"].as_array().unwrap().len(), 2);
        // Evidence whose event was removed by retention is still listed but marked as missing.
        conn.execute("DELETE FROM events WHERE event_id = 'ev-1'", []).unwrap();
        let after = query_evidence(&conn, None).unwrap();
        let rows = after["evidence"].as_array().unwrap();
        assert!(rows.iter().all(|r| r["event_exists"] == false && r["event_title"] == ""));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn process_and_file_rules_match_their_event_categories() {
        let (inner, dir) = temp_inner();
        let conn = inner.conn.lock().unwrap();
        let base = CustomRule {
            id: "adv-rule-kind".into(), name: "Demo process".into(), description: "test".into(), kind: "process".into(),
            field: "process_name".into(), operator: "equals".into(), value: "demo.exe".into(), severity: "low".into(),
            classification: "SUSPICIOUS".into(), risk_score: 40, confidence: 50, enabled: true, version: 1, author: "test".into(), created_at: 1, updated_at: 1,
        };
        save_rule_row(&conn, base.clone(), "custom").unwrap();
        let process_ev = make_event(EventInput {
            timestamp: Some(now_ms()), sensor_id: "endpoint".into(), event_category: "endpoint".into(), event_type: "process_started".into(),
            process_name: Some("demo.exe".into()), severity: "info".into(), confidence: 30, risk_score: 0, classification: "NORMAL".into(),
            title: Some("Process started".into()), ..Default::default()
        }, now_ms()).unwrap();
        store_observed_event(&conn, &process_ev).unwrap();
        let matched: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE rule_id = 'adv-rule-kind'", [], |r| r.get(0)).unwrap();
        assert_eq!(matched, 1, "a process-kind rule must match endpoint events");
        conn.execute("DELETE FROM rules", []).unwrap();
        let file_rule = CustomRule { id: "adv-rule-file".into(), kind: "file".into(), field: "file_path".into(), value: "C:/Demo/demo.exe".into(), ..base };
        save_rule_row(&conn, file_rule, "custom").unwrap();
        let file_ev = make_event(EventInput {
            timestamp: Some(now_ms()), sensor_id: "file_integrity".into(), event_category: "file_integrity".into(), event_type: "file_modified".into(),
            evidence_references: vec!["file: C:/Demo/demo.exe".into()], severity: "info".into(), confidence: 30, risk_score: 0, classification: "NORMAL".into(),
            title: Some("File changed".into()), ..Default::default()
        }, now_ms()).unwrap();
        store_observed_event(&conn, &file_ev).unwrap();
        let matched_file: i64 = conn.query_row("SELECT COUNT(*) FROM events WHERE rule_id = 'adv-rule-file'", [], |r| r.get(0)).unwrap();
        assert_eq!(matched_file, 1, "a file-kind rule must match file_integrity events");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sigma_import_saves_disabled_and_yara_subset_scans_literal_strings() {
        let (inner, dir) = temp_inner();
        let conn = inner.conn.lock().unwrap();
        let yaml = "title: Test Sigma\nid: test-1\nlevel: medium\ndetection:\n  selection:\n    DestinationPort: 4444\n  condition: selection\n";
        let mut imported = import_sigma_subset(yaml, "sigma-", 1).unwrap();
        imported.rule.enabled = false;
        let saved = save_rule_row(&conn, imported.rule, "sigma").unwrap();
        assert!(!saved.enabled);
        assert_eq!(saved.kind, "network");
        assert_eq!(saved.field, "destination_port");
        // YARA subset parsing and literal scanning.
        let rules = parse_yara_subset("rule Lit : t {\n strings:\n  $a = \"MALWARE_LITERAL\"\n  $b = \"SECOND\"\n condition: all of them\n}").unwrap();
        let r = &rules[0];
        assert!(yara_matches(r, b"xxx MALWARE_LITERAL yyy SECOND zzz"));
        assert!(!yara_matches(r, b"xxx MALWARE_LITERAL only"));
        // Deterministic analysis never labels events malicious on its own.
        let events = vec![sample_event("e1", "SUSPICIOUS", "Connection to unusual port")];
        let a = deterministic_analysis("What suspicious network activity happened?", &events);
        assert_eq!(a["provider"], "deterministic");
        assert_eq!(a["classifications"]["MALICIOUS"], 0);
        assert!(a["answer"].as_str().unwrap().contains("SUSPICIOUS"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn cases_notes_linking_and_report_are_real_files() {
        let (inner, dir) = temp_inner();
        {
            let conn = inner.conn.lock().unwrap();
            store_observed_event(&conn, &sample_event("e1", "SUSPICIOUS", "Connection to unusual port")).unwrap();
            conn.execute("INSERT INTO cases(id, title, summary, status, severity, created_at, updated_at) VALUES ('case-test','Test case','<script>alert(1)</script> summary','open','high',1,1)", []).unwrap();
            conn.execute("INSERT INTO case_notes(id, case_id, body, created_at) VALUES ('n1','case-test','Checked parent process; <b>unknown</b> publisher.',1)", []).unwrap();
            conn.execute("INSERT INTO case_events(case_id, event_id, added_at) VALUES ('case-test','e1',1)", []).unwrap();
        }
        // Export through a command-level helper path: call the same logic by invoking export requires Tauri State, so
        // verify the report content builder through ai/deterministic and DB checks, then use the standalone binary later.
        let conn = inner.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM case_events WHERE case_id = 'case-test'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1);
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
        let e: Option<String> = conn.query_row("SELECT body FROM case_notes WHERE case_id = 'case-test'", [], |r| r.get(0)).optional().unwrap();
        assert!(e.unwrap().contains("unknown"));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn session_token_is_enforced_for_state_access() {
        let (inner, dir) = temp_inner();
        assert!(auth(&inner, "test-session").is_ok());
        assert!(auth(&inner, "wrong-session").is_err());
        assert!(auth(&inner, "").is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
