//! Fleet server persistence. SQLite is the working development/small-installation store behind a
//! narrow data-access module; PostgreSQL deployment design is documented in docs/DATABASE_SCHEMA.md.
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::Engine as _;
use guardpilot_audit_engine::{append as audit_append_chain, verify_chain, AuditFields, ChainedAuditRecord, GENESIS_HASH};
use guardpilot_correlation_engine::correlate_cross_device;
use guardpilot_event_engine::CanonicalEvent;
use guardpilot_policy_engine::{default_policy, policy_hash, PolicyDocument};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

pub struct Db {
    pub conn: Mutex<Connection>,
}

pub fn now_ms() -> i64 { chrono::Utc::now().timestamp_millis() }

pub fn new_token() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let plain = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    (plain.clone(), sha256_hex(plain.as_bytes()))
}

pub fn sha256_hex(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }

pub fn hash_password(password: &str) -> Result<String, String> {
    if password.len() < 8 { return Err("Password must be at least 8 characters.".into()); }
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).map(|p| Argon2::default().verify_password(password.as_bytes(), &p).is_ok()).unwrap_or(false)
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL, is_platform_admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
  mfa_secret TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, failed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_failures_email ON login_failures(email, failed_at);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), token_hash TEXT NOT NULL UNIQUE,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER, used_by_device_id TEXT, note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS policies (
  policy_id TEXT NOT NULL, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL,
  document_json TEXT NOT NULL, version INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL, PRIMARY KEY (org_id, policy_id)
);
CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), display_name TEXT NOT NULL,
  hostname TEXT NOT NULL, os TEXT NOT NULL, agent_version TEXT NOT NULL DEFAULT '',
  cert_fingerprint TEXT NOT NULL, cert_serial TEXT NOT NULL DEFAULT '', cert_not_after INTEGER NOT NULL DEFAULT 0,
  enrolled_at INTEGER NOT NULL, last_seen_at INTEGER, revoked_at INTEGER, revoked_reason TEXT,
  policy_id TEXT NOT NULL DEFAULT 'default', policy_version INTEGER NOT NULL DEFAULT 0,
  policy_hash TEXT, policy_applied_at INTEGER, compliance_json TEXT,
  protected_paths_json TEXT NOT NULL DEFAULT '[]', sensors_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_devices_org ON devices(org_id);
CREATE TABLE IF NOT EXISTS revoked_certs (
  fingerprint TEXT PRIMARY KEY, device_id TEXT NOT NULL, revoked_at INTEGER NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT NOT NULL, org_id TEXT NOT NULL REFERENCES orgs(id), device_id TEXT NOT NULL,
  timestamp INTEGER NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, classification TEXT NOT NULL,
  risk_score INTEGER NOT NULL, title TEXT, payload_json TEXT NOT NULL, received_at INTEGER NOT NULL,
  PRIMARY KEY (org_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_events_org_time ON events(org_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_device ON events(device_id, timestamp DESC);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), rule_id TEXT NOT NULL, title TEXT NOT NULL,
  summary TEXT NOT NULL, indicator_kind TEXT NOT NULL, indicator_value TEXT NOT NULL,
  severity TEXT NOT NULL, classification TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  event_count INTEGER NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  analyst_note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS incident_devices (
  incident_id TEXT NOT NULL REFERENCES incidents(id), device_id TEXT NOT NULL, PRIMARY KEY (incident_id, device_id)
);
CREATE TABLE IF NOT EXISTS incident_events (
  incident_id TEXT NOT NULL REFERENCES incidents(id), event_id TEXT NOT NULL, PRIMARY KEY (incident_id, event_id)
);
CREATE TABLE IF NOT EXISTS actions (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), device_id TEXT NOT NULL,
  action_type TEXT NOT NULL, parameters_json TEXT NOT NULL, reason TEXT NOT NULL,
  status TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at INTEGER NOT NULL,
  approved_by TEXT, approved_at INTEGER, decision_note TEXT, dispatched_at INTEGER,
  executed_at INTEGER, result_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_device ON actions(device_id, status);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, target TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit(org_id, seq);
CREATE TABLE IF NOT EXISTS device_reports (
  device_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, payload_json TEXT NOT NULL, updated_at INTEGER NOT NULL
);
"#;

impl Db {
    pub fn open(path: &Path) -> Result<Db, String> {
        if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
        let conn = Connection::open(path).map_err(|e| format!("Could not open Fleet database: {e}"))?;
        let db = Db { conn: Mutex::new(conn) };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Db, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        let db = Db { conn: Mutex::new(conn) };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "database lock poisoned".to_string())?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;").map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| format!("Fleet schema migration failed: {e}"))?;
        // Older databases do not have the MFA columns yet; add them in place.
        let mut stmt = conn.prepare("PRAGMA table_info(users)").map_err(|e| e.to_string())?;
        let cols: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(1)).map_err(|e| e.to_string())?.filter_map(|r| r.ok()).collect();
        drop(stmt);
        if !cols.iter().any(|c| c == "mfa_secret") {
            conn.execute("ALTER TABLE users ADD COLUMN mfa_secret TEXT", []).map_err(|e| format!("Fleet schema migration failed: {e}"))?;
        }
        if !cols.iter().any(|c| c == "mfa_enabled") {
            conn.execute("ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0", []).map_err(|e| format!("Fleet schema migration failed: {e}"))?;
        }
        conn.execute("INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1')", []).map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Sign-in lockout rules: 5 failures for one email inside 15 minutes lock that email for 15 minutes.
pub const LOGIN_MAX_FAILURES: usize = 5;
pub const LOGIN_WINDOW_MS: i64 = 15 * 60 * 1000;
/// Upper bound on stored failure rows before expired rows are dropped.
pub const LOGIN_MAX_ROWS: i64 = 10_000;

pub fn login_locked(conn: &Connection, email: &str, now: i64) -> Result<bool, String> {
    let cutoff = now - LOGIN_WINDOW_MS;
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM login_failures WHERE email = ?1 AND failed_at > ?2",
        params![email, cutoff], |r| r.get(0),
    ).map_err(|e| e.to_string())?;
    Ok(n as usize >= LOGIN_MAX_FAILURES)
}

pub fn login_record_failure(conn: &Connection, email: &str, now: i64) -> Result<(), String> {
    let cutoff = now - LOGIN_WINDOW_MS;
    conn.execute("DELETE FROM login_failures WHERE email = ?1 AND failed_at <= ?2", params![email, cutoff]).map_err(|e| e.to_string())?;
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM login_failures", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    if total >= LOGIN_MAX_ROWS {
        conn.execute("DELETE FROM login_failures WHERE failed_at <= ?1", params![cutoff]).map_err(|e| e.to_string())?;
    }
    conn.execute("INSERT INTO login_failures(email, failed_at) VALUES (?1, ?2)", params![email, now]).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn login_reset(conn: &Connection, email: &str) -> Result<(), String> {
    conn.execute("DELETE FROM login_failures WHERE email = ?1", params![email]).map_err(|e| e.to_string())?;
    Ok(())
}

/// Remove failure rows older than the lockout window. Returns the number of removed rows.
pub fn login_prune_expired(conn: &Connection, now: i64) -> Result<usize, String> {
    conn.execute("DELETE FROM login_failures WHERE failed_at <= ?1", params![now - LOGIN_WINDOW_MS]).map_err(|e| e.to_string())
}

/// (secret, enabled) for a user. The pending secret is stored with enabled = 0.
pub fn user_mfa(conn: &Connection, user_id: &str) -> Result<(Option<String>, bool), String> {
    let row: Option<(Option<String>, i64)> = conn.query_row("SELECT mfa_secret, mfa_enabled FROM users WHERE id = ?1", params![user_id], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| e.to_string())?;
    Ok(row.map(|(s, e)| (s, e != 0)).unwrap_or((None, false)))
}

pub fn user_password_hash(conn: &Connection, user_id: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT password_hash FROM users WHERE id = ?1", params![user_id], |r| r.get(0)).optional().map_err(|e| e.to_string())
}

pub fn set_user_mfa_secret(conn: &Connection, user_id: &str, secret: &str) -> Result<(), String> {
    conn.execute("UPDATE users SET mfa_secret = ?1, mfa_enabled = 0 WHERE id = ?2", params![secret, user_id]).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn enable_user_mfa(conn: &Connection, user_id: &str) -> Result<(), String> {
    conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?1 AND mfa_secret IS NOT NULL", params![user_id]).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn disable_user_mfa(conn: &Connection, user_id: &str) -> Result<(), String> {
    conn.execute("UPDATE users SET mfa_secret = NULL, mfa_enabled = 0 WHERE id = ?1", params![user_id]).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: String,
    pub org_id: String,
    pub email: String,
    pub role: String,
    pub is_platform_admin: bool,
}

impl Session {
    pub fn rank(&self) -> u8 {
        if self.is_platform_admin { return 4; }
        match self.role.as_str() { "owner" => 3, "admin" => 2, "analyst" => 1, _ => 0 }
    }
    pub fn at_least(&self, role: &str) -> bool {
        let need = match role { "owner" => 3, "admin" => 2, "analyst" => 1, _ => 0 };
        self.rank() >= need
    }
}

pub fn create_org_with_default_policy(conn: &Connection, org_id: &str, name: &str, actor: &str, now: i64) -> Result<(), String> {
    conn.execute("INSERT INTO orgs(id, name, created_at) VALUES (?1, ?2, ?3)", params![org_id, name, now]).map_err(|e| e.to_string())?;
    let p = default_policy();
    let json = serde_json::to_string(&p).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO policies(policy_id, org_id, name, document_json, version, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![p.policy_id, org_id, p.name, json, p.version, now, actor],
    ).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn seed_user(conn: &Connection, org_id: &str, email: &str, password: &str, role: &str, platform_admin: bool, now: i64) -> Result<String, String> {
    let email = email.trim().to_ascii_lowercase();
    if !email.contains('@') || email.len() > 200 { return Err("A valid email address is required.".into()); }
    if !matches!(role, "owner" | "admin" | "analyst" | "viewer") { return Err("Role must be owner, admin, analyst or viewer.".into()); }
    let id = format!("usr-{}", uuid::Uuid::new_v4().simple());
    let hash = hash_password(password)?;
    conn.execute(
        "INSERT INTO users(id, org_id, email, password_hash, role, is_platform_admin, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![id, org_id, email, hash, role, platform_admin as i64, now],
    ).map_err(|e| if e.to_string().contains("UNIQUE") { "A user with this email already exists.".to_string() } else { e.to_string() })?;
    Ok(id)
}

pub fn audit_append(conn: &Connection, org_id: &str, actor: &str, action: &str, target: &str, outcome: &str, details: &str, now: i64) -> Result<String, String> {
    let last: Option<(String, String, String, String, String, String, String, String, i64, String)> = conn.query_row(
        "SELECT prev_hash, hash, org_id, actor, action, target, outcome, details, ts, '' FROM audit WHERE org_id = ?1 ORDER BY seq DESC LIMIT 1",
        params![org_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
    ).optional().map_err(|e| e.to_string())?;
    let prev = last.as_ref().map(|l| ChainedAuditRecord {
        fields: AuditFields { ts: l.8, org_id: l.2.clone(), actor: l.3.clone(), action: l.4.clone(), target: l.5.clone(), outcome: l.6.clone(), details: l.7.clone() },
        prev_hash: l.0.clone(), hash: l.1.clone(),
    });
    let record = audit_append_chain(prev.as_ref(), AuditFields { ts: now, org_id: org_id.into(), actor: actor.into(), action: action.into(), target: target.into(), outcome: outcome.into(), details: details.into() });
    conn.execute(
        "INSERT INTO audit(org_id, ts, actor, action, target, outcome, details, prev_hash, hash) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![record.fields.org_id, record.fields.ts, record.fields.actor, record.fields.action, record.fields.target, record.fields.outcome, record.fields.details, record.prev_hash, record.hash],
    ).map_err(|e| e.to_string())?;
    Ok(record.hash)
}

pub fn verify_org_audit(conn: &Connection, org_id: &str) -> Result<(), String> {
    let mut stmt = conn.prepare("SELECT ts, org_id, actor, action, target, outcome, details, prev_hash, hash FROM audit WHERE org_id = ?1 ORDER BY seq ASC").map_err(|e| e.to_string())?;
    let records = stmt.query_map(params![org_id], |r| Ok(ChainedAuditRecord {
        fields: AuditFields { ts: r.get(0)?, org_id: r.get(1)?, actor: r.get(2)?, action: r.get(3)?, target: r.get(4)?, outcome: r.get(5)?, details: r.get(6)? },
        prev_hash: r.get(7)?, hash: r.get(8)?,
    })).map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    if records.is_empty() { return Ok(()); }
    verify_chain(&records).map_err(|(i, why)| format!("Audit chain is broken at record {}: {why}", i + 1))
}

pub fn load_policy(conn: &Connection, org_id: &str, policy_id: &str) -> Result<Option<PolicyDocument>, String> {
    let json: Option<String> = conn.query_row("SELECT document_json FROM policies WHERE org_id = ?1 AND policy_id = ?2", params![org_id, policy_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
    match json { Some(j) => serde_json::from_str(&j).map(Some).map_err(|e| format!("Stored policy is invalid: {e}")), None => Ok(None) }
}

/// Device row used by API responses. Sensitive certificate material is never included.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceView {
    pub device_id: String,
    pub org_id: String,
    pub display_name: String,
    pub hostname: String,
    pub os: String,
    pub agent_version: String,
    pub enrolled_at: i64,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revoked_reason: Option<String>,
    pub policy_id: String,
    pub policy_version: i64,
    pub policy_hash: Option<String>,
    pub cert_not_after: i64,
    pub sensors: serde_json::Value,
    pub protected_paths: Vec<String>,
    pub compliance: serde_json::Value,
    pub online: bool,
}

pub fn list_devices(conn: &Connection, org_id: Option<&str>, now: i64, online_window_ms: i64) -> Result<Vec<DeviceView>, String> {
    let mut stmt = conn.prepare(
        "SELECT device_id, org_id, display_name, hostname, os, agent_version, enrolled_at, last_seen_at, revoked_at, revoked_reason, policy_id, policy_version, policy_hash, cert_not_after, sensors_json, protected_paths_json, compliance_json FROM devices WHERE (?1 IS NULL OR org_id = ?1) ORDER BY enrolled_at DESC"
    ).map_err(|e| e.to_string())?;
    let rows = stmt.query_map(params![org_id], |r| {
        let last: Option<i64> = r.get(7)?;
        let revoked: Option<i64> = r.get(8)?;
        let sensors_json: String = r.get(14)?;
        let paths_json: String = r.get(15)?;
        let compliance_json: Option<String> = r.get(16)?;
        Ok(DeviceView {
            device_id: r.get(0)?, org_id: r.get(1)?, display_name: r.get(2)?, hostname: r.get(3)?, os: r.get(4)?,
            agent_version: r.get(5)?, enrolled_at: r.get(6)?, last_seen_at: last, revoked_at: revoked,
            revoked_reason: r.get(9)?, policy_id: r.get(10)?, policy_version: r.get(11)?, policy_hash: r.get(12)?,
            cert_not_after: r.get(13)?,
            sensors: serde_json::from_str(&sensors_json).unwrap_or(serde_json::json!([])),
            protected_paths: serde_json::from_str(&paths_json).unwrap_or_default(),
            compliance: compliance_json.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or(serde_json::Value::Null),
            online: revoked.is_none() && last.map(|t| now - t <= online_window_ms).unwrap_or(false),
        })
    }).map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

pub fn ingest_events_and_correlate(conn: &Connection, org_id: &str, device_id: &str, events: &[CanonicalEvent], now: i64) -> Result<(usize, usize), String> {
    let mut inserted = 0usize;
    for e in events {
        let mut ev = e.clone();
        ev.device_id = Some(device_id.to_string());
        guardpilot_event_engine::validate(&ev).map_err(|err| format!("Rejected event {}: {err}", ev.event_id))?;
        let payload = serde_json::to_string(&ev).map_err(|e| e.to_string())?;
        let n = conn.execute(
            "INSERT OR IGNORE INTO events(event_id, org_id, device_id, timestamp, category, severity, classification, risk_score, title, payload_json, received_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![ev.event_id, org_id, device_id, ev.timestamp, ev.event_category, ev.severity, ev.classification, ev.risk_score, ev.title, payload, now],
        ).map_err(|e| e.to_string())?;
        inserted += n;
    }
    let incidents = refresh_correlation(conn, org_id, now)?;
    Ok((inserted, incidents))
}

/// Recompute cross-device incidents from stored events in the last 7 days. Existing incident status
/// and analyst notes are preserved on update.
pub fn refresh_correlation(conn: &Connection, org_id: &str, now: i64) -> Result<usize, String> {
    const WINDOW_MS: i64 = 7 * 24 * 3600 * 1000;
    let mut stmt = conn.prepare("SELECT payload_json FROM events WHERE org_id = ?1 AND timestamp >= ?2 ORDER BY timestamp DESC LIMIT 5000").map_err(|e| e.to_string())?;
    let events: Vec<CanonicalEvent> = stmt.query_map(params![org_id, now - WINDOW_MS], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?
        .filter_map(|row| row.ok().and_then(|j| serde_json::from_str::<CanonicalEvent>(&j).ok())).collect();
    let incidents = correlate_cross_device(&events, WINDOW_MS, now);
    for inc in &incidents {
        conn.execute(
            "INSERT INTO incidents(id, org_id, rule_id, title, summary, indicator_kind, indicator_value, severity, classification, status, event_count, first_seen, last_seen, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'open',?10,?11,?12,?13,?13) ON CONFLICT(id) DO UPDATE SET title=excluded.title, summary=excluded.summary, severity=excluded.severity, classification=excluded.classification, event_count=excluded.event_count, first_seen=MIN(incidents.first_seen, excluded.first_seen), last_seen=MAX(incidents.last_seen, excluded.last_seen), updated_at=excluded.updated_at",
            params![inc.id, org_id, inc.rule_id, inc.title, inc.summary, inc.indicator_kind, inc.indicator_value, inc.severity, inc.classification, inc.event_count, inc.first_seen, inc.last_seen, now],
        ).map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM incident_devices WHERE incident_id = ?1", params![inc.id]).map_err(|e| e.to_string())?;
        for d in &inc.devices {
            conn.execute("INSERT OR IGNORE INTO incident_devices(incident_id, device_id) VALUES (?1, ?2)", params![inc.id, d]).map_err(|e| e.to_string())?;
        }
        conn.execute("DELETE FROM incident_events WHERE incident_id = ?1", params![inc.id]).map_err(|e| e.to_string())?;
        for ev in &inc.event_ids {
            conn.execute("INSERT OR IGNORE INTO incident_events(incident_id, event_id) VALUES (?1, ?2)", params![inc.id, ev]).map_err(|e| e.to_string())?;
        }
    }
    Ok(incidents.len())
}

/// Compute a real overview from stored rows. No placeholder values.
pub fn overview(conn: &Connection, org_id: Option<&str>, now: i64) -> Result<serde_json::Value, String> {
    let online_window = 5 * 60 * 1000;
    let devices = list_devices(conn, org_id, now, online_window)?;
    let active: Vec<&DeviceView> = devices.iter().filter(|d| d.revoked_at.is_none()).collect();
    let online = active.iter().filter(|d| d.online).count();
    let total = active.len();
    let offline = total - online;
    let compliant = active.iter().filter(|d| d.compliance.get("compliant").and_then(|v| v.as_bool()) == Some(true)).count();
    let attention = active.iter().filter(|d| d.compliance.get("compliant").and_then(|v| v.as_bool()) != Some(true)).count();
    let protected_online = active.iter().filter(|d| d.online && d.compliance.get("compliant").and_then(|v| v.as_bool()) == Some(true)).count();
    let org_filter = org_id.unwrap_or("");
    let count = |sql: &str| -> i64 {
        if org_id.is_some() { conn.query_row(sql, params![org_filter], |r| r.get(0)).unwrap_or(0) }
        else { conn.query_row(&sql.replace(" AND org_id = ?1", ""), [], |r| r.get(0)).unwrap_or(0) }
    };
    let open_incidents = count("SELECT COUNT(*) FROM incidents WHERE status = 'open' AND org_id = ?1");
    let critical_incidents = count("SELECT COUNT(*) FROM incidents WHERE status = 'open' AND severity = 'critical' AND org_id = ?1");
    let pending_actions = count("SELECT COUNT(*) FROM actions WHERE status IN ('requested','approved') AND org_id = ?1");
    let events_24h = {
        if org_id.is_some() { conn.query_row("SELECT COUNT(*) FROM events WHERE org_id = ?1 AND timestamp >= ?2", params![org_filter, now - 86_400_000], |r| r.get(0)).unwrap_or(0) }
        else { conn.query_row("SELECT COUNT(*) FROM events WHERE timestamp >= ?1", params![now - 86_400_000], |r| r.get(0)).unwrap_or(0) }
    };
    let vulnerabilities: i64 = {
        if org_id.is_some() { conn.query_row("SELECT COUNT(*) FROM events WHERE org_id = ?1 AND category = 'vulnerability' AND timestamp >= ?2", params![org_filter, now - 30 * 86_400_000], |r| r.get(0)).unwrap_or(0) }
        else { conn.query_row("SELECT COUNT(*) FROM events WHERE category = 'vulnerability' AND timestamp >= ?1", params![now - 30 * 86_400_000], |r| r.get(0)).unwrap_or(0) }
    };
    let mut by_severity = serde_json::Map::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        let v: i64 = if org_id.is_some() {
            conn.query_row("SELECT COUNT(*) FROM events WHERE org_id = ?1 AND severity = ?2 AND timestamp >= ?3", params![org_filter, sev, now - 7 * 86_400_000], |r| r.get(0)).unwrap_or(0)
        } else {
            conn.query_row("SELECT COUNT(*) FROM events WHERE severity = ?1 AND timestamp >= ?2", params![sev, now - 7 * 86_400_000], |r| r.get(0)).unwrap_or(0)
        };
        by_severity.insert(sev.to_string(), serde_json::json!(v));
    }
    let mut trend = Vec::new();
    for day in (0..7).rev() {
        let start = now - (day + 1) * 86_400_000;
        let end = now - day * 86_400_000;
        // Label each rolling 24h bucket with the day it ends on, so the newest bucket is today.
        let day_label = chrono::DateTime::from_timestamp_millis(end).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
        let count: i64 = if org_id.is_some() {
            conn.query_row("SELECT COUNT(*) FROM events WHERE org_id = ?1 AND timestamp >= ?2 AND timestamp < ?3", params![org_filter, start, end], |r| r.get(0)).unwrap_or(0)
        } else {
            conn.query_row("SELECT COUNT(*) FROM events WHERE timestamp >= ?1 AND timestamp < ?2", params![start, end], |r| r.get(0)).unwrap_or(0)
        };
        trend.push(serde_json::json!({"day": day_label, "events": count}));
    }
    Ok(serde_json::json!({
        "generated_at": now,
        "endpoints": {"total": total, "online": online, "offline": offline, "protected": protected_online, "requiring_attention": attention, "compliant": compliant, "revoked": devices.len() - total},
        "open_incidents": open_incidents, "critical_incidents": critical_incidents, "vulnerabilities": vulnerabilities,
        "pending_actions": pending_actions, "events_24h": events_24h, "events_by_severity_7d": by_severity, "event_trend_7d": trend,
        "policy_compliance": {"compliant": compliant, "non_compliant": attention, "unreported": active.iter().filter(|d| d.compliance.is_null()).count()},
        "online_window_seconds": online_window / 1000,
    }))
}

/// Group flat row maps by key; used by audit export helpers and tests.
pub fn count_by(rows: &[BTreeMap<String, String>], key: &str) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for r in rows { if let Some(v) = r.get(key) { *out.entry(v.clone()).or_insert(0) += 1; } }
    out
}

pub fn policy_hash_of(doc: &PolicyDocument) -> Result<String, String> { policy_hash(doc) }

pub fn genesis() -> &'static str { GENESIS_HASH }
