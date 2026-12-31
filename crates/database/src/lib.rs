//! SQLite persistence for GuardPilot. All data stays on the local device.

use guardpilot_core::models::Finding;
use guardpilot_core::intel::{self, VerifiedFeed};
use guardpilot_core::models::*;
use guardpilot_core::risk::risk_level;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone)]
pub struct Db {
    pub pool: SqlitePool,
    pub recovery_notice: Option<String>,
    pub path: PathBuf,
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

async fn connect_and_migrate(path: &Path) -> Result<SqlitePool, sqlx::Error> {
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.to_string_lossy().replace('\\', "/")))
        .unwrap_or_else(|_| SqliteConnectOptions::new().filename(path))
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(5).connect_with(opts).await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    let check: String = sqlx::query_scalar("PRAGMA quick_check").fetch_one(&pool).await?;
    if !check.eq_ignore_ascii_case("ok") {
        pool.close().await;
        return Err(sqlx::Error::Protocol(format!("database quick_check failed: {check}")));
    }
    Ok(pool)
}

impl Db {
    /// Open the local database. If the file is corrupt, it is moved aside with a
    /// timestamped name and a fresh database is created. The moved file is kept
    /// for the user; GuardPilot never deletes it.
    pub async fn open(path: impl AsRef<Path>) -> Result<Db, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Could not create the data folder: {e}"))?;
        }
        match connect_and_migrate(&path).await {
            Ok(pool) => Ok(Db { pool, recovery_notice: None, path }),
            Err(first_error) => {
                let stamp = now_ms();
                let backup = path.with_extension(format!("corrupt-{stamp}.db"));
                let mut moved_any = false;
                for suffix in ["", "-wal", "-shm"] {
                    let src = PathBuf::from(format!("{}{}", path.to_string_lossy(), suffix));
                    if src.exists() {
                        let dst = PathBuf::from(format!("{}{}", backup.to_string_lossy(), suffix));
                        if let Err(e) = std::fs::rename(&src, &dst) {
                            return Err(format!("The database could not be opened ({first_error}) and could not be moved aside: {e}"));
                        }
                        moved_any = true;
                    }
                }
                if !moved_any {
                    return Err(format!("Could not open the local database: {first_error}"));
                }
                let pool = connect_and_migrate(&path).await.map_err(|e| format!("Could not create a new database after moving a corrupt one aside: {e}"))?;
                let notice = format!(
                    "The previous local database could not be opened. It was kept as {} and a new empty database was created. Earlier history is not in the new database.",
                    backup.to_string_lossy()
                );
                Ok(Db { pool, recovery_notice: Some(notice), path })
            }
        }
    }

    pub async fn quick_check(&self) -> Result<String, String> {
        let result: String = sqlx::query_scalar("PRAGMA quick_check").fetch_one(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(result)
    }

    // ---------------------------------------------------------------- meta & audit

    pub async fn get_meta(&self, key: &str) -> Option<String> {
        sqlx::query_scalar::<_, String>("SELECT value FROM meta WHERE key = ?").bind(key).fetch_optional(&self.pool).await.ok().flatten()
    }

    pub async fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        sqlx::query("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key).bind(value).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn get_setting(&self, key: &str, default: &str) -> String {
        sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = ?").bind(key).fetch_optional(&self.pool).await.ok().flatten().unwrap_or_else(|| default.to_string())
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        sqlx::query("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key).bind(value).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn audit(&self, action: &str, target: &str, outcome: &str, details: &str) {
        let _ = sqlx::query("INSERT INTO audit_log(id,ts,actor,action,target,outcome,details) VALUES(?,?,?,?,?,?,?)")
            .bind(new_id()).bind(now_ms()).bind("local-user").bind(action).bind(target).bind(outcome).bind(details)
            .execute(&self.pool).await;
    }

    pub async fn list_audit(&self, limit: i64) -> Vec<AuditRow> {
        let rows = sqlx::query("SELECT id,ts,actor,action,target,outcome,details FROM audit_log ORDER BY ts DESC LIMIT ?")
            .bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter()
            .map(|r| AuditRow {
                id: gs(r, "id"), ts: gi(r, "ts"), actor: gs(r, "actor"), action: gs(r, "action"),
                target: gs(r, "target"), outcome: gs(r, "outcome"), details: gs(r, "details"),
            })
            .collect()
    }

    // ---------------------------------------------------------------- events

    pub async fn record_info_event(
        &self, module: &str, event_type: &str, severity: &str, title: &str, summary: &str,
        pid: Option<u32>, process_name: Option<&str>, executable_path: Option<&str>,
        file_path: Option<&str>, file_hash: Option<&str>, evidence: &[EvidenceItem],
    ) -> Result<String, String> {
        let id = new_id();
        let now = now_ms();
        sqlx::query("INSERT INTO security_events(id,ts,module,event_type,severity,classification,title,summary,pid,process_name,executable_path,file_path,file_hash,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&id).bind(now).bind(module).bind(event_type).bind(severity).bind("NORMAL").bind(title).bind(summary)
            .bind(pid.map(|p| p as i64)).bind(process_name).bind(executable_path).bind(file_path).bind(file_hash)
            .bind(serde_json::to_string(evidence).unwrap_or_else(|_| "[]".into())).bind(now)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(id)
    }

    fn event_from_row(r: &sqlx::sqlite::SqliteRow) -> SecurityEventRow {
        let evidence: Vec<EvidenceItem> = serde_json::from_str(&gs(r, "evidence_json")).unwrap_or_default();
        SecurityEventRow {
            id: gs(r, "id"), ts: gi(r, "ts"), module: gs(r, "module"), event_type: gs(r, "event_type"),
            severity: gs(r, "severity"), classification: gs(r, "classification"), title: gs(r, "title"), summary: gs(r, "summary"),
            pid: gi_opt(r, "pid").map(|v| v as u32), process_name: gos(r, "process_name"), executable_path: gos(r, "executable_path"),
            remote_ip: gos(r, "remote_ip"), remote_domain: gos(r, "remote_domain"), remote_port: gi_opt(r, "remote_port").map(|v| v as u16),
            local_port: gi_opt(r, "local_port").map(|v| v as u16), protocol: gos(r, "protocol"), direction: gos(r, "direction"),
            file_path: gos(r, "file_path"), file_hash: gos(r, "file_hash"), rule_id: gos(r, "rule_id"),
            risk_score: gi(r, "risk_score").clamp(0, 100) as u8, confidence: gi(r, "confidence").clamp(0, 100) as u8,
            alert_id: gos(r, "alert_id"), evidence,
        }
    }

    const EVENT_COLS: &'static str = "id,ts,module,event_type,severity,classification,title,summary,pid,process_name,executable_path,remote_ip,remote_domain,remote_port,local_port,protocol,direction,file_path,file_hash,rule_id,risk_score,confidence,alert_id,evidence_json";

    pub async fn get_event(&self, id: &str) -> Option<SecurityEventRow> {
        let r = sqlx::query(&format!("SELECT {} FROM security_events WHERE id = ?", Self::EVENT_COLS)).bind(id).fetch_optional(&self.pool).await.ok().flatten()?;
        Some(Self::event_from_row(&r))
    }

    pub async fn recent_events(&self, limit: i64) -> Vec<SecurityEventRow> {
        let rows = sqlx::query(&format!("SELECT {} FROM security_events ORDER BY ts DESC LIMIT ?", Self::EVENT_COLS)).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::event_from_row).collect()
    }

    /// Timeline query with optional module, severity, classification, process and time filters.
    pub async fn list_events(
        &self, module: Option<&str>, severity: Option<&str>, classification: Option<&str>,
        search: Option<&str>, from: i64, to: i64, limit: i64, offset: i64,
    ) -> (Vec<SecurityEventRow>, i64) {
        let like = search.map(|s| format!("%{}%", s.replace('%', "").replace('_', "")));
        let where_sql = "WHERE (?1 IS NULL OR module = ?1) AND (?2 IS NULL OR severity = ?2) AND (?3 IS NULL OR classification = ?3) AND (?4 IS NULL OR process_name LIKE ?4 OR title LIKE ?4) AND ts >= ?5 AND ts <= ?6";
        let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM security_events {where_sql}"))
            .bind(module).bind(severity).bind(classification).bind(&like).bind(from).bind(to)
            .fetch_one(&self.pool).await.unwrap_or(0);
        let rows = sqlx::query(&format!("SELECT {} FROM security_events {where_sql} ORDER BY ts DESC LIMIT ?7 OFFSET ?8", Self::EVENT_COLS))
            .bind(module).bind(severity).bind(classification).bind(&like).bind(from).bind(to).bind(limit).bind(offset)
            .fetch_all(&self.pool).await.unwrap_or_default();
        (rows.iter().map(Self::event_from_row).collect(), total)
    }

    pub async fn count_events_since(&self, since: i64) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_events WHERE ts >= ?").bind(since).fetch_one(&self.pool).await.unwrap_or(0)
    }

    /// 5-minute activity buckets for the last 60 minutes: (bucket_start, normal, suspicious, malicious).
    pub async fn activity_buckets(&self, start: i64, bucket_ms: i64, count: usize) -> Vec<(i64, i64, i64, i64)> {
        let rows = sqlx::query(
            "SELECT ((ts - ?1) / ?2) AS bucket, \
             SUM(CASE WHEN classification = 'NORMAL' THEN 1 ELSE 0 END) AS normal, \
             SUM(CASE WHEN classification = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious, \
             SUM(CASE WHEN classification = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious \
             FROM security_events WHERE ts >= ?1 GROUP BY bucket",
        ).bind(start).bind(bucket_ms).fetch_all(&self.pool).await.unwrap_or_default();
        let mut buckets = vec![(0i64, 0i64, 0i64, 0i64); count];
        for r in rows {
            let idx = gi(&r, "bucket");
            if idx >= 0 && (idx as usize) < count {
                buckets[idx as usize] = (start + idx * bucket_ms, gi(&r, "normal"), gi(&r, "suspicious"), gi(&r, "malicious"));
            }
        }
        for (i, b) in buckets.iter_mut().enumerate() {
            if b.0 == 0 {
                b.0 = start + i as i64 * bucket_ms;
            }
        }
        buckets
    }

    // ---------------------------------------------------------------- alerts

    fn alert_from_row(r: &sqlx::sqlite::SqliteRow) -> AlertRow {
        let explanation: AlertExplanation = serde_json::from_str(&gs(r, "explanation_json")).unwrap_or_default();
        let risk = gi(r, "risk_score").clamp(0, 100) as u8;
        AlertRow {
            id: gs(r, "id"), event_id: gs(r, "event_id"), rule_id: gs(r, "rule_id"), title: gs(r, "title"), category: gs(r, "category"),
            severity: gs(r, "severity"), classification: gs(r, "classification"), risk_score: risk, confidence: gi(r, "confidence").clamp(0, 100) as u8,
            status: gs(r, "status"), feedback: gos(r, "feedback"), explanation, process_name: gos(r, "process_name"),
            executable_path: gos(r, "executable_path"), remote_ip: gos(r, "remote_ip"), file_path: gos(r, "file_path"),
            created_at: gi(r, "created_at"), last_seen: gi(r, "last_seen"), occurrences: gi(r, "occurrences").max(0) as u32,
            risk_level: risk_level(risk).to_string(), event: None,
            recommended_action: gos(r, "recommended_action"), recommended_target: gos(r, "recommended_target"),
        }
    }

    const ALERT_COLS: &'static str = "id,event_id,rule_id,title,category,severity,classification,risk_score,confidence,status,feedback,explanation_json,dedup_key,recommended_action,recommended_target,process_name,executable_path,remote_ip,file_path,created_at,last_seen,occurrences";

    async fn attach_event(&self, mut alert: AlertRow) -> AlertRow {
        alert.event = self.get_event(&alert.event_id).await;
        alert
    }

    pub async fn get_alert(&self, id: &str) -> Option<AlertRow> {
        let r = sqlx::query(&format!("SELECT {} FROM alerts WHERE id = ?", Self::ALERT_COLS)).bind(id).fetch_optional(&self.pool).await.ok().flatten()?;
        Some(self.attach_event(Self::alert_from_row(&r)).await)
    }

    fn alert_status_clause(status: &str) -> &'static str {
        match status {
            "open" => "status = 'open'",
            "investigating" => "status = 'investigating'",
            "closed" => "status IN ('resolved','false_positive')",
            _ => "1 = 1",
        }
    }

    pub async fn list_alerts(&self, status: &str, limit: i64) -> Vec<AlertRow> {
        let rows = sqlx::query(&format!(
            "SELECT {} FROM alerts WHERE {} ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC LIMIT ?",
            Self::ALERT_COLS, Self::alert_status_clause(status)
        )).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        let mut out = Vec::new();
        for r in rows {
            out.push(self.attach_event(Self::alert_from_row(&r)).await);
        }
        out
    }

    pub async fn open_alerts(&self) -> Vec<AlertRow> {
        self.list_alerts("open", 500).await
    }

    pub async fn alerts_since(&self, since: i64) -> Vec<AlertRow> {
        let rows = sqlx::query(&format!("SELECT {} FROM alerts WHERE last_seen >= ? ORDER BY last_seen DESC", Self::ALERT_COLS)).bind(since).fetch_all(&self.pool).await.unwrap_or_default();
        let mut out = Vec::new();
        for r in rows {
            out.push(self.attach_event(Self::alert_from_row(&r)).await);
        }
        out
    }

    /// Record a rule finding. If the same rule and dedup key fired within the
    /// suppression window (6 hours) and the alert is still open, only the
    /// occurrence counter and last-seen time change. No duplicate alert is made.
    pub async fn record_finding(&self, f: &Finding, now: i64) -> Result<(AlertRow, bool), String> {
        let window_start = now - 6 * 3600 * 1000;
        let existing = sqlx::query(&format!(
            "SELECT {} FROM alerts WHERE rule_id = ? AND dedup_key = ? AND status NOT IN ('resolved','false_positive') AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
            Self::ALERT_COLS
        )).bind(&f.rule_id).bind(&f.dedup_key).bind(window_start).fetch_optional(&self.pool).await.map_err(|e| e.to_string())?;
        if let Some(r) = existing {
            let id = gs(&r, "id");
            sqlx::query("UPDATE alerts SET occurrences = occurrences + 1, last_seen = ?, explanation_json = ?, risk_score = ?, confidence = ? WHERE id = ?")
                .bind(now).bind(serde_json::to_string(&f.explanation).unwrap_or_else(|_| "{}".into())).bind(f.risk_score as i64).bind(f.confidence as i64).bind(&id)
                .execute(&self.pool).await.map_err(|e| e.to_string())?;
            let updated = self.get_alert(&id).await.ok_or_else(|| "The deduplicated alert disappeared.".to_string())?;
            return Ok((updated, false));
        }

        let event_id = new_id();
        let alert_id = new_id();
        let evidence_json = serde_json::to_string(&f.explanation.technical_details).unwrap_or_else(|_| "[]".into());
        let explanation_json = serde_json::to_string(&f.explanation).unwrap_or_else(|_| "{}".into());
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("INSERT INTO security_events(id,ts,module,event_type,severity,classification,title,summary,pid,process_name,executable_path,remote_ip,remote_domain,rule_id,risk_score,confidence,alert_id,evidence_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&event_id).bind(now).bind(&f.module).bind(&f.event_type).bind(&f.severity).bind(&f.classification).bind(&f.event_title).bind(&f.event_summary)
            .bind(f.pid.map(|p| p as i64)).bind(&f.process_name).bind(&f.executable_path).bind(&f.remote_ip).bind(&f.remote_domain)
            .bind(&f.rule_id).bind(f.risk_score as i64).bind(f.confidence as i64).bind(&alert_id).bind(&evidence_json).bind(now)
            .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        sqlx::query("INSERT INTO alerts(id,event_id,rule_id,title,category,severity,classification,risk_score,confidence,status,explanation_json,dedup_key,recommended_action,recommended_target,process_name,executable_path,remote_ip,file_path,created_at,last_seen,occurrences) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&alert_id).bind(&event_id).bind(&f.rule_id).bind(&f.title).bind(&f.category).bind(&f.severity).bind(&f.classification)
            .bind(f.risk_score as i64).bind(f.confidence as i64).bind("open").bind(&explanation_json).bind(&f.dedup_key)
            .bind(&f.action_kind).bind(&f.action_target).bind(&f.process_name).bind(&f.executable_path).bind(&f.remote_ip).bind(&f.file_path)
            .bind(now).bind(now).bind(1i64)
            .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let alert = self.get_alert(&alert_id).await.ok_or_else(|| "The new alert could not be read back.".to_string())?;
        Ok((alert, true))
    }

    pub async fn set_alert_status(&self, id: &str, status: &str) -> Result<(), String> {
        if !matches!(status, "open" | "investigating" | "resolved") {
            return Err("Unsupported alert status.".into());
        }
        sqlx::query("UPDATE alerts SET status = ? WHERE id = ?").bind(status).bind(id).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Apply user feedback without letting it override a high-confidence malicious detection.
    /// Returns (updated alert, message).
    pub async fn apply_feedback(&self, id: &str, feedback: &str, now: i64) -> Result<(AlertRow, String), String> {
        if !matches!(feedback, "expected" | "false_positive" | "unknown" | "needs_investigation") {
            return Err("Unsupported feedback value.".into());
        }
        let alert = self.get_alert(id).await.ok_or_else(|| "Alert not found.".to_string())?;
        let high_confidence_malicious = alert.classification == "MALICIOUS" && alert.confidence >= 90;
        let message: String;
        let new_status: Option<&str> = match feedback {
            "expected" | "false_positive" => {
                if high_confidence_malicious {
                    message = "Feedback saved. This alert remains active because it matches local threat intelligence with high confidence. Review the intelligence source before you suppress it.".into();
                    None
                } else {
                    message = "Feedback saved. The alert was closed as a false positive and will not create new alerts for the same activity for six hours.".into();
                    Some("false_positive")
                }
            }
            "needs_investigation" => {
                message = "Feedback saved. The alert is marked as investigating.".into();
                Some("investigating")
            }
            _ => {
                message = "Feedback saved. The alert stays open until you resolve it or mark it as a false positive.".into();
                None
            }
        };
        sqlx::query("UPDATE alerts SET feedback = ?, feedback_at = ?, status = COALESCE(?, status) WHERE id = ?")
            .bind(feedback).bind(now).bind(new_status).bind(id).execute(&self.pool).await.map_err(|e| e.to_string())?;
        let updated = self.get_alert(id).await.ok_or_else(|| "Alert not found after feedback.".to_string())?;
        Ok((updated, message))
    }

    pub async fn alert_counts(&self) -> (i64, i64, i64, i64) {
        let rows = sqlx::query("SELECT severity, COUNT(*) AS c FROM alerts WHERE status IN ('open','investigating') GROUP BY severity").fetch_all(&self.pool).await.unwrap_or_default();
        let (mut total, mut critical, mut high, mut medium) = (0, 0, 0, 0);
        for r in rows {
            let c = gi(&r, "c");
            total += c;
            match gs(&r, "severity").as_str() {
                "critical" => critical += c,
                "high" => high += c,
                "medium" => medium += c,
                _ => {}
            }
        }
        (total, critical, high, medium)
    }

    pub async fn count_malicious_alerts(&self) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts WHERE classification = 'MALICIOUS'").fetch_one(&self.pool).await.unwrap_or(0)
    }

    pub async fn count_resolved_since(&self, since: i64) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM alerts WHERE status IN ('resolved','false_positive') AND last_seen >= ?").bind(since).fetch_one(&self.pool).await.unwrap_or(0)
    }

    // ---------------------------------------------------------------- connections

    pub fn connection_from_row(r: &sqlx::sqlite::SqliteRow) -> ConnectionRow {
        ConnectionRow {
            id: gs(r, "id"), first_seen: gi(r, "first_seen"), last_seen: gi(r, "last_seen"), pid: gi(r, "pid").max(0) as u32,
            process_name: gs(r, "process_name"), executable_path: gos(r, "executable_path"), executable_hash: gos(r, "executable_hash"),
            signature_status: gs(r, "signature_status"), remote_ip: gos(r, "remote_ip"), remote_domain: gos(r, "remote_domain"),
            remote_port: gi_opt(r, "remote_port").map(|v| v as u16), local_port: gi_opt(r, "local_port").map(|v| v as u16),
            protocol: gs(r, "protocol"), direction: gs(r, "direction"), state: gs(r, "state"),
            bytes_sent: gi_opt(r, "bytes_sent").map(|v| v.max(0) as u64), bytes_recv: gi_opt(r, "bytes_recv").map(|v| v.max(0) as u64),
            classification: gs(r, "classification"), risk_score: gi(r, "risk_score").clamp(0, 100) as u8,
            confidence: gi(r, "confidence").clamp(0, 100) as u8, explanation: gs(r, "explanation"), is_active: gi(r, "is_active") != 0,
            alert_id: gos(r, "alert_id"),
        }
    }

    const CONN_COLS: &'static str = "id,first_seen,last_seen,pid,process_name,executable_path,executable_hash,signature_status,remote_ip,remote_domain,remote_port,local_port,protocol,direction,state,bytes_sent,bytes_recv,classification,risk_score,confidence,explanation,is_active,alert_id";

    pub async fn insert_connection(&self, c: &ConnectionRow) -> Result<(), String> {
        sqlx::query("INSERT INTO connections(id,first_seen,last_seen,pid,process_name,executable_path,executable_hash,signature_status,remote_ip,remote_domain,remote_port,local_port,protocol,direction,state,bytes_sent,bytes_recv,classification,risk_score,confidence,explanation,is_active,alert_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(&c.id).bind(c.first_seen).bind(c.last_seen).bind(c.pid as i64).bind(&c.process_name).bind(&c.executable_path).bind(&c.executable_hash).bind(&c.signature_status)
            .bind(&c.remote_ip).bind(&c.remote_domain).bind(c.remote_port.map(|p| p as i64)).bind(c.local_port.map(|p| p as i64)).bind(&c.protocol).bind(&c.direction).bind(&c.state)
            .bind(c.bytes_sent.map(|v| v as i64)).bind(c.bytes_recv.map(|v| v as i64)).bind(&c.classification).bind(c.risk_score as i64).bind(c.confidence as i64).bind(&c.explanation).bind(if c.is_active { 1i64 } else { 0i64 }).bind(&c.alert_id)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn touch_connection(&self, id: &str, now: i64, state: &str) {
        let _ = sqlx::query("UPDATE connections SET last_seen = ?, state = ? WHERE id = ?").bind(now).bind(state).bind(id).execute(&self.pool).await;
    }

    pub async fn mark_connections_inactive(&self, ids: &[String]) {
        for id in ids {
            let _ = sqlx::query("UPDATE connections SET is_active = 0 WHERE id = ?").bind(id).execute(&self.pool).await;
        }
    }

    pub async fn mark_all_connections_inactive(&self) {
        let _ = sqlx::query("UPDATE connections SET is_active = 0 WHERE is_active = 1").execute(&self.pool).await;
    }

    pub async fn set_connection_finding(&self, id: &str, classification: &str, risk: u8, confidence: u8, explanation: &str, alert_id: Option<&str>) -> Result<(), String> {
        sqlx::query("UPDATE connections SET classification = ?, risk_score = ?, confidence = ?, explanation = ?, alert_id = ? WHERE id = ?")
            .bind(classification).bind(risk as i64).bind(confidence as i64).bind(explanation).bind(alert_id).bind(id)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn get_connection(&self, id: &str) -> Option<ConnectionRow> {
        let r = sqlx::query(&format!("SELECT {} FROM connections WHERE id = ?", Self::CONN_COLS)).bind(id).fetch_optional(&self.pool).await.ok().flatten()?;
        Some(Self::connection_from_row(&r))
    }

    pub async fn list_connections(&self, filter: &str, search: Option<&str>, limit: i64) -> Vec<ConnectionRow> {
        let class_clause = match filter {
            "normal" => "AND classification = 'NORMAL'",
            "suspicious" => "AND classification = 'SUSPICIOUS'",
            "malicious" => "AND classification = 'MALICIOUS'",
            "unknown" => "AND classification = 'UNKNOWN'",
            "flagged" => "AND classification IN ('SUSPICIOUS','MALICIOUS')",
            "incoming" => "AND direction = 'inbound'",
            "outgoing" => "AND direction = 'outbound'",
            _ => "",
        };
        let like = search.map(|s| format!("%{}%", s.replace('%', "").replace('_', "")));
        let sql = format!(
            "SELECT {} FROM connections WHERE is_active = 1 {} AND (?1 IS NULL OR process_name LIKE ?1 OR remote_ip LIKE ?1 OR remote_domain LIKE ?1 OR executable_path LIKE ?1) ORDER BY CASE classification WHEN 'MALICIOUS' THEN 0 WHEN 'SUSPICIOUS' THEN 1 WHEN 'UNKNOWN' THEN 2 ELSE 3 END, risk_score DESC, last_seen DESC LIMIT ?2",
            Self::CONN_COLS, class_clause
        );
        let rows = sqlx::query(&sql).bind(&like).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::connection_from_row).collect()
    }

    pub async fn active_connections(&self) -> Vec<ConnectionRow> {
        let rows = sqlx::query(&format!("SELECT {} FROM connections WHERE is_active = 1 ORDER BY risk_score DESC, last_seen DESC", Self::CONN_COLS)).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::connection_from_row).collect()
    }

    pub async fn connection_stats(&self) -> (i64, i64) {
        let r = sqlx::query("SELECT COUNT(*) AS total, COALESCE(SUM(CASE WHEN classification IN ('SUSPICIOUS','MALICIOUS') THEN 1 ELSE 0 END),0) AS flagged FROM connections WHERE is_active = 1").fetch_one(&self.pool).await;
        match r {
            Ok(row) => (gi(&row, "total"), gi(&row, "flagged")),
            Err(_) => (0, 0),
        }
    }

    pub async fn top_traffic_apps(&self, limit: i64) -> Vec<AppTraffic> {
        let rows = sqlx::query(
            "SELECT process_name, MAX(executable_path) AS executable_path, COUNT(DISTINCT COALESCE(remote_ip,'') || ':' || COALESCE(remote_port,0)) AS destinations, COUNT(*) AS connections, SUM(CASE WHEN classification IN ('SUSPICIOUS','MALICIOUS') THEN 1 ELSE 0 END) AS flagged, COALESCE(MAX(risk_score),0) AS max_risk \
             FROM connections WHERE is_active = 1 AND direction != 'listening' GROUP BY process_name ORDER BY flagged DESC, connections DESC LIMIT ?"
        ).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| AppTraffic {
            process_name: gs(r, "process_name"), executable_path: gos(r, "executable_path"), destinations: gi(r, "destinations"), connections: gi(r, "connections"), flagged: gi(r, "flagged"), max_risk: gi(r, "max_risk").clamp(0, 100) as u8,
        }).collect()
    }

    // ---------------------------------------------------------------- apps & processes

    pub async fn mark_running_apps_offline(&self) {
        let _ = sqlx::query("UPDATE apps SET is_running = 0 WHERE source = 'running'").execute(&self.pool).await;
    }

    pub async fn upsert_running_app(&self, id: &str, name: &str, exe: &str, publisher: Option<&str>, version: Option<&str>, signature: &str, sha256: Option<&str>, now: i64) -> Result<(), String> {
        sqlx::query("INSERT INTO apps(id,name,executable_path,publisher,version,signature_status,sha256,source,first_seen,last_seen,is_running,blocked,last_risk,last_classification) VALUES(?,?,?,?,?,?,?,?,?,?,1,0,0,'NORMAL') \
                     ON CONFLICT(executable_path) WHERE executable_path IS NOT NULL DO UPDATE SET name=excluded.name, publisher=COALESCE(excluded.publisher, apps.publisher), version=COALESCE(excluded.version, apps.version), signature_status=excluded.signature_status, sha256=COALESCE(excluded.sha256, apps.sha256), last_seen=excluded.last_seen, is_running=1")
            .bind(id).bind(name).bind(exe).bind(publisher).bind(version).bind(signature).bind(sha256).bind("running").bind(now).bind(now)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn upsert_installed_app(&self, id: &str, name: &str, version: Option<&str>, publisher: Option<&str>, now: i64) -> Result<(), String> {
        sqlx::query("INSERT INTO apps(id,name,executable_path,publisher,version,signature_status,sha256,source,first_seen,last_seen,is_running,blocked,last_risk,last_classification) VALUES(?,?,NULL,?,?,'unknown',NULL,'installed',?,?,0,0,0,'NORMAL') \
                     ON CONFLICT(id) DO UPDATE SET name=excluded.name, publisher=COALESCE(excluded.publisher, apps.publisher), version=COALESCE(excluded.version, apps.version), last_seen=excluded.last_seen")
            .bind(id).bind(name).bind(publisher).bind(version).bind(now).bind(now)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn set_app_running(&self, exe: &str, running: bool) {
        let _ = sqlx::query("UPDATE apps SET is_running = ? WHERE executable_path = ?").bind(if running { 1i64 } else { 0i64 }).bind(exe).execute(&self.pool).await;
    }

    pub async fn remove_missing_installed_apps(&self, scan_started_at: i64) {
        let _ = sqlx::query("DELETE FROM apps WHERE source = 'installed' AND last_seen < ?").bind(scan_started_at).execute(&self.pool).await;
    }

    pub async fn update_app_risk(&self, exe: Option<&str>, risk: u8, classification: &str) {
        if let Some(path) = exe {
            let _ = sqlx::query("UPDATE apps SET last_risk = ?, last_classification = ? WHERE executable_path = ? AND last_risk <= ?")
                .bind(risk as i64).bind(classification).bind(path).bind(risk as i64).execute(&self.pool).await;
        }
    }

    pub async fn set_app_blocked(&self, exe: &str, blocked: bool) {
        let _ = sqlx::query("UPDATE apps SET blocked = ? WHERE executable_path = ?").bind(if blocked { 1i64 } else { 0i64 }).bind(exe).execute(&self.pool).await;
    }

    const APP_SELECT: &'static str = "SELECT a.id,a.name,a.executable_path,a.publisher,a.version,a.signature_status,a.sha256,a.source,a.first_seen,a.last_seen,a.is_running,a.blocked,a.last_risk,a.last_classification,(SELECT COUNT(*) FROM connections c WHERE c.is_active = 1 AND ((a.executable_path IS NOT NULL AND c.executable_path = a.executable_path) OR (a.source = 'installed' AND c.process_name LIKE a.name || '%'))) AS active_connections FROM apps a";

    fn app_from_row(r: &sqlx::sqlite::SqliteRow) -> AppRow {
        AppRow {
            id: gs(r, "id"), name: gs(r, "name"), executable_path: gos(r, "executable_path"), publisher: gos(r, "publisher"), version: gos(r, "version"),
            signature_status: gs(r, "signature_status"), sha256: gos(r, "sha256"), source: gs(r, "source"), first_seen: gi(r, "first_seen"), last_seen: gi(r, "last_seen"),
            is_running: gi(r, "is_running") != 0, blocked: gi(r, "blocked") != 0, last_risk: gi(r, "last_risk").clamp(0, 100) as u8,
            last_classification: gs(r, "last_classification"), active_connections: gi(r, "active_connections"),
        }
    }

    pub async fn list_apps(&self, filter: &str, search: Option<&str>, limit: i64) -> Vec<AppRow> {
        let filter_clause = match filter {
            "running" => "AND a.is_running = 1",
            "installed" => "AND a.source = 'installed'",
            "blocked" => "AND a.blocked = 1",
            "flagged" => "AND a.last_classification IN ('SUSPICIOUS','MALICIOUS')",
            _ => "",
        };
        let like = search.map(|s| format!("%{}%", s.replace('%', "").replace('_', "")));
        let sql = format!("{} WHERE 1 = 1 {} AND (?1 IS NULL OR a.name LIKE ?1 OR a.executable_path LIKE ?1 OR a.publisher LIKE ?1) ORDER BY (a.last_risk > 0) DESC, a.is_running DESC, a.name COLLATE NOCASE ASC LIMIT ?2", Self::APP_SELECT, filter_clause);
        let rows = sqlx::query(&sql).bind(&like).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::app_from_row).collect()
    }

    pub async fn get_app(&self, id: &str) -> Option<AppRow> {
        let rows = sqlx::query(&format!("{} WHERE a.id = ?", Self::APP_SELECT)).bind(id).fetch_all(&self.pool).await.ok()?;
        rows.first().map(Self::app_from_row)
    }

    pub async fn apps_for_vuln_matching(&self) -> Vec<(String, Option<String>, Option<String>)> {
        let rows = sqlx::query("SELECT name, version, publisher FROM apps WHERE source = 'installed'").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| (gs(r, "name"), gos(r, "version"), gos(r, "publisher"))).collect()
    }

    pub async fn app_stats(&self) -> (i64, i64, i64, i64) {
        let running: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE is_running = 1").fetch_one(&self.pool).await.unwrap_or(0);
        let installed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE source = 'installed'").fetch_one(&self.pool).await.unwrap_or(0);
        let new_24h: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE first_seen >= ?").bind(now_ms() - 86_400_000).fetch_one(&self.pool).await.unwrap_or(0);
        let unsigned_user: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM apps WHERE is_running = 1 AND signature_status NOT IN ('valid') AND executable_path IS NOT NULL").fetch_one(&self.pool).await.unwrap_or(0);
        (running, installed, new_24h, unsigned_user)
    }

    pub async fn insert_process(&self, p: &ProcessRecord) -> Result<(), String> {
        sqlx::query("INSERT INTO processes(id,pid,name,executable_path,exe_hash,signature_status,parent_pid,parent_name,command_line,started_at,ended_at,is_running) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(id) DO UPDATE SET is_running=1, ended_at=NULL")
            .bind(&p.id).bind(p.pid as i64).bind(&p.name).bind(&p.executable_path).bind(&p.exe_hash).bind(&p.signature_status)
            .bind(p.parent_pid.map(|v| v as i64)).bind(&p.parent_name).bind(&p.command_line).bind(p.started_at).bind(p.ended_at).bind(if p.is_running { 1i64 } else { 0i64 })
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn mark_process_ended(&self, id: &str, ended_at: i64) {
        let _ = sqlx::query("UPDATE processes SET is_running = 0, ended_at = ? WHERE id = ?").bind(ended_at).bind(id).execute(&self.pool).await;
    }

    pub async fn mark_all_processes_offline(&self) {
        let _ = sqlx::query("UPDATE processes SET is_running = 0, ended_at = ? WHERE is_running = 1").bind(now_ms()).execute(&self.pool).await;
    }

    pub fn process_from_row(r: &sqlx::sqlite::SqliteRow) -> ProcessRecord {
        ProcessRecord {
            id: gs(r, "id"), pid: gi(r, "pid").max(0) as u32, name: gs(r, "name"), executable_path: gos(r, "executable_path"), exe_hash: gos(r, "exe_hash"),
            signature_status: gs(r, "signature_status"), parent_pid: gi_opt(r, "parent_pid").map(|v| v as u32), parent_name: gos(r, "parent_name"),
            command_line: gos(r, "command_line"), started_at: gi(r, "started_at"), ended_at: gi_opt(r, "ended_at"), is_running: gi(r, "is_running") != 0,
        }
    }

    pub async fn list_processes(&self, running_only: bool, limit: i64) -> Vec<ProcessRecord> {
        let sql = if running_only {
            "SELECT id,pid,name,executable_path,exe_hash,signature_status,parent_pid,parent_name,command_line,started_at,ended_at,is_running FROM processes WHERE is_running = 1 ORDER BY started_at DESC LIMIT ?"
        } else {
            "SELECT id,pid,name,executable_path,exe_hash,signature_status,parent_pid,parent_name,command_line,started_at,ended_at,is_running FROM processes ORDER BY started_at DESC LIMIT ?"
        };
        let rows = sqlx::query(sql).bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::process_from_row).collect()
    }

    // ---------------------------------------------------------------- startup

    pub async fn sync_startup_entries(&self, entries: &[StartupEntryRow], now: i64) -> Result<Vec<StartupEntryRow>, String> {
        let existing_rows = sqlx::query("SELECT id FROM startup_entries").fetch_all(&self.pool).await.map_err(|e| e.to_string())?;
        let existing: std::collections::HashSet<String> = existing_rows.iter().map(|r| gs(r, "id")).collect();
        let mut newly_seen = Vec::new();
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        for e in entries {
            if existing.contains(&e.id) {
                sqlx::query("UPDATE startup_entries SET name=?, command=?, signature_status=?, enabled=1, present=1, last_seen=? WHERE id=?")
                    .bind(&e.name).bind(&e.command).bind(&e.signature_status).bind(now).bind(&e.id).execute(&mut *tx).await.map_err(|e| e.to_string())?;
            } else {
                sqlx::query("INSERT INTO startup_entries(id,name,command,location_type,location,enabled,present,signature_status,first_seen,last_seen) VALUES(?,?,?,?,?,1,1,?,?,?)")
                    .bind(&e.id).bind(&e.name).bind(&e.command).bind(&e.location_type).bind(&e.location).bind(&e.signature_status).bind(now).bind(now)
                    .execute(&mut *tx).await.map_err(|e| e.to_string())?;
                newly_seen.push(e.clone());
            }
        }
        let current: std::collections::HashSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        for old in existing.iter().filter(|id| !current.contains(id.as_str())) {
            sqlx::query("UPDATE startup_entries SET present=0, enabled=0 WHERE id=?").bind(old).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(newly_seen)
    }

    pub async fn list_startup(&self) -> Vec<StartupEntryRow> {
        let rows = sqlx::query("SELECT id,name,command,location_type,location,enabled,present,signature_status,first_seen,last_seen FROM startup_entries ORDER BY present DESC, name COLLATE NOCASE").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| StartupEntryRow {
            id: gs(r, "id"), name: gs(r, "name"), command: gs(r, "command"), location_type: gs(r, "location_type"), location: gs(r, "location"),
            enabled: gi(r, "enabled") != 0, present: gi(r, "present") != 0, signature_status: gs(r, "signature_status"), first_seen: gi(r, "first_seen"), last_seen: gi(r, "last_seen"),
        }).collect()
    }

    pub async fn get_startup(&self, id: &str) -> Option<StartupEntryRow> {
        self.list_startup().await.into_iter().find(|s| s.id == id)
    }

    // ---------------------------------------------------------------- files

    pub async fn ensure_protected_path(&self, path: &str, label: &str, builtin: bool, now: i64) -> Result<String, String> {
        let path = path.trim().to_string();
        if let Some(existing) = sqlx::query_scalar::<_, String>("SELECT id FROM protected_paths WHERE path = ?").bind(&path).fetch_optional(&self.pool).await.map_err(|e| e.to_string())? {
            let _ = sqlx::query("UPDATE protected_paths SET enabled = 1 WHERE id = ?").bind(&existing).execute(&self.pool).await;
            return Ok(existing);
        }
        let id = new_id();
        let clean_label = if label.trim().is_empty() { path.clone() } else { label.trim().to_string() };
        sqlx::query("INSERT INTO protected_paths(id,path,label,enabled,builtin,added_at) VALUES(?,?,?,1,?,?)")
            .bind(&id).bind(&path).bind(&clean_label).bind(if builtin { 1i64 } else { 0i64 }).bind(now)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(id)
    }

    pub async fn list_protected_paths(&self) -> Vec<ProtectedPathRow> {
        let rows = sqlx::query("SELECT id,path,label,enabled,builtin,added_at,last_scan_at FROM protected_paths ORDER BY builtin DESC, label COLLATE NOCASE").fetch_all(&self.pool).await.unwrap_or_default();
        let mut out = Vec::new();
        for r in rows {
            let path = gs(&r, "path");
            let count = self.count_snapshots_under(&path).await;
            out.push(ProtectedPathRow {
                id: gs(&r, "id"), path, label: gs(&r, "label"), enabled: gi(&r, "enabled") != 0, builtin: gi(&r, "builtin") != 0,
                added_at: gi(&r, "added_at"), last_scan_at: gi_opt(&r, "last_scan_at"), file_count: count,
            });
        }
        out
    }

    pub async fn get_protected_path(&self, id: &str) -> Option<ProtectedPathRow> {
        self.list_protected_paths().await.into_iter().find(|p| p.id == id)
    }

    async fn count_snapshots_under(&self, path: &str) -> i64 {
        let prefix = format!("{}%", path.replace('\\', "/").trim_end_matches('/'));
        let rows = sqlx::query("SELECT path FROM file_snapshots").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().filter(|r| gs(r, "path").replace('\\', "/").starts_with(&prefix[..prefix.len() - 1])).count() as i64
    }

    pub async fn remove_protected_path(&self, id: &str) -> Result<Option<String>, String> {
        let path = sqlx::query_scalar::<_, String>("SELECT path FROM protected_paths WHERE id = ?").bind(id).fetch_optional(&self.pool).await.map_err(|e| e.to_string())?;
        if let Some(p) = &path {
            sqlx::query("DELETE FROM protected_paths WHERE id = ?").bind(id).execute(&self.pool).await.map_err(|e| e.to_string())?;
            sqlx::query("DELETE FROM file_snapshots WHERE path LIKE ?").bind(format!("{}%", p.replace('\\', "/").trim_end_matches('/'))).execute(&self.pool).await.map_err(|e| e.to_string())?;
            // The prefix above uses forward slashes; also remove native-separator rows in Rust.
            let rows = sqlx::query("SELECT path FROM file_snapshots").fetch_all(&self.pool).await.unwrap_or_default();
            for r in rows {
                let sp = gs(&r, "path");
                if sp.starts_with(p.as_str()) {
                    let _ = sqlx::query("DELETE FROM file_snapshots WHERE path = ?").bind(&sp).execute(&self.pool).await;
                }
            }
        }
        Ok(path)
    }

    pub async fn touch_protected_path_scan(&self, id: &str, now: i64) {
        let _ = sqlx::query("UPDATE protected_paths SET last_scan_at = ? WHERE id = ?").bind(now).bind(id).execute(&self.pool).await;
    }

    pub async fn get_snapshot(&self, path: &str) -> Option<(String, i64, i64)> {
        let r = sqlx::query("SELECT sha256, size, modified_at FROM file_snapshots WHERE path = ?").bind(path).fetch_optional(&self.pool).await.ok().flatten()?;
        Some((gs(&r, "sha256"), gi(&r, "size"), gi(&r, "modified_at")))
    }

    pub async fn upsert_snapshot(&self, path: &str, sha256: &str, size: i64, modified_at: i64, signature: &str, baseline: bool, now: i64) -> Result<(), String> {
        sqlx::query("INSERT INTO file_snapshots(path,sha256,size,modified_at,signature_status,baseline,updated_at) VALUES(?,?,?,?,?,?,?) \
                     ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size, modified_at=excluded.modified_at, signature_status=excluded.signature_status, baseline=excluded.baseline, updated_at=excluded.updated_at")
            .bind(path).bind(sha256).bind(size).bind(modified_at).bind(signature).bind(if baseline { 1i64 } else { 0i64 }).bind(now)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn list_snapshots_under(&self, root: &str) -> Vec<(String, String)> {
        let normalized_root = root.replace('\\', "/").trim_end_matches('/').to_string();
        let rows = sqlx::query("SELECT path, sha256 FROM file_snapshots").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().filter_map(|r| {
            let p = gs(r, "path");
            let normalized = p.replace('\\', "/");
            if normalized == normalized_root || normalized.starts_with(&format!("{normalized_root}/")) {
                Some((p, gs(r, "sha256")))
            } else {
                None
            }
        }).collect()
    }

    pub async fn delete_snapshot(&self, path: &str) {
        let _ = sqlx::query("DELETE FROM file_snapshots WHERE path = ?").bind(path).execute(&self.pool).await;
    }

    pub async fn file_event_counts_since(&self, since: i64) -> (i64, i64) {
        let r = sqlx::query("SELECT COALESCE(SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END),0) AS hi, COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END),0) AS med FROM file_events WHERE ts >= ?").bind(since).fetch_one(&self.pool).await;
        match r {
            Ok(row) => (gi(&row, "hi"), gi(&row, "med")),
            Err(_) => (0, 0),
        }
    }

    pub async fn count_snapshots(&self) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM file_snapshots").fetch_one(&self.pool).await.unwrap_or(0)
    }

    pub async fn insert_file_event(&self, id: &str, ts: i64, path: &str, event_type: &str, old_hash: Option<&str>, new_hash: Option<&str>, size: Option<i64>, severity: &str, explanation: &str, alert_id: Option<&str>) -> Result<(), String> {
        sqlx::query("INSERT INTO file_events(id,ts,path,event_type,old_hash,new_hash,size,severity,explanation,alert_id) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(id).bind(ts).bind(path).bind(event_type).bind(old_hash).bind(new_hash).bind(size).bind(severity).bind(explanation).bind(alert_id)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn update_file_event_alert(&self, id: &str, alert_id: &str) {
        let _ = sqlx::query("UPDATE file_events SET alert_id = ?, severity = 'high' WHERE id = ?").bind(alert_id).bind(id).execute(&self.pool).await;
    }

    pub async fn list_file_events(&self, limit: i64) -> Vec<FileEventRow> {
        let rows = sqlx::query("SELECT id,ts,path,event_type,old_hash,new_hash,size,severity,explanation,alert_id FROM file_events ORDER BY ts DESC LIMIT ?").bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::file_event_from_row).collect()
    }

    pub async fn file_events_since(&self, since: i64) -> Vec<FileEventRow> {
        let rows = sqlx::query("SELECT id,ts,path,event_type,old_hash,new_hash,size,severity,explanation,alert_id FROM file_events WHERE ts >= ? AND event_type IN ('modified','deleted','replaced') ORDER BY ts DESC LIMIT 100").bind(since).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::file_event_from_row).collect()
    }

    fn file_event_from_row(r: &sqlx::sqlite::SqliteRow) -> FileEventRow {
        FileEventRow { id: gs(r, "id"), ts: gi(r, "ts"), path: gs(r, "path"), event_type: gs(r, "event_type"), old_hash: gos(r, "old_hash"), new_hash: gos(r, "new_hash"), size: gi_opt(r, "size"), severity: gs(r, "severity"), explanation: gs(r, "explanation"), alert_id: gos(r, "alert_id") }
    }

    // ---------------------------------------------------------------- intelligence & vulnerabilities

    pub async fn replace_threat_intel(&self, feed: &VerifiedFeed, items: &[ThreatIntelItem], now: i64) -> Result<usize, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM threat_intel").execute(&mut *tx).await.map_err(|e| e.to_string())?;
        for item in items {
            sqlx::query("INSERT INTO threat_intel(id,kind,value,verdict,severity,source,description,expires_at,feed_version,imported_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
                .bind(&item.id).bind(&item.kind).bind(&item.value).bind(&item.verdict).bind(&item.severity).bind(&item.source).bind(&item.description).bind(item.expires_at).bind(&feed.version).bind(now)
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        sqlx::query("INSERT INTO feeds(kind,version,generated_at,imported_at,item_count,sha256,signer_fingerprint,source,payload_json) VALUES(?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(kind) DO UPDATE SET version=excluded.version, generated_at=excluded.generated_at, imported_at=excluded.imported_at, item_count=excluded.item_count, sha256=excluded.sha256, signer_fingerprint=excluded.signer_fingerprint, source=excluded.source, payload_json=excluded.payload_json")
            .bind("threat-intel").bind(&feed.version).bind(feed.generated_at).bind(now).bind(items.len() as i64).bind(&feed.sha256).bind(&feed.signer_fingerprint).bind(&feed.source)
            .bind(serde_json::to_string(&feed.payload).unwrap_or_else(|_| "{}".into()))
            .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(items.len())
    }

    pub async fn list_threat_intel(&self) -> Vec<ThreatIntelItem> {
        let rows = sqlx::query("SELECT id,kind,value,verdict,severity,source,description,expires_at,feed_version,imported_at FROM threat_intel ORDER BY kind, value").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| ThreatIntelItem {
            id: gs(r, "id"), kind: gs(r, "kind"), value: gs(r, "value"), verdict: gs(r, "verdict"), severity: gs(r, "severity"), source: gs(r, "source"),
            description: gs(r, "description"), expires_at: gi_opt(r, "expires_at"), feed_version: gs(r, "feed_version"), imported_at: gi(r, "imported_at"),
        }).collect()
    }

    pub async fn latest_feed(&self, kind: &str) -> Option<VerifiedFeed> {
        let r = sqlx::query("SELECT kind,version,generated_at,item_count,sha256,signer_fingerprint,source,payload_json FROM feeds WHERE kind = ?").bind(kind).fetch_optional(&self.pool).await.ok().flatten()?;
        Some(VerifiedFeed {
            kind: gs(&r, "kind"), version: gs(&r, "version"), generated_at: gi(&r, "generated_at"), source: gs(&r, "source"),
            sha256: gs(&r, "sha256"), signer_fingerprint: gs(&r, "signer_fingerprint"), payload: serde_json::from_str(&gs(&r, "payload_json")).unwrap_or(serde_json::Value::Null),
        })
    }

    pub async fn list_feeds(&self, now: i64) -> Vec<FeedInfo> {
        let rows = sqlx::query("SELECT kind,version,generated_at,imported_at,item_count,sha256,signer_fingerprint,source FROM feeds ORDER BY kind").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| {
            let kind = gs(r, "kind");
            let generated_at = gi(r, "generated_at");
            let source = gs(r, "source");
            FeedInfo {
                kind: kind.clone(), version: gs(r, "version"), generated_at, imported_at: gi(r, "imported_at"), item_count: gi(r, "item_count"),
                sha256: gs(r, "sha256"), signer_fingerprint: gs(r, "signer_fingerprint"), source,
                stale: intel::feed_is_stale(&kind, generated_at, now), age_hours: intel::feed_age_hours(generated_at, now),
            }
        }).collect()
    }

    /// Replace vulnerability matches from the current installed-application inventory.
    /// Previously open findings that no longer match become "stale". User-resolved
    /// findings stay resolved for the same CVE/app/version.
    pub async fn apply_vulnerability_findings(&self, feed: &VerifiedFeed, findings: &[VulnFindingRow], now: i64) -> Result<usize, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("UPDATE vuln_findings SET status = 'stale' WHERE status = 'open'").execute(&mut *tx).await.map_err(|e| e.to_string())?;
        for f in findings {
            sqlx::query("INSERT INTO vuln_findings(id,cve_id,app_id,app_name,app_version,severity,cvss,summary,recommendation,source,feed_version,status,detected_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) \
                         ON CONFLICT(id) DO UPDATE SET severity=excluded.severity, cvss=excluded.cvss, summary=excluded.summary, recommendation=excluded.recommendation, source=excluded.source, feed_version=excluded.feed_version, status=CASE WHEN vuln_findings.status='resolved' THEN 'resolved' ELSE 'open' END")
                .bind(&f.id).bind(&f.cve_id).bind(&f.app_id).bind(&f.app_name).bind(&f.app_version).bind(&f.severity).bind(f.cvss).bind(&f.summary).bind(&f.recommendation).bind(&f.source).bind(&feed.version).bind("open").bind(now)
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        sqlx::query("INSERT INTO feeds(kind,version,generated_at,imported_at,item_count,sha256,signer_fingerprint,source,payload_json) VALUES(?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(kind) DO UPDATE SET version=excluded.version, generated_at=excluded.generated_at, imported_at=excluded.imported_at, item_count=excluded.item_count, sha256=excluded.sha256, signer_fingerprint=excluded.signer_fingerprint, source=excluded.source, payload_json=excluded.payload_json")
            .bind("vulnerability").bind(&feed.version).bind(feed.generated_at).bind(now).bind(feed.payload.get("items").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) as i64).bind(&feed.sha256).bind(&feed.signer_fingerprint).bind(&feed.source)
            .bind(serde_json::to_string(&feed.payload).unwrap_or_else(|_| "{}".into()))
            .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(findings.len())
    }

    pub async fn replace_vulnerability_findings(&self, feed: &VerifiedFeed, findings: &[VulnFindingRow], item_count: i64, now: i64) -> Result<usize, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM vuln_findings").execute(&mut *tx).await.map_err(|e| e.to_string())?;
        for f in findings {
            sqlx::query("INSERT INTO vuln_findings(id,cve_id,app_id,app_name,app_version,severity,cvss,summary,recommendation,source,feed_version,status,detected_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
                .bind(&f.id).bind(&f.cve_id).bind(&f.app_id).bind(&f.app_name).bind(&f.app_version).bind(&f.severity).bind(f.cvss).bind(&f.summary).bind(&f.recommendation).bind(&f.source).bind(&feed.version).bind("open").bind(now)
                .execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        sqlx::query("INSERT INTO feeds(kind,version,generated_at,imported_at,item_count,sha256,signer_fingerprint,source,payload_json) VALUES(?,?,?,?,?,?,?,?,?) \
                     ON CONFLICT(kind) DO UPDATE SET version=excluded.version, generated_at=excluded.generated_at, imported_at=excluded.imported_at, item_count=excluded.item_count, sha256=excluded.sha256, signer_fingerprint=excluded.signer_fingerprint, source=excluded.source, payload_json=excluded.payload_json")
            .bind("vulnerability").bind(&feed.version).bind(feed.generated_at).bind(now).bind(item_count).bind(&feed.sha256).bind(&feed.signer_fingerprint).bind(&feed.source)
            .bind(serde_json::to_string(&feed.payload).unwrap_or_else(|_| "{}".into()))
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(findings.len())
    }

    pub async fn list_vuln_findings(&self, status: &str) -> Vec<VulnFindingRow> {
        let clause = match status {
            "open" => "WHERE status = 'open'",
            "all" => "",
            _ => "WHERE status = ?",
        };
        let sql = format!("SELECT id,cve_id,app_id,app_name,app_version,severity,cvss,summary,recommendation,source,feed_version,status,detected_at FROM vuln_findings {clause} ORDER BY COALESCE(cvss,0) DESC, detected_at DESC");
        let rows = if matches!(status, "open" | "all") {
            sqlx::query(&sql).fetch_all(&self.pool).await.unwrap_or_default()
        } else {
            sqlx::query(&sql).bind(status).fetch_all(&self.pool).await.unwrap_or_default()
        };
        rows.iter().map(Self::vuln_from_row).collect()
    }

    fn vuln_from_row(r: &sqlx::sqlite::SqliteRow) -> VulnFindingRow {
        VulnFindingRow {
            id: gs(r, "id"), cve_id: gs(r, "cve_id"), app_id: gos(r, "app_id"), app_name: gs(r, "app_name"), app_version: gs(r, "app_version"),
            severity: gs(r, "severity"), cvss: r.try_get::<Option<f64>, _>("cvss").unwrap_or(None), summary: gs(r, "summary"),
            recommendation: gs(r, "recommendation"), source: gs(r, "source"), feed_version: gs(r, "feed_version"), status: gs(r, "status"), detected_at: gi(r, "detected_at"),
        }
    }

    pub async fn set_vuln_status(&self, id: &str, status: &str) -> Result<(), String> {
        if !matches!(status, "open" | "resolved") {
            return Err("Unsupported vulnerability status.".into());
        }
        sqlx::query("UPDATE vuln_findings SET status = ? WHERE id = ?").bind(status).bind(id).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn vuln_counts_open(&self) -> (i64, i64, i64, i64, i64) {
        let rows = sqlx::query("SELECT severity, COUNT(*) AS c FROM vuln_findings WHERE status = 'open' GROUP BY severity").fetch_all(&self.pool).await.unwrap_or_default();
        let (mut total, mut critical, mut high, mut medium, mut low) = (0, 0, 0, 0, 0);
        for r in rows {
            let c = gi(&r, "c");
            total += c;
            match gs(&r, "severity").as_str() {
                "critical" => critical += c,
                "high" => high += c,
                "medium" => medium += c,
                "low" => low += c,
                _ => {}
            }
        }
        (total, critical, high, medium, low)
    }

    pub async fn new_vulns_since(&self, since: i64) -> Vec<VulnFindingRow> {
        let rows = sqlx::query("SELECT id,cve_id,app_id,app_name,app_version,severity,cvss,summary,recommendation,source,feed_version,status,detected_at FROM vuln_findings WHERE detected_at >= ? ORDER BY detected_at DESC").bind(since).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(Self::vuln_from_row).collect()
    }

    // ---------------------------------------------------------------- privacy & posture

    pub async fn insert_privacy_observation(&self, p: &crate::privacy::PrivacyObservationRow) -> bool {
        let res = sqlx::query("INSERT OR IGNORE INTO privacy_events(id,ts,app_name,resource,last_used,source) VALUES(?,?,?,?,?,?)")
            .bind(new_id()).bind(p.last_used).bind(&p.app_name).bind(&p.resource).bind(p.last_used).bind(&p.source)
            .execute(&self.pool).await;
        res.map(|r| r.rows_affected() > 0).unwrap_or(false)
    }

    pub async fn list_privacy_events(&self, limit: i64) -> Vec<PrivacyEventRow> {
        let rows = sqlx::query("SELECT id,ts,app_name,resource,last_used,source FROM privacy_events ORDER BY last_used DESC LIMIT ?").bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| PrivacyEventRow { id: gs(r, "id"), ts: gi(r, "ts"), app_name: gs(r, "app_name"), resource: gs(r, "resource"), last_used: gi(r, "last_used"), source: gs(r, "source") }).collect()
    }

    pub async fn count_privacy_since(&self, since: i64) -> i64 {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM privacy_events WHERE last_used >= ?").bind(since).fetch_one(&self.pool).await.unwrap_or(0)
    }

    /// Save a full posture snapshot, record changes, and return the items whose status or value changed.
    pub async fn save_posture(&self, items: &[PostureItem]) -> Vec<PostureItem> {
        let mut changed = Vec::new();
        for item in items {
            let old = sqlx::query("SELECT status, value FROM posture_current WHERE key = ?").bind(&item.key).fetch_optional(&self.pool).await.ok().flatten();
            let is_change = match &old {
                Some(r) => gs(r, "status") != item.status || gs(r, "value") != item.value,
                None => false,
            };
            if is_change {
                let _ = sqlx::query("INSERT INTO posture_history(id,ts,check_key,status,value,detail) VALUES(?,?,?,?,?,?)")
                    .bind(new_id()).bind(item.checked_at).bind(&item.key).bind(&item.status).bind(&item.value).bind(&item.detail).execute(&self.pool).await;
                changed.push(item.clone());
            }
            let _ = sqlx::query("INSERT INTO posture_current(key,label,status,value,detail,checked_at,source) VALUES(?,?,?,?,?,?,?) \
                                 ON CONFLICT(key) DO UPDATE SET label=excluded.label, status=excluded.status, value=excluded.value, detail=excluded.detail, checked_at=excluded.checked_at, source=excluded.source")
                .bind(&item.key).bind(&item.label).bind(&item.status).bind(&item.value).bind(&item.detail).bind(item.checked_at).bind(&item.source)
                .execute(&self.pool).await;
        }
        changed
    }

    pub async fn list_posture(&self) -> Vec<PostureItem> {
        let rows = sqlx::query("SELECT key,label,status,value,detail,checked_at,source FROM posture_current ORDER BY key").fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| PostureItem { key: gs(r, "key"), label: gs(r, "label"), status: gs(r, "status"), value: gs(r, "value"), detail: gs(r, "detail"), checked_at: gi(r, "checked_at"), source: gs(r, "source") }).collect()
    }

    pub async fn posture_changes_since(&self, since: i64) -> Vec<PostureChange> {
        let rows = sqlx::query("SELECT ts,check_key,status,value,detail FROM posture_history WHERE ts >= ? ORDER BY ts DESC LIMIT 50").bind(since).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| PostureChange { ts: gi(r, "ts"), check_key: gs(r, "check_key"), status: gs(r, "status"), value: gs(r, "value"), detail: gs(r, "detail") }).collect()
    }

    // ---------------------------------------------------------------- response actions

    pub async fn insert_action(&self, action_type: &str, target: &str, title: &str, status: &str, reversible: bool, params: &serde_json::Value) -> Result<String, String> {
        let id = new_id();
        sqlx::query("INSERT INTO response_actions(id,action_type,target,title,status,reversible,params_json,result_message,created_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(&id).bind(action_type).bind(target).bind(title).bind(status).bind(if reversible { 1i64 } else { 0i64 }).bind(params.to_string()).bind("").bind(now_ms())
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(id)
    }

    pub async fn complete_action(&self, id: &str, status: &str, rollback: Option<&serde_json::Value>, message: &str) {
        let _ = sqlx::query("UPDATE response_actions SET status = ?, rollback_json = ?, result_message = ?, completed_at = ? WHERE id = ?")
            .bind(status).bind(rollback.map(|v| v.to_string())).bind(message).bind(now_ms()).bind(id).execute(&self.pool).await;
    }

    pub async fn mark_action_rolled_back(&self, id: &str, message: &str) {
        let _ = sqlx::query("UPDATE response_actions SET status = 'rolled_back', result_message = ?, completed_at = ? WHERE id = ?")
            .bind(message).bind(now_ms()).bind(id).execute(&self.pool).await;
    }

    pub async fn get_action_raw(&self, id: &str) -> Option<(ResponseActionRow, Option<String>)> {
        let r = sqlx::query("SELECT id,action_type,target,title,status,reversible,params_json,rollback_json,result_message,created_at,completed_at FROM response_actions WHERE id = ?").bind(id).fetch_optional(&self.pool).await.ok().flatten()?;
        let params: serde_json::Value = serde_json::from_str(&gs(&r, "params_json")).unwrap_or(serde_json::Value::Null);
        let rollback: Option<serde_json::Value> = gos(&r, "rollback_json").and_then(|s| serde_json::from_str(&s).ok());
        let action = ResponseActionRow {
            id: gs(&r, "id"), action_type: gs(&r, "action_type"), target: gs(&r, "target"), title: gs(&r, "title"), status: gs(&r, "status"),
            reversible: gi(&r, "reversible") != 0, params, rollback, result_message: gs(&r, "result_message"), created_at: gi(&r, "created_at"), completed_at: gi_opt(&r, "completed_at"),
            can_rollback: false,
        };
        Some((action, gos(&r, "rollback_json")))
    }

    pub async fn list_actions(&self, limit: i64) -> Vec<ResponseActionRow> {
        let rows = sqlx::query("SELECT id,action_type,target,title,status,reversible,rollback_json,params_json,result_message,created_at,completed_at FROM response_actions ORDER BY created_at DESC LIMIT ?").bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| {
            let params: serde_json::Value = serde_json::from_str(&gs(r, "params_json")).unwrap_or(serde_json::Value::Null);
            let rollback: Option<serde_json::Value> = gos(r, "rollback_json").and_then(|s| serde_json::from_str(&s).ok());
            let status = gs(r, "status");
            ResponseActionRow {
                id: gs(r, "id"), action_type: gs(r, "action_type"), target: gs(r, "target"), title: gs(r, "title"), status: status.clone(),
                reversible: gi(r, "reversible") != 0, params, rollback, result_message: gs(r, "result_message"), created_at: gi(r, "created_at"), completed_at: gi_opt(r, "completed_at"),
                can_rollback: status == "completed" && gi(r, "reversible") != 0,
            }
        }).collect()
    }

    // ---------------------------------------------------------------- assistant, changes, reports, maintenance

    pub async fn add_assistant_message(&self, role: &str, content: &str, evidence: &[String]) {
        let _ = sqlx::query("INSERT INTO assistant_messages(id,role,content,evidence_json,created_at) VALUES(?,?,?,?,?)")
            .bind(new_id()).bind(role).bind(content).bind(serde_json::to_string(evidence).unwrap_or_else(|_| "[]".into())).bind(now_ms()).execute(&self.pool).await;
    }

    pub async fn list_assistant_messages(&self, limit: i64) -> Vec<AssistantMessageRow> {
        let rows = sqlx::query("SELECT id,role,content,evidence_json,created_at FROM assistant_messages ORDER BY created_at DESC LIMIT ?").bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        let mut out: Vec<AssistantMessageRow> = rows.iter().map(|r| AssistantMessageRow {
            id: gs(r, "id"), role: gs(r, "role"), content: gs(r, "content"), evidence: serde_json::from_str(&gs(r, "evidence_json")).unwrap_or_default(), created_at: gi(r, "created_at"),
        }).collect();
        out.reverse();
        out
    }

    pub async fn new_apps_since(&self, since: i64) -> Vec<AppRow> {
        self.list_apps("all", None, 500).await.into_iter().filter(|a| a.first_seen >= since).collect()
    }

    pub async fn new_startup_since(&self, since: i64) -> Vec<StartupEntryRow> {
        self.list_startup().await.into_iter().filter(|s| s.first_seen >= since).collect()
    }

    pub async fn new_destinations_since(&self, since: i64) -> Vec<DestinationChange> {
        let rows = sqlx::query(
            "SELECT remote_ip, MAX(remote_domain) AS remote_domain, remote_port, process_name, MIN(first_seen) AS fs, COUNT(*) AS c \
             FROM connections WHERE remote_ip IS NOT NULL AND direction != 'listening' \
             GROUP BY remote_ip, COALESCE(remote_port,0) HAVING MIN(first_seen) >= ? ORDER BY fs DESC LIMIT 50"
        ).bind(since).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| DestinationChange {
            remote_ip: gos(r, "remote_ip"), remote_domain: gos(r, "remote_domain"), remote_port: gi_opt(r, "remote_port").map(|v| v as u16),
            process_name: gs(r, "process_name"), first_seen: gi(r, "fs"), connections: gi(r, "c"),
        }).collect()
    }

    pub async fn record_report(&self, kind: &str, format: &str, path: &str, period_start: i64, period_end: i64, size: i64) -> Result<ReportFile, String> {
        let id = new_id();
        let now = now_ms();
        sqlx::query("INSERT INTO reports(id,kind,format,path,created_at,period_start,period_end,size_bytes) VALUES(?,?,?,?,?,?,?,?)")
            .bind(&id).bind(kind).bind(format).bind(path).bind(now).bind(period_start).bind(period_end).bind(size)
            .execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(ReportFile { id, kind: kind.into(), format: format.into(), path: path.into(), created_at: now, period_start, period_end, size_bytes: size })
    }

    pub async fn list_reports(&self, limit: i64) -> Vec<ReportFile> {
        let rows = sqlx::query("SELECT id,kind,format,path,created_at,period_start,period_end,size_bytes FROM reports ORDER BY created_at DESC LIMIT ?").bind(limit).fetch_all(&self.pool).await.unwrap_or_default();
        rows.iter().map(|r| ReportFile { id: gs(r, "id"), kind: gs(r, "kind"), format: gs(r, "format"), path: gs(r, "path"), created_at: gi(r, "created_at"), period_start: gi(r, "period_start"), period_end: gi(r, "period_end"), size_bytes: gi(r, "size_bytes") }).collect()
    }

    pub async fn clear_history(&self) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        for table in ["security_events", "alerts", "connections", "file_events", "privacy_events", "posture_history", "assistant_messages"] {
            sqlx::query(&format!("DELETE FROM {table}")).execute(&mut *tx).await.map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Apply retention. Open alerts and their events are kept; response actions and
    /// audit records are kept for 365 days. Returns rows removed per category.
    pub async fn apply_retention(&self, retention_days: u32, now: i64) -> Result<i64, String> {
        let cutoff = now - (retention_days as i64) * 86_400_000;
        let audit_cutoff = now - 365 * 86_400_000;
        let mut removed = 0i64;
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        for sql in [
            "DELETE FROM alerts WHERE status IN ('resolved','false_positive') AND last_seen < ?".to_string(),
            "DELETE FROM security_events WHERE ts < ? AND (alert_id IS NULL OR alert_id NOT IN (SELECT id FROM alerts))".to_string(),
            "DELETE FROM connections WHERE is_active = 0 AND last_seen < ?".to_string(),
            "DELETE FROM file_events WHERE ts < ?".to_string(),
            "DELETE FROM privacy_events WHERE last_used < ?".to_string(),
            "DELETE FROM posture_history WHERE ts < ?".to_string(),
            "DELETE FROM assistant_messages WHERE created_at < ?".to_string(),
            "DELETE FROM reports WHERE created_at < ?".to_string(),
        ] {
            let res = sqlx::query(&sql).bind(cutoff).execute(&mut *tx).await.map_err(|e| e.to_string())?;
            removed += res.rows_affected() as i64;
        }
        for table in ["response_actions", "audit_log"] {
            let ts_col = if table == "response_actions" { "created_at" } else { "ts" };
            let res = sqlx::query(&format!("DELETE FROM {table} WHERE {ts_col} < ?")).bind(audit_cutoff).execute(&mut *tx).await.map_err(|e| e.to_string())?;
            removed += res.rows_affected() as i64;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(removed)
    }
}

pub mod privacy {
    //! Re-exported observation type so the database crate does not depend on the platform crate.
    #[derive(Debug, Clone)]
    pub struct PrivacyObservationRow {
        pub app_name: String,
        pub resource: String,
        pub last_used: i64,
        pub source: String,
    }
}

// ---------------------------------------------------------------- row helpers

fn gs(r: &sqlx::sqlite::SqliteRow, col: &str) -> String {
    r.try_get::<String, _>(col).unwrap_or_default()
}
fn gos(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<String> {
    r.try_get::<Option<String>, _>(col).ok().flatten()
}
fn gi(r: &sqlx::sqlite::SqliteRow, col: &str) -> i64 {
    r.try_get::<i64, _>(col).unwrap_or(0)
}
fn gi_opt(r: &sqlx::sqlite::SqliteRow, col: &str) -> Option<i64> {
    r.try_get::<Option<i64>, _>(col).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardpilot_core::detection::{NetworkObservation, evaluate_network};
    use std::io::Write;

    async fn test_db() -> (Db, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("test.db")).await.unwrap();
        (db, dir)
    }

    fn finding() -> Finding {
        let obs = NetworkObservation {
            pid: 42, process_name: "odd.exe".into(), executable_path: Some("C:/Users/x/Downloads/odd.exe".into()), executable_hash: Some("abc".into()),
            signature_status: "valid".into(), remote_ip: Some("203.0.113.9".into()), remote_domain: None, remote_port: Some(443),
            local_port: Some(51000), protocol: "tcp".into(), state: "ESTABLISHED".into(), direction: "outbound".into(),
        };
        let intel = vec![ThreatIntelItem { id: "i".into(), kind: "ip".into(), value: "203.0.113.9".into(), verdict: "malicious".into(), severity: "critical".into(), source: "unit-test".into(), description: "test".into(), expires_at: None, feed_version: "t".into(), imported_at: 0 }];
        evaluate_network(&obs, &intel, 1000).into_iter().next().unwrap()
    }

    #[tokio::test]
    async fn migrations_create_schema_and_quick_check_passes() {
        let (db, _dir) = test_db().await;
        assert_eq!(db.quick_check().await.unwrap(), "ok");
        assert!(db.recovery_notice.is_none());
    }

    #[tokio::test]
    async fn corrupt_database_is_moved_aside_and_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guardpilot.db");
        std::fs::File::create(&path).unwrap().write_all(b"this is not a sqlite database and should fail to open").unwrap();
        let db = Db::open(&path).await.expect("recovers");
        assert!(db.recovery_notice.is_some());
        assert_eq!(db.quick_check().await.unwrap(), "ok");
        let moved = std::fs::read_dir(dir.path()).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("corrupt-"));
        assert!(moved, "the corrupt file must be kept aside, not deleted");
    }

    #[tokio::test]
    async fn finding_creates_alert_and_event_then_deduplicates() {
        let (db, _dir) = test_db().await;
        let f = finding();
        let (a1, created1) = db.record_finding(&f, 10_000_000).await.unwrap();
        assert!(created1);
        assert_eq!(a1.classification, "MALICIOUS");
        assert!(a1.event.is_some());
        let (a2, created2) = db.record_finding(&f, 10_000_500).await.unwrap();
        assert!(!created2);
        assert_eq!(a2.id, a1.id);
        assert_eq!(a2.occurrences, 2);
        let (events, total) = db.list_events(None, None, None, None, 0, i64::MAX, 50, 0).await;
        assert_eq!(total, 1);
        assert_eq!(events.len(), 1);
    }

    #[tokio::test]
    async fn feedback_cannot_silently_close_high_confidence_malicious_alert() {
        let (db, _dir) = test_db().await;
        let f = finding();
        let (a, _) = db.record_finding(&f, 10_000_000).await.unwrap();
        let (updated, message) = db.apply_feedback(&a.id, "false_positive", 10_000_100).await.unwrap();
        assert_eq!(updated.status, "open");
        assert_eq!(updated.feedback.as_deref(), Some("false_positive"));
        assert!(message.contains("remains active"));
    }

    #[tokio::test]
    async fn suspicious_alert_can_be_closed_as_false_positive() {
        let (db, _dir) = test_db().await;
        let mut f = finding();
        f.classification = "SUSPICIOUS".into();
        f.confidence = 75;
        let (a, _) = db.record_finding(&f, 10_000_000).await.unwrap();
        let (updated, _) = db.apply_feedback(&a.id, "false_positive", 10_000_100).await.unwrap();
        assert_eq!(updated.status, "false_positive");
        assert!(db.open_alerts().await.is_empty());
    }

    #[tokio::test]
    async fn startup_sync_detects_new_and_absent_entries() {
        let (db, _dir) = test_db().await;
        let mut e = StartupEntryRow { id: "s1".into(), name: "App".into(), command: "C:/App/a.exe".into(), location_type: "registry".into(), location: "HKCU\\Run".into(), enabled: true, present: true, signature_status: "valid".into(), first_seen: 0, last_seen: 0 };
        let new = db.sync_startup_entries(&[e.clone()], 100).await.unwrap();
        assert_eq!(new.len(), 1);
        let new2 = db.sync_startup_entries(&[e.clone(), StartupEntryRow { id: "s2".into(), name: "Other".into(), command: "x".into(), ..e.clone() }], 200).await.unwrap();
        assert_eq!(new2.len(), 1);
        assert_eq!(new2[0].id, "s2");
        let new3 = db.sync_startup_entries(&[], 300).await.unwrap();
        assert!(new3.is_empty());
        assert!(db.list_startup().await.iter().all(|s| !s.present));
        e.id = "s1".into();
        assert!(db.sync_startup_entries(&[e], 400).await.unwrap().is_empty());
        assert_eq!(db.list_startup().await.len(), 2);
    }

    #[tokio::test]
    async fn retention_keeps_open_alert_and_removes_old_closed_data() {
        let (db, _dir) = test_db().await;
        let f = finding();
        let (open, _) = db.record_finding(&f, 1_000).await.unwrap();
        db.set_alert_status(&open.id, "resolved").await.unwrap();
        let now = 100 * 86_400_000;
        db.apply_retention(30, now).await.unwrap();
        assert!(db.get_alert(&open.id).await.is_none());
        let (new_alert, _) = db.record_finding(&f, now).await.unwrap();
        db.apply_retention(30, now).await.unwrap();
        assert!(db.get_alert(&new_alert.id).await.is_some());
    }

    #[tokio::test]
    async fn list_apps_all_filter_returns_running_and_installed_apps() {
        let (db, _dir) = test_db().await;
        db.upsert_running_app("r1", "Demo", "C:/demo.exe", Some("Demo Corp"), Some("1.0"), "valid", Some("abc"), 100).await.unwrap();
        db.upsert_installed_app("i1", "Installed App", Some("2.0"), Some("Some Corp"), 100).await.unwrap();
        assert_eq!(db.list_apps("all", None, 50).await.len(), 2);
        assert_eq!(db.list_apps("running", None, 50).await.len(), 1);
        assert_eq!(db.list_apps("installed", None, 50).await.len(), 1);
        assert_eq!(db.list_apps("flagged", None, 50).await.len(), 0);
        assert_eq!(db.list_apps("all", Some("demo"), 50).await.len(), 1);
    }
}
