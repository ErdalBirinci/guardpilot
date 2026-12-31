//! Local report generation. Every line comes from the local database.

use guardpilot_core::models::*;
use guardpilot_core::pdf::{render_pdf, PdfSection};
use guardpilot_database::Db;
use serde_json::{json, Value};
use std::path::Path;
use tauri::{AppHandle, Emitter};

pub const REPORT_KINDS: [(&str, &str, i64); 9] = [
    ("daily_activity", "Daily activity report", 24),
    ("weekly_summary", "Weekly security summary", 24 * 7),
    ("monthly_summary", "Monthly security summary", 24 * 30),
    ("network_activity", "Network activity report", 24 * 7),
    ("threat_detections", "Threat detection report", 24 * 30),
    ("application_security", "Application security report", 24 * 30),
    ("vulnerability_findings", "Vulnerability findings report", 24 * 30),
    ("file_integrity", "File integrity report", 24 * 30),
    ("remediation_history", "Remediation history report", 24 * 90),
];

fn fmt_time(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ts).map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string()).unwrap_or_else(|| ts.to_string())
}

fn short_hash(h: &str) -> String {
    if h.len() > 16 { format!("{}...", &h[..16]) } else { h.to_string() }
}

fn csv_escape(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn json_alert(a: &AlertRow) -> Value {
    json!({
        "id": a.id, "eventId": a.event_id, "ruleId": a.rule_id, "title": a.title, "category": a.category,
        "severity": a.severity, "classification": a.classification, "riskScore": a.risk_score, "riskLevel": a.risk_level,
        "confidence": a.confidence, "status": a.status, "feedback": a.feedback, "createdAt": a.created_at, "lastSeen": a.last_seen,
        "occurrences": a.occurrences, "processName": a.process_name, "executablePath": a.executable_path,
        "remoteIp": a.remote_ip, "filePath": a.file_path, "explanation": a.explanation,
    })
}

struct Report {
    title: String,
    period_start: i64,
    period_end: i64,
    generated_at: i64,
    sections: Vec<(String, Vec<String>)>,
    data: Value,
}

fn alert_line(a: &AlertRow) -> String {
    format!(
        "[{}] {} | {} | severity {} | risk {}/100 | confidence {}% | {} | status {} | alerts on {} occasion(s). {}",
        fmt_time(a.last_seen), a.id, a.classification, a.severity, a.risk_score, a.confidence, a.title, a.status, a.occurrences, a.explanation.what_happened
    )
}

async fn build_report(db: &Db, kind: &str, now: i64) -> Result<Report, String> {
    let Some((_, title, hours)) = REPORT_KINDS.iter().find(|(k, _, _)| *k == kind) else {
        return Err(format!("Unknown report kind \"{kind}\"."));
    };
    let since = now - hours * 3_600_000;
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    sections.push((
        "Report scope".into(),
        vec![
            format!("Report type: {kind}."),
            format!("Period: {} to {} ({} hours).", fmt_time(since), fmt_time(now), hours),
            format!("Generated: {} by GuardPilot {}.", fmt_time(now), guardpilot_core::APP_VERSION),
            "Source: local GuardPilot database on this computer. No data was uploaded or fetched from the internet to create this report.".into(),
            "Limits: GuardPilot observes only the sensors that were active. It does not inspect encrypted content, and it cannot prove that a computer is free of threats.".into(),
        ],
    ));

    let events = db.list_events(None, None, None, None, since, now, 400, 0).await.0;
    let alerts: Vec<AlertRow> = db.alerts_since(since).await.into_iter().filter(|a| a.last_seen <= now).collect();
    let open_alerts = db.open_alerts().await;
    let changes = crate::runtime::build_changes_from_db(db, (hours / 24).max(1)).await;

    let connection_stats = db.connection_stats().await;
    let (vtotal, vc, vh, vm, vl) = db.vuln_counts_open().await;
    let feeds = db.list_feeds(now).await;
    let vfeed = feeds.iter().find(|f| f.kind == "vulnerability");

    if matches!(kind, "daily_activity" | "weekly_summary" | "monthly_summary") {
        let mut lines = vec![
            format!("Security events recorded in the period: {}.", events.len()),
            format!("Alerts updated in the period: {}.", alerts.len()),
            format!("Alerts currently open or investigating: {}.", open_alerts.len()),
            format!("Active network connections at report time: {} ({} flagged).", connection_stats.0, connection_stats.1),
            format!("Open vulnerability findings: {} ({} critical, {} high, {} medium, {} low).", vtotal, vc, vh, vm, vl),
        ];
        lines.push(match vfeed {
            Some(f) if f.item_count > 0 => format!("Vulnerability feed: version {}, source {}, {} item(s), generated {} hour(s) ago{}.", f.version, f.source, f.item_count, f.age_hours, if f.stale { " (STALE)" } else { "" }),
            Some(f) => format!("Vulnerability feed: verified package version {} from {}, but it contains 0 advisory items, so no vulnerability coverage is available.", f.version, f.source),
            None => "Vulnerability feed: none loaded. Vulnerability exposure was not verified.".into(),
        });
        sections.push(("Summary".into(), lines));
        sections.push(("What changed in the period".into(), vec![
            format!("Newly observed applications: {}.", changes.new_apps.len()),
            format!("New startup entries: {}.", changes.new_startup_entries.len()),
            format!("New remote destinations: {}.", changes.new_destinations.len()),
            format!("Modified or deleted protected files: {}.", changes.modified_files.len()),
            format!("New matched vulnerabilities: {}.", changes.new_vulnerabilities.len()),
            format!("Changed security settings: {}.", changes.configuration_changes.len()),
        ]));
    }

    let include_alerts = matches!(kind, "daily_activity" | "weekly_summary" | "monthly_summary" | "threat_detections");
    if include_alerts {
        let mut open_lines: Vec<String> = open_alerts.iter().take(100).map(alert_line).collect();
        if open_lines.is_empty() {
            open_lines.push("No open alerts at report time.".into());
        } else if open_alerts.len() > 100 {
            open_lines.push(format!("... {} more open alert(s) are in the local database.", open_alerts.len() - 100));
        }
        sections.push(("Open alerts".into(), open_lines));

        let mut alert_lines: Vec<String> = alerts.iter().filter(|a| !open_alerts.iter().any(|o| o.id == a.id)).take(150).map(alert_line).collect();
        if alert_lines.is_empty() {
            alert_lines.push("No other alerts were recorded in the period.".into());
        }
        sections.push(("Alerts recorded or updated in the period".into(), alert_lines));

        if kind == "threat_detections" {
            let stories = crate::runtime::build_attack_stories_from(db, now).await;
            let mut story_lines = Vec::new();
            for s in stories.iter().take(30) {
                story_lines.push(format!("{} ({} to {}, severity {}): {}", s.title, fmt_time(s.started_at), fmt_time(s.ended_at), s.severity, s.summary));
                for step in &s.steps {
                    story_lines.push(format!("   - {} | {} | {}", fmt_time(step.ts), step.title, step.detail));
                }
                story_lines.push(format!("   Note: {}", s.caveat));
            }
            if story_lines.is_empty() {
                story_lines.push("No multi-event activity chain was correlated in the last 7 days.".into());
            }
            sections.push(("Correlated activity chains".into(), story_lines));
        }
    }

    if matches!(kind, "network_activity" | "daily_activity" | "monthly_summary" | "weekly_summary") && kind != "threat_detections" {
        let conns = db.list_connections("all", None, 250).await;
        let mut lines: Vec<String> = conns.iter().filter(|c| c.direction != "listening").map(|c| {
            format!(
                "{} -> {}:{} via {} ({}) | process {} (PID {}) | signature {} | classification {} | risk {}/100 | confidence {}% | {}",
                c.local_port.map(|p| format!("local port {p}")).unwrap_or_else(|| "local port unknown".into()),
                c.remote_ip.clone().or(c.remote_domain.clone()).unwrap_or_else(|| "unknown".into()),
                c.remote_port.unwrap_or(0), c.protocol.to_ascii_uppercase(), c.direction, c.process_name, c.pid, c.signature_status, c.classification, c.risk_score, c.confidence, c.explanation
            )
        }).collect();
        if lines.is_empty() {
            lines.push("No active remote connections were present at report time.".into());
        }
        sections.push(("Active connections at report time".into(), lines));
        let mut app_lines: Vec<String> = db.top_traffic_apps(20).await.iter().map(|a| {
            format!("{}: {} active connection(s), {} distinct destination(s), {} flagged, highest risk {}/100. Path: {}", a.process_name, a.connections, a.destinations, a.flagged, a.max_risk, a.executable_path.clone().unwrap_or_else(|| "not available".into()))
        }).collect();
        if app_lines.is_empty() {
            app_lines.push("No application-owned active connections were present at report time.".into());
        }
        sections.push(("Applications with active connections".into(), app_lines));
        let dest: Vec<String> = changes.new_destinations.iter().take(80).map(|d| format!("{}:{} contacted by {} (first seen {})", d.remote_ip.clone().or(d.remote_domain.clone()).unwrap_or_else(|| "unknown".into()), d.remote_port.unwrap_or(0), d.process_name, fmt_time(d.first_seen))).collect();
        if !dest.is_empty() {
            sections.push(("New remote destinations in the period".into(), dest));
        }
    }

    if matches!(kind, "application_security" | "monthly_summary") {
        let apps = db.list_apps("all", None, 300).await;
        let mut lines: Vec<String> = apps.iter().map(|a| {
            format!("{} | source {} | version {} | publisher {} | signature {} | running {} | blocked {} | risk {}/100 ({}) | first seen {} | path {}", a.name, a.source, a.version.clone().unwrap_or_else(|| "unknown".into()), a.publisher.clone().unwrap_or_else(|| "unknown".into()), a.signature_status, if a.is_running { "yes" } else { "no" }, if a.blocked { "yes" } else { "no" }, a.last_risk, a.last_classification, fmt_time(a.first_seen), a.executable_path.clone().unwrap_or_else(|| "not available".into()))
        }).collect();
        if lines.is_empty() {
            lines.push("No applications have been inventoried yet.".into());
        }
        sections.push(("Application inventory".into(), lines));
        let startups = db.list_startup().await;
        let startup_lines: Vec<String> = startups.iter().map(|s| format!("{} | {} | location {} | present {} | enabled {} | signature {} | {}", s.name, s.command, s.location, if s.present { "yes" } else { "no" }, if s.enabled { "yes" } else { "no" }, s.signature_status, s.location_type)).collect();
        sections.push(("Startup entries".into(), if startup_lines.is_empty() { vec!["No startup entries were discovered.".into()] } else { startup_lines }));
    }

    if matches!(kind, "vulnerability_findings" | "monthly_summary") {
        let findings = db.list_vuln_findings("open").await;
        let mut lines: Vec<String> = findings.iter().map(|v| format!("{} | {} {} | severity {} | CVSS {} | feed {} ({}) | status {} | detected {} | {} | {}", v.cve_id, v.app_name, v.app_version, v.severity, v.cvss.map(|c| format!("{:.1}", c)).unwrap_or_else(|| "not provided".into()), v.feed_version, v.source, v.status, fmt_time(v.detected_at), v.summary, v.recommendation)).collect();
        if lines.is_empty() {
            lines.push(match vfeed {
                Some(f) if f.item_count == 0 => "No open findings. The loaded verified feed has 0 advisory items, so this is not evidence that installed software is free of vulnerabilities.".into(),
                Some(_) => "No open vulnerability findings matched the installed application inventory.".into(),
                None => "No vulnerability feed is loaded. No version checks were performed.".into(),
            });
        }
        sections.push(("Open vulnerability findings".into(), lines));
        let feed_lines: Vec<String> = feeds.iter().map(|f| format!("{} | version {} | source {} | items {} | generated {} | imported {} | signer {} | stale {} | package SHA-256 {}", f.kind, f.version, f.source, f.item_count, fmt_time(f.generated_at), fmt_time(f.imported_at), f.signer_fingerprint, if f.stale { "yes" } else { "no" }, f.sha256)).collect();
        sections.push(("Verified local feeds".into(), if feed_lines.is_empty() { vec!["No feeds are present.".into()] } else { feed_lines }));
    }

    if matches!(kind, "file_integrity" | "monthly_summary") {
        let paths = db.list_protected_paths().await;
        let lines: Vec<String> = paths.iter().map(|p| format!("{} | {} | baseline files {} | enabled {} | built in {} | last scan {}", p.label, p.path, p.file_count, if p.enabled { "yes" } else { "no" }, if p.builtin { "yes" } else { "no" }, p.last_scan_at.map(fmt_time).unwrap_or_else(|| "never".into()))).collect();
        sections.push(("Protected folders".into(), if lines.is_empty() { vec!["No protected folders are configured.".into()] } else { lines }));
        let events = db.file_events_since(since).await;
        let lines: Vec<String> = events.iter().take(200).map(|e| format!("{} | {} | {} | {} | old SHA-256 {} | new SHA-256 {} | {}", fmt_time(e.ts), e.event_type, e.severity, e.path, e.old_hash.as_deref().map(short_hash).unwrap_or_else(|| "none".into()), e.new_hash.as_deref().map(short_hash).unwrap_or_else(|| "none".into()), e.explanation)).collect();
        sections.push(("File changes in the period".into(), if lines.is_empty() { vec!["No protected-file modifications or deletions were recorded in the period.".into()] } else { lines }));
    }

    if kind == "remediation_history" {
        let actions = db.list_actions(300).await;
        let lines: Vec<String> = actions.iter().filter(|a| a.created_at >= since).map(|a| format!("{} | {} | {} | status {} | reversible {} | target {} | result {}", fmt_time(a.created_at), a.action_type, a.title, a.status, if a.reversible { "yes" } else { "no" }, a.target, a.result_message)).collect();
        sections.push(("Response actions in the period".into(), if lines.is_empty() { vec!["No response actions were requested in the period.".into()] } else { lines }));
        let audit = db.list_audit(300).await;
        let lines: Vec<String> = audit.iter().filter(|a| a.ts >= since).map(|a| format!("{} | {} | {} | {} | {}", fmt_time(a.ts), a.action, a.target, a.outcome, a.details)).collect();
        sections.push(("Audit records in the period".into(), if lines.is_empty() { vec!["No audit records in the period.".into()] } else { lines }));
    }

    if kind == "daily_activity" || kind == "threat_detections" {
        let recent: Vec<String> = events.iter().take(120).map(|e| format!("{} | {} | {} | {} | {} | {}", fmt_time(e.ts), e.module, e.classification, e.severity, e.title, e.summary)).collect();
        sections.push(("Security events in the period".into(), if recent.is_empty() { vec!["No security events were recorded in the period.".into()] } else { recent }));
    }

    let data = json!({
        "kind": kind,
        "generatedAt": now,
        "periodStart": since,
        "periodEnd": now,
        "openAlerts": open_alerts.iter().map(json_alert).collect::<Vec<_>>(),
        "alertsInPeriod": alerts.iter().map(json_alert).collect::<Vec<_>>(),
        "eventsInPeriod": events.iter().map(|e| json!({"id": e.id, "ts": e.ts, "module": e.module, "eventType": e.event_type, "severity": e.severity, "classification": e.classification, "title": e.title, "summary": e.summary, "processName": e.process_name, "ruleId": e.rule_id, "riskScore": e.risk_score, "confidence": e.confidence, "alertId": e.alert_id})).collect::<Vec<_>>(),
        "sections": sections.iter().map(|(h, l)| json!({"heading": h, "lines": l})).collect::<Vec<_>>(),
    });

    Ok(Report { title: title.to_string(), period_start: since, period_end: now, generated_at: now, sections, data })
}

pub async fn generate(app: &AppHandle, db: &Db, reports_dir: &Path, kind: &str, format: &str) -> Result<ReportFile, String> {
    let now = chrono::Utc::now().timestamp_millis();
    let report = build_report(db, kind, now).await?;
    if !matches!(format, "json" | "csv" | "pdf") {
        return Err("Unsupported report format. Use json, csv or pdf.".into());
    }
    std::fs::create_dir_all(reports_dir).map_err(|e| format!("Could not create the reports folder: {e}"))?;
    let stamp = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now).map(|d| d.format("%Y%m%d-%H%M%S").to_string()).unwrap_or_else(|| now.to_string());
    let file_name = format!("guardpilot-{kind}-{stamp}.{format}");
    let path = reports_dir.join(file_name);
    let bytes: Vec<u8> = match format {
        "json" => {
            let doc = json!({
                "title": report.title, "kind": kind, "generatedAt": report.generated_at, "periodStart": report.period_start, "periodEnd": report.period_end,
                "generatedBy": format!("GuardPilot {}", guardpilot_core::APP_VERSION),
                "source": "Local GuardPilot database only. No data was uploaded.",
                "sections": report.sections.iter().map(|(h, l)| json!({"heading": h, "lines": l})).collect::<Vec<_>>(),
                "data": report.data,
            });
            serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?
        }
        "csv" => {
            let mut out = String::from("\"section\",\"line\"\r\n");
            for (heading, lines) in &report.sections {
                for line in lines {
                    out.push_str(&format!("{},{}\r\n", csv_escape(heading), csv_escape(line)));
                }
            }
            out.into_bytes()
        }
        "pdf" => {
            let subtitle = format!(
                "{} to {}  |  Generated {}  |  Source: local GuardPilot database only",
                fmt_time(report.period_start), fmt_time(report.period_end), fmt_time(report.generated_at)
            );
            let pdf_sections: Vec<PdfSection> = report.sections.iter().map(|(h, l)| PdfSection { heading: h.clone(), lines: l.clone() }).collect();
            render_pdf(&report.title, &subtitle, &pdf_sections)
        }
        _ => unreachable!(),
    };
    std::fs::write(&path, &bytes).map_err(|e| format!("Could not write the report file: {e}"))?;
    let file = db.record_report(kind, format, &path.to_string_lossy(), report.period_start, report.period_end, bytes.len() as i64).await?;
    db.audit("report_generated", &path.to_string_lossy(), "success", &format!("Generated {kind} report as {format} ({} bytes).", bytes.len())).await;
    let _ = app.emit("gp://report", json!({"id": file.id, "kind": kind, "format": format}));
    Ok(file)
}
