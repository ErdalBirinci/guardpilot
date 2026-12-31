//! Explainable security posture scoring.
//!
//! Rules:
//! * A category whose sensor or verification is not active cannot score as healthy.
//! * Every deduction is listed as a factor with its numeric impact.
//! * Scores describe visibility and open findings. They are not a guarantee of safety.

use crate::models::{HealthReport, PostureItem, ScoreComponent, ScoreFactor};
use crate::risk::severity_rank;

#[derive(Debug, Clone)]
pub struct SensorState {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct OpenAlertSummary {
    pub module: String,
    pub severity: String,
    pub rule_id: String,
}

#[derive(Debug, Clone)]
pub struct HealthInput {
    pub now: i64,
    pub sensors: Vec<SensorState>,
    pub open_alerts: Vec<OpenAlertSummary>,
    pub apps_total: i64,
    pub apps_unsigned_user_dirs: i64,
    pub apps_running: i64,
    pub file_monitored: i64,
    pub file_events_high_7d: i64,
    pub file_events_medium_7d: i64,
    pub vuln_feed_loaded: bool,
    pub vuln_feed_stale: bool,
    pub vuln_feed_age_hours: i64,
    pub vuln_feed_version: String,
    pub vuln_critical: i64,
    pub vuln_high: i64,
    pub vuln_medium: i64,
    pub vuln_low: i64,
    pub posture: Vec<PostureItem>,
    pub posture_checked_at: Option<i64>,
    pub privacy_events_24h: i64,
    pub privacy_sensor_active: bool,
    pub privacy_sensor_detail: String,
    pub last_network_heartbeat: Option<i64>,
    pub last_endpoint_heartbeat: Option<i64>,
    pub last_file_heartbeat: Option<i64>,
    pub last_posture_heartbeat: Option<i64>,
}

pub fn posture_label(score: u8) -> &'static str {
    match score {
        85..=100 => "Strong",
        70..=84 => "Fair",
        50..=69 => "Needs attention",
        _ => "At risk",
    }
}

fn status_for(score: u8, active: bool) -> &'static str {
    if !active {
        "inactive"
    } else if score >= 85 {
        "good"
    } else if score >= 65 {
        "fair"
    } else {
        "poor"
    }
}

fn severity_count(alerts: &[OpenAlertSummary], module: &str, severities: &[&str]) -> i64 {
    alerts
        .iter()
        .filter(|a| a.module == module && severities.contains(&a.severity.as_str()))
        .count() as i64
}

fn alert_factor(module: &str, alerts: &[OpenAlertSummary], sev: &str, impact_each: i32, cap: i32) -> Option<(ScoreFactor, i32)> {
    let count = severity_count(alerts, module, &[sev]);
    if count == 0 {
        return None;
    }
    let impact = (count as i32 * impact_each).min(cap);
    let label = format!("{} open {} alert{}", count, sev, if count == 1 { "" } else { "s" });
    let detail = match sev {
        "critical" => "At least one open critical finding needs review.",
        "high" => "At least one open high-severity finding needs review.",
        "medium" => "At least one open medium-severity finding needs review.",
        _ => "At least one open low-severity finding needs review.",
    };
    Some((ScoreFactor { label, impact: -impact, detail: detail.to_string() }, impact))
}

fn sensor<'a>(input: &'a HealthInput, id: &str) -> Option<&'a SensorState> {
    input.sensors.iter().find(|s| s.id == id)
}

fn freshness(last: Option<i64>, now: i64) -> String {
    match last {
        Some(ts) => {
            let secs = ((now - ts) / 1000).max(0);
            if secs < 15 {
                "Sensor reported within the last 15 seconds.".to_string()
            } else if secs < 120 {
                format!("Sensor last reported {secs} seconds ago.")
            } else {
                format!("Sensor last reported {} minutes ago.", secs / 60)
            }
        }
        None => "No sensor report has been recorded yet.".to_string(),
    }
}

fn inactive_component(key: &str, label: &str, weight: u8, sensor_name: &str, detail: &str, action: &str, freshness_text: String) -> ScoreComponent {
    ScoreComponent {
        key: key.to_string(),
        label: label.to_string(),
        score: 0,
        weight,
        status: "inactive".to_string(),
        summary: format!("{sensor_name} is not active. GuardPilot cannot assess this area."),
        factors: vec![ScoreFactor {
            label: format!("{sensor_name} inactive"),
            impact: -100,
            detail: detail.to_string(),
        }],
        actions: vec![action.to_string()],
        data_freshness: freshness_text,
        limitations: "No score can be treated as healthy without an active data source. This area is shown as inactive.".to_string(),
    }
}

fn component(
    key: &str,
    label: &str,
    weight: u8,
    active: bool,
    base: i32,
    mut factors: Vec<(ScoreFactor, i32)>,
    mut actions: Vec<String>,
    data_freshness: String,
    limitations: &str,
    extra_deductions: i32,
) -> ScoreComponent {
    if !active {
        let mut c = inactive_component(key, label, weight, label, "The required check is not active.", "Review platform permissions and sensor status in Settings.", data_freshness);
        if !factors.is_empty() {
            c.factors = factors.drain(..).map(|(f, _)| f).collect();
        }
        if !actions.is_empty() {
            c.actions = actions.drain(..).collect();
        }
        return c;
    }
    let total_deduction: i32 = factors.iter().map(|(_, d)| *d).sum::<i32>() + extra_deductions;
    let score = (base - total_deduction).clamp(0, 100) as u8;
    let summary = if factors.is_empty() && extra_deductions == 0 {
        format!("No open findings were recorded in this area.")
    } else if score >= 85 {
        "Minor findings were recorded. The area is mostly healthy.".to_string()
    } else if score >= 65 {
        "Some findings need attention.".to_string()
    } else {
        "This area needs attention or has limited visibility.".to_string()
    };
    if actions.is_empty() {
        actions.push("No action is needed for this area right now.".to_string());
    }
    ScoreComponent {
        key: key.to_string(),
        label: label.to_string(),
        score,
        weight,
        status: status_for(score, true).to_string(),
        summary,
        factors: factors.drain(..).map(|(f, _)| f).collect(),
        actions,
        data_freshness,
        limitations: limitations.to_string(),
    }
}

pub fn compute_health(input: &HealthInput) -> HealthReport {
    let now = input.now;
    let mut components = Vec::new();

    // 1. Network security (weight 20)
    let net_sensor = sensor(input, "network");
    let net_active = net_sensor.map(|s| s.active).unwrap_or(false);
    let mut net_factors = Vec::new();
    for (sev, each, cap) in [("critical", 35, 70), ("high", 25, 50), ("medium", 12, 30), ("low", 5, 10)] {
        if let Some(v) = alert_factor("network", &input.open_alerts, sev, each, cap) {
            net_factors.push(v);
        }
    }
    let net_actions = if net_factors.is_empty() {
        vec![]
    } else {
        vec![
            "Open Threat Detection and review open network alerts.".to_string(),
            "If you do not recognize a flagged destination, block it in Protection Center.".to_string(),
        ]
    };
    components.push(component(
        "network", "Network security", 20, net_active, 100, net_factors, net_actions,
        freshness(input.last_network_heartbeat, now),
        "Scores reflect open network findings from GuardPilot's endpoint table polling. Encrypted traffic content is not inspected. Inbound versus outbound direction can be inferred when the OS does not report it.",
        0,
    ));

    // 2. Endpoint security (weight 18)
    let ep_sensor = sensor(input, "endpoint");
    let ep_active = ep_sensor.map(|s| s.active).unwrap_or(false);
    let mut ep_factors = Vec::new();
    for (sev, each, cap) in [("critical", 35, 70), ("high", 24, 48), ("medium", 10, 25), ("low", 4, 8)] {
        if let Some(v) = alert_factor("endpoint", &input.open_alerts, sev, each, cap) {
            ep_factors.push(v);
        }
    }
    let ep_actions = if ep_factors.is_empty() {
        vec![]
    } else {
        vec!["Open Threat Detection and review open process and startup findings.".to_string()]
    };
    components.push(component(
        "endpoint", "Endpoint security", 18, ep_active, 100, ep_factors, ep_actions,
        freshness(input.last_endpoint_heartbeat, now),
        "Endpoint monitoring compares process snapshots at a short interval. Very short-lived processes can be missed between snapshots. Privilege changes and kernel-level events are not observed by this build.",
        0,
    ));

    // 3. Application security (weight 14)
    let mut app_factors = Vec::new();
    let suspicious_apps = severity_count(&input.open_alerts, "endpoint", &["high", "critical"]);
    if suspicious_apps > 0 {
        let impact = (suspicious_apps as i32 * 14).min(45);
        app_factors.push((ScoreFactor { label: format!("{suspicious_apps} high or critical endpoint alert(s)"), impact: -impact, detail: "Applications involved in high-severity findings reduce this score.".into() }, impact));
    }
    let mut app_actions = Vec::new();
    if app_factors.is_empty() {
        app_actions.push("No action is needed for applications right now.".to_string());
    } else {
        app_actions.push("Review suspicious applications in Applications and Threat Detection.".to_string());
    }
    let mut app_limitations = "Digital signatures prove who signed a file only when the signature is valid and trusted. A valid signature is not proof that software is safe.";
    let unsigned_penalty = if input.apps_unsigned_user_dirs > 0 { (input.apps_unsigned_user_dirs as i32 * 3).min(18) } else { 0 };
    if unsigned_penalty > 0 {
        app_factors.push((ScoreFactor { label: format!("{} running unsigned app(s) outside standard install folders", input.apps_unsigned_user_dirs), impact: -unsigned_penalty, detail: "Unsigned programs are common and not necessarily harmful. Each one gets a small deduction.".into() }, unsigned_penalty));
    }
    if input.apps_total == 0 {
        app_limitations = "No application inventory has been recorded yet. The inventory is built from running processes and locally registered software.";
    }
    components.push(component(
        "application", "Application security", 14, ep_active, 100, app_factors, app_actions,
        freshness(input.last_endpoint_heartbeat, now), app_limitations, 0,
    ));

    // 4. File integrity (weight 15)
    let file_sensor = sensor(input, "file");
    let file_active = file_sensor.map(|s| s.active).unwrap_or(false);
    let mut file_factors = Vec::new();
    if input.file_monitored == 0 {
        file_factors.push((ScoreFactor { label: "No protected file baseline".into(), impact: -45, detail: "GuardPilot has not recorded a baseline for any protected folder.".into() }, 45));
    }
    let high_file_alerts = severity_count(&input.open_alerts, "file", &["critical", "high"]);
    if high_file_alerts > 0 {
        let impact = (high_file_alerts as i32 * 18).min(50);
        file_factors.push((ScoreFactor { label: format!("{high_file_alerts} open high or critical file alert(s)"), impact: -impact, detail: "Protected files changed unexpectedly or a new startup executable appeared.".into() }, impact));
    }
    let med_file_alerts = severity_count(&input.open_alerts, "file", &["medium", "low"]);
    if med_file_alerts > 0 {
        let impact = (med_file_alerts as i32 * 8).min(24);
        file_factors.push((ScoreFactor { label: format!("{med_file_alerts} open medium or low file alert(s)"), impact: -impact, detail: "Protected files changed after their baseline was recorded.".into() }, impact));
    }
    let mut file_actions = Vec::new();
    if file_factors.is_empty() {
        file_actions.push("No action is needed for protected files right now.".to_string());
    } else if input.file_monitored == 0 {
        file_actions.push("Add a folder in File Integrity and let GuardPilot record its baseline.".to_string());
    } else {
        file_actions.push("Review changed files in File Integrity and update the baseline only when you trust the change.".to_string());
    }
    components.push(component(
        "file", "File integrity", 15, file_active, 100, file_factors, file_actions,
        freshness(input.last_file_heartbeat, now),
        "Only folders added to File Integrity are watched. GuardPilot does not hash the whole disk. Changes made while GuardPilot is closed are found by the next baseline comparison.",
        0,
    ));

    // 5. Vulnerability exposure (weight 13)
    let mut vuln_factors = Vec::new();
    let vuln_active = input.vuln_feed_loaded;
    if !vuln_active {
        vuln_factors.push((ScoreFactor { label: "No verified vulnerability feed loaded".into(), impact: -45, detail: "Without a feed, GuardPilot cannot check installed versions against known vulnerabilities. This is a visibility gap, not a clean result.".into() }, 45));
    } else if input.vuln_feed_stale {
        vuln_factors.push((ScoreFactor { label: "Vulnerability feed is stale".into(), impact: -25, detail: format!("The local feed (version {}) was generated {} hours ago. New or corrected advisories may be missing.", input.vuln_feed_version, input.vuln_feed_age_hours) }, 25));
    }
    for (label, count, each, cap) in [
        ("critical-severity", input.vuln_critical, 22, 60),
        ("high-severity", input.vuln_high, 14, 45),
        ("medium-severity", input.vuln_medium, 6, 20),
        ("low-severity", input.vuln_low, 2, 6),
    ] {
        if count > 0 {
            let impact = ((count as i32) * each).min(cap);
            vuln_factors.push((ScoreFactor { label: format!("{count} open {label} vulnerability finding(s)"), impact: -impact, detail: "The installed version falls inside a verified affected range from the local signed feed.".into() }, impact));
        }
    }
    let mut vuln_actions = Vec::new();
    if !vuln_active {
        vuln_actions.push("Import a signed vulnerability feed in Vulnerabilities to enable version checks.".to_string());
    } else if input.vuln_feed_stale {
        vuln_actions.push("Import a newer signed vulnerability feed.".to_string());
    }
    if input.vuln_high + input.vuln_critical > 0 {
        vuln_actions.push("Update the affected applications listed in Vulnerabilities first.".to_string());
    }
    if vuln_actions.is_empty() {
        vuln_actions.push("Keep applications updated and refresh the feed regularly.".to_string());
    }
    let vuln_freshness = if input.vuln_feed_loaded { format!("Feed version {}; generated {} hours ago.", input.vuln_feed_version, input.vuln_feed_age_hours) } else { "No feed has been imported.".to_string() };
    components.push(component(
        "vulnerability", "Vulnerability exposure", 13, vuln_active, 100, vuln_factors, vuln_actions, vuln_freshness,
        "Matching requires the product identity and a comparable installed version inside a stated affected range. Unparseable versions are not matched. Only imported locally verified feeds are used; coverage depends on the feed.",
        0,
    ));

    // 6. Privacy posture (weight 8)
    let mut privacy_factors = Vec::new();
    if !input.privacy_sensor_active {
        privacy_factors.push((ScoreFactor { label: "Privacy access monitoring unavailable".into(), impact: -50, detail: input.privacy_sensor_detail.clone() }, 50));
    }
    let mut privacy_actions = Vec::new();
    if !input.privacy_sensor_active {
        privacy_actions.push("Review camera and microphone permissions in your operating system settings.".to_string());
    } else {
        privacy_actions.push("Review recent camera and microphone use in Privacy Guardian.".to_string());
    }
    components.push(component(
        "privacy", "Privacy posture", 8, true, 100, privacy_factors, privacy_actions,
        if input.privacy_sensor_active { format!("Privacy access records checked; {} access record(s) in the last 24 hours. Last observed use is informational.", input.privacy_events_24h) } else { "No privacy sensor is available on this system.".to_string() },
        "Camera and microphone records show the last reported access time from operating-system settings. They are indicators, not a live recording of use. Location access is not monitored by this build.",
        0,
    ));

    // 7. Security configuration (weight 12)
    let posture_active = !input.posture.is_empty() && input.posture_checked_at.is_some();
    let mut cfg_factors = Vec::new();
    let mut cfg_actions = Vec::new();
    if posture_active {
        for item in &input.posture {
            match item.status.as_str() {
                "critical" => {
                    cfg_factors.push((ScoreFactor { label: format!("{}: {}", item.label, item.value), impact: -50, detail: format!("{} {}", item.detail, item.source) }, 50));
                    cfg_actions.push(format!("Review {} in Settings or your operating system security settings.", item.label));
                }
                "warning" => {
                    cfg_factors.push((ScoreFactor { label: format!("{}: {}", item.label, item.value), impact: -25, detail: format!("{} {}", item.detail, item.source) }, 25));
                    cfg_actions.push(format!("Review {} in your operating system security settings.", item.label));
                }
                "unknown" => {
                    cfg_factors.push((ScoreFactor { label: format!("{} could not be verified", item.label), impact: -10, detail: format!("{} {}", item.detail, item.source) }, 10));
                }
                _ => {}
            }
        }
        if cfg_factors.is_empty() {
            cfg_actions.push("No action is needed for the verified settings right now.".to_string());
        }
    }
    let cfg_freshness = match input.posture_checked_at {
        Some(ts) => format!("Security settings last verified {} seconds ago.", ((now - ts) / 1000).max(0)),
        None => "Security settings have not been verified yet.".to_string(),
    };
    // If no posture checks exist, component() must not report healthy.
    let mut cfg = component(
        "configuration", "Security configuration", 12, posture_active, 100, cfg_factors, cfg_actions, cfg_freshness,
        "Configuration checks read the operating system's reported state. A check marked unknown is not treated as enabled. GuardPilot never changes these settings automatically.",
        0,
    );
    if !posture_active {
        cfg.factors = vec![ScoreFactor { label: "Security settings not verified".into(), impact: -100, detail: "GuardPilot has not received a successful configuration check from the operating system.".into() }];
        cfg.actions = vec!["Wait for the first configuration check, or review platform permissions in Settings.".to_string()];
    }
    components.push(cfg);

    let weight_sum: u32 = components.iter().map(|c| c.weight as u32).sum();
    let weighted: u32 = components.iter().map(|c| c.score as u32 * c.weight as u32).sum();
    let overall = if weight_sum == 0 { 0 } else { ((weighted as f64 / weight_sum as f64).round() as u8).clamp(0, 100) };
    let inactive: Vec<&str> = components.iter().filter(|c| c.status == "inactive").map(|c| c.label.as_str()).collect();
    let summary = if inactive.is_empty() {
        format!("{} of {} weighted points, based on active sensors and verified settings. Open findings are listed under each area.", overall, weight_sum)
    } else {
        format!("{} of {} weighted points. These areas are not active and score zero: {}.", overall, weight_sum, inactive.join(", "))
    };
    let _ = severity_rank("info");

    HealthReport {
        generated_at: now,
        overall_score: overall,
        overall_label: posture_label(overall).to_string(),
        summary,
        components,
        methodology: "Each area starts at 100 points. The listed open findings and verification gaps subtract points, capped per factor. Inactive sensors score 0 for their area. The overall score is the weighted average of the seven areas (weights: network 20, endpoint 18, application 14, file 15, vulnerability 13, privacy 8, configuration 12). Scores are recomputed from local records on request. This model measures visibility and open findings; it cannot prove that a computer is safe.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sensor(id: &str, active: bool) -> SensorState {
        SensorState { id: id.into(), name: id.into(), active, detail: String::new() }
    }

    fn input() -> HealthInput {
        HealthInput {
            now: 10_000_000,
            sensors: vec![sensor("network", true), sensor("endpoint", true), sensor("file", true), sensor("posture", true), sensor("privacy", true)],
            open_alerts: vec![],
            apps_total: 10,
            apps_unsigned_user_dirs: 0,
            apps_running: 3,
            file_monitored: 5,
            file_events_high_7d: 0,
            file_events_medium_7d: 0,
            vuln_feed_loaded: true,
            vuln_feed_stale: false,
            vuln_feed_age_hours: 2,
            vuln_feed_version: "test".into(),
            vuln_critical: 0,
            vuln_high: 0,
            vuln_medium: 0,
            vuln_low: 0,
            posture: vec![PostureItem { key: "firewall".into(), label: "Firewall".into(), status: "ok".into(), value: "On".into(), detail: String::new(), checked_at: 10_000_000, source: "test".into() }],
            posture_checked_at: Some(10_000_000),
            privacy_events_24h: 0,
            privacy_sensor_active: true,
            privacy_sensor_detail: String::new(),
            last_network_heartbeat: Some(10_000_000),
            last_endpoint_heartbeat: Some(10_000_000),
            last_file_heartbeat: Some(10_000_000),
            last_posture_heartbeat: Some(10_000_000),
        }
    }

    #[test]
    fn healthy_input_scores_100() {
        let r = compute_health(&input());
        assert_eq!(r.overall_score, 100);
        assert_eq!(r.overall_label, "Strong");
    }

    #[test]
    fn inactive_network_sensor_scores_zero_and_lowers_total() {
        let mut i = input();
        i.sensors[0].active = false;
        let r = compute_health(&i);
        let net = r.components.iter().find(|c| c.key == "network").unwrap();
        assert_eq!(net.score, 0);
        assert_eq!(net.status, "inactive");
        assert!(r.overall_score < 100);
        assert!(r.summary.contains("Network security"));
    }

    #[test]
    fn no_vulnerability_feed_is_not_a_clean_result() {
        let mut i = input();
        i.vuln_feed_loaded = false;
        let r = compute_health(&i);
        let v = r.components.iter().find(|c| c.key == "vulnerability").unwrap();
        assert!(v.score <= 55);
        assert_eq!(v.status, "inactive");
        assert!(v.factors.iter().any(|f| f.label.contains("No verified")));
    }

    #[test]
    fn firewall_off_is_critical_configuration_factor() {
        let mut i = input();
        i.posture[0].status = "critical".into();
        i.posture[0].value = "Off".into();
        let r = compute_health(&i);
        let c = r.components.iter().find(|c| c.key == "configuration").unwrap();
        assert_eq!(c.score, 50);
        assert!(c.factors[0].impact == -50);
        assert!(c.actions.iter().any(|a| a.contains("Firewall")));
    }

    #[test]
    fn alerts_deduct_from_network_with_cap() {
        let mut i = input();
        i.open_alerts = vec![
            OpenAlertSummary { module: "network".into(), severity: "critical".into(), rule_id: "R-NET-001".into() },
            OpenAlertSummary { module: "network".into(), severity: "critical".into(), rule_id: "R-NET-001".into() },
            OpenAlertSummary { module: "network".into(), severity: "critical".into(), rule_id: "R-NET-001".into() },
        ];
        let r = compute_health(&i);
        let n = r.components.iter().find(|c| c.key == "network").unwrap();
        assert_eq!(n.score, 30, "three critical alerts are capped at 70 deduction");
    }

    #[test]
    fn missing_privacy_sensor_shows_limited_score() {
        let mut i = input();
        i.privacy_sensor_active = false;
        let r = compute_health(&i);
        let p = r.components.iter().find(|c| c.key == "privacy").unwrap();
        assert_eq!(p.score, 50);
        assert!(p.factors.iter().any(|f| f.impact == -50));
    }
}
