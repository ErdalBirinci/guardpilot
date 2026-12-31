//! Deterministic, local security assistant.
//!
//! It never calls a remote model and never invents a finding. Every answer is
//! built from the AssistantContext, which the backend fills from local records.

use crate::models::{AlertRow, AssistantAnswer, AssistantContext};
use crate::risk::severity_rank;

fn cite_alert(a: &AlertRow) -> String {
    format!("Alert {} ({}, risk {}/100, confidence {}%, {} occurrence(s))", a.id.chars().take(8).collect::<String>(), a.title, a.risk_score, a.confidence, a.occurrences)
}

fn alert_answer(a: &AlertRow) -> AssistantAnswer {
    let e = &a.explanation;
    let answer = format!(
        "Here is what GuardPilot recorded for this alert, using only local evidence.\n\nWHAT HAPPENED\n{}\n\nWHY IT WAS FLAGGED\n{}\n\nWHAT IT MEANS FOR YOU\n{}\n\nHOW SERIOUS IT IS\n{}\n\nThe alert is currently marked \"{}\".",
        e.what_happened, e.why_flagged, e.what_it_means, e.how_serious, a.status
    );
    let mut facts = vec![
        format!("Alert {} uses rule {}; risk is {} ({}), confidence is {}%.", a.id, a.rule_id, a.risk_score, a.risk_level, a.confidence),
        format!("Classification: {}. This is the label attached by the rule, not a statement of intent.", a.classification),
    ];
    if a.occurrences > 1 {
        facts.push(format!("The same activity was observed {} times. The latest observation was at {}.", a.occurrences, a.last_seen));
    }
    if let Some(ev) = &a.event {
        facts.push(format!("Supporting event {} was recorded at {}.", ev.id, ev.ts));
    }
    let mut evidence: Vec<String> = e.technical_details.iter().map(|d| format!("{}: {}", d.label, d.value)).collect();
    if let Some(ev) = &a.event {
        evidence.push(format!("Event ID {}", ev.id));
    }
    let mut suggestions = e.what_to_do.clone();
    suggestions.push("GuardPilot will not take a response action unless you approve it in Protection Center.".to_string());
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: format!(
            "Confidence is {}%. {} GuardPilot cannot see the content of encrypted connections or know the intent of the person or program behind this activity.",
            a.confidence,
            if a.confidence >= 85 { "The evidence is strong, but it can still be wrong or out of date." } else { "The evidence is limited, so treat this as a reason to look closer rather than a final conclusion." }
        ),
        intent: "alert_explanation".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

pub fn answer_question(question: &str, ctx: &AssistantContext) -> AssistantAnswer {
    let q = question.trim().to_ascii_lowercase();
    if q.is_empty() {
        return AssistantAnswer {
            answer: "Ask me about your current security status, recent activity, an alert, traffic by application, vulnerabilities, or what changed. I answer from GuardPilot's local records only.".into(),
            facts: vec![],
            evidence: vec![],
            suggestions: vec!["Try: Is my computer safe right now?".into()],
            uncertainty: "No question was entered, so no records were analyzed.".into(),
            intent: "empty".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    }

    let asks_safe = q.contains("safe") || q.contains("risk") || q.contains("right now") || q.contains("am i");
    let asks_24h = (q.contains("24 hour") || q.contains("last day") || q.contains("today") || q.contains("yesterday") && q.contains("happened")) && !q.contains("changed");
    let asks_changed = q.contains("changed") || q.contains("what changed") || q.contains("since yesterday") || q.contains("new ");
    let asks_vuln = q.contains("vulnerab") || q.contains("cve") || q.contains("patch") || q.contains("update which");
    let asks_traffic = q.contains("traffic") || q.contains("connection") || q.contains("network") || q.contains("bandwidth") || q.contains("data usage");
    let asks_alert = q.contains("alert") || q.contains("flagged") || q.contains("this mean") || q.contains("why is this connection");
    let asks_next = q.contains("what should i do") || q.contains("what do i do") || q.contains("next") || q.contains("recommend");

    if ctx.focus_alert.is_some() && (asks_alert || asks_safe && q.contains("this")) {
        return alert_answer(ctx.focus_alert.as_ref().unwrap());
    }
    if asks_changed {
        return changes_answer(ctx);
    }
    if asks_vuln {
        return vulnerability_answer(ctx);
    }
    if asks_traffic {
        return traffic_answer(ctx);
    }
    if asks_alert && !ctx.open_alerts.is_empty() {
        return alert_answer(&ctx.open_alerts[0]);
    }
    if asks_24h {
        return recent_answer(ctx);
    }
    if asks_next {
        return next_answer(ctx);
    }
    if asks_safe {
        return safe_answer(ctx);
    }
    if asks_alert {
        return AssistantAnswer {
            answer: "There are no open alerts in the local records right now, so there is no alert for me to explain. You can ask whether the computer is safe, what happened in the last 24 hours, or what changed since yesterday.".into(),
            facts: vec![format!("Open alerts: {}.", ctx.open_alerts.len())],
            evidence: vec![],
            suggestions: vec!["Ask: Is my computer safe right now?".into()],
            uncertainty: "No open alert exists to analyze. This does not prove that nothing is wrong.".into(),
            intent: "alert_explanation".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    }
    overview_answer(ctx)
}

fn inactive_sensors(ctx: &AssistantContext) -> Vec<String> {
    ctx.sensors_inactive.clone()
}

fn safe_answer(ctx: &AssistantContext) -> AssistantAnswer {
    let inactive = inactive_sensors(ctx);
    let mut answer = String::new();
    if ctx.open_alerts.is_empty() {
        answer.push_str("GuardPilot has no open alerts in its local records. ");
    } else {
        answer.push_str(&format!(
            "GuardPilot has {} open alert{}. ",
            ctx.open_alerts.len(),
            if ctx.open_alerts.len() == 1 { "" } else { "s" }
        ));
    }
    answer.push_str(&format!("The current security posture is {} ({} of 100). ", ctx.overall_label, ctx.overall_score));
    if inactive.is_empty() {
        answer.push_str("All required monitoring sources are active. ");
    } else {
        answer.push_str(&format!(
            "These areas have no active monitoring or data source, so GuardPilot has no visibility there: {}. ",
            inactive.join(", ")
        ));
    }
    if ctx.firewall_off {
        answer.push_str("The last verified check reported that the firewall is off. ");
    }
    if ctx.realtime_off {
        answer.push_str("The last verified check reported that operating-system real-time protection is off. ");
    }
    if !ctx.open_alerts.is_empty() {
        answer.push_str("\n\nOpen alerts to review:\n");
        for (i, a) in ctx.open_alerts.iter().take(5).enumerate() {
            answer.push_str(&format!("{}. {} (risk {} / 100, {})\n", i + 1, a.title, a.risk_score, a.risk_level));
        }
    }
    answer.push_str("\n\nI cannot prove that a computer is safe. I can only tell you what GuardPilot observed and which areas it cannot see.");

    let facts = vec![
        format!("Open alerts: {} ({} critical, {} high).", ctx.total_open_alerts, ctx.open_alerts.iter().filter(|a| a.severity == "critical").count(), ctx.open_alerts.iter().filter(|a| a.severity == "high").count()),
        format!("Confirmed malicious alerts in local history: {}.", ctx.total_malicious_alerts),
        format!("Active network connections: {}; flagged active connections: {}.", ctx.active_connections, ctx.flagged_connections),
        format!("Events recorded in the last 24 hours: {}.", ctx.events_24h),
    ];
    let evidence = ctx.open_alerts.iter().take(5).map(cite_alert).collect();
    let suggestions = if ctx.open_alerts.is_empty() {
        vec![
            "No response action is needed for open alerts.".into(),
            "Review any inactive monitoring sources in Settings.".into(),
        ]
    } else {
        ctx.open_alerts.iter().take(3).flat_map(|a| a.explanation.what_to_do.iter().take(1).cloned()).collect()
    };
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: "This answer is based on local GuardPilot records at the time of your question. A missing alert can mean the activity was not detected, not that it did not happen. GuardPilot does not inspect encrypted content.".into(),
        intent: "safety_overview".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn recent_answer(ctx: &AssistantContext) -> AssistantAnswer {
    let since = ctx.now - 24 * 3600 * 1000;
    let recent: Vec<_> = ctx.recent_events.iter().filter(|e| e.ts >= since).take(8).collect();
    let mut answer = format!("In the last 24 hours, GuardPilot recorded {} security event{}.", ctx.events_24h, if ctx.events_24h == 1 { "" } else { "s" });
    if ctx.resolved_24h > 0 {
        answer.push_str(&format!(" {} alert{} changed to a closed or resolved state in that period.", ctx.resolved_24h, if ctx.resolved_24h == 1 { " was" } else { "s were" }));
    }
    if ctx.open_alerts.is_empty() {
        answer.push_str(" No alert is currently open.");
    } else {
        answer.push_str(&format!(" {} alert{} currently open.", ctx.open_alerts.len(), if ctx.open_alerts.len() == 1 { " is" } else { "s are" }));
    }
    if recent.is_empty() {
        answer.push_str("\n\nGuardPilot's recent-event list has no entries from the last 24 hours. This can be normal on a quiet computer. Process starts, file changes in protected folders, alerts and privacy access records are the main entries in this list.");
    } else {
        answer.push_str("\n\nMost recent recorded events:\n");
        for e in &recent {
            answer.push_str(&format!("- {}: {} ({})\n", e.title, e.summary, e.severity));
        }
    }
    let facts = vec![
        format!("Security events in the last 24 hours: {}.", ctx.events_24h),
        format!("Alerts closed or resolved in the last 24 hours: {}.", ctx.resolved_24h),
        format!("Open alerts at the time of this answer: {}.", ctx.open_alerts.len()),
    ];
    let evidence = recent.iter().map(|e| format!("Event {} at {}: {}", e.id, e.ts, e.title)).collect();
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions: if ctx.open_alerts.is_empty() { vec!["Open Security Timeline to review the full record.".into()] } else { vec!["Review open alerts in Threat Detection.".into()] },
        uncertainty: "This counts events that GuardPilot recorded locally. Activity while GuardPilot was closed is not in the event list. Normal connections are stored in Live Network, not counted as security events here.".into(),
        intent: "recent_activity".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn traffic_answer(ctx: &AssistantContext) -> AssistantAnswer {
    if ctx.top_traffic_apps.is_empty() {
        return AssistantAnswer {
            answer: "GuardPilot has no active internet connections in its latest network snapshot. Encryption or sandboxing can hide which process owns a socket on some systems, so this list may be incomplete.".into(),
            facts: vec![format!("Active connections: {}.", ctx.active_connections)],
            evidence: vec![],
            suggestions: vec!["Open Live Network to refresh the current connection list.".into()],
            uncertainty: "Connection ownership comes from the operating system's socket-to-process table. Sockets owned by other users may not be attributable.".into(),
            intent: "traffic_by_app".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    }
    let flagged: Vec<_> = ctx.top_traffic_apps.iter().filter(|a| a.flagged > 0).collect();
    let mut answer = String::new();
    if flagged.is_empty() {
        answer.push_str("No running application currently has a connection with a GuardPilot alert. ");
    } else {
        answer.push_str(&format!("{} application{} currently {} flagged connection{}. ", flagged.len(), if flagged.len() == 1 { "" } else { "s" }, if flagged.len() == 1 { "has" } else { "have" }, if flagged.len() == 1 { "" } else { "s" }));
        for a in flagged.iter().take(3) {
            answer.push_str(&format!("{} has {} flagged connection{} and reached {} distinct destination{} in the latest snapshot. ", a.process_name, a.flagged, if a.flagged == 1 { "" } else { "s" }, a.destinations, if a.destinations == 1 { "" } else { "s" }));
        }
    }
    answer.push_str("Most connected applications in the current snapshot:\n");
    for a in ctx.top_traffic_apps.iter().take(5) {
        answer.push_str(&format!("- {}: {} connection{}, {} distinct destination{}, highest risk {}/100\n", a.process_name, a.connections, if a.connections == 1 { "" } else { "s" }, a.destinations, if a.destinations == 1 { "" } else { "s" }, a.max_risk));
    }
    answer.push_str("\nThese are connection counts, not bytes. GuardPilot does not currently measure per-connection transfer size, so I cannot tell you which application uses the most bandwidth.");
    let facts: Vec<String> = ctx.top_traffic_apps.iter().take(5).map(|a| format!("{}: {} active connection(s), {} distinct destination(s), {} flagged.", a.process_name, a.connections, a.destinations, a.flagged)).collect();
    let evidence = ctx.top_traffic_apps.iter().take(5).map(|a| format!("Process {} at {}", a.process_name, a.executable_path.clone().unwrap_or_else(|| "unknown path".into()))).collect();
    let suggestions = if flagged.is_empty() { vec!["No network response action is recommended from this snapshot.".into()] } else { vec!["Open Live Network to inspect the flagged connections and consider blocking the destination or application.".into()] };
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: "This reflects active sockets in the latest poll, not total data transfer. Direction is inferred where the OS does not report it. GuardPilot does not inspect encrypted payloads.".into(),
        intent: "traffic_by_app".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn vulnerability_answer(ctx: &AssistantContext) -> AssistantAnswer {
    if !ctx.vuln_feed_loaded {
        return AssistantAnswer {
            answer: "No verified vulnerability feed is loaded, so GuardPilot cannot check installed application versions against known vulnerabilities. This is a visibility gap, not a clean result. GuardPilot will not invent findings to fill the gap.".into(),
            facts: vec!["No local vulnerability feed is present.".into()],
            evidence: vec![],
            suggestions: vec!["Import a signed vulnerability feed in Vulnerabilities.".into()],
            uncertainty: "Without a feed there is no vulnerability data to rank. I will not invent findings.".into(),
            intent: "vulnerabilities".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    }
    if ctx.vulnerabilities.is_empty() {
        return AssistantAnswer {
            answer: "The local verified vulnerability feed is loaded, and GuardPilot has no open findings for the installed applications it could compare. Some applications may lack a comparable version or may not be covered by the feed.".into(),
            facts: vec![
                "Verified vulnerability feed loaded.".into(),
                format!("Feed stale: {}.", if ctx.vuln_feed_stale { "yes" } else { "no" }),
                "Open matched findings: 0.".into(),
            ],
            evidence: vec![],
            suggestions: vec!["Keep applications updated and import a newer feed when available.".into()],
            uncertainty: "No finding does not mean no vulnerability exists. Coverage depends on the feed and on whether installed versions can be read and compared.".into(),
            intent: "vulnerabilities".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    }
    let mut sorted = ctx.vulnerabilities.clone();
    sorted.sort_by(|a, b| b.cvss.unwrap_or(0.0).partial_cmp(&a.cvss.unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal));
    let mut answer = String::from("Prioritize vulnerabilities by possible impact, then by whether the affected application is running or exposed to untrusted content. The highest-priority matched findings are:\n");
    for (i, v) in sorted.iter().take(5).enumerate() {
        answer.push_str(&format!("{}. {} in {} {}: {} severity{}\n   {}\n", i + 1, v.cve_id, v.app_name, v.app_version, v.severity, v.cvss.map(|c| format!(", CVSS {:.1}", c)).unwrap_or_default(), v.recommendation));
    }
    if ctx.vuln_feed_stale {
        answer.push_str("\nThe loaded feed is stale. Newer advisories or fixed versions may exist.");
    }
    let facts = sorted.iter().take(5).map(|v| format!("{} affects {} {} (feed {}).", v.cve_id, v.app_name, v.app_version, v.feed_version)).collect();
    let evidence = sorted.iter().take(5).map(|v| format!("Finding {} from {}", v.id, v.source)).collect();
    let suggestions = sorted.iter().take(3).map(|v| v.recommendation.clone()).collect();
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: "Ranking uses the CVSS score from the feed and does not model your specific setup. A finding means the installed version is inside a verified affected range. Confirm the fixed version with the publisher before updating.".into(),
        intent: "vulnerabilities".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn changes_answer(ctx: &AssistantContext) -> AssistantAnswer {
    let Some(c) = &ctx.changes else {
        return AssistantAnswer {
            answer: "I do not have a change report for this question. Open What Changed on the Command Center to compare current records with the selected period.".into(),
            facts: vec![],
            evidence: vec![],
            suggestions: vec!["Open What Changed.".into()],
            uncertainty: "No comparison data was supplied.".into(),
            intent: "what_changed".into(),
            provider: "guardpilot-deterministic-v1".into(),
        };
    };
    let hours = ((c.generated_at - c.since).max(0) / 3_600_000).max(1);
    let mut answer = format!("Compared with the last {hours} hours, GuardPilot found {} change{} in its local records.", c.total_changes, if c.total_changes == 1 { "" } else { "s" });
    if c.total_changes == 0 {
        answer.push_str(" No new application, new startup entry, new destination, modified protected file, new matched vulnerability or changed security setting was recorded in that period.");
    } else {
        answer.push_str(&format!(
            "\n- New applications: {}\n- New startup entries: {}\n- New remote destinations: {}\n- Modified protected files: {}\n- New matched vulnerabilities: {}\n- Changed security settings: {}",
            c.new_apps.len(), c.new_startup_entries.len(), c.new_destinations.len(), c.modified_files.len(), c.new_vulnerabilities.len(), c.configuration_changes.len()
        ));
        if !c.new_startup_entries.is_empty() {
            answer.push_str("\n\nNew startup entries:\n");
            for s in c.new_startup_entries.iter().take(5) {
                answer.push_str(&format!("- {}: {}\n", s.name, s.command));
            }
        }
        if !c.new_destinations.is_empty() {
            answer.push_str("\n\nNew remote destinations:\n");
            for d in c.new_destinations.iter().take(5) {
                answer.push_str(&format!("- {} contacted {} by {}\n", d.process_name, d.remote_ip.clone().or(d.remote_domain.clone()).unwrap_or_else(|| "unknown".into()), d.remote_port.map(|p| format!("port {p}")).unwrap_or_else(|| "an unknown port".into())));
            }
        }
    }
    let facts = vec![
        format!("New applications: {}.", c.new_apps.len()),
        format!("New startup entries: {}.", c.new_startup_entries.len()),
        format!("New remote destinations: {}.", c.new_destinations.len()),
        format!("Modified protected files: {}.", c.modified_files.len()),
        format!("New matched vulnerabilities: {}.", c.new_vulnerabilities.len()),
        format!("Security setting changes: {}.", c.configuration_changes.len()),
    ];
    let evidence = c.new_startup_entries.iter().take(3).map(|s| format!("Startup entry {} ({})", s.name, s.id)).chain(c.new_vulnerabilities.iter().take(3).map(|v| format!("Vulnerability finding {} ({})", v.id, v.cve_id))).collect();
    let suggestions = vec!["Open What Changed on the Command Center to inspect each item and its evidence.".into()];
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: "A new destination or application is not necessarily suspicious. This comparison covers only records GuardPilot stored and only while its sensors were active.".into(),
        intent: "what_changed".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn next_answer(ctx: &AssistantContext) -> AssistantAnswer {
    let mut suggestions = Vec::new();
    let mut sorted = ctx.open_alerts.clone();
    sorted.sort_by(|a, b| severity_rank(&b.severity).cmp(&severity_rank(&a.severity)).then(b.risk_score.cmp(&a.risk_score)));
    let mut answer = String::new();
    if sorted.is_empty() {
        answer.push_str("You have no open alerts that need a response. ");
    } else {
        answer.push_str("Review these open alerts first, in this order:\n");
        for (i, a) in sorted.iter().take(4).enumerate() {
            answer.push_str(&format!("{}. {} (risk {}/100). {}\n", i + 1, a.title, a.risk_score, a.explanation.what_to_do.first().cloned().unwrap_or_default()));
        }
        if let Some(first) = sorted.first() {
            if let (Some(kind), Some(target)) = (first.recommended_action.as_ref(), first.recommended_target.as_ref()) {
                suggestions.push(format!("Open Protection Center to review the suggested action \"{}\" for {}. It will show consequences and require your approval.", kind, target));
            }
        }
    }
    if ctx.firewall_off {
        suggestions.push("Turn the firewall back on in Windows Security or your operating system settings.".into());
    }
    if ctx.realtime_off {
        suggestions.push("Turn real-time protection back on in Windows Security or your operating system settings.".into());
    }
    if ctx.vuln_feed_loaded && ctx.vuln_feed_stale {
        suggestions.push("Import a newer signed vulnerability feed.".into());
    }
    if !inactive_sensors(ctx).is_empty() {
        suggestions.push(format!("Check inactive monitoring sources in Settings: {}.", inactive_sensors(ctx).join(", ")));
    }
    if suggestions.is_empty() {
        suggestions.push("No action is required from current records. Keep GuardPilot running so it can watch for changes.".into());
    }
    if answer.is_empty() {
        answer.push_str("No open alert has a ready-made response action. The suggestions below cover visibility gaps and maintenance.");
    }
    let facts = vec![
        format!("Open alerts: {}.", ctx.open_alerts.len()),
        format!("Inactive monitoring sources: {}.", inactive_sensors(ctx).len()),
        format!("Firewall reported off: {}; real-time protection reported off: {}.", if ctx.firewall_off { "yes" } else { "no" }, if ctx.realtime_off { "yes" } else { "no" }),
    ];
    let evidence = sorted.iter().take(4).map(cite_alert).collect();
    AssistantAnswer {
        answer,
        facts,
        evidence,
        suggestions,
        uncertainty: "These are suggestions based on open local findings. No action has been taken. GuardPilot requires your explicit approval before any response action.".into(),
        intent: "next_steps".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

fn overview_answer(ctx: &AssistantContext) -> AssistantAnswer {
    let answer = format!(
        "I am GuardPilot's local security assistant. I answer from this computer's records only; I do not use a cloud AI service. Right now the security posture is {} ({} of 100), with {} open alert{} and {} active network connection{}.",
        ctx.overall_label, ctx.overall_score, ctx.open_alerts.len(), if ctx.open_alerts.len() == 1 { "" } else { "s" }, ctx.active_connections, if ctx.active_connections == 1 { "" } else { "s" }
    );
    AssistantAnswer {
        answer,
        facts: vec![format!("Events in the last 24 hours: {}.", ctx.events_24h)],
        evidence: ctx.open_alerts.iter().take(3).map(cite_alert).collect(),
        suggestions: vec![
            "Ask: Is my computer safe right now?".into(),
            "Ask: What happened during the last 24 hours?".into(),
            "Ask: Which application is generating unusual traffic?".into(),
            "Ask: Which vulnerabilities should I prioritize?".into(),
            "Ask: Has anything changed since yesterday?".into(),
        ],
        uncertainty: "I only explain existing GuardPilot findings. I cannot see encrypted content, and I cannot prove that a computer is safe.".into(),
        intent: "overview".into(),
        provider: "guardpilot-deterministic-v1".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AlertExplanation, AssistantContext};
    use crate::risk::risk_level;

    fn alert(title: &str, classification: &str) -> AlertRow {
        AlertRow {
            id: "11111111-2222-3333-4444-555555555555".into(),
            event_id: "e1".into(),
            rule_id: "R-NET-001".into(),
            title: title.into(),
            category: "Known malicious destination".into(),
            severity: "critical".into(),
            classification: classification.into(),
            risk_score: 92,
            confidence: 95,
            status: "open".into(),
            feedback: None,
            explanation: AlertExplanation {
                what_happened: "Program X connected to a listed destination.".into(),
                why_flagged: "The IP is listed as malicious in the local feed.".into(),
                what_it_means: "Data sent there could be collected.".into(),
                how_serious: "Severity: Critical. Confidence: 95%.".into(),
                severity: "critical".into(),
                confidence: 95,
                what_to_do: vec!["Block the destination if you do not recognize it.".into()],
                technical_details: vec![],
            },
            process_name: Some("x.exe".into()),
            executable_path: None,
            remote_ip: Some("203.0.113.9".into()),
            file_path: None,
            created_at: 0,
            last_seen: 0,
            occurrences: 1,
            risk_level: risk_level(92).into(),
            event: None,
            recommended_action: Some("block_destination".into()),
            recommended_target: Some("203.0.113.9".into()),
        }
    }

    fn ctx() -> AssistantContext {
        AssistantContext {
            now: 1_000_000_000,
            overall_score: 92,
            overall_label: "Strong".into(),
            open_alerts: vec![],
            resolved_24h: 0,
            events_24h: 0,
            active_connections: 4,
            flagged_connections: 0,
            top_traffic_apps: vec![],
            recent_events: vec![],
            health: None,
            changes: None,
            vulnerabilities: vec![],
            vuln_feed_loaded: false,
            vuln_feed_stale: false,
            focus_alert: None,
            sensors_inactive: vec![],
            firewall_off: false,
            realtime_off: false,
            total_malicious_alerts: 0,
            total_open_alerts: 0,
        }
    }

    #[test]
    fn safe_answer_never_claims_absolute_safety() {
        let a = answer_question("Is my computer safe right now?", &ctx());
        assert_eq!(a.intent, "safety_overview");
        assert!(a.answer.contains("cannot prove"));
        assert!(a.answer.contains("no open alerts"));
        assert!(!a.answer.contains("100% safe"));
    }

    #[test]
    fn safe_answer_lists_inactive_sensors() {
        let mut c = ctx();
        c.sensors_inactive = vec!["Network security".into()];
        c.open_alerts = vec![alert("Bad destination", "MALICIOUS")];
        c.total_open_alerts = 1;
        let a = answer_question("Am I at risk right now?", &c);
        assert!(a.answer.contains("Network security"));
        assert!(a.answer.contains("Bad destination"));
        assert_eq!(a.evidence.len(), 1);
    }

    #[test]
    fn focus_alert_explains_actual_evidence() {
        let mut c = ctx();
        let a = alert("Bad destination", "MALICIOUS");
        c.focus_alert = Some(a.clone());
        let ans = answer_question("Why is this connection suspicious?", &c);
        assert_eq!(ans.intent, "alert_explanation");
        assert!(ans.answer.contains("Program X connected"));
        assert!(ans.answer.contains("listed as malicious"));
        assert!(ans.facts.iter().any(|f| f.contains("R-NET-001")));
        assert!(ans.uncertainty.contains("95%"));
    }

    #[test]
    fn recent_answer_counts_events_and_notes_empty_list() {
        let mut c = ctx();
        c.events_24h = 3;
        let a = answer_question("What happened during the last 24 hours?", &c);
        assert!(a.answer.contains("3 security events"));
        assert!(a.answer.contains("no entries from the last 24 hours"));
    }

    #[test]
    fn vulnerability_answer_refuses_to_invent_without_feed() {
        let a = answer_question("Which vulnerabilities should I prioritize?", &ctx());
        assert!(a.answer.contains("No verified vulnerability feed"));
        assert!(a.answer.contains("will not invent"));
    }

    #[test]
    fn unknown_question_returns_overview_not_invented_answer() {
        let a = answer_question("Tell me a joke about pirates", &ctx());
        assert_eq!(a.intent, "overview");
        assert!(a.provider.starts_with("guardpilot-deterministic"));
    }
}
