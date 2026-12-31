//! Attack Story correlation. Links observed events for the same process into a
//! chronological chain. A story is an investigative aid, never a claim of intent.

use crate::models::{AlertRow, AttackStory, AttackStoryStep, SecurityEventRow};
use crate::risk::max_severity;
use sha2::{Digest, Sha256};

const CHAIN_GAP_MS: i64 = 30 * 60 * 1000;
const LOOKBACK_MS: i64 = 7 * 24 * 3600 * 1000;

pub fn build_attack_stories(events: &[SecurityEventRow], alerts: &[AlertRow], now: i64) -> Vec<AttackStory> {
    let since = now - LOOKBACK_MS;
    let alert_by_event: std::collections::HashMap<&str, &AlertRow> = alerts.iter().map(|a| (a.event_id.as_str(), a)).collect();
    let mut by_process: std::collections::BTreeMap<String, Vec<&SecurityEventRow>> = std::collections::BTreeMap::new();
    for ev in events {
        if ev.ts < since {
            continue;
        }
        let Some(proc_name) = ev.process_name.as_deref().filter(|p| !p.is_empty()) else {
            continue;
        };
        // Only alert-related or explicitly suspicious/malicious events can seed a story.
        if ev.classification == "NORMAL" {
            continue;
        }
        by_process.entry(proc_name.to_ascii_lowercase()).or_default().push(ev);
    }

    let mut stories = Vec::new();
    for (proc_key, mut list) in by_process {
        list.sort_by_key(|e| e.ts);
        let mut chain: Vec<&SecurityEventRow> = Vec::new();
        let flush = |chain: &mut Vec<&SecurityEventRow>, stories: &mut Vec<AttackStory>| {
            if chain.len() < 2 {
                chain.clear();
                return;
            }
            let first = chain.first().unwrap();
            let last = chain.last().unwrap();
            let severity = max_severity(chain.iter().map(|e| e.severity.as_str()));
            let process_name = first.process_name.clone();
            let mut steps: Vec<AttackStoryStep> = chain
                .iter()
                .map(|e| AttackStoryStep {
                    ts: e.ts,
                    title: e.title.clone(),
                    detail: e.summary.clone(),
                    module: e.module.clone(),
                    severity: e.severity.clone(),
                    event_id: Some(e.id.clone()),
                })
                .collect();
            steps.sort_by_key(|s| s.ts);
            let alert_count = chain.iter().filter(|e| alert_by_event.contains_key(e.id.as_str())).count();
            let summary = format!(
                "GuardPilot linked {} observed events for {} over {} minute(s). {} of them are linked to an alert. The order shows what happened, not why. No attacker intent is assumed.",
                steps.len(),
                process_name.clone().unwrap_or_else(|| "an unnamed process".into()),
                ((last.ts - first.ts) / 60_000).max(1),
                alert_count
            );
            let mut h = Sha256::new();
            h.update(proc_key.as_bytes());
            h.update(first.ts.to_le_bytes());
            h.update(last.ts.to_le_bytes());
            let id = hex::encode(&h.finalize()[..10]);
            stories.push(AttackStory {
                id,
                title: format!("Activity chain for {}", process_name.clone().unwrap_or_else(|| "unknown process".into())),
                process_name,
                started_at: first.ts,
                ended_at: last.ts,
                severity,
                summary,
                steps,
                caveat: "A correlation can include legitimate activity. These events are linked because they involve the same process within 30-minute gaps. GuardPilot does not know intent and does not claim that an attack occurred.".into(),
            });
            chain.clear();
        };

        for ev in list {
            if let Some(prev) = chain.last() {
                if ev.ts - prev.ts > CHAIN_GAP_MS {
                    flush(&mut chain, &mut stories);
                }
            }
            chain.push(ev);
        }
        flush(&mut chain, &mut stories);
    }
    stories.sort_by(|a, b| b.ended_at.cmp(&a.ended_at));
    stories.truncate(20);
    stories
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AlertExplanation;
    use crate::risk::risk_level;

    fn ev(id: &str, ts: i64, title: &str, classification: &str, severity: &str) -> SecurityEventRow {
        SecurityEventRow {
            id: id.into(),
            ts,
            module: "network".into(),
            event_type: "connection_flagged".into(),
            severity: severity.into(),
            classification: classification.into(),
            title: title.into(),
            summary: format!("Summary for {title}"),
            pid: Some(1),
            process_name: Some("odd.exe".into()),
            executable_path: None,
            remote_ip: None,
            remote_domain: None,
            remote_port: None,
            local_port: None,
            protocol: None,
            direction: None,
            file_path: None,
            file_hash: None,
            rule_id: None,
            risk_score: 50,
            confidence: 50,
            alert_id: None,
            evidence: vec![],
        }
    }

    fn alert(event_id: &str) -> AlertRow {
        AlertRow {
            id: "a1".into(),
            event_id: event_id.into(),
            rule_id: "R-NET-011".into(),
            title: "t".into(),
            category: "c".into(),
            severity: "medium".into(),
            classification: "SUSPICIOUS".into(),
            risk_score: 44,
            confidence: 48,
            status: "open".into(),
            feedback: None,
            explanation: AlertExplanation::default(),
            process_name: None,
            executable_path: None,
            remote_ip: None,
            file_path: None,
            created_at: 0,
            last_seen: 0,
            occurrences: 1,
            risk_level: risk_level(44).into(),
            event: None,
            recommended_action: None,
            recommended_target: None,
        }
    }

    #[test]
    fn two_related_events_make_a_story_with_caveat() {
        let events = vec![ev("e1", 1_000, "First", "SUSPICIOUS", "medium"), ev("e2", 61_000, "Second", "SUSPICIOUS", "high")];
        let stories = build_attack_stories(&events, &[alert("e2")], 100_000);
        assert_eq!(stories.len(), 1);
        assert_eq!(stories[0].steps.len(), 2);
        assert_eq!(stories[0].severity, "high");
        assert!(stories[0].summary.contains("not why"));
        assert!(stories[0].caveat.contains("does not know intent"));
    }

    #[test]
    fn single_event_is_not_presented_as_a_story() {
        let events = vec![ev("e1", 1_000, "Only", "SUSPICIOUS", "medium")];
        assert!(build_attack_stories(&events, &[], 100_000).is_empty());
    }

    #[test]
    fn long_gap_splits_the_chain() {
        let events = vec![ev("e1", 1_000, "First", "SUSPICIOUS", "medium"), ev("e2", 61_000, "Second", "SUSPICIOUS", "high"), ev("e3", 6_000_000, "Late", "SUSPICIOUS", "high")];
        let stories = build_attack_stories(&events, &[], 10_000_000);
        assert_eq!(stories.len(), 1);
        assert_eq!(stories[0].steps.len(), 2);
    }

    #[test]
    fn normal_events_do_not_seed_stories() {
        let events = vec![ev("e1", 1_000, "Normal", "NORMAL", "info"), ev("e2", 61_000, "Normal", "NORMAL", "info")];
        assert!(build_attack_stories(&events, &[], 100_000).is_empty());
    }
}
