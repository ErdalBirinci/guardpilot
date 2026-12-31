//! Local and cross-device event correlation. Correlation produces an incident only from observed
//! shared indicators; it never upgrades an UNKNOWN or NORMAL event to malicious by itself.
use guardpilot_event_engine::CanonicalEvent;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const CROSS_DEVICE_RULE_ID: &str = "CORR-CROSS-001";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CorrelatedIncident {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub summary: String,
    pub correlation_key: String,
    pub indicator_kind: String,
    pub indicator_value: String,
    pub severity: String,
    pub classification: String,
    pub devices: Vec<String>,
    pub event_ids: Vec<String>,
    pub event_count: u32,
    pub first_seen: i64,
    pub last_seen: i64,
}

fn severity_rank(s: &str) -> u8 {
    match s { "critical" => 5, "high" => 4, "medium" => 3, "low" => 2, _ => 1 }
}
fn class_rank(c: &str) -> u8 {
    match c { "MALICIOUS" => 3, "SUSPICIOUS" => 2, "UNKNOWN" => 1, _ => 0 }
}

/// Correlate events across devices. Only events classified SUSPICIOUS or MALICIOUS participate as
/// the seed of an incident; shared destinations, domains or file hashes across at least two
/// devices (or a single confirmed MALICIOUS event tied to an indicator) become an incident.
pub fn correlate_cross_device(events: &[CanonicalEvent], window_ms: i64, now: i64) -> Vec<CorrelatedIncident> {
    let cutoff = now - window_ms.max(1);
    let relevant: Vec<&CanonicalEvent> = events.iter()
        .filter(|e| e.timestamp >= cutoff && matches!(e.classification.as_str(), "SUSPICIOUS" | "MALICIOUS"))
        .collect();
    let mut groups: BTreeMap<(String, String), Vec<&CanonicalEvent>> = BTreeMap::new();
    for e in &relevant {
        if let Some(ip) = &e.destination_ip {
            groups.entry(("destination_ip".into(), ip.clone())).or_default().push(e);
        }
        if let Some(d) = &e.destination_domain {
            groups.entry(("destination_domain".into(), d.to_ascii_lowercase())).or_default().push(e);
        }
        if let Some(h) = &e.executable_hash {
            groups.entry(("executable_hash".into(), h.to_ascii_lowercase())).or_default().push(e);
        }
    }
    let mut out = Vec::new();
    for ((kind, value), evs) in groups {
        let devices: BTreeSet<String> = evs.iter().filter_map(|e| e.device_id.clone().filter(|d| !d.is_empty())).collect();
        let all_malicious = evs.iter().all(|e| e.classification == "MALICIOUS");
        let any_malicious = evs.iter().any(|e| e.classification == "MALICIOUS");
        // Require cross-device evidence. A single device's events are handled by local detection.
        if devices.len() < 2 && !any_malicious { continue; }
        if devices.len() < 1 { continue; }
        let classification = if all_malicious { "MALICIOUS" } else { "SUSPICIOUS" };
        let severity = evs.iter().map(|e| e.severity.as_str()).max_by_key(|s| severity_rank(s)).unwrap_or("medium").to_string();
        let mut event_ids: Vec<String> = evs.iter().map(|e| e.event_id.clone()).collect();
        event_ids.sort(); event_ids.dedup();
        let first_seen = evs.iter().map(|e| e.timestamp).min().unwrap_or(now);
        let last_seen = evs.iter().map(|e| e.timestamp).max().unwrap_or(now);
        let key = format!("{kind}:{value}");
        let id = format!("inc-{}", &hex::encode(Sha256::digest(key.as_bytes()))[..24]);
        let (title, summary) = match kind.as_str() {
            "executable_hash" => (
                format!("The same file hash was seen on {} devices", devices.len().max(1)),
                format!("A file with SHA-256 {} appeared in suspicious or malicious findings on {} device(s). The same file on several devices can be routine software or a copied threat; review the local evidence before acting.", value, devices.len().max(1)),
            ),
            "destination_domain" => (
                format!("Several devices contacted {value} in a suspicious context", ),
                format!("{} devices have findings linked to the domain {}. Shared destinations can be normal shared services, or command-and-control infrastructure. Review each device's evidence.", devices.len().max(1), value),
            ),
            _ => (
                format!("Several devices contacted {value}", ),
                format!("{} devices have findings linked to the IP address {}. GuardPilot correlated them by observed destination; this is not proof of an attack.", devices.len().max(1), value),
            ),
        };
        out.push(CorrelatedIncident {
            id, rule_id: CROSS_DEVICE_RULE_ID.into(), title, summary, correlation_key: key,
            indicator_kind: kind, indicator_value: value, severity, classification: classification.into(),
            devices: devices.into_iter().collect(), event_ids, event_count: evs.len() as u32, first_seen, last_seen,
        });
    }
    // Stable ordering: malicious first, then severity, then id.
    out.sort_by(|a, b| class_rank(&b.classification).cmp(&class_rank(&a.classification))
        .then(severity_rank(&b.severity).cmp(&severity_rank(&a.severity))).then(a.id.cmp(&b.id)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardpilot_event_engine::SCHEMA_VERSION;

    fn ev(id: &str, device: &str, ip: &str, class: &str, ts: i64) -> CanonicalEvent {
        CanonicalEvent {
            event_id: id.into(), timestamp: ts, source_platform: "windows".into(), sensor_id: "network".into(),
            event_category: "network".into(), event_type: "finding".into(), process_id: None, process_name: None,
            executable_path: None, executable_hash: None, parent_process_id: None, source_ip: None,
            destination_ip: Some(ip.into()), destination_domain: None, source_port: None, destination_port: Some(443),
            protocol: None, evidence_references: vec![], severity: if class == "MALICIOUS" { "critical".into() } else { "medium".into() },
            confidence: 70, risk_score: if class == "MALICIOUS" { 90 } else { 50 }, classification: class.into(),
            detection_rule_id: Some("R-NET-010".into()), related_event_ids: vec![], remediation_status: "none".into(),
            provenance: "observed".into(), device_id: Some(device.into()), title: None, summary: None, schema_version: SCHEMA_VERSION.into(),
        }
    }

    #[test]
    fn shared_suspicious_destination_across_two_devices_creates_suspicious_incident() {
        let evs = vec![ev("a", "dev-1", "203.0.113.9", "SUSPICIOUS", 900), ev("b", "dev-2", "203.0.113.9", "SUSPICIOUS", 950), ev("c", "dev-1", "203.0.113.9", "SUSPICIOUS", 960)];
        let inc = correlate_cross_device(&evs, 10_000, 1_000);
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].classification, "SUSPICIOUS");
        assert_eq!(inc[0].devices, vec!["dev-1".to_string(), "dev-2".to_string()]);
        assert_eq!(inc[0].event_count, 3);
        assert_eq!(inc[0].rule_id, CROSS_DEVICE_RULE_ID);
        assert_eq!(inc[0].id, correlate_cross_device(&evs, 10_000, 1_000)[0].id);
    }

    #[test]
    fn normal_or_unknown_events_never_become_incidents() {
        let evs = vec![ev("a", "dev-1", "203.0.113.9", "NORMAL", 900), ev("b", "dev-2", "203.0.113.9", "UNKNOWN", 950)];
        assert!(correlate_cross_device(&evs, 10_000, 1_000).is_empty());
    }

    #[test]
    fn malicious_shared_hash_is_malicious_and_window_is_enforced() {
        let mut a = ev("a", "dev-1", "198.51.100.1", "MALICIOUS", 2_000);
        a.destination_ip = None; a.executable_hash = Some("b".repeat(64));
        let mut b = ev("b", "dev-2", "198.51.100.2", "MALICIOUS", 2_100);
        b.destination_ip = None; b.executable_hash = Some("b".repeat(64));
        let inc = correlate_cross_device(&[a.clone(), b.clone()], 5_000, 2_200);
        assert_eq!(inc.len(), 1);
        assert_eq!(inc[0].classification, "MALICIOUS");
        assert_eq!(inc[0].indicator_kind, "executable_hash");
        // Too old for the window: no cross-device correlation; single malicious device event still yields an incident only if tied to an indicator.
        let inc_old = correlate_cross_device(&[a, b], 10, 10_000);
        assert!(!inc_old.iter().any(|i| i.devices.len() >= 2));
    }
}
