//! Canonical GuardPilot security event model shared by Home, Advanced, Fleet and third parties.
//!
//! Schema versioning: `schema_version` is fixed to [`SCHEMA_VERSION`]. Validation is strict about
//! field formats, severity labels, score ranges and provenance. Optional fields are always present
//! in JSON as `null` when unknown, so consumers can distinguish "not observed" from "empty".
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const PROVENANCE_OBSERVED: &str = "observed";
pub const PROVENANCE_INFERRED: &str = "inferred";

fn default_schema_version() -> String { SCHEMA_VERSION.to_string() }
fn default_severity() -> String { "info".to_string() }
fn default_classification() -> String { "UNKNOWN".to_string() }
fn default_remediation() -> String { "none".to_string() }
fn default_provenance() -> String { PROVENANCE_OBSERVED.to_string() }

/// One normalized security event. Field names match the documented public contract (snake_case in JSON).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CanonicalEvent {
    pub event_id: String,
    /// Unix epoch milliseconds, UTC.
    pub timestamp: i64,
    pub source_platform: String,
    pub sensor_id: String,
    pub event_category: String,
    pub event_type: String,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub executable_hash: Option<String>,
    pub parent_process_id: Option<u32>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub destination_domain: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub protocol: Option<String>,
    #[serde(default)]
    pub evidence_references: Vec<String>,
    #[serde(default = "default_severity")]
    pub severity: String,
    /// 0-100 detection confidence. Independent from risk.
    pub confidence: u8,
    /// 0-100 risk score.
    pub risk_score: u8,
    #[serde(default = "default_classification")]
    pub classification: String,
    pub detection_rule_id: Option<String>,
    #[serde(default)]
    pub related_event_ids: Vec<String>,
    #[serde(default = "default_remediation")]
    pub remediation_status: String,
    /// `observed` for facts read from the system, `inferred` when derived by an assumption.
    #[serde(default = "default_provenance")]
    pub provenance: String,
    /// Optional owning device id, filled by Fleet for central storage.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional human-readable title/summary; evidence stays in `evidence_references`.
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
}

/// Input used before an event is normalized. Unknown optional fields are `None`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventInput {
    pub timestamp: Option<i64>,
    pub source_platform: Option<String>,
    pub sensor_id: String,
    pub event_category: String,
    pub event_type: String,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub executable_hash: Option<String>,
    pub parent_process_id: Option<u32>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub destination_domain: Option<String>,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub protocol: Option<String>,
    pub evidence_references: Vec<String>,
    pub severity: String,
    pub confidence: u8,
    pub risk_score: u8,
    pub classification: String,
    pub detection_rule_id: Option<String>,
    pub related_event_ids: Vec<String>,
    pub remediation_status: Option<String>,
    pub provenance: Option<String>,
    pub title: Option<String>,
    pub summary: Option<String>,
}

/// Normalize raw input into a canonical event with a deterministic id when none is supplied.
pub fn normalize(input: EventInput, now: i64) -> Result<CanonicalEvent, String> {
    let timestamp = input.timestamp.unwrap_or(now);
    let platform = input.source_platform.unwrap_or_else(|| std::env::consts::OS.to_string());
    let mut seed = String::new();
    for part in [
        &platform, &input.sensor_id, &input.event_category, &input.event_type,
        &input.process_name.clone().unwrap_or_default(),
        &input.destination_ip.clone().unwrap_or_default(),
        &input.executable_path.clone().unwrap_or_default(),
        &input.detection_rule_id.clone().unwrap_or_default(),
    ] { seed.push_str(part); seed.push('|'); }
    seed.push_str(&timestamp.to_string());
    let id = format!("evt-{}", &hex::encode(Sha256::digest(seed.as_bytes()))[..24]);
    let event = CanonicalEvent {
        event_id: id,
        timestamp,
        source_platform: platform,
        sensor_id: input.sensor_id,
        event_category: input.event_category,
        event_type: input.event_type,
        process_id: input.process_id,
        process_name: input.process_name,
        executable_path: input.executable_path.map(|p| p.replace('\\', "/")),
        executable_hash: input.executable_hash.map(|h| h.to_ascii_lowercase()),
        parent_process_id: input.parent_process_id,
        source_ip: input.source_ip,
        destination_ip: input.destination_ip,
        destination_domain: input.destination_domain,
        source_port: input.source_port,
        destination_port: input.destination_port,
        protocol: input.protocol.map(|p| p.to_ascii_lowercase()),
        evidence_references: input.evidence_references,
        severity: input.severity.to_ascii_lowercase(),
        confidence: input.confidence.min(100),
        risk_score: input.risk_score.min(100),
        classification: input.classification.to_ascii_uppercase(),
        detection_rule_id: input.detection_rule_id,
        related_event_ids: input.related_event_ids,
        remediation_status: input.remediation_status.unwrap_or_else(|| "none".into()),
        provenance: input.provenance.unwrap_or_else(|| PROVENANCE_OBSERVED.into()),
        device_id: None,
        title: input.title,
        summary: input.summary,
        schema_version: SCHEMA_VERSION.to_string(),
    };
    validate(&event)?;
    Ok(event)
}

/// Convert a core `Finding` into a canonical event. Pure mapping; no new facts are invented.
pub fn from_finding(
    f: &guardpilot_core::models::Finding,
    event_id: String,
    timestamp: i64,
    platform: &str,
    sensor_id: &str,
) -> Result<CanonicalEvent, String> {
    let category = match f.module.as_str() {
        "network" => "network",
        "endpoint" => "endpoint",
        "file" => "file_integrity",
        "vulnerability" => "vulnerability",
        "posture" => "configuration",
        _ => "threat",
    };
    let mut evidence: Vec<String> = f.explanation.technical_details.iter()
        .map(|e| format!("{}: {}", e.label, e.value))
        .collect();
    evidence.push(format!("title: {}", f.title));
    evidence.push(format!("summary: {}", f.event_summary));
    if let Some(p) = &f.file_path { evidence.push(format!("file: {p}")); }
    let (source_port, destination_port) = (None, None);
    let event = CanonicalEvent {
        event_id,
        timestamp,
        source_platform: platform.to_string(),
        sensor_id: sensor_id.to_string(),
        event_category: category.to_string(),
        event_type: f.event_type.clone(),
        process_id: f.pid,
        process_name: f.process_name.clone(),
        executable_path: f.executable_path.clone().map(|p| p.replace('\\', "/")),
        executable_hash: f.file_hash.clone().map(|h| h.to_ascii_lowercase()),
        parent_process_id: None,
        source_ip: None,
        destination_ip: f.remote_ip.clone(),
        destination_domain: f.remote_domain.clone(),
        source_port,
        destination_port,
        protocol: None,
        evidence_references: evidence,
        severity: f.severity.to_ascii_lowercase(),
        confidence: f.confidence.min(100),
        risk_score: f.risk_score.min(100),
        classification: f.classification.to_ascii_uppercase(),
        detection_rule_id: Some(f.rule_id.clone()),
        related_event_ids: vec![],
        remediation_status: "none".into(),
        provenance: PROVENANCE_OBSERVED.into(),
        device_id: None,
        title: Some(f.title.clone()),
        summary: Some(f.event_summary.clone()),
        schema_version: SCHEMA_VERSION.to_string(),
    };
    validate(&event)?;
    Ok(event)
}

fn valid_severity(s: &str) -> bool { matches!(s, "critical" | "high" | "medium" | "low" | "info") }
fn valid_classification(s: &str) -> bool { matches!(s, "NORMAL" | "SUSPICIOUS" | "MALICIOUS" | "UNKNOWN") }
fn valid_ip(s: &str) -> bool { s.parse::<std::net::IpAddr>().is_ok() }

/// Validate an event. Returns a plain error string; no silent coercion is performed.
pub fn validate(e: &CanonicalEvent) -> Result<(), String> {
    if e.schema_version != SCHEMA_VERSION {
        return Err(format!("Unsupported event schema version \"{}\". Expected {SCHEMA_VERSION}.", e.schema_version));
    }
    if e.event_id.trim().is_empty() || e.event_id.len() > 128 {
        return Err("event_id must be 1-128 characters.".into());
    }
    if e.timestamp < 0 {
        return Err("timestamp must be a non-negative Unix millisecond value.".into());
    }
    if e.source_platform.trim().is_empty() || e.sensor_id.trim().is_empty() || e.event_category.trim().is_empty() || e.event_type.trim().is_empty() {
        return Err("source_platform, sensor_id, event_category and event_type are required.".into());
    }
    if !valid_severity(&e.severity) { return Err(format!("Invalid severity \"{}\".", e.severity)); }
    if !valid_classification(&e.classification) { return Err(format!("Invalid classification \"{}\".", e.classification)); }
    if e.confidence > 100 || e.risk_score > 100 { return Err("confidence and risk_score must be 0-100.".into()); }
    if let Some(ip) = &e.source_ip { if !valid_ip(ip) { return Err(format!("Invalid source_ip \"{ip}\".")); } }
    if let Some(ip) = &e.destination_ip { if !valid_ip(ip) { return Err(format!("Invalid destination_ip \"{ip}\".")); } }
    if let Some(h) = &e.executable_hash {
        if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("executable_hash must be a 64-character SHA-256 hex value.".into());
        }
    }
    if let Some(domain) = &e.destination_domain {
        if domain.is_empty() || domain.len() > 253 || domain.contains(char::is_whitespace) || !domain.contains('.') {
            return Err(format!("Invalid destination_domain \"{domain}\"."));
        }
    }
    if e.provenance != PROVENANCE_OBSERVED && e.provenance != PROVENANCE_INFERRED {
        return Err("provenance must be \"observed\" or \"inferred\".".into());
    }
    if !matches!(e.remediation_status.as_str(), "none" | "pending" | "completed" | "failed" | "rolled_back") {
        return Err(format!("Invalid remediation_status \"{}\".", e.remediation_status));
    }
    if e.evidence_references.len() > 200 {
        return Err("Too many evidence references (maximum 200).".into());
    }
    if e.evidence_references.iter().any(|r| r.len() > 2000) {
        return Err("Each evidence reference must be at most 2000 characters.".into());
    }
    Ok(())
}

/// Batch uploaded by a Fleet agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventBatch {
    pub device_id: String,
    #[serde(default)]
    pub events: Vec<CanonicalEvent>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CanonicalEvent {
        CanonicalEvent {
            event_id: "evt-1".into(), timestamp: 1_700_000_000_000, source_platform: "windows".into(),
            sensor_id: "network".into(), event_category: "network".into(), event_type: "finding".into(),
            process_id: Some(123), process_name: Some("demo.exe".into()), executable_path: Some("C:/Demo/demo.exe".into()),
            executable_hash: Some("a".repeat(64)), parent_process_id: None, source_ip: None,
            destination_ip: Some("203.0.113.5".into()), destination_domain: None, source_port: Some(50000),
            destination_port: Some(443), protocol: Some("tcp".into()), evidence_references: vec!["rule: R-NET-001".into()],
            severity: "high".into(), confidence: 80, risk_score: 75, classification: "SUSPICIOUS".into(),
            detection_rule_id: Some("R-NET-010".into()), related_event_ids: vec![], remediation_status: "none".into(),
            provenance: "observed".into(), device_id: None, title: Some("Test".into()), summary: None, schema_version: SCHEMA_VERSION.into(),
        }
    }

    #[test]
    fn nullable_fields_serialize_as_null_and_roundtrip() {
        let e = sample();
        let v = serde_json::to_value(&e).unwrap();
        assert!(v.get("parent_process_id").unwrap().is_null());
        assert!(v.get("destination_domain").unwrap().is_null());
        assert!(v.get("summary").unwrap().is_null());
        let back: CanonicalEvent = serde_json::from_value(v).unwrap();
        assert_eq!(e, back);
        validate(&back).unwrap();
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut e = sample(); e.destination_ip = Some("not-an-ip".into());
        assert!(validate(&e).unwrap_err().contains("destination_ip"));
        let mut e = sample(); e.executable_hash = Some("abc".into());
        assert!(validate(&e).unwrap_err().contains("SHA-256"));
        let mut e = sample(); e.classification = "BAD".into();
        assert!(validate(&e).is_err());
        let mut e = sample(); e.schema_version = "9.9".into();
        assert!(validate(&e).unwrap_err().contains("schema"));
        let mut e = sample(); e.risk_score = 101;
        assert!(validate(&e).is_err());
    }

    #[test]
    fn normalize_sets_defaults_and_deterministic_id() {
        let input = EventInput { sensor_id: "endpoint".into(), event_category: "endpoint".into(), event_type: "process_started".into(), severity: "Info".into(), confidence: 10, risk_score: 5, classification: "normal".into(), process_name: Some("a.exe".into()), timestamp: Some(42), ..Default::default() };
        let a = normalize(input.clone(), 999).unwrap();
        let b = normalize(input, 999).unwrap();
        assert_eq!(a.event_id, b.event_id);
        assert_eq!(a.timestamp, 42);
        assert_eq!(a.severity, "info");
        assert_eq!(a.classification, "NORMAL");
        assert_eq!(a.remediation_status, "none");
        assert_eq!(a.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn normalize_is_deterministic_and_rejects_bad_domain() {
        let mut input = EventInput { sensor_id: "network".into(), event_category: "network".into(), event_type: "connect".into(), severity: "info".into(), confidence: 0, risk_score: 0, classification: "UNKNOWN".into(), destination_domain: Some("bad domain".into()), ..Default::default() };
        assert!(normalize(input.clone(), 1).is_err());
        input.destination_domain = Some("example.com".into());
        let a = normalize(input.clone(), 1).unwrap();
        let b = normalize(input, 2).unwrap();
        assert_ne!(a.event_id, b.event_id);
    }
}
