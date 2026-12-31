//! Device policy documents for GuardPilot Fleet and Advanced. Policies are validated,
//! versioned, hashed for integrity and evaluated for compliance against agent reports.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MonitoringPolicy {
    /// Poll interval in milliseconds.
    pub interval_ms: u64,
    /// low | balanced | intensive
    pub profile: String,
    #[serde(default = "default_true")]
    pub collect_network: bool,
    #[serde(default = "default_true")]
    pub collect_processes: bool,
    /// Extra folders the agent should baseline and watch for changes. Empty means defaults only.
    #[serde(default)]
    pub protected_paths: Vec<String>,
    /// When true, file-integrity events are produced for watched folders.
    #[serde(default = "default_true")]
    pub file_integrity: bool,
}
fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResponsePolicy {
    /// Remote actions are never executed unless this is true and the action was approved centrally.
    #[serde(default)]
    pub allow_remote_actions: bool,
    #[serde(default = "default_actions")]
    pub allowed_actions: Vec<String>,
}
fn default_actions() -> Vec<String> { vec!["block_destination".into()] }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyDocument {
    pub policy_id: String,
    pub name: String,
    /// Monotonic version set by the server on every change.
    pub version: u32,
    pub monitoring: MonitoringPolicy,
    /// Retention for locally queued/central events.
    pub retention_days: u32,
    pub response: ResponsePolicy,
    #[serde(default)]
    pub notes: String,
}

pub fn default_policy() -> PolicyDocument {
    PolicyDocument {
        policy_id: "default".into(), name: "Default balanced policy".into(), version: 1,
        monitoring: MonitoringPolicy { interval_ms: 3000, profile: "balanced".into(), collect_network: true, collect_processes: true, protected_paths: vec![], file_integrity: true },
        retention_days: 30, response: ResponsePolicy { allow_remote_actions: false, allowed_actions: default_actions() }, notes: String::new(),
    }
}

const ALLOWED_ACTIONS: [&str; 4] = ["block_destination", "block_app", "quarantine_file", "disable_startup"];

pub fn validate_policy(p: &PolicyDocument) -> Result<(), String> {
    if p.policy_id.trim().is_empty() || p.policy_id.len() > 64 { return Err("policy_id must be 1-64 characters.".into()); }
    if p.name.trim().is_empty() || p.name.len() > 120 { return Err("Policy name must be 1-120 characters.".into()); }
    if p.monitoring.interval_ms < 500 || p.monitoring.interval_ms > 60_000 { return Err("monitoring.interval_ms must be between 500 and 60000.".into()); }
    if !matches!(p.monitoring.profile.as_str(), "low" | "balanced" | "intensive") { return Err("monitoring.profile must be low, balanced or intensive.".into()); }
    if !matches!(p.monitoring.interval_ms, 6000 | 3000 | 1500) { return Err("monitoring.interval_ms must be 1500, 3000 or 6000 to match a supported profile.".into()); }
    if p.retention_days < 1 || p.retention_days > 3650 { return Err("retention_days must be between 1 and 3650.".into()); }
    for path in &p.monitoring.protected_paths {
        if path.trim().is_empty() || path.len() > 500 { return Err("Each protected path must be a non-empty path under 500 characters.".into()); }
        if !path.contains('/') && !path.contains('\\') { return Err(format!("Protected path must be a full path: {path}")); }
        if path == "/" || path == "\\" || path.ends_with(":\\") || path.ends_with(":/") { return Err(format!("Refusing a drive or filesystem root as a protected path: {path}")); }
    }
    if p.monitoring.protected_paths.len() > 50 { return Err("At most 50 protected paths are allowed in a policy.".into()); }
    for a in &p.response.allowed_actions {
        if !ALLOWED_ACTIONS.contains(&a.as_str()) { return Err(format!("Unsupported remote action in policy: {a}")); }
    }
    if p.response.allow_remote_actions && p.response.allowed_actions.is_empty() { return Err("Remote actions are enabled but no action types are allowed.".into()); }
    Ok(())
}

pub fn canonical_json(p: &PolicyDocument) -> Result<String, String> { serde_json::to_string(p).map_err(|e| e.to_string()) }

/// SHA-256 of the canonical policy JSON. Agents and servers compare this to detect drift.
pub fn policy_hash(p: &PolicyDocument) -> Result<String, String> {
    Ok(hex::encode(Sha256::digest(canonical_json(p)?.as_bytes())))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceComplianceInput {
    pub policy_version: u32,
    pub policy_hash: Option<String>,
    /// Sensor id -> active.
    pub sensor_states: Vec<(String, bool)>,
    pub protected_paths: Vec<String>,
    pub agent_version: String,
    pub last_heartbeat: Option<i64>,
    pub now: i64,
    pub heartbeat_stale_after_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyCompliance {
    pub compliant: bool,
    pub issues: Vec<String>,
}

/// Compare a device's reported state with the policy. Missing or stale data is a finding, not a pass.
pub fn evaluate_compliance(policy: &PolicyDocument, device: &DeviceComplianceInput) -> PolicyCompliance {
    let mut issues = Vec::new();
    if device.policy_version != policy.version { issues.push(format!("Device applied policy version {} but the current version is {}.", device.policy_version, policy.version)); }
    if let Some(h) = &device.policy_hash {
        if let Ok(want) = policy_hash(policy) { if h != &want { issues.push("Device policy hash differs from the server policy document.".into()); } }
    }
    if let Some(hb) = device.last_heartbeat {
        if device.now - hb > device.heartbeat_stale_after_ms { issues.push("Agent heartbeat is stale.".into()); }
    } else { issues.push("Agent has not sent a heartbeat yet.".into()); }
    if policy.monitoring.collect_network && !device.sensor_states.iter().any(|(id, active)| id == "network" && *active) {
        issues.push("Network sensor is required by policy but is not active.".into());
    }
    if policy.monitoring.collect_processes && !device.sensor_states.iter().any(|(id, active)| id == "endpoint" && *active) {
        issues.push("Endpoint sensor is required by policy but is not active.".into());
    }
    if policy.monitoring.file_integrity && !policy.monitoring.protected_paths.is_empty() {
        let missing: Vec<&String> = policy.monitoring.protected_paths.iter().filter(|p| !device.protected_paths.contains(p)).collect();
        if !missing.is_empty() { issues.push(format!("Policy protected path(s) not watched on the device: {}", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))); }
        if !device.sensor_states.iter().any(|(id, active)| id == "file" && *active) { issues.push("File integrity sensor is required by policy but is not active.".into()); }
    }
    PolicyCompliance { compliant: issues.is_empty(), issues }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_device(p: &PolicyDocument) -> DeviceComplianceInput {
        DeviceComplianceInput {
            policy_version: p.version, policy_hash: Some(policy_hash(p).unwrap()),
            sensor_states: vec![("network".into(), true), ("endpoint".into(), true), ("file".into(), true)],
            protected_paths: p.monitoring.protected_paths.clone(), agent_version: "0.1.0".into(),
            last_heartbeat: Some(1_000), now: 2_000, heartbeat_stale_after_ms: 60_000,
        }
    }

    #[test]
    fn default_policy_is_valid_and_has_stable_hash() {
        let p = default_policy();
        validate_policy(&p).unwrap();
        assert_eq!(policy_hash(&p).unwrap(), policy_hash(&p.clone()).unwrap());
        assert_eq!(policy_hash(&p).unwrap().len(), 64);
    }

    #[test]
    fn invalid_policy_is_rejected() {
        let mut p = default_policy(); p.monitoring.interval_ms = 100;
        assert!(validate_policy(&p).is_err());
        let mut p = default_policy(); p.monitoring.protected_paths = vec!["C:\\".into()];
        assert!(validate_policy(&p).is_err());
        let mut p = default_policy(); p.response.allowed_actions = vec!["format_disk".into()];
        assert!(validate_policy(&p).is_err());
        let mut p = default_policy(); p.retention_days = 0;
        assert!(validate_policy(&p).is_err());
    }

    #[test]
    fn compliance_detects_drift_inactive_sensor_and_missing_paths() {
        let mut p = default_policy();
        p.monitoring.protected_paths = vec!["/home/demo/Documents".into()];
        let mut d = good_device(&p);
        assert!(evaluate_compliance(&p, &d).compliant);
        d.policy_version = 2;
        d.sensor_states[0].1 = false;
        d.protected_paths.clear();
        let c = evaluate_compliance(&p, &d);
        assert!(!c.compliant);
        assert!(c.issues.iter().any(|i| i.contains("version")));
        assert!(c.issues.iter().any(|i| i.contains("Network sensor")));
        assert!(c.issues.iter().any(|i| i.contains("not watched")));
    }
}
