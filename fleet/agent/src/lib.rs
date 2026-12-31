//! GuardPilot Fleet endpoint agent: local monitoring with the shared core, durable offline outbox,
//! mTLS enrollment/sync, policy application and approved remote action execution.
pub mod monitor;
pub mod outbox;
#[cfg(windows)]
pub mod service;

use guardpilot_policy_engine::{policy_hash, PolicyDocument};
use rcgen::{CertificateParams, DnType, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub device_id: String,
    pub org_id: String,
    pub admin_url: String,
    pub agent_url: String,
    pub hostname: String,
    pub enrolled_at: i64,
}

fn now_ms() -> i64 { chrono::Utc::now().timestamp_millis() }

fn hostname() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown-host".into())
}

fn new_csr() -> Result<(String, String), String> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    params.distinguished_name.push(DnType::OrganizationName, "GuardPilot Agent");
    params.distinguished_name.push(DnType::CommonName, "guardpilot-agent");
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?.pem().map_err(|e| e.to_string())?;
    Ok((csr, key.serialize_pem()))
}

fn write_private(path: &Path, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Enroll once and store agent identity in the data directory. Requires the Fleet CA certificate
/// (`FLEET_CA_CERT` path or an existing ca.pem in the data dir) and a single-use enrollment token.
pub async fn enroll(data_dir: &Path, admin_url: &str, agent_url: &str, ca_cert_path: Option<&Path>) -> Result<StoredIdentity, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("Could not create agent data directory: {e}"))?;
    let token = std::env::var("FLEET_ENROLL_TOKEN").map_err(|_| "FLEET_ENROLL_TOKEN is required for first enrollment.".to_string())?;
    if token.trim().len() < 16 { return Err("FLEET_ENROLL_TOKEN is not valid.".into()); }
    let ca_pem = match ca_cert_path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("Could not read Fleet CA certificate {}: {e}", p.display()))?,
        None => std::fs::read_to_string(data_dir.join("ca.pem")).map_err(|_| "Set FLEET_CA_CERT to the server's ca-cert.pem file for first enrollment.".to_string())?,
    };
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).map_err(|e| format!("Fleet CA certificate is not valid PEM: {e}"))?;
    let http = reqwest::Client::builder().add_root_certificate(ca).https_only(true).timeout(Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let (csr_pem, key_pem) = new_csr()?;
    let body = json!({"token": token.trim(), "csr_pem": csr_pem, "hostname": hostname(), "os": std::env::consts::OS, "agent_version": AGENT_VERSION});
    let resp = http.post(format!("{}/api/enroll", admin_url.trim_end_matches('/'))).json(&body).send().await.map_err(|e| format!("Enrollment request failed: {e}"))?;
    let status = resp.status();
    let value: Value = resp.json().await.map_err(|e| format!("Enrollment response was not JSON: {e}"))?;
    if !status.is_success() { return Err(value.get("error").and_then(|v| v.as_str()).unwrap_or("Enrollment was rejected.").to_string()); }
    let device_id = value.get("device_id").and_then(|v| v.as_str()).ok_or("Enrollment response has no device_id.")?.to_string();
    let org_id = value.get("org_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let cert_pem = value.get("cert_pem").and_then(|v| v.as_str()).ok_or("Enrollment response has no certificate.")?.to_string();
    let ca_returned = value.get("ca_pem").and_then(|v| v.as_str()).unwrap_or(&ca_pem).to_string();
    write_private(&data_dir.join("key.pem"), &key_pem)?;
    write_private(&data_dir.join("cert.pem"), &cert_pem)?;
    write_private(&data_dir.join("ca.pem"), &ca_returned)?;
    let identity = StoredIdentity {
        device_id, org_id, admin_url: admin_url.trim_end_matches('/').to_string(), agent_url: agent_url.trim_end_matches('/').to_string(),
        hostname: hostname(), enrolled_at: now_ms(),
    };
    std::fs::write(data_dir.join("agent.json"), serde_json::to_string_pretty(&identity).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    Ok(identity)
}

pub fn load_identity(data_dir: &Path) -> Result<StoredIdentity, String> {
    let raw = std::fs::read_to_string(data_dir.join("agent.json")).map_err(|_| "Agent is not enrolled yet.".to_string())?;
    serde_json::from_str(&raw).map_err(|e| format!("Stored agent identity is invalid: {e}"))
}

pub struct AgentClient {
    http: reqwest::Client,
    base: String,
    pub identity: StoredIdentity,
    data_dir: PathBuf,
}

fn mtls_http(cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<reqwest::Client, String> {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).map_err(|e| format!("Stored Fleet CA certificate is invalid: {e}"))?;
    let mut combined = String::with_capacity(cert_pem.len() + key_pem.len() + 2);
    combined.push_str(cert_pem);
    combined.push('\n');
    combined.push_str(key_pem);
    let identity = reqwest::Identity::from_pem(combined.as_bytes()).map_err(|e| format!("Stored agent certificate/key is invalid: {e}"))?;
    reqwest::Client::builder().add_root_certificate(ca).identity(identity).https_only(true).timeout(Duration::from_secs(30)).build().map_err(|e| e.to_string())
}

impl AgentClient {
    pub fn load(data_dir: &Path) -> Result<Self, String> {
        let identity = load_identity(data_dir)?;
        let cert = std::fs::read_to_string(data_dir.join("cert.pem")).map_err(|_| "Agent certificate is missing. Enroll again.".to_string())?;
        let key = std::fs::read_to_string(data_dir.join("key.pem")).map_err(|_| "Agent private key is missing. Enroll again.".to_string())?;
        let ca = std::fs::read_to_string(data_dir.join("ca.pem")).map_err(|_| "Fleet CA certificate is missing. Enroll again.".to_string())?;
        let http = mtls_http(&cert, &key, &ca)?;
        Ok(Self { http, base: identity.agent_url.clone(), identity, data_dir: data_dir.to_path_buf() })
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        let resp = self.http.get(format!("{}{}", self.base, path)).send().await.map_err(|e| format!("{e}"))?;
        parse(resp).await
    }
    async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let resp = self.http.post(format!("{}{}", self.base, path)).json(body).send().await.map_err(|e| format!("{e}"))?;
        parse(resp).await
    }

    pub async fn hello(&self) -> Result<Value, String> { self.get("/agent/hello").await }
    pub async fn heartbeat(&self, body: &Value) -> Result<Value, String> { self.post("/agent/heartbeat", body).await }
    pub async fn report_action_result(&self, action_id: &str, success: bool, message: &str) -> Result<Value, String> {
        self.post(&format!("/agent/actions/{}/result", urlencode(action_id)), &json!({"success": success, "message": message})).await
    }
    pub async fn pull_actions(&self) -> Result<Vec<Value>, String> {
        let v = self.get("/agent/actions").await?;
        Ok(v.get("actions").and_then(|a| a.as_array()).cloned().unwrap_or_default())
    }
    pub async fn push_events(&mut self, events: &[Value]) -> Result<Value, String> {
        self.post("/agent/events", &json!({"events": events})).await
    }

    /// Rotate the agent certificate using the current mTLS identity. Saves the new key/cert on success.
    pub async fn rotate(&mut self) -> Result<Value, String> {
        let (csr_pem, new_key) = new_csr()?;
        let v = self.post("/agent/rotate", &json!({"csr_pem": csr_pem})).await?;
        let cert_pem = v.get("cert_pem").and_then(|x| x.as_str()).ok_or("Rotation response has no certificate.")?.to_string();
        let ca_pem = v.get("ca_pem").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let ca = if ca_pem.is_empty() { std::fs::read_to_string(self.data_dir.join("ca.pem")).map_err(|e| e.to_string())? } else { ca_pem };
        let http = mtls_http(&cert_pem, &new_key, &ca)?;
        write_private(&self.data_dir.join("key.pem"), &new_key)?;
        write_private(&self.data_dir.join("cert.pem"), &cert_pem)?;
        write_private(&self.data_dir.join("ca.pem"), &ca)?;
        self.http = http;
        Ok(v)
    }
}

fn urlencode(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_string() } else { format!("%{:02X}", c as u32) }).collect()
}

async fn parse(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"error": text.chars().take(300).collect::<String>()}));
    if status.is_success() { Ok(v) } else { Err(v.get("error").and_then(|x| x.as_str()).unwrap_or("Server request failed.").to_string()) }
}

pub fn settings_from_policy(doc: &PolicyDocument) -> monitor::AgentSettings {
    monitor::AgentSettings {
        interval_ms: doc.monitoring.interval_ms,
        collect_network: doc.monitoring.collect_network,
        collect_processes: doc.monitoring.collect_processes,
        file_integrity: doc.monitoring.file_integrity,
        protected_paths: doc.monitoring.protected_paths.clone(),
    }
}

/// Execute one approved remote action locally. Returns a truthful (success, message) pair. An
/// unsupported action or a failed elevation/verification is reported as a failure, never as success.
pub async fn execute_action(action: &Value, data_dir: &Path) -> (bool, String) {
    let action_id = action.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let action_type = action.get("action_type").and_then(|v| v.as_str()).unwrap_or("");
    let params = action.get("parameters").cloned().unwrap_or(Value::Null);
    if action_id.is_empty() { return (false, "Action has no id.".into()); }
    match action_type {
        "block_destination" => {
            let Some(ip) = params.get("ip").or_else(|| params.get("remote_ip")).and_then(|v| v.as_str()) else {
                return (false, "block_destination needs an IP address. Domain blocking is not supported by this agent version; no change was made.".into());
            };
            if ip.parse::<std::net::IpAddr>().is_err() { return (false, "Blocked: invalid IP address.".into()); }
            #[cfg(target_os = "windows")]
            {
                let script = format!(
                    "$gpName = 'GuardPilot Fleet Block {ip}'\n$gpOld = Get-NetFirewallRule -DisplayName $gpName -ErrorAction SilentlyContinue\nif ($gpOld) {{ $gpOld | Remove-NetFirewallRule -ErrorAction Stop }}\nNew-NetFirewallRule -DisplayName $gpName -Description 'Created by GuardPilot Fleet with approval {aid}' -Direction Outbound -Action Block -RemoteAddress '{ip}' -Profile Any | Out-Null\n$check = Get-NetFirewallRule -DisplayName $gpName -ErrorAction Stop\nif (-not $check) {{ throw 'Windows Firewall rule was not found after creation.' }}\n'Windows Firewall rule verified: ' + $gpName",
                    ip = ip, aid = action_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect::<String>()
                );
                match guardpilot_platform::run_elevated_action(&script) {
                    Ok(msg) => (true, msg),
                    Err(e) => (false, format!("Windows Firewall rule was not confirmed: {e}")),
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                (false, "block_destination firewall control is implemented only on Windows in this agent version. No change was made.".into())
            }
        }
        "quarantine_file" => {
            let Some(path) = params.get("path").and_then(|v| v.as_str()) else { return (false, "quarantine_file needs a file path.".into()); };
            let src = PathBuf::from(path);
            let lower = path.replace('\\', "/").to_ascii_lowercase();
            let protected_roots = ["c:/windows", "/usr", "/bin", "/sbin", "/etc", "/system", "/library", "/boot"];
            if protected_roots.iter().any(|root| lower == *root || lower.starts_with(&format!("{root}/"))) {
                return (false, "Refused: the path is inside a protected system location.".into());
            }
            let Ok(meta) = std::fs::symlink_metadata(&src) else { return (false, "File does not exist; nothing was quarantined.".into()); };
            if !meta.is_file() || meta.file_type().is_symlink() { return (false, "Only a regular file (not a link or folder) can be quarantined.".into()); }
            if meta.len() > 200 * 1024 * 1024 { return (false, "File is larger than the 200 MB quarantine limit.".into()); }
            let qdir = data_dir.join("quarantine");
            if src.starts_with(&qdir) { return (false, "File is already in the quarantine folder.".into()); }
            if std::fs::create_dir_all(&qdir).is_err() { return (false, "Could not create the quarantine folder.".into()); }
            let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            let dest = qdir.join(format!("{}-{}", action_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect::<String>(), name));
            match std::fs::rename(&src, &dest) {
                Ok(()) => {
                    let line = format!("{{\"action_id\":\"{}\",\"original\":{},\"quarantined\":{},\"at\":{}}}\n", action_id, json!(src.to_string_lossy()), json!(dest.to_string_lossy()), now_ms());
                    let _ = append_line(&qdir.join("manifest.jsonl"), &line);
                    (true, format!("File moved to quarantine: {}", dest.display()))
                }
                Err(e) => (false, format!("Could not move the file to quarantine: {e}. No change was made.")),
            }
        }
        "block_app" => (false, "block_app is not supported by this agent version (it needs an executable path and elevated firewall control). No change was made.".into()),
        "disable_startup" => (false, "disable_startup is not supported by this agent version. No change was made.".into()),
        _ => (false, format!("Unsupported action type: {action_type}. No change was made.")),
    }
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())
}

/// Run agent cycles. `once` runs a single protect-and-sync cycle (used for smoke tests and cron mode).
pub async fn run_agent(data_dir: PathBuf, once: bool) -> Result<(), String> {
    run_agent_until(data_dir, once, None).await
}

/// Same as `run_agent`, but stops cleanly when the optional flag becomes true (used by service mode).
pub async fn run_agent_until(data_dir: PathBuf, once: bool, stop: Option<Arc<AtomicBool>>) -> Result<(), String> {
    let stopping = || stop.as_ref().is_some_and(|f| f.load(Ordering::Relaxed));
    if stopping() { return Ok(()); }
    let client = AgentClient::load(&data_dir)?;
    let outbox = outbox::Outbox::open(&data_dir.join("outbox.db"))?;
    let mut client = client;
    let mut monitor = monitor::Monitor::new(monitor::AgentSettings::default());
    let mut applied_version: u32 = 0;
    let mut applied_hash: Option<String> = None;
    let mut last_sensors: Vec<monitor::SensorState> = Vec::new();
    let mut next_rotate_check = now_ms() + 24 * 3600 * 1000;
    println!("agent: device {} -> {}", client.identity.device_id, client.identity.agent_url);

    loop {
        if stopping() { break; }
        let cycle_start = now_ms();
        // 1. Local protection first: never depends on the server being reachable.
        let out = monitor.cycle(cycle_start);
        let _ = outbox.trim(50_000);
        for ev in &out.events {
            if let Ok(payload) = serde_json::to_string(ev) { let _ = outbox.enqueue(&ev.event_id, &payload, cycle_start); }
        }
        last_sensors = out.sensors.clone();

        // 2. Server contact (best effort).
        let mut online = false;
        match client.hello().await {
            Ok(hello) => {
                online = true;
                if let Some(policy_val) = hello.get("policy") {
                    if let Ok(policy) = serde_json::from_value::<PolicyDocument>(policy_val.clone()) {
                        let hash = policy_hash(&policy).ok();
                        monitor.apply_settings(settings_from_policy(&policy));
                        applied_version = policy.version;
                        applied_hash = hash;
                    }
                }
                // Heartbeat with genuine sensor state and applied policy identity.
                let hb = json!({
                    "agent_version": AGENT_VERSION, "hostname": client.identity.hostname, "os": std::env::consts::OS,
                    "policy_version": applied_version, "policy_hash": applied_hash,
                    "sensors": last_sensors.iter().map(|s| json!({"sensor_id": s.sensor_id, "active": s.active, "detail": s.detail})).collect::<Vec<_>>(),
                    "protected_paths": monitor.settings.protected_paths,
                });
                if let Err(e) = client.heartbeat(&hb).await { eprintln!("agent: heartbeat failed: {e}"); }
            }
            Err(e) => { eprintln!("agent: server unavailable ({e}); protecting locally and queueing events ({} queued)", outbox.count().unwrap_or(0)); }
        }

        if online {
            // 3. Push queued events in bounded batches. Ack only batches the server accepted.
            loop {
                let batch = match outbox.take_batch(100) { Ok(b) => b, Err(e) => { eprintln!("agent: outbox read error: {e}"); break; } };
                if batch.is_empty() { break; }
                let ids: Vec<String> = batch.iter().map(|(id, _)| id.clone()).collect();
                let events: Vec<Value> = batch.iter().filter_map(|(_, j)| serde_json::from_str::<Value>(j).ok()).collect();
                if events.is_empty() { let _ = outbox.ack(&ids); continue; }
                match client.push_events(&events).await {
                    Ok(_) => { let _ = outbox.ack(&ids); }
                    Err(e) => { let _ = outbox.mark_failed(&ids); eprintln!("agent: event sync failed ({} events kept in queue): {e}", ids.len()); break; }
                }
            }
            // 4. Approved remote actions: execute once, report the real result.
            match client.pull_actions().await {
                Ok(actions) => {
                    for action in actions {
                        let id = action.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        if id.is_empty() { continue; }
                        let (success, message) = match outbox.action_result(&id) {
                            Ok(Some((s, m))) => (s, m),
                            _ => {
                                let (s, m) = execute_action(&action, &data_dir).await;
                                let _ = outbox.record_action_result(&id, s, &m, now_ms());
                                (s, m)
                            }
                        };
                        match client.report_action_result(&id, success, &message).await {
                            Ok(_) => println!("agent: action {id} reported as {}", if success { "executed" } else { "failed" }),
                            Err(e) => eprintln!("agent: could not report action {id} result: {e}"),
                        }
                    }
                }
                Err(e) => eprintln!("agent: could not fetch actions: {e}"),
            }
            // 5. Certificate rotation: once per day, only while the current certificate still works.
            if now_ms() >= next_rotate_check {
                match client.rotate().await {
                    Ok(_) => { println!("agent: certificate rotated"); next_rotate_check = now_ms() + 24 * 3600 * 1000; }
                    Err(e) => { eprintln!("agent: certificate rotation failed: {e}"); next_rotate_check = now_ms() + 3600 * 1000; }
                }
            }
        }

        if once { break; }
        let elapsed = now_ms() - cycle_start;
        let mut remaining = (monitor.settings.interval_ms as i64 - elapsed).max(200) as u64;
        while remaining > 0 {
            if stopping() { return Ok(()); }
            let slice = remaining.min(250);
            tokio::time::sleep(Duration::from_millis(slice)).await;
            remaining -= slice;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quarantine_moves_file_and_rejects_system_paths() {
        let base = std::env::temp_dir().join(format!("guardpilot-agent-quarantine-{}", uuid::Uuid::new_v4().simple()));
        let src = base.join("suspicious.bin");
        let data = base.join("data");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(&src, b"benign test content").unwrap();
        let action = json!({"id": "act-test-1", "action_type": "quarantine_file", "parameters": {"path": src.to_string_lossy()}});
        let (ok, msg) = execute_action(&action, &data).await;
        assert!(ok, "{msg}");
        assert!(!src.exists());
        assert!(data.join("quarantine").join("act-test-1-suspicious.bin").exists());
        assert!(data.join("quarantine").join("manifest.jsonl").exists());
        let system = json!({"id": "act-test-2", "action_type": "quarantine_file", "parameters": {"path": "C:/Windows/System32/notepad.exe"}});
        let (ok, msg) = execute_action(&system, &data).await;
        assert!(!ok);
        assert!(msg.contains("protected system location"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn unsupported_actions_fail_honestly() {
        let data = std::env::temp_dir().join("guardpilot-agent-unused");
        let (ok, msg) = execute_action(&json!({"id": "a2", "action_type": "disable_startup", "parameters": {"path": "C:/x/y.lnk"}}), &data).await;
        assert!(!ok);
        assert!(msg.contains("not supported"));
        let (ok, msg) = execute_action(&json!({"id": "a3", "action_type": "block_destination", "parameters": {"domain": "example.com"}}), &data).await;
        assert!(!ok);
        assert!(msg.contains("Domain blocking"));
    }
}
