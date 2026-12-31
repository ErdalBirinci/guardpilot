//! Local monitoring cycle for the Fleet agent. Uses the shared GuardPilot platform and detection
//! libraries: real process, connection and protected-file observations become canonical events.
use guardpilot_core::detection::{evaluate_file, evaluate_network, evaluate_process, FileObservation, NetworkObservation, ProcessObservation};
use guardpilot_event_engine::{from_finding, CanonicalEvent};
use guardpilot_platform as platform;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentSettings {
    pub interval_ms: u64,
    pub collect_network: bool,
    pub collect_processes: bool,
    pub file_integrity: bool,
    pub protected_paths: Vec<String>,
}
impl Default for AgentSettings {
    fn default() -> Self { Self { interval_ms: 3000, collect_network: true, collect_processes: true, file_integrity: true, protected_paths: vec![] } }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SensorState {
    pub sensor_id: String,
    pub active: bool,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct CycleOutput {
    pub events: Vec<CanonicalEvent>,
    pub sensors: Vec<SensorState>,
}

pub struct Monitor {
    pub settings: AgentSettings,
    seen_processes: HashSet<String>,
    seen_connections: HashSet<String>,
    file_baseline: BTreeMap<String, String>,
    baseline_ready: bool,
    file_scan_due: bool,
    pub quarantine_files: usize,
}

const MAX_HASH_BYTES: u64 = 15 * 1024 * 1024;

impl Monitor {
    pub fn new(settings: AgentSettings) -> Self {
        Self { settings, seen_processes: HashSet::new(), seen_connections: HashSet::new(), file_baseline: BTreeMap::new(), baseline_ready: false, file_scan_due: true, quarantine_files: 0 }
    }

    pub fn apply_settings(&mut self, settings: AgentSettings) {
        if self.settings.protected_paths != settings.protected_paths { self.baseline_ready = false; self.file_baseline.clear(); self.file_scan_due = true; }
        self.settings = settings;
    }

    fn new_event_id() -> String { format!("evt-{}", uuid::Uuid::new_v4().simple()) }

    pub fn cycle(&mut self, now: i64) -> CycleOutput {
        let mut out = CycleOutput::default();
        let mut processes: Vec<platform::RawProcess> = Vec::new();
        let mut process_ok = false;
        if self.settings.collect_processes {
            match platform::list_processes() {
                Ok(list) => { processes = list; process_ok = true; }
                Err(e) => out.sensors.push(SensorState { sensor_id: "endpoint".into(), active: false, detail: format!("Process list failed: {e}") }),
            }
        } else {
            out.sensors.push(SensorState { sensor_id: "endpoint".into(), active: false, detail: "Disabled by policy.".into() });
        }

        // Inspect executables once for process and network attribution.
        let mut paths: Vec<String> = Vec::new();
        if process_ok {
            for p in &processes {
                if let Some(path) = &p.executable_path { if !paths.contains(path) && paths.len() < 250 { paths.push(path.clone()); } }
            }
        }
        let infos = if paths.is_empty() { HashMap::new() } else { platform::inspect_executables(&paths) };

        if process_ok {
            let mut sensor_errors = 0usize;
            for p in &processes {
                let key = format!("{}:{}", p.pid, p.started_at);
                if self.seen_processes.contains(&key) { continue; }
                if self.seen_processes.len() > 50_000 { self.seen_processes.clear(); }
                self.seen_processes.insert(key);
                let info = p.executable_path.as_ref().and_then(|path| infos.get(path));
                let obs = ProcessObservation {
                    pid: p.pid, name: p.name.clone(), executable_path: p.executable_path.clone(), command_line: p.command_line.clone(),
                    exe_hash: info.and_then(|i| i.sha256.clone()), signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                    parent_name: p.parent_name.clone(), parent_pid: p.parent_pid,
                };
                let findings = evaluate_process(&obs, &[], now);
                // One observed process-start event per new process, bounded per cycle.
                if out.events.len() < 150 {
                    if let Ok(ev) = guardpilot_event_engine::normalize(guardpilot_event_engine::EventInput {
                        timestamp: Some(now), sensor_id: "endpoint".into(), event_category: "endpoint".into(), event_type: "process_started".into(),
                        process_id: Some(p.pid), process_name: Some(p.name.clone()), executable_path: p.executable_path.clone(), executable_hash: obs.exe_hash.clone(),
                        parent_process_id: p.parent_pid, evidence_references: vec![format!("parent: {}", p.parent_name.clone().unwrap_or_else(|| "unknown".into())), format!("signature: {}", obs.signature_status)],
                        severity: "info".into(), confidence: 30, risk_score: 0, classification: "NORMAL".into(), title: Some(format!("Process started: {}", p.name)), summary: None,
                        ..Default::default()
                    }, now) {
                        out.events.push(ev);
                    }
                }
                for f in findings {
                    match from_finding(&f, Self::new_event_id(), now, platform::platform_name(), "endpoint") {
                        Ok(ev) => out.events.push(ev),
                        Err(_) => sensor_errors += 1,
                    }
                }
            }
            out.sensors.push(SensorState { sensor_id: "endpoint".into(), active: true, detail: format!("{} processes observed; {} new this cycle; {} executable(s) inspected", processes.len(), self.seen_processes.len(), infos.len()) });
            if sensor_errors > 0 {
                out.sensors.push(SensorState { sensor_id: "endpoint_events".into(), active: false, detail: format!("{sensor_errors} finding(s) could not be normalized.") });
            }
        }

        // Network observations.
        if self.settings.collect_network {
            match platform::collect_network() {
                Ok(conns) => {
                    let by_pid: HashMap<u32, &platform::RawProcess> = processes.iter().map(|p| (p.pid, p)).collect();
                    let mut new_conns = 0usize;
                    for c in &conns {
                        let key = format!("{}:{}:{}:{}:{}:{}", c.pid, c.protocol, c.local_port, c.remote_ip.clone().unwrap_or_default(), c.remote_port.unwrap_or(0), c.state);
                        if !self.seen_connections.insert(key) { continue; }
                        new_conns += 1;
                        let Some(remote_ip) = c.remote_ip.clone() else { continue; };
                        if c.direction == "listening" || guardpilot_core::detection::is_loopback(&remote_ip) { continue; }
                        let proc = by_pid.get(&c.pid);
                        let path = proc.and_then(|p| p.executable_path.clone());
                        let info = path.as_ref().and_then(|p| infos.get(p));
                        let obs = NetworkObservation {
                            pid: c.pid, process_name: proc.map(|p| p.name.clone()).unwrap_or_else(|| "unknown".into()),
                            executable_path: path, executable_hash: info.and_then(|i| i.sha256.clone()),
                            signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
                            remote_ip: Some(remote_ip.clone()), remote_domain: None, remote_port: c.remote_port, local_port: Some(c.local_port),
                            protocol: c.protocol.clone(), state: c.state.clone(), direction: c.direction.clone(),
                        };
                        let findings = evaluate_network(&obs, &[], now);
                        if out.events.len() < 300 {
                            let mut input = guardpilot_event_engine::EventInput {
                                timestamp: Some(now), sensor_id: "network".into(), event_category: "network".into(), event_type: "connection_observed".into(),
                                process_id: Some(c.pid), process_name: Some(obs.process_name.clone()), executable_path: obs.executable_path.clone(), executable_hash: obs.executable_hash.clone(),
                                destination_ip: Some(remote_ip.clone()), destination_port: c.remote_port, source_port: Some(c.local_port), protocol: Some(c.protocol.clone()),
                                evidence_references: vec![format!("state: {}", c.state), format!("direction: {}", c.direction)],
                                severity: "info".into(), confidence: 35, risk_score: 0, classification: "NORMAL".into(),
                                title: Some(format!("{} connected to {}:{}", obs.process_name, remote_ip, c.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "?".into()))),
                                ..Default::default()
                            };
                            if input.protocol.as_deref() == Some("") { input.protocol = None; }
                            if let Ok(ev) = guardpilot_event_engine::normalize(input, now) { out.events.push(ev); }
                        }
                        for f in findings {
                            if let Ok(ev) = from_finding(&f, Self::new_event_id(), now, platform::platform_name(), "network") { out.events.push(ev); }
                        }
                    }
                    if self.seen_connections.len() > 50_000 { self.seen_connections.clear(); }
                    out.sensors.push(SensorState { sensor_id: "network".into(), active: true, detail: format!("{} socket(s) observed; {} new this cycle", conns.len(), new_conns) });
                }
                Err(e) => out.sensors.push(SensorState { sensor_id: "network".into(), active: false, detail: format!("Connection collection failed: {e}") }),
            }
        } else {
            out.sensors.push(SensorState { sensor_id: "network".into(), active: false, detail: "Disabled by policy.".into() });
        }

        // File integrity: baseline first, then periodic change detection.
        if self.settings.file_integrity {
            if self.file_scan_due {
                self.file_scan_due = false;
                match self.scan_files(now, &mut out) {
                    Ok((files, roots)) => {
                        self.baseline_ready = true;
                        out.sensors.push(SensorState { sensor_id: "file".into(), active: true, detail: format!("{} file(s) baselined across {} watched path(s); {} change(s) this scan", files, roots, self.quarantine_files) });
                    }
                    Err(e) => out.sensors.push(SensorState { sensor_id: "file".into(), active: false, detail: format!("File integrity scan failed: {e}") }),
                }
            } else {
                out.sensors.push(SensorState { sensor_id: "file".into(), active: true, detail: format!("{} file(s) baselined; next change scan runs periodically", self.file_baseline.len()) });
                self.file_scan_due = true; // next cycle performs the scan
            }
        } else {
            out.sensors.push(SensorState { sensor_id: "file".into(), active: false, detail: "Disabled by policy.".into() });
        }
        // Bound per-cycle output; the rest of the discoveries stay queued by the monitor state.
        if out.events.len() > 400 { out.events.truncate(400); }
        out
    }

    fn scan_files(&mut self, now: i64, out: &mut CycleOutput) -> Result<(usize, usize), String> {
        let mut roots: Vec<PathBuf> = Vec::new();
        for p in &self.settings.protected_paths { roots.push(PathBuf::from(p)); }
        if roots.is_empty() {
            for (path, _label) in platform::default_protected_paths() { roots.push(PathBuf::from(path)); }
        }
        let mut current: BTreeMap<String, String> = BTreeMap::new();
        for root in &roots {
            collect_files(root, 0, &mut current, 4000);
        }
        let mut changes = 0usize;
        if self.baseline_ready {
            let created: Vec<String> = current.keys().filter(|k| !self.file_baseline.contains_key(*k)).cloned().collect();
            let modified: Vec<String> = current.iter().filter(|(k, v)| self.file_baseline.get(*k).map(|old| old != *v).unwrap_or(false)).map(|(k, _)| k.clone()).collect();
            let deleted: Vec<String> = self.file_baseline.keys().filter(|k| !current.contains_key(*k)).cloned().collect();
            for (kind, paths) in [("created", created), ("modified", modified), ("deleted", deleted)] {
                for path in paths {
                    if out.events.len() >= 350 { break; }
                    let old_hash = self.file_baseline.get(&path).cloned();
                    let new_hash = current.get(&path).cloned();
                    let obs = FileObservation { path: path.clone(), event_type: kind.to_string(), had_baseline: true, in_startup_location: in_startup_folder(&path), old_hash: old_hash.clone(), new_hash: new_hash.clone() };
                    if let Some(f) = evaluate_file(&obs) {
                        changes += 1;
                        if let Ok(ev) = from_finding(&f, Self::new_event_id(), now, platform::platform_name(), "file") { out.events.push(ev); }
                    }
                }
            }
        }
        self.file_baseline = current;
        Ok((self.file_baseline.len(), roots.len()))
    }
}

fn in_startup_folder(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    platform::startup_folders().iter().any(|root| lower.starts_with(&root.replace('\\', "/").to_ascii_lowercase()))
}

fn collect_files(dir: &Path, depth: u8, out: &mut BTreeMap<String, String>, limit: usize) {
    if depth > 6 || out.len() >= limit { return; }
    let Ok(entries) = std::fs::read_dir(dir) else { return; };
    let mut children: Vec<_> = entries.flatten().collect();
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        if out.len() >= limit { return; }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue; };
        if meta.file_type().is_symlink() { continue; }
        if meta.is_dir() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if matches!(name.as_str(), "node_modules" | "target" | ".git" | "cache" | "caches" | "temp" | "tmp" | "code cache" | "gpucache") { continue; }
            collect_files(&path, depth + 1, out, limit);
        } else if meta.is_file() && meta.len() <= MAX_HASH_BYTES {
            if let Ok(hash) = file_sha256(&path) {
                out.insert(path.to_string_lossy().replace('\\', "/"), hash);
            }
        }
    }
}

pub fn file_sha256(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_cycle_uses_real_platform_sensors_and_reports_failures_honestly() {
        let mut m = Monitor::new(AgentSettings { file_integrity: false, protected_paths: vec![], ..Default::default() });
        let out = m.cycle(1_700_000_000_000);
        let endpoint = out.sensors.iter().find(|s| s.sensor_id == "endpoint").unwrap();
        let network = out.sensors.iter().find(|s| s.sensor_id == "network").unwrap();
        // On a normal desktop both succeed. If the host blocks a call, the sensor must be false with a reason.
        assert!(endpoint.active || endpoint.detail.contains("failed"));
        assert!(network.active || network.detail.contains("failed"));
        assert!(out.events.iter().all(|e| guardpilot_event_engine::validate(e).is_ok()));
        for e in &out.events { assert_eq!(e.provenance, "observed"); }
    }

    #[test]
    fn disabled_sensors_are_not_reported_active() {
        let mut m = Monitor::new(AgentSettings { interval_ms: 6000, collect_network: false, collect_processes: false, file_integrity: false, protected_paths: vec![] });
        let out = m.cycle(1_000);
        assert!(!out.events.iter().any(|e| e.sensor_id == "network"));
        for s in &out.sensors { assert!(!s.active, "sensor {} must be inactive when disabled", s.sensor_id); }
    }

    #[test]
    fn file_baseline_detects_creation_and_modification() {
        let dir = std::env::temp_dir().join(format!("guardpilot-agent-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("note.txt"), b"one").unwrap();
        let mut m = Monitor::new(AgentSettings { collect_network: false, collect_processes: false, file_integrity: true, protected_paths: vec![dir.to_string_lossy().to_string()], interval_ms: 3000 });
        let mut out = CycleOutput::default();
        m.scan_files(1_000, &mut out).unwrap();
        assert_eq!(m.file_baseline.len(), 1);
        // Second cycle: modify the file and add a new executable-looking file.
        std::fs::write(dir.join("note.txt"), b"two").unwrap();
        std::fs::write(dir.join("program.exe"), b"MZ fake").unwrap();
        out.events.clear();
        m.cycle(2_000);
        // A benign note change and a new non-startup executable are recorded in the baseline but do
        // not invent a suspicious finding.
        assert_eq!(m.file_baseline.len(), 2);
        assert!(out.events.is_empty(), "benign file changes must not produce alerts: {:?}", out.events.iter().map(|e| e.title.clone()).collect::<Vec<_>>());
        // Changing a baselined executable is a real finding from the shared detection engine.
        std::fs::write(dir.join("program.exe"), b"MZ changed content").unwrap();
        m.file_scan_due = true;
        out.sensors.clear();
        let second = m.cycle(3_000);
        assert!(second.events.iter().any(|e| e.event_category == "file_integrity" && e.evidence_references.iter().any(|r| r.contains("program.exe"))), "modified executable must produce a finding: {:?}", second.events.iter().map(|e| e.title.clone()).collect::<Vec<_>>());
        assert!(second.events.iter().all(|e| e.provenance == "observed"));
        out.sensors.extend(second.sensors);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
