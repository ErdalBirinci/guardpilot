use guardpilot_core::models::{Capability, PostureItem, SelfProtectionStatus, SensorHealth, ThreatIntelItem};
use guardpilot_database::Db;
use guardpilot_platform::{ExecutableInfo, RawProcess};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct SensorRuntime {
    pub active: bool,
    pub last_heartbeat: i64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CachedExe {
    pub modified_at: i64,
    pub info: ExecutableInfo,
}

#[derive(Debug, Clone)]
pub struct RawProcessCached {
    pub raw: RawProcess,
}

pub struct AppState {
    pub db: Db,
    pub session: String,
    pub version: String,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub reports_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub started_at: i64,
    pub recovery_notice: Option<String>,

    pub capabilities: RwLock<Vec<Capability>>,
    pub sensors: Mutex<HashMap<String, SensorRuntime>>,

    pub process_cache: Mutex<HashMap<u32, CachedProcess>>,
    pub exe_cache: Mutex<HashMap<String, CachedExe>>,
    pub intel: RwLock<Vec<ThreatIntelItem>>,
    pub posture: RwLock<Vec<PostureItem>>,
    pub self_status: RwLock<Option<SelfProtectionStatus>>,

    pub startup_ready: AtomicBool,
    pub installed_inventory_ok: AtomicBool,
    pub sensor_tx: tokio::sync::mpsc::UnboundedSender<PathBuf>,
    pub sensor_rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<PathBuf>>>,
    pub watcher: Mutex<Option<notify::RecommendedWatcher>>,

    pub self_bin_path: String,
    pub self_bin_hash: String,
    pub ruleset_hash: String,
    pub ruleset_version: String,
    pub public_key_fingerprint: RwLock<String>,
}

#[derive(Debug, Clone)]
pub struct CachedProcess {
    pub id: String,
    pub pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub exe_hash: Option<String>,
    pub signature_status: String,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub command_line: Option<String>,
    pub started_at: i64,
}

impl CachedProcess {
    pub fn from_raw(raw: &RawProcess, info: Option<&ExecutableInfo>) -> Self {
        Self {
            id: format!("{}:{}", raw.pid, raw.started_at),
            pid: raw.pid,
            name: raw.name.clone(),
            executable_path: raw.executable_path.clone(),
            exe_hash: info.and_then(|i| i.sha256.clone()),
            signature_status: info.map(|i| i.signature_status.clone()).unwrap_or_else(|| "unknown".into()),
            parent_pid: raw.parent_pid,
            parent_name: raw.parent_name.clone(),
            command_line: raw.command_line.clone().map(|c| mask_command_line(&c)),
            started_at: raw.started_at,
        }
    }
}

/// Mask common secret-looking command-line arguments before storage or display.
/// GuardPilot still evaluates the original command line in memory for rule matching.
pub fn mask_command_line(command: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    for token in command.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if mask_next {
            out.push("***".into());
            mask_next = false;
            continue;
        }
        let key_part = lower.split('=').next().unwrap_or(&lower);
        let secret_key = key_part.contains("password") || key_part.contains("passwd") || key_part.contains("secret") || key_part.contains("token") || key_part.contains("apikey") || key_part.contains("api_key") || key_part.contains("credential");
        if secret_key {
            if lower.contains('=') {
                let name = token.split('=').next().unwrap_or(token);
                out.push(format!("{name}=***"));
            } else {
                out.push(token.to_string());
                mask_next = true;
            }
            continue;
        }
        out.push(token.to_string());
    }
    out.join(" ")
}

impl AppState {
    pub fn new(db: Db, session: String, data_dir: PathBuf, reports_dir: PathBuf, quarantine_dir: PathBuf) -> Self {
        let (sensor_tx, sensor_rx) = tokio::sync::mpsc::unbounded_channel();
        let now = now_ms();
        let capabilities = guardpilot_platform::capabilities();
        let mut sensors = HashMap::new();
        for id in ["network", "endpoint", "file", "posture", "privacy"] {
            let cap = capabilities.iter().find(|c| c.id == id);
            let available = cap.map(|c| c.state != "unavailable").unwrap_or(false);
            sensors.insert(
                id.to_string(),
                SensorRuntime {
                    active: false,
                    last_heartbeat: 0,
                    detail: if available { "Starting sensor...".into() } else { cap.map(|c| c.limitation.clone()).unwrap_or_else(|| "Not available on this platform.".into()) },
                },
            );
        }
        let exe_path = std::env::current_exe().ok();
        let self_bin_path = exe_path.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        let self_bin_hash = exe_path.as_ref().and_then(|p| guardpilot_platform::common::hash_file(&p.to_string_lossy()).ok()).map(|(h, _, _)| h).unwrap_or_default();
        let ruleset_hash = guardpilot_core::ruleset_hash();
        let public_key_fingerprint = guardpilot_core::intel::effective_public_key(None)
            .map(|(k, _)| guardpilot_core::intel::key_fingerprint(&k))
            .unwrap_or_else(|_| "not configured".into());
        let recovery_notice = db.recovery_notice.clone();
        Self {
            db,
            session,
            version: guardpilot_core::APP_VERSION.to_string(),
            db_path: data_dir.join("guardpilot.db"),
            data_dir,
            reports_dir,
            quarantine_dir,
            started_at: now,
            recovery_notice,
            capabilities: RwLock::new(capabilities),
            sensors: Mutex::new(sensors),
            process_cache: Mutex::new(HashMap::new()),
            exe_cache: Mutex::new(HashMap::new()),
            intel: RwLock::new(Vec::new()),
            posture: RwLock::new(Vec::new()),
            self_status: RwLock::new(None),
            startup_ready: AtomicBool::new(false),
            installed_inventory_ok: AtomicBool::new(false),
            sensor_tx,
            sensor_rx: tokio::sync::Mutex::new(Some(sensor_rx)),
            watcher: Mutex::new(None),
            self_bin_path,
            self_bin_hash,
            ruleset_hash,
            ruleset_version: guardpilot_core::ruleset_version().to_string(),
            public_key_fingerprint: RwLock::new(public_key_fingerprint),
        }
    }

    pub fn set_sensor(&self, id: &str, active: bool, detail: impl Into<String>) {
        if let Ok(mut map) = self.sensors.lock() {
            let prev = map.get(id).map(|s| s.last_heartbeat).unwrap_or(0);
            map.insert(id.to_string(), SensorRuntime { active, last_heartbeat: if active { now_ms() } else { prev }, detail: detail.into() });
        }
    }

    pub fn set_sensor_inactive(&self, id: &str, detail: impl Into<String>) {
        if let Ok(mut map) = self.sensors.lock() {
            let prev = map.get(id).map(|s| s.last_heartbeat).unwrap_or(0);
            map.insert(id.to_string(), SensorRuntime { active: false, last_heartbeat: prev, detail: detail.into() });
        }
    }

    pub fn sensor_heartbeat(&self, id: &str, detail: impl Into<String>) {
        if let Ok(mut map) = self.sensors.lock() {
            if let Some(s) = map.get_mut(id) {
                s.active = true;
                s.last_heartbeat = now_ms();
                s.detail = detail.into();
            }
        }
    }

    pub fn sensors_list(&self) -> Vec<SensorHealth> {
        let names = [("network", "Network monitor"), ("endpoint", "Endpoint monitor"), ("file", "File integrity monitor"), ("posture", "Security settings check"), ("privacy", "Privacy access monitor")];
        let map = self.sensors.lock().ok();
        names
            .iter()
            .map(|(id, name)| {
                let s = map.as_ref().and_then(|m| m.get(*id));
                SensorHealth {
                    id: id.to_string(),
                    name: name.to_string(),
                    state: if s.map(|v| v.active).unwrap_or(false) { "active".into() } else { "inactive".into() },
                    last_heartbeat: s.map(|v| v.last_heartbeat).unwrap_or(0),
                    detail: s.map(|v| v.detail.clone()).unwrap_or_else(|| "Not started".into()),
                }
            })
            .collect()
    }

    pub fn sensor_active(&self, id: &str) -> bool {
        self.sensors.lock().ok().and_then(|m| m.get(id).map(|s| s.active)).unwrap_or(false)
    }

    pub fn sensor_detail(&self, id: &str) -> String {
        self.sensors.lock().ok().and_then(|m| m.get(id).map(|s| s.detail.clone())).unwrap_or_default()
    }

    pub fn capability(&self, id: &str) -> Option<Capability> {
        self.capabilities.read().ok().and_then(|c| c.iter().find(|x| x.id == id).cloned())
    }

    pub fn set_capabilities(&self, caps: Vec<Capability>) {
        if let Ok(mut c) = self.capabilities.write() {
            *c = caps;
        }
    }

    pub fn refresh_public_key_fingerprint(&self, configured: Option<&str>) {
        let fp = guardpilot_core::intel::effective_public_key(configured)
            .map(|(k, _)| guardpilot_core::intel::key_fingerprint(&k))
            .unwrap_or_else(|_| "not configured".into());
        if let Ok(mut current) = self.public_key_fingerprint.write() {
            *current = fp;
        }
    }

    pub fn public_key_fingerprint(&self) -> String {
        self.public_key_fingerprint.read().map(|v| v.clone()).unwrap_or_else(|_| "not configured".into())
    }

    pub fn startup_ready(&self) -> bool {
        self.startup_ready.load(Ordering::SeqCst)
    }
}
