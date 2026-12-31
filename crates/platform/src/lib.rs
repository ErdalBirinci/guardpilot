//! Native sensor and system-action adapters for GuardPilot.
//!
//! Every function here returns observed facts or an explicit error. No adapter
//! fabricates data when a platform API is unavailable.

use guardpilot_core::models::{Capability, PostureItem};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
use windows as imp;
#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
use macos as imp;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawProcess {
    pub pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExecutableInfo {
    pub sha256: Option<String>,
    /// valid, unsigned, invalid, untrusted, unknown, or not_applicable
    pub signature_status: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub product_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawNetwork {
    pub pid: u32,
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    /// outbound, inbound, listening, or unknown. Direction for established flows is inferred.
    pub direction: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawStartup {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location_type: String,
    pub location: String,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RawInstalledApp {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub icon_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyObservation {
    pub app_name: String,
    pub resource: String,
    /// Unix milliseconds of the last reported start or stop time.
    pub last_used: i64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub fn platform_name() -> &'static str {
    imp::platform_name()
}

pub fn capabilities() -> Vec<Capability> {
    imp::capabilities()
}

pub fn default_protected_paths() -> Vec<(String, String)> {
    imp::default_protected_paths()
}

pub fn startup_folders() -> Vec<String> {
    imp::startup_folders()
}

pub fn list_processes() -> Result<Vec<RawProcess>, String> {
    common::list_processes_sysinfo()
}

pub fn collect_network() -> Result<Vec<RawNetwork>, String> {
    imp::collect_network()
}

pub fn scan_startup() -> Result<Vec<RawStartup>, String> {
    imp::scan_startup()
}

pub fn scan_installed_apps() -> Result<Vec<RawInstalledApp>, String> {
    imp::scan_installed_apps()
}

pub fn collect_posture() -> Vec<PostureItem> {
    imp::collect_posture()
}

pub fn collect_privacy() -> Vec<PrivacyObservation> {
    imp::collect_privacy()
}

/// Hash executable files and check digital signatures where the OS supports it.
/// Unreadable or missing files are omitted from the result.
pub fn inspect_executables(paths: &[String]) -> HashMap<String, ExecutableInfo> {
    let mut result: HashMap<String, ExecutableInfo> = HashMap::new();
    let mut existing: Vec<String> = Vec::new();
    for path in paths {
        if path.trim().is_empty() || result.contains_key(path) {
            continue;
        }
        match common::hash_file(path) {
            Ok((sha256, _size, _modified)) => {
                result.insert(
                    path.clone(),
                    ExecutableInfo { sha256: Some(sha256), signature_status: "unknown".into(), publisher: None, version: None, product_name: None },
                );
                existing.push(path.clone());
            }
            Err(_) => continue,
        }
    }
    if existing.is_empty() {
        return result;
    }
    let signatures = imp::signature_batch(&existing);
    for (path, sig) in signatures {
        if let Some(info) = result.get_mut(&path) {
            info.signature_status = sig.signature_status;
            info.publisher = sig.publisher;
            info.version = sig.version;
            info.product_name = sig.product_name;
        }
    }
    result
}

pub fn is_elevated() -> bool {
    imp::is_elevated()
}

/// Run a PowerShell action with an administrator approval prompt on Windows.
/// Other platforms return an explicit unsupported error.
pub fn run_elevated_action(script: &str) -> Result<String, String> {
    imp::run_elevated_action(script)
}
