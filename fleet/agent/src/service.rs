//! Windows service mode for the Fleet agent (`guardpilot-fleet-agent.exe --service`).
//! The service control manager starts this process; the service name is `GuardPilotFleetAgent`.
//! Configuration comes from environment variables set for the service (see fleet/deployment/README.md).
use super::{enroll, load_identity, run_agent_until};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

const SERVICE_NAME: &str = "GuardPilotFleetAgent";
const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_STOPPED: u32 = 1;
const SERVICE_ACCEPT_STOP: u32 = 0x1;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x4;
const SERVICE_CONTROL_STOP: u32 = 1;
const SERVICE_CONTROL_SHUTDOWN: u32 = 5;

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct ServiceTableEntryW {
    service_name: *const u16,
    service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        name: *const u16,
        handler: Option<unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32>,
        context: *mut c_void,
    ) -> *mut c_void;
    fn SetServiceStatus(handle: *mut c_void, status: *const ServiceStatus) -> i32;
}

static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

fn log(data_dir: &Path, msg: &str) {
    use std::io::Write;
    let line = format!("{} {}\n", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), msg);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(data_dir.join("service.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn report(state: u32) {
    let handle = STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void;
    if handle.is_null() { return; }
    let controls = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    let status = ServiceStatus {
        service_type: SERVICE_WIN32_OWN_PROCESS,
        current_state: state,
        controls_accepted: controls,
        win32_exit_code: 0,
        service_specific_exit_code: 0,
        check_point: 0,
        wait_hint: 3000,
    };
    unsafe { SetServiceStatus(handle, &status); }
}

unsafe extern "system" fn handler(control: u32, _event_type: u32, _event_data: *mut c_void, _context: *mut c_void) -> u32 {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        report(SERVICE_STOP_PENDING);
        if let Some(flag) = STOP.get() { flag.store(true, Ordering::SeqCst); }
    }
    0
}

/// Runs enrollment when needed, then agent cycles until the service is stopped.
/// Service mode has no console, so progress goes to `<data_dir>/service.log`.
fn run_worker(stop: Arc<AtomicBool>) -> Result<(), String> {
    let data_dir = PathBuf::from(env_or("FLEET_AGENT_DATA_DIR", r"C:\ProgramData\GuardPilot\FleetAgent"));
    let admin_url = env_or("FLEET_ADMIN_URL", "https://127.0.0.1:8443");
    let agent_url = env_or("FLEET_AGENT_URL", "https://127.0.0.1:8444");
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("cannot create data directory {}: {e}", data_dir.display()))?;
    log(&data_dir, "service starting");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    let result = rt.block_on(async {
        if load_identity(&data_dir).is_err() {
            let ca_path = std::env::var("FLEET_CA_CERT").ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            let id = enroll(&data_dir, &admin_url, &agent_url, ca_path.as_deref()).await?;
            log(&data_dir, &format!("enrolled as {} in organization {}", id.device_id, id.org_id));
        } else {
            log(&data_dir, "existing identity found; skipping enrollment");
        }
        run_agent_until(data_dir.clone(), false, Some(stop)).await
    });
    match &result {
        Ok(()) => log(&data_dir, "service stopped"),
        Err(e) => log(&data_dir, &format!("service error: {e}")),
    }
    result
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(SERVICE_NAME);
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null_mut()) };
    if handle.is_null() { return; }
    STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
    report(SERVICE_START_PENDING);
    let stop = Arc::new(AtomicBool::new(false));
    let _ = STOP.set(stop.clone());
    report(SERVICE_RUNNING);
    let _ = run_worker(stop);
    report(SERVICE_STOPPED);
}

/// Entry point for `--service`. Blocks until the service control manager stops the service.
pub fn run_service() -> Result<(), String> {
    let name = wide(SERVICE_NAME);
    let table = [
        ServiceTableEntryW { service_name: name.as_ptr(), service_proc: Some(service_main) },
        ServiceTableEntryW { service_name: std::ptr::null(), service_proc: None },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(format!(
            "--service must be started by the Windows service control manager (could not connect: {})",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
