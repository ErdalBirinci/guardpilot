use guardpilot_fleet_agent::{enroll, load_identity, run_agent, run_agent_until};
use std::path::PathBuf;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

async fn run_console() -> Result<(), String> {
    let data_dir = PathBuf::from(env_or("FLEET_AGENT_DATA_DIR", "agent-data"));
    let admin_url = env_or("FLEET_ADMIN_URL", "https://127.0.0.1:8443");
    let agent_url = env_or("FLEET_AGENT_URL", "https://127.0.0.1:8444");
    let once = env_or("FLEET_AGENT_ONCE", "0") == "1";
    if let Err(e) = std::fs::create_dir_all(&data_dir) { eprintln!("agent: cannot create data directory: {e}"); std::process::exit(1); }
    if load_identity(&data_dir).is_err() {
        let ca_path = std::env::var("FLEET_CA_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
        let id = enroll(&data_dir, &admin_url, &agent_url, ca_path.as_deref()).await?;
        println!("agent: enrolled as {} in organization {}", id.device_id, id.org_id);
    }
    if once { run_agent(data_dir, true).await } else { run_agent_until(data_dir, false, None).await }
}

fn main() {
    let service_mode = std::env::args().any(|a| a == "--service");
    if service_mode {
        #[cfg(windows)]
        {
            if let Err(e) = guardpilot_fleet_agent::service::run_service() {
                eprintln!("agent: {e}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(windows))]
        {
            eprintln!("agent: --service is only supported on Windows");
            std::process::exit(1);
        }
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("agent runtime");
    if let Err(e) = rt.block_on(run_console()) {
        eprintln!("agent: fatal: {e}");
        std::process::exit(1);
    }
}
