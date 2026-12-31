use guardpilot_fleet_agent::{enroll, load_identity, run_agent};
use std::path::PathBuf;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() {
    let data_dir = PathBuf::from(env_or("FLEET_AGENT_DATA_DIR", "agent-data"));
    let admin_url = env_or("FLEET_ADMIN_URL", "https://127.0.0.1:8443");
    let agent_url = env_or("FLEET_AGENT_URL", "https://127.0.0.1:8444");
    let once = env_or("FLEET_AGENT_ONCE", "0") == "1";
    if let Err(e) = std::fs::create_dir_all(&data_dir) { eprintln!("agent: cannot create data directory: {e}"); std::process::exit(1); }
    let result = async {
        if load_identity(&data_dir).is_err() {
            let ca_path = std::env::var("FLEET_CA_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
            let id = enroll(&data_dir, &admin_url, &agent_url, ca_path.as_deref()).await?;
            println!("agent: enrolled as {} in organization {}", id.device_id, id.org_id);
        }
        run_agent(data_dir, once).await
    }.await;
    if let Err(e) = result { eprintln!("agent: fatal: {e}"); std::process::exit(1); }
}
