use guardpilot_fleet_server::backup::BackupSettings;
use guardpilot_fleet_server::db::{create_org_with_default_policy, now_ms, seed_user, Db};
use guardpilot_fleet_server::tls::{admin_tls_config, agent_tls_config, load_or_create_with_renewal, renew_server_files_if_needed, CERT_VALIDITY_DAYS, DEFAULT_RENEW_DAYS};
use guardpilot_fleet_server::{admin_router, agent_router, serve::serve_tls, AppState};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("guardpilot-fleet-server: fatal: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let data_dir = PathBuf::from(env_or("FLEET_DATA_DIR", "fleet-data"));
    let admin_bind: SocketAddr = env_or("FLEET_ADMIN_BIND", "127.0.0.1:8443").parse().map_err(|_| "FLEET_ADMIN_BIND is not a valid address.".to_string())?;
    let agent_bind: SocketAddr = env_or("FLEET_AGENT_BIND", "127.0.0.1:8444").parse().map_err(|_| "FLEET_AGENT_BIND is not a valid address.".to_string())?;
    let hosts: Vec<String> = env_or("FLEET_PUBLIC_HOSTS", "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    std::fs::create_dir_all(&data_dir).map_err(|e| format!("Could not create data directory: {e}"))?;

    let renew_days: i64 = env_or("FLEET_CERT_RENEW_DAYS", &DEFAULT_RENEW_DAYS.to_string()).trim().parse().unwrap_or(DEFAULT_RENEW_DAYS).max(0);
    let tls_dir = data_dir.join("tls");
    let (identity, cert_generated) = load_or_create_with_renewal(&tls_dir, &hosts, renew_days)?;
    if cert_generated {
        println!("fleet: server certificate ready in {} (CA is kept; certificates are renewed when they expire within {renew_days} days)", tls_dir.display());
    }
    let identity = Arc::new(identity);
    let db = Arc::new(Db::open(&data_dir.join("fleet.db"))?);

    // Automatic backups of the database and TLS folder (FLEET_BACKUP_INTERVAL_HOURS=0 disables them).
    guardpilot_fleet_server::backup::spawn_scheduler(data_dir.clone(), BackupSettings::from_env(&data_dir));

    // Daily certificate check. Renewed files are used on the next server restart; the CA never changes.
    {
        let tls_dir = tls_dir.clone();
        let hosts = hosts.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await; // the startup check already ran
            loop {
                ticker.tick().await;
                match renew_server_files_if_needed(&tls_dir, &hosts, renew_days, now_ms()) {
                    Ok(true) => eprintln!("fleet: server certificate renewed in {}; restart the server to use it", tls_dir.display()),
                    Ok(false) => {}
                    Err(e) => eprintln!("fleet: server certificate renewal check failed: {e}"),
                }
            }
        });
    }

    // First-run bootstrap: create an organization and the first owner account. No default password.
    {
        let conn = db.conn.lock().map_err(|_| "Database lock poisoned.".to_string())?;
        let org_count: i64 = conn.query_row("SELECT COUNT(*) FROM orgs", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if org_count == 0 {
            let email = env_or("FLEET_ADMIN_EMAIL", "");
            let password = env_or("FLEET_ADMIN_PASSWORD", "");
            if email.is_empty() || password.is_empty() {
                return Err("First start needs FLEET_ADMIN_EMAIL and FLEET_ADMIN_PASSWORD (at least 8 characters) to create the first owner. Example: FLEET_ADMIN_EMAIL=admin@example.com FLEET_ADMIN_PASSWORD='change-me-now' cargo run -p guardpilot-fleet-server".into());
            }
            let org_name = env_or("FLEET_ORG_NAME", "Default Organization");
            let org_id = "org-default";
            create_org_with_default_policy(&conn, org_id, &org_name, "bootstrap", now_ms())?;
            seed_user(&conn, org_id, &email, &password, "owner", true, now_ms())?;
            println!("fleet: created organization '{org_name}' and platform owner '{email}'");
        }
    }

    let state = AppState { db: Arc::clone(&db), identity: Arc::clone(&identity), online_window_ms: 5 * 60 * 1000, session_ttl_ms: 12 * 3600 * 1000, login_guard: Arc::new(guardpilot_fleet_server::api::LoginGuard::new()) };
    let admin_tls = admin_tls_config(&identity)?;
    let agent_tls = agent_tls_config(&identity)?;

    // Serve the built console when present. The console is a static SPA that calls same-origin /api.
    let console_origin = env_or("FLEET_CONSOLE_DIST", "");
    let console_dir = if !console_origin.is_empty() { PathBuf::from(console_origin) } else { PathBuf::from("apps/fleet-console/ui/dist") };
    let admin_app = if console_dir.join("index.html").exists() {
        use tower_http::services::{ServeDir, ServeFile};
        let serve = ServeDir::new(&console_dir).not_found_service(ServeFile::new(console_dir.join("index.html")));
        admin_router(state.clone()).fallback_service(serve)
    } else {
        admin_router(state.clone())
    };
    let admin_app = admin_app.layer(axum::middleware::from_fn(guardpilot_fleet_server::api::security_headers));
    let agent_app = agent_router(state.clone());

    let admin_listener = TcpListener::bind(admin_bind).await.map_err(|e| format!("Could not bind admin listener {admin_bind}: {e}"))?;
    let agent_listener = TcpListener::bind(agent_bind).await.map_err(|e| format!("Could not bind agent listener {agent_bind}: {e}"))?;
    println!("fleet: admin console API https://{admin_bind} (server TLS)");
    println!("fleet: agent mTLS endpoint https://{agent_bind} (client certificates from the Fleet CA)");
    println!("fleet: data directory {}", data_dir.display());
    println!("fleet: certificate validity {CERT_VALIDITY_DAYS} days; CA at {}", data_dir.join("tls").join("ca-cert.pem").display());
    tokio::join!(
        serve_tls(admin_listener, admin_tls, admin_app, false),
        serve_tls(agent_listener, agent_tls, agent_app, true),
    );
    Ok(())
}

