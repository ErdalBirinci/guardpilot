mod actions;
mod commands;
mod license;
mod reports;
mod runtime;
mod state;

use state::AppState;
use std::sync::Arc;
use tauri::Manager;
use uuid::Uuid;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("GuardPilot could not find a local data folder: {e}"))?;
            let reports_dir = data_dir.join("reports");
            let quarantine_dir = data_dir.join("quarantine");
            std::fs::create_dir_all(&data_dir)?;
            std::fs::create_dir_all(&reports_dir)?;
            std::fs::create_dir_all(&quarantine_dir)?;
            let db_path = data_dir.join("guardpilot.db");
            let db = tauri::async_runtime::block_on(guardpilot_database::Db::open(&db_path))
                .map_err(|e| format!("GuardPilot could not open its local database: {e}"))?;
            let session = Uuid::new_v4().to_string();
            let state = Arc::new(AppState::new(db, session, data_dir, reports_dir, quarantine_dir));
            app.manage(state.clone());
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                runtime::initialize(handle, state).await;
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::bootstrap,
            commands::get_dashboard,
            commands::get_health,
            commands::get_changes,
            commands::list_connections,
            commands::get_connection,
            commands::list_events,
            commands::list_alerts,
            commands::get_alert,
            commands::get_attack_stories,
            commands::set_alert_status,
            commands::submit_feedback,
            commands::get_network_graph,
            commands::list_apps,
            commands::get_app,
            commands::list_processes,
            commands::list_startup,
            commands::get_privacy,
            commands::list_protected_paths,
            commands::add_protected_path,
            commands::remove_protected_path,
            commands::rescan_baseline,
            commands::list_file_events,
            commands::list_vulnerabilities,
            commands::set_vulnerability_status,
            commands::list_intel,
            commands::list_feeds,
            commands::import_feed,
            commands::assistant_history,
            commands::assistant_ask,
            commands::preview_action,
            commands::execute_action,
            commands::rollback_action,
            commands::list_actions,
            commands::get_settings,
            commands::update_settings,
            commands::get_ai_settings,
            commands::set_ai_settings,
            commands::get_license,
            commands::install_license,
            commands::remove_license,
            commands::get_self_protection,
            commands::list_audit,
            commands::check_integrity,
            commands::run_retention,
            commands::clear_history,
            commands::list_reports,
            commands::generate_report,
            commands::open_reports_folder,
        ])
        .run(tauri::generate_context!())
        .expect("GuardPilot failed to start");
}
