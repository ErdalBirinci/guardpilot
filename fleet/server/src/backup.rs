//! Automatic scheduled backups for the Fleet server.
//!
//! Each backup is a folder `backup-YYYYMMDD-HHMMSS` under the backup directory with a consistent
//! copy of `fleet.db` (made with SQLite `VACUUM INTO`, so the running server keeps working) and a
//! copy of the `tls/` folder (CA and server certificate/key). Old folders are pruned to keep only
//! the newest `keep` backups. A backup failure is logged and never stops the server.
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_INTERVAL_HOURS: u64 = 24;
pub const DEFAULT_KEEP: usize = 7;
const PREFIX: &str = "backup-";

#[derive(Debug, Clone, PartialEq)]
pub struct BackupSettings {
    pub dir: PathBuf,
    pub interval_hours: u64,
    /// Never less than 1: a backup run keeps at least the backup it just made.
    pub keep: usize,
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

impl BackupSettings {
    /// Read `FLEET_BACKUP_DIR`, `FLEET_BACKUP_INTERVAL_HOURS` and `FLEET_BACKUP_KEEP`.
    /// Interval 0 disables automatic backups. Invalid values fall back to the defaults.
    pub fn from_env(data_dir: &Path) -> Self {
        let dir = PathBuf::from(env_or("FLEET_BACKUP_DIR", ""));
        let dir = if dir.as_os_str().is_empty() { data_dir.join("backups") } else { dir };
        let interval_hours = std::env::var("FLEET_BACKUP_INTERVAL_HOURS").ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_INTERVAL_HOURS);
        let keep = std::env::var("FLEET_BACKUP_KEEP").ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_KEEP)
            .max(1);
        Self { dir, interval_hours, keep }
    }

    pub fn enabled(&self) -> bool {
        self.interval_hours > 0
    }
}

pub fn timestamp(now: chrono::DateTime<chrono::Utc>) -> String {
    now.format("%Y%m%d-%H%M%S").to_string()
}

/// Names of finished backup folders (not temporary `.tmp` folders), sorted oldest first.
pub fn backup_names(dir: &Path) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(dir) else { return Vec::new(); };
    let mut names: Vec<String> = read
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(PREFIX) && !n.ends_with(".tmp"))
        .collect();
    names.sort();
    names
}

/// Keep the newest `keep` backup folders (at least 1) and delete older ones. Returns removed names.
pub fn prune_backups(dir: &Path, keep: usize) -> Result<Vec<String>, String> {
    let keep = keep.max(1);
    let names = backup_names(dir);
    if names.len() <= keep {
        return Ok(Vec::new());
    }
    let remove_count = names.len() - keep;
    let mut removed = Vec::new();
    for name in names.into_iter().take(remove_count) {
        let path = dir.join(&name);
        std::fs::remove_dir_all(&path).map_err(|e| format!("could not remove old backup {}: {e}", path.display()))?;
        removed.push(name);
    }
    Ok(removed)
}

/// Create one backup folder under `backup_root`. Uses `VACUUM INTO` for a consistent database copy
/// while the server is running, and copies regular files from `tls/`.
pub fn create_backup(data_dir: &Path, backup_root: &Path, stamp: &str) -> Result<PathBuf, String> {
    let db_path = data_dir.join("fleet.db");
    if !db_path.exists() {
        return Err(format!("database {} does not exist", db_path.display()));
    }
    std::fs::create_dir_all(backup_root).map_err(|e| format!("could not create backup directory {}: {e}", backup_root.display()))?;
    let mut name = format!("{PREFIX}{stamp}");
    let mut n = 1u32;
    loop {
        let final_dir = backup_root.join(&name);
        let tmp = backup_root.join(format!("{name}.tmp"));
        if !final_dir.exists() && !tmp.exists() {
            return finish_backup(data_dir, &db_path, &tmp, &final_dir);
        }
        name = format!("{PREFIX}{stamp}-{n}");
        n += 1;
    }
}

fn finish_backup(data_dir: &Path, db_path: &Path, tmp: &Path, final_dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(tmp).map_err(|e| format!("could not create backup folder {}: {e}", tmp.display()))?;
    let result = (|| -> Result<(), String> {
        let target = tmp.join("fleet.db");
        let target_sql = target.to_string_lossy().replace('\'', "''");
        let conn = Connection::open(db_path).map_err(|e| format!("could not open database for backup: {e}"))?;
        conn.execute_batch(&format!("VACUUM INTO '{target_sql}'")).map_err(|e| format!("database backup copy failed: {e}"))?;
        drop(conn);
        let tls_src = data_dir.join("tls");
        if tls_src.is_dir() {
            let tls_dst = tmp.join("tls");
            std::fs::create_dir_all(&tls_dst).map_err(|e| format!("could not create backup tls folder: {e}"))?;
            let entries = std::fs::read_dir(&tls_src).map_err(|e| format!("could not read tls folder: {e}"))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("could not read tls folder entry: {e}"))?;
                let path = entry.path();
                let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("could not inspect {}: {e}", path.display()))?;
                if meta.is_file() {
                    std::fs::copy(&path, tls_dst.join(entry.file_name()))
                        .map_err(|e| format!("could not copy {} into the backup: {e}", path.display()))?;
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(tmp);
        return Err(e);
    }
    std::fs::rename(tmp, final_dir).map_err(|e| {
        let _ = std::fs::remove_dir_all(tmp);
        format!("could not finish backup folder {}: {e}", final_dir.display())
    })?;
    Ok(final_dir.to_path_buf())
}

/// Make one backup and prune older ones. Returns the new backup folder and removed folder names.
pub fn run_backup(data_dir: &Path, settings: &BackupSettings, now: chrono::DateTime<chrono::Utc>) -> Result<(PathBuf, Vec<String>), String> {
    let folder = create_backup(data_dir, &settings.dir, &timestamp(now))?;
    let removed = prune_backups(&settings.dir, settings.keep)?;
    Ok((folder, removed))
}

/// Start the background backup task. The first backup runs at once, then every interval.
pub fn spawn_scheduler(data_dir: PathBuf, settings: BackupSettings) {
    if !settings.enabled() {
        println!("fleet: automatic backup disabled (FLEET_BACKUP_INTERVAL_HOURS=0)");
        return;
    }
    println!("fleet: automatic backup every {} hour(s) to {} (keep {})", settings.interval_hours, settings.dir.display(), settings.keep);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(settings.interval_hours.saturating_mul(3600)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            match run_backup(&data_dir, &settings, chrono::Utc::now()) {
                Ok((folder, removed)) => {
                    println!("fleet: backup created at {}", folder.display());
                    if !removed.is_empty() {
                        println!("fleet: backup prune removed {}", removed.join(", "));
                    }
                }
                Err(e) => eprintln!("fleet: backup failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guardpilot-fleet-backup-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_data_dir(root: &Path) -> PathBuf {
        let data = root.join("data");
        std::fs::create_dir_all(data.join("tls")).unwrap();
        let conn = Connection::open(data.join("fleet.db")).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t (v) VALUES ('alpha');").unwrap();
        std::fs::write(data.join("tls").join("ca-cert.pem"), "CA CERT").unwrap();
        std::fs::write(data.join("tls").join("server-key.pem"), "SERVER KEY").unwrap();
        data
    }

    #[test]
    fn creates_consistent_backup_with_db_and_tls() {
        let root = temp_root("create");
        let data = make_data_dir(&root);
        // Keep a live WAL connection open while the backup runs, like the running server.
        let live = Connection::open(data.join("fleet.db")).unwrap();
        live.execute("INSERT INTO t (v) VALUES ('beta')", []).unwrap();
        let settings = BackupSettings { dir: root.join("backups"), interval_hours: 24, keep: 7 };
        let now = chrono::Utc::now();
        let (folder, removed) = run_backup(&data, &settings, now).unwrap();
        assert!(removed.is_empty());
        assert_eq!(folder.file_name().unwrap().to_string_lossy(), format!("backup-{}", timestamp(now)));
        assert!(folder.join("fleet.db").is_file());
        assert!(folder.join("tls").join("ca-cert.pem").is_file());
        assert_eq!(std::fs::read_to_string(folder.join("tls").join("server-key.pem")).unwrap(), "SERVER KEY");
        let copy = Connection::open(folder.join("fleet.db")).unwrap();
        let count: i64 = copy.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 2, "backup includes rows that were only visible through the live WAL");
        let val: String = copy.query_row("SELECT v FROM t WHERE id = 2", [], |r| r.get(0)).unwrap();
        assert_eq!(val, "beta");
        // No temporary folder is left behind.
        let leftovers: Vec<String> = std::fs::read_dir(&settings.dir).unwrap().filter_map(|e| e.ok()).filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.ends_with(".tmp")).collect();
        assert!(leftovers.is_empty(), "temp folders left: {leftovers:?}");
        // The live database still works after the backup.
        live.execute("INSERT INTO t (v) VALUES ('gamma')", []).unwrap();
        drop(live);
        drop(copy);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prunes_oldest_backups_and_keeps_the_newest() {
        let root = temp_root("prune");
        let data = make_data_dir(&root);
        let settings = BackupSettings { dir: root.join("backups"), interval_hours: 24, keep: 2 };
        let base = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let mut created = Vec::new();
        for i in 0..4 {
            let (folder, removed) = run_backup(&data, &settings, base + chrono::Duration::seconds(i * 10)).unwrap();
            created.push(folder.file_name().unwrap().to_string_lossy().to_string());
            if i < 2 { assert!(removed.is_empty()); }
        }
        let left = backup_names(&settings.dir);
        assert_eq!(left, vec![created[2].clone(), created[3].clone()]);
        assert!(!settings.dir.join(&created[0]).exists());
        assert!(!settings.dir.join(&created[1]).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_keeps_at_least_one_and_handles_empty_dir() {
        let root = temp_root("edge");
        let backups = root.join("backups");
        assert!(prune_backups(&backups, 3).unwrap().is_empty(), "missing directory is not an error");
        std::fs::create_dir_all(backups.join("backup-20260101-000000")).unwrap();
        std::fs::create_dir_all(backups.join("backup-20260102-000000")).unwrap();
        std::fs::create_dir_all(backups.join("notes")).unwrap();
        let removed = prune_backups(&backups, 0).unwrap();
        assert_eq!(removed, vec!["backup-20260101-000000".to_string()]);
        assert_eq!(backup_names(&backups), vec!["backup-20260102-000000".to_string()]);
        assert!(backups.join("notes").is_dir(), "folders that are not backups are untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_settings_and_missing_database_are_handled() {
        let empty = BackupSettings { dir: PathBuf::from("unused"), interval_hours: 0, keep: 7 };
        assert!(!empty.enabled());
        assert!(BackupSettings { dir: PathBuf::from("unused"), interval_hours: 1, keep: 1 }.enabled());
        let root = temp_root("missing");
        let data = root.join("no-db");
        std::fs::create_dir_all(&data).unwrap();
        let settings = BackupSettings { dir: root.join("backups"), interval_hours: 24, keep: 2 };
        let err = run_backup(&data, &settings, chrono::Utc::now()).unwrap_err();
        assert!(err.contains("does not exist"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn same_second_backups_do_not_overwrite_each_other() {
        let root = temp_root("same");
        let data = make_data_dir(&root);
        let settings = BackupSettings { dir: root.join("backups"), interval_hours: 24, keep: 7 };
        let now = chrono::Utc::now();
        let (a, _) = run_backup(&data, &settings, now).unwrap();
        let (b, _) = run_backup(&data, &settings, now).unwrap();
        assert_ne!(a, b);
        assert!(a.join("fleet.db").is_file() && b.join("fleet.db").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }
}
