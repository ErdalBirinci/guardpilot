use crate::{ExecutableInfo, RawProcess};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// SHA-256, byte size, and modification time in Unix milliseconds.
pub fn hash_file(path: &str) -> Result<(String, u64, i64), String> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).map_err(|e| format!("Cannot read metadata for {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a regular file."));
    }
    let mut file = File::open(p).map_err(|e| format!("Cannot open {path}: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("Cannot read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Ok((hex::encode(hasher.finalize()), meta.len(), modified))
}

pub fn sha256_text(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub fn normalize_signature_status(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "valid" => "valid",
        "notsigned" | "unsigned" => "unsigned",
        "hashmismatch" | "notsupportedfileformat" | "incompatible" => "invalid",
        "nottrusted" | "unknownerror" => "untrusted",
        _ => "unknown",
    }
}

/// Extract the most likely executable target from a startup command string.
pub fn extract_target_path(command: &str) -> Option<String> {
    let cmd = command.trim();
    if cmd.is_empty() {
        return None;
    }
    let expanded = expand_env(cmd);
    if let Some(rest) = expanded.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    let lower = expanded.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".lnk"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            // Ignore extensions that are part of a switch such as /exe.
            if !expanded[..pos].ends_with('/') && !expanded[..pos].ends_with('-') {
                let candidate = expanded[..end].trim().trim_matches('"').to_string();
                if candidate.len() > ext.len() {
                    return Some(candidate);
                }
            }
        }
    }
    expanded.split_whitespace().next().map(|s| s.trim_matches('"').to_string())
}

fn expand_env(value: &str) -> String {
    #[cfg(windows)]
    {
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(end) = after.find('%') {
                let name = &after[..end];
                if !name.is_empty() && !name.contains(' ') && !name.contains('\\') {
                    if let Ok(v) = std::env::var(name) {
                        out.push_str(&v);
                        rest = &after[end + 1..];
                        continue;
                    }
                }
            }
            out.push('%');
            rest = after;
        }
        out.push_str(rest);
        out
    }
    #[cfg(not(windows))]
    {
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find('$') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            if let Some(brace) = after.strip_prefix('{') {
                if let Some(end) = brace.find('}') {
                    let name = &brace[..end];
                    if let Ok(v) = std::env::var(name) {
                        out.push_str(&v);
                        out.push_str(&brace[end + 1..]);
                        return out;
                    }
                }
            }
            let name_len = after.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').count();
            if name_len > 0 {
                let name = &after[..name_len];
                if let Ok(v) = std::env::var(name) {
                    out.push_str(&v);
                    rest = &after[name_len..];
                    continue;
                }
            }
            out.push('$');
            rest = after;
        }
        out.push_str(rest);
        out
    }
}

/// Cross-platform process snapshot using sysinfo.
pub fn list_processes_sysinfo() -> Result<Vec<RawProcess>, String> {
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new_all();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let mut names: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    for (pid, proc_) in sys.processes() {
        names.insert(pid.as_u32(), proc_.name().to_string_lossy().to_string());
    }
    let mut out = Vec::new();
    for (pid, proc_) in sys.processes() {
        let p = pid.as_u32();
        let parent_pid = proc_.parent().map(|pp| pp.as_u32());
        let started_at = (proc_.start_time() as i64).saturating_mul(1000);
        let cmd: Vec<String> = proc_.cmd().iter().map(|c| c.to_string_lossy().to_string()).collect();
        let command_line = if cmd.is_empty() { None } else { Some(cmd.join(" ")) };
        out.push(RawProcess {
            pid: p,
            name: proc_.name().to_string_lossy().to_string(),
            executable_path: proc_.exe().map(|e| e.to_string_lossy().to_string()),
            command_line,
            parent_pid,
            parent_name: parent_pid.and_then(|pp| names.get(&pp).cloned()),
            started_at,
        });
    }
    Ok(out)
}

pub fn executable_info_for_hash(sha256: String) -> ExecutableInfo {
    ExecutableInfo { sha256: Some(sha256), signature_status: "unknown".into(), publisher: None, version: None, product_name: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sha256_matches_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("abc.txt");
        std::fs::File::create(&path).unwrap().write_all(b"abc").unwrap();
        let (hash, size, _) = hash_file(path.to_str().unwrap()).unwrap();
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(size, 3);
    }

    #[test]
    fn signature_status_mapping() {
        assert_eq!(normalize_signature_status("Valid"), "valid");
        assert_eq!(normalize_signature_status("NotSigned"), "unsigned");
        assert_eq!(normalize_signature_status("HashMismatch"), "invalid");
        assert_eq!(normalize_signature_status("NotTrusted"), "untrusted");
        assert_eq!(normalize_signature_status("weird"), "unknown");
    }

    #[test]
    fn quoted_target_is_extracted_without_arguments() {
        let target = extract_target_path("\"C:\\Program Files\\App\\app.exe\" --minimized");
        assert_eq!(target.as_deref(), Some("C:\\Program Files\\App\\app.exe"));
    }
}
