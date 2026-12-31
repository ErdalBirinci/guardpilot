-- GuardPilot local security database. All timestamps are Unix milliseconds (UTC).
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS processes (
    id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    name TEXT NOT NULL,
    executable_path TEXT,
    exe_hash TEXT,
    signature_status TEXT NOT NULL DEFAULT 'unknown',
    parent_pid INTEGER,
    parent_name TEXT,
    command_line TEXT,
    started_at INTEGER,
    ended_at INTEGER,
    is_running INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_processes_pid ON processes(pid);
CREATE INDEX IF NOT EXISTS idx_processes_started ON processes(started_at);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    executable_path TEXT,
    publisher TEXT,
    version TEXT,
    signature_status TEXT NOT NULL DEFAULT 'unknown',
    sha256 TEXT,
    source TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    is_running INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    last_risk INTEGER NOT NULL DEFAULT 0,
    last_classification TEXT NOT NULL DEFAULT 'NORMAL'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_apps_exe ON apps(executable_path) WHERE executable_path IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_apps_running ON apps(is_running);

CREATE TABLE IF NOT EXISTS connections (
    id TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    executable_path TEXT,
    executable_hash TEXT,
    signature_status TEXT NOT NULL DEFAULT 'unknown',
    remote_ip TEXT,
    remote_domain TEXT,
    remote_port INTEGER,
    local_port INTEGER,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    state TEXT NOT NULL,
    bytes_sent INTEGER,
    bytes_recv INTEGER,
    classification TEXT NOT NULL DEFAULT 'UNKNOWN',
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence INTEGER NOT NULL DEFAULT 0,
    explanation TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    alert_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_connections_active ON connections(is_active, last_seen);
CREATE INDEX IF NOT EXISTS idx_connections_remote ON connections(remote_ip, remote_port);
CREATE INDEX IF NOT EXISTS idx_connections_pid ON connections(pid);

CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    module TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    classification TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    executable_path TEXT,
    remote_ip TEXT,
    remote_domain TEXT,
    remote_port INTEGER,
    local_port INTEGER,
    protocol TEXT,
    direction TEXT,
    file_path TEXT,
    file_hash TEXT,
    rule_id TEXT,
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence INTEGER NOT NULL DEFAULT 0,
    alert_id TEXT,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_module ON security_events(module, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_process ON security_events(process_name, ts DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    classification TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    feedback TEXT,
    feedback_at INTEGER,
    explanation_json TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    recommended_action TEXT,
    recommended_target TEXT,
    process_name TEXT,
    executable_path TEXT,
    remote_ip TEXT,
    file_path TEXT,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(rule_id, dedup_key, last_seen DESC);

CREATE TABLE IF NOT EXISTS protected_paths (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    builtin INTEGER NOT NULL DEFAULT 0,
    added_at INTEGER NOT NULL,
    last_scan_at INTEGER
);

CREATE TABLE IF NOT EXISTS file_snapshots (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    modified_at INTEGER NOT NULL,
    signature_status TEXT NOT NULL DEFAULT 'unknown',
    baseline INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS file_events (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    path TEXT NOT NULL,
    event_type TEXT NOT NULL,
    old_hash TEXT,
    new_hash TEXT,
    size INTEGER,
    severity TEXT NOT NULL DEFAULT 'info',
    explanation TEXT NOT NULL,
    alert_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_file_events_ts ON file_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_file_events_path ON file_events(path);

CREATE TABLE IF NOT EXISTS startup_entries (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    command TEXT NOT NULL,
    location_type TEXT NOT NULL,
    location TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    present INTEGER NOT NULL DEFAULT 1,
    signature_status TEXT NOT NULL DEFAULT 'unknown',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_startup_present ON startup_entries(present);

CREATE TABLE IF NOT EXISTS threat_intel (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    expires_at INTEGER,
    feed_version TEXT NOT NULL,
    imported_at INTEGER NOT NULL,
    UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS vuln_findings (
    id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    app_id TEXT,
    app_name TEXT NOT NULL,
    app_version TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss REAL,
    summary TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    source TEXT NOT NULL,
    feed_version TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    detected_at INTEGER NOT NULL,
    UNIQUE(cve_id, app_name, app_version)
);
CREATE INDEX IF NOT EXISTS idx_vuln_status ON vuln_findings(status, detected_at DESC);

CREATE TABLE IF NOT EXISTS feeds (
    kind TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    generated_at INTEGER NOT NULL,
    imported_at INTEGER NOT NULL,
    item_count INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    signer_fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_actions (
    id TEXT PRIMARY KEY,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    reversible INTEGER NOT NULL DEFAULT 1,
    params_json TEXT NOT NULL,
    rollback_json TEXT,
    result_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    completed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_actions_created ON response_actions(created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS privacy_events (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    app_name TEXT NOT NULL,
    resource TEXT NOT NULL,
    last_used INTEGER NOT NULL,
    source TEXT NOT NULL,
    UNIQUE(app_name, resource, last_used)
);
CREATE INDEX IF NOT EXISTS idx_privacy_ts ON privacy_events(ts DESC);

CREATE TABLE IF NOT EXISTS posture_history (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    check_key TEXT NOT NULL,
    status TEXT NOT NULL,
    value TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_posture_ts ON posture_history(ts DESC);

CREATE TABLE IF NOT EXISTS posture_current (
    key TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    status TEXT NOT NULL,
    value TEXT NOT NULL,
    detail TEXT NOT NULL,
    checked_at INTEGER NOT NULL,
    source TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assistant_messages (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    period_start INTEGER NOT NULL,
    period_end INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL
);
