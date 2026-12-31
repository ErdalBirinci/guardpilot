//! Fleet server HTTP API: admin/console routes (session auth) and agent routes (mTLS identity).
use crate::db::{
    audit_append, create_org_with_default_policy, disable_user_mfa, enable_user_mfa, hash_password, ingest_events_and_correlate,
    list_devices, load_policy, login_locked, login_record_failure, login_reset, new_token, now_ms, overview, policy_hash_of,
    seed_user, set_user_mfa_secret, sha256_hex, user_mfa, user_password_hash, verify_org_audit, verify_password, Db, Session,
};
use crate::mfa::{self, ISSUER as MFA_ISSUER};
use crate::serve::ClientIdentity;
#[allow(unused_imports)]
use axum::Extension;
use crate::tls::{sign_agent_csr, ServerIdentity};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use std::collections::HashMap;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use guardpilot_correlation_engine::CROSS_DEVICE_RULE_ID;
use guardpilot_event_engine::CanonicalEvent;
use guardpilot_policy_engine::{evaluate_compliance, validate_policy, DeviceComplianceInput, PolicyDocument};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Client certificate identity if the connection presented one (None on the admin listener).
#[derive(Debug, Clone)]
pub struct MaybeIdentity(pub Option<ClientIdentity>);
impl<S: Send + Sync> FromRequestParts<S> for MaybeIdentity {
    type Rejection = std::convert::Infallible;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(MaybeIdentity(parts.extensions.get::<ClientIdentity>().cloned()))
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub identity: Arc<ServerIdentity>,
    pub online_window_ms: i64,
    pub session_ttl_ms: i64,
    pub login_guard: Arc<LoginGuard>,
}

/// Legacy in-memory failed sign-in limiter. The API now stores failures in SQLite (`login_failures`),
/// so lockout survives a server restart. The type is kept so existing constructors keep working.
#[allow(dead_code)]
pub struct LoginGuard {
    inner: std::sync::Mutex<HashMap<String, Vec<i64>>>,
    max_failures: usize,
    window_ms: i64,
}

impl LoginGuard {
    pub fn new() -> Self {
        Self { inner: std::sync::Mutex::new(HashMap::new()), max_failures: 5, window_ms: 15 * 60 * 1000 }
    }
    fn failure_count(&self, email: &str, now: i64) -> usize {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(list) = map.get_mut(email) else { return 0 };
        list.retain(|t| *t > now - self.window_ms);
        let n = list.len();
        if n == 0 { map.remove(email); }
        n
    }
    pub fn locked(&self, email: &str, now: i64) -> bool {
        self.failure_count(email, now) >= self.max_failures
    }
    pub fn record_failure(&self, email: &str, now: i64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Anyone can submit unlimited distinct emails. When the map grows large, drop expired entries first.
        if map.len() >= 10_000 {
            map.retain(|_, list| { list.retain(|t| *t > now - self.window_ms); !list.is_empty() });
        }
        let list = map.entry(email.to_string()).or_default();
        list.retain(|t| *t > now - self.window_ms);
        list.push(now);
    }
    pub fn reset(&self, email: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(email);
    }
}

/// Session cookie: the console keeps no token in JavaScript storage.
fn session_cookie(token: &str, max_age_secs: i64) -> String {
    format!("fleet_session={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_secs}")
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else { continue };
        for part in raw.split(';') {
            if let Some(t) = part.trim().strip_prefix("fleet_session=") {
                let t = t.trim();
                if !t.is_empty() && t.len() <= 200 { return Some(t.to_string()); }
            }
        }
    }
    None
}

/// Adds security headers to every console and API response. API responses are never cached.
pub async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    h.insert(header::HeaderName::from_static("permissions-policy"), HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
    if is_api { h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store")); }
    res
}

pub struct ApiError(pub StatusCode, pub String);
impl ApiError {
    fn bad(msg: impl Into<String>) -> Self { ApiError(StatusCode::BAD_REQUEST, msg.into()) }
    fn unauthorized(msg: impl Into<String>) -> Self { ApiError(StatusCode::UNAUTHORIZED, msg.into()) }
    fn forbidden(msg: impl Into<String>) -> Self { ApiError(StatusCode::FORBIDDEN, msg.into()) }
    fn not_found(msg: impl Into<String>) -> Self { ApiError(StatusCode::NOT_FOUND, msg.into()) }
    fn conflict(msg: impl Into<String>) -> Self { ApiError(StatusCode::CONFLICT, msg.into()) }
    fn internal(msg: impl Into<String>) -> Self { ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.into()) }
    fn too_many(msg: impl Into<String>) -> Self { ApiError(StatusCode::TOO_MANY_REQUESTS, msg.into()) }
}

const LOGIN_LOCKED: &str = "Too many failed sign-in attempts. Wait 15 minutes and try again.";
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}
impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self { ApiError::internal(format!("Database error: {e}")) }
}
impl From<serde_json::Error> for ApiError {
    fn from(e: serde_json::Error) -> Self { ApiError::bad(format!("Invalid JSON: {e}")) }
}

fn clean_text(value: &str, field: &str, max: usize) -> Result<String, ApiError> {
    let v = value.trim();
    if v.is_empty() { return Err(ApiError::bad(format!("{field} is required."))); }
    if v.chars().count() > max { return Err(ApiError::bad(format!("{field} must be at most {max} characters."))); }
    if v.chars().any(|c| c.is_control() && c != '\n' && c != '\t') { return Err(ApiError::bad(format!("{field} contains control characters."))); }
    Ok(v.to_string())
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() || token.len() > 200 { None } else { Some(token.to_string()) }
}

/// Bearer header for API clients, or the HttpOnly session cookie for the console.
fn session_token(headers: &HeaderMap) -> Option<String> {
    bearer(headers).or_else(|| cookie_token(headers))
}

fn authenticate(st: &AppState, headers: &HeaderMap) -> Result<Session, ApiError> {
    let token = session_token(headers).ok_or_else(|| ApiError::unauthorized("Sign in is required."))?;
    let hash = sha256_hex(token.as_bytes());
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String, String, String, i64, i64, i64)> = conn.query_row(
        "SELECT u.id, u.org_id, u.email, u.role, u.is_platform_admin, u.disabled, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1",
        params![hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
    ).optional()?;
    let (user_id, org_id, email, role, platform, disabled, expires_at) = row.ok_or_else(|| ApiError::unauthorized("The session is not valid. Sign in again."))?;
    if disabled != 0 { return Err(ApiError::forbidden("This user account is disabled.")); }
    if expires_at < now_ms() { return Err(ApiError::unauthorized("The session has expired. Sign in again.")); }
    Ok(Session { user_id, org_id, email, role, is_platform_admin: platform != 0 })
}

fn require_role(s: &Session, role: &str) -> Result<(), ApiError> {
    if s.at_least(role) { Ok(()) } else { Err(ApiError::forbidden(format!("This action requires the {role} role or higher."))) }
}
fn require_platform(s: &Session) -> Result<(), ApiError> {
    if s.is_platform_admin { Ok(()) } else { Err(ApiError::forbidden("Only a platform administrator can do this.")) }
}

/// Organization scope for read endpoints. `None` means all organizations (platform administrators only).
fn scope(s: &Session, requested: Option<&str>) -> Result<Option<String>, ApiError> {
    if s.is_platform_admin {
        Ok(requested.filter(|v| !v.is_empty()).map(|v| v.to_string()))
    } else if let Some(r) = requested.filter(|v| !v.is_empty()) {
        if r != s.org_id { Err(ApiError::forbidden("You cannot access another organization.")) } else { Ok(Some(s.org_id.clone())) }
    } else {
        Ok(Some(s.org_id.clone()))
    }
}
fn write_org(s: &Session, requested: Option<&str>) -> Result<String, ApiError> {
    // Platform administrators default to their own organization when org_id is absent.
    Ok(scope(s, requested)?.unwrap_or_else(|| s.org_id.clone()))
}

struct AgentDevice {
    device_id: String,
    org_id: String,
    policy_id: String,
}

fn authenticate_agent(st: &AppState, id: &ClientIdentity) -> Result<AgentDevice, ApiError> {
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let revoked: Option<i64> = conn.query_row("SELECT 1 FROM revoked_certs WHERE fingerprint = ?1", params![id.fingerprint], |r| r.get(0)).optional()?;
    if revoked.is_some() { return Err(ApiError::unauthorized("This agent certificate is revoked.")); }
    let row: Option<(String, String, String, Option<i64>)> = conn.query_row(
        "SELECT device_id, org_id, policy_id, revoked_at FROM devices WHERE device_id = ?1 AND cert_fingerprint = ?2",
        params![id.common_name, id.fingerprint], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).optional()?;
    let (device_id, org_id, policy_id, revoked_at) = row.ok_or_else(|| ApiError::unauthorized("This agent certificate is not bound to an active device."))?;
    if revoked_at.is_some() { return Err(ApiError::unauthorized("This device has been revoked.")); }
    Ok(AgentDevice { device_id, org_id, policy_id })
}

fn audit(st: &AppState, s: &Session, org_id: &str, action: &str, target: &str, outcome: &str, details: &str) -> Result<(), ApiError> {
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    audit_append(&conn, org_id, &format!("user:{}", s.email), action, target, outcome, details, now_ms()).map_err(ApiError::internal)?;
    Ok(())
}

// ------------------------------------------------------------------ router

pub fn admin_router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/auth/login", post(login))
        .route("/api/enroll", post(enroll))
        .route("/api/auth/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/mfa/setup", post(mfa_setup))
        .route("/api/me/mfa/enable", post(mfa_enable))
        .route("/api/me/mfa/disable", post(mfa_disable))
        .route("/api/orgs", get(list_orgs).post(create_org))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/enrollment-tokens", get(list_enrollment_tokens).post(create_enrollment_token))
        .route("/api/devices", get(list_devices_handler))
        .route("/api/devices/{id}", get(device_detail))
        .route("/api/devices/{id}/revoke", post(revoke_device))
        .route("/api/policies", get(list_policies).post(save_policy))
        .route("/api/policies/{id}", get(get_policy))
        .route("/api/policies/{id}/assign", post(assign_policy))
        .route("/api/events", get(list_events))
        .route("/api/incidents", get(list_incidents))
        .route("/api/incidents/{id}", get(incident_detail).patch(update_incident))
        .route("/api/actions", get(list_actions).post(request_action))
        .route("/api/actions/{id}/approve", post(approve_action))
        .route("/api/actions/{id}/reject", post(reject_action))
        .route("/api/audit", get(list_audit))
        .route("/api/reports/summary", get(report_summary))
        .route("/api/overview", get(overview_handler))
        .fallback(|| async { ApiError::not_found("Unknown API route.") })
        .with_state(state)
}

pub fn agent_router(state: AppState) -> Router {
    Router::new()
        .route("/agent/hello", get(agent_hello))
        .route("/agent/heartbeat", post(agent_heartbeat))
        .route("/agent/events", post(agent_events))
        .route("/agent/actions", get(agent_actions))
        .route("/agent/actions/{id}/result", post(agent_action_result))
        .route("/agent/rotate", post(agent_rotate))
        .fallback(|| async { ApiError::not_found("Unknown agent route.") })
        .with_state(state)
}

// ------------------------------------------------------------------ public

async fn health(State(st): State<AppState>) -> Result<Json<Value>, ApiError> {
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let schema: Option<String> = conn.query_row("SELECT value FROM schema_meta WHERE key = 'schema_version'", [], |r| r.get(0)).optional()?;
    Ok(Json(json!({"ok": true, "service": "guardpilot-fleet-server", "version": env!("CARGO_PKG_VERSION"), "schema_version": schema})))
}

#[derive(Deserialize)]
struct LoginBody { email: String, password: String, #[serde(default)] code: Option<String> }

fn mfa_required_response(message: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"error": message, "mfa_required": true}))).into_response()
}

async fn login(State(st): State<AppState>, Json(body): Json<LoginBody>) -> Result<Response, ApiError> {
    let email = body.email.trim().to_ascii_lowercase();
    if email.len() > 200 || body.password.len() > 500 { return Err(ApiError::bad("Invalid email or password.")); }
    let now = now_ms();
    enum LoginOutcome { Ok(String, i64, String, String, String, bool), Bad, Forbidden, MfaCodeRequired, MfaCodeInvalid }
    let outcome = {
        let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
        // Failures live in SQLite, so a lockout survives a server restart.
        if login_locked(&conn, &email, now).map_err(ApiError::internal)? { return Err(ApiError::too_many(LOGIN_LOCKED)); }
        let row: Option<(String, String, String, String, String, i64, i64, Option<String>, i64)> = conn.query_row(
            "SELECT id, org_id, password_hash, role, email, is_platform_admin, disabled, mfa_secret, mfa_enabled FROM users WHERE email = ?1",
            params![email], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
        ).optional()?;
        match row {
            None => LoginOutcome::Bad,
            Some((id, org_id, hash, role, email, platform, disabled, mfa_secret, mfa_enabled)) => {
                if disabled != 0 { LoginOutcome::Forbidden }
                else if !verify_password(&body.password, &hash) { LoginOutcome::Bad }
                else if mfa_enabled != 0 {
                    let code = body.code.as_deref().map(str::trim).unwrap_or("");
                    if code.is_empty() { LoginOutcome::MfaCodeRequired }
                    else if !mfa::verify_totp(mfa_secret.as_deref().unwrap_or(""), code, (now / 1000) as u64) { LoginOutcome::MfaCodeInvalid }
                    else {
                        let (token, token_hash) = new_token();
                        let expires = now + st.session_ttl_ms;
                        conn.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?1,?2,?3,?4)", params![token_hash, id, now, expires])?;
                        audit_append(&conn, &org_id, &format!("user:{email}"), "auth.login", "session", "success", "mfa=true", now).map_err(ApiError::internal)?;
                        LoginOutcome::Ok(token, expires, id, email, role, platform != 0)
                    }
                } else {
                    let (token, token_hash) = new_token();
                    let expires = now + st.session_ttl_ms;
                    conn.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?1,?2,?3,?4)", params![token_hash, id, now, expires])?;
                    audit_append(&conn, &org_id, &format!("user:{email}"), "auth.login", "session", "success", "", now).map_err(ApiError::internal)?;
                    LoginOutcome::Ok(token, expires, id, email, role, platform != 0)
                }
            }
        }
    };
    match outcome {
        LoginOutcome::Bad => {
            {
                let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
                login_record_failure(&conn, &email, now).map_err(ApiError::internal)?;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            let locked = {
                let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
                login_locked(&conn, &email, now).map_err(ApiError::internal)?
            };
            if locked { Err(ApiError::too_many(LOGIN_LOCKED)) } else { Err(ApiError::unauthorized("Invalid email or password.")) }
        }
        LoginOutcome::Forbidden => Err(ApiError::forbidden("This user account is disabled.")),
        // Missing or wrong second factor never counts as a password failure and creates no session.
        LoginOutcome::MfaCodeRequired => Ok(mfa_required_response("A verification code from your authenticator app is required.")),
        LoginOutcome::MfaCodeInvalid => Ok(mfa_required_response("The verification code is not correct.")),
        LoginOutcome::Ok(token, expires, id, email, role, platform) => {
            {
                let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
                login_reset(&conn, &email).map_err(ApiError::internal)?;
            }
            let (org_id, org_name, mfa_enabled): (String, Option<String>, bool) = {
                let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
                let (org_id, mfa_enabled): (String, i64) = conn.query_row("SELECT org_id, mfa_enabled FROM users WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))?;
                let org_name: Option<String> = conn.query_row("SELECT name FROM orgs WHERE id = ?1", params![org_id], |r| r.get(0)).optional()?;
                (org_id, org_name, mfa_enabled != 0)
            };
            let mut resp = Json(json!({"token": token, "expires_at": expires, "user": {"id": id, "email": email, "role": role, "org_id": org_id, "org_name": org_name, "is_platform_admin": platform, "mfa_enabled": mfa_enabled}})).into_response();
            let max_age = (st.session_ttl_ms / 1000).max(60);
            if let Ok(cookie) = HeaderValue::from_str(&session_cookie(&token, max_age)) {
                resp.headers_mut().insert(header::SET_COOKIE, cookie);
            }
            Ok(resp)
        }
    }
}

async fn logout(State(st): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let s = authenticate(&st, &headers)?;
    let token = session_token(&headers).unwrap_or_default();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![sha256_hex(token.as_bytes())])?;
    drop(conn);
    audit(&st, &s, &s.org_id, "auth.logout", "session", "success", "")?;
    let mut resp = Json(json!({"ok": true})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_static("fleet_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"));
    Ok(resp)
}

#[derive(Deserialize)]
struct EnrollBody { token: String, csr_pem: String, hostname: String, os: String, #[serde(default)] display_name: String, #[serde(default)] agent_version: String }

async fn enroll(State(st): State<AppState>, Json(body): Json<EnrollBody>) -> Result<Json<Value>, ApiError> {
    let token = body.token.trim().to_string();
    if token.len() < 16 || token.len() > 200 { return Err(ApiError::bad("Enrollment token is not valid.")); }
    let hostname = clean_text(&body.hostname, "hostname", 200)?;
    let os = clean_text(&body.os, "os", 40)?;
    let agent_version = if body.agent_version.trim().is_empty() { "unknown".to_string() } else { clean_text(&body.agent_version, "agent_version", 40)? };
    let display_name = if body.display_name.trim().is_empty() { hostname.clone() } else { clean_text(&body.display_name, "display_name", 120)? };
    if body.csr_pem.len() > 20_000 { return Err(ApiError::bad("CSR is too large.")); }
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let hash = sha256_hex(token.as_bytes());
    let tok: Option<(String, String, i64, Option<i64>)> = conn.query_row(
        "SELECT id, org_id, expires_at, used_at FROM enrollment_tokens WHERE token_hash = ?1", params![hash],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).optional()?;
    let Some((tok_id, org_id, expires_at, used_at)) = tok else { return Err(ApiError::unauthorized("Enrollment token is not valid.")); };
    if used_at.is_some() { return Err(ApiError::conflict("This enrollment token was already used.")); }
    if expires_at < now { return Err(ApiError::unauthorized("This enrollment token has expired.")); }
    let device_id = format!("dev-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (cert_pem, ca_pem, fingerprint, not_after) = sign_agent_csr(&st.identity.ca, &device_id, &body.csr_pem, crate::tls::CERT_VALIDITY_DAYS).map_err(ApiError::bad)?;
    // Single-use: the conditional update must win before the device is created.
    let changed = conn.execute("UPDATE enrollment_tokens SET used_at = ?1, used_by_device_id = ?2 WHERE id = ?3 AND used_at IS NULL", params![now, device_id, tok_id])?;
    if changed != 1 { return Err(ApiError::conflict("This enrollment token was already used.")); }
    conn.execute(
        "INSERT INTO devices(device_id, org_id, display_name, hostname, os, agent_version, cert_fingerprint, cert_not_after, enrolled_at, last_seen_at, policy_id, policy_version) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,'default',0)",
        params![device_id, org_id, display_name, hostname, os, agent_version, fingerprint, not_after, now],
    )?;
    audit_append(&conn, &org_id, &format!("device:{device_id}"), "device.enrolled", &device_id, "success", &format!("hostname={hostname}; os={os}"), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"device_id": device_id, "org_id": org_id, "cert_pem": cert_pem, "ca_pem": ca_pem, "not_after": not_after, "server_time": now})))
}

// ------------------------------------------------------------------ session routes

async fn me(State(st): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let org_name: Option<String> = conn.query_row("SELECT name FROM orgs WHERE id = ?1", params![s.org_id], |r| r.get(0)).optional()?;
    let (_, mfa_enabled) = user_mfa(&conn, &s.user_id).map_err(ApiError::internal)?;
    Ok(Json(json!({"id": s.user_id, "email": s.email, "role": s.role, "org_id": s.org_id, "org_name": org_name, "is_platform_admin": s.is_platform_admin, "mfa_enabled": mfa_enabled})))
}

// ------------------------------------------------------------------ two-factor authentication (TOTP)

async fn mfa_setup(State(st): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let secret = mfa::new_secret();
    {
        let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
        set_user_mfa_secret(&conn, &s.user_id, &secret).map_err(ApiError::internal)?;
        audit_append(&conn, &s.org_id, &format!("user:{}", s.email), "auth.mfa_setup", "user", "success", "pending verification", now_ms()).map_err(ApiError::internal)?;
    }
    let otpauth_url = mfa::otpauth_url(MFA_ISSUER, &s.email, &secret);
    Ok(Json(json!({"secret": secret, "otpauth_url": otpauth_url})))
}

#[derive(Deserialize)]
struct MfaEnableBody { code: String }

async fn mfa_enable(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<MfaEnableBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let (secret, enabled) = user_mfa(&conn, &s.user_id).map_err(ApiError::internal)?;
    if enabled { return Err(ApiError::conflict("Two-factor authentication is already enabled.")); }
    let Some(secret) = secret else { return Err(ApiError::bad("Start two-factor setup first.")); };
    if !mfa::verify_totp(&secret, &body.code, (now_ms() / 1000) as u64) {
        return Err(ApiError::bad("The verification code is not correct."));
    }
    enable_user_mfa(&conn, &s.user_id).map_err(ApiError::internal)?;
    audit_append(&conn, &s.org_id, &format!("user:{}", s.email), "auth.mfa_enabled", "user", "success", "", now_ms()).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "mfa_enabled": true})))
}

#[derive(Deserialize)]
struct MfaDisableBody { password: String, code: String }

async fn mfa_disable(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<MfaDisableBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    if body.password.len() > 500 { return Err(ApiError::bad("Password or verification code is incorrect.")); }
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let (secret, enabled) = user_mfa(&conn, &s.user_id).map_err(ApiError::internal)?;
    if !enabled { return Err(ApiError::bad("Two-factor authentication is not enabled.")); }
    let hash = user_password_hash(&conn, &s.user_id).map_err(ApiError::internal)?.unwrap_or_default();
    let password_ok = verify_password(&body.password, &hash);
    let code_ok = mfa::verify_totp(secret.as_deref().unwrap_or(""), &body.code, (now_ms() / 1000) as u64);
    if !password_ok || !code_ok {
        return Err(ApiError::bad("Password or verification code is incorrect."));
    }
    disable_user_mfa(&conn, &s.user_id).map_err(ApiError::internal)?;
    audit_append(&conn, &s.org_id, &format!("user:{}", s.email), "auth.mfa_disabled", "user", "success", "", now_ms()).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "mfa_enabled": false})))
}

#[derive(Deserialize)]
struct OrgQuery { #[serde(default)] org_id: Option<String> }

async fn list_orgs(State(st): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_platform(&s)?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT id, name, created_at, (SELECT COUNT(*) FROM devices d WHERE d.org_id = orgs.id AND d.revoked_at IS NULL) FROM orgs ORDER BY name")?;
    let rows: Vec<Value> = stmt.query_map([], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "created_at": r.get::<_, i64>(2)?, "devices": r.get::<_, i64>(3)?}))).map_err(|e| ApiError::from(e))?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"orgs": rows})))
}

#[derive(Deserialize)]
struct CreateOrgBody { name: String }

async fn create_org(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<CreateOrgBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_platform(&s)?;
    let name = clean_text(&body.name, "Organization name", 120)?;
    let org_id = format!("org-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    create_org_with_default_policy(&conn, &org_id, &name, &format!("user:{}", s.email), now).map_err(ApiError::bad)?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "org.created", &org_id, "success", &format!("name={name}"), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"id": org_id, "name": name})))
}

async fn list_users(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT id, org_id, email, role, is_platform_admin, disabled, created_at FROM users WHERE (?1 IS NULL OR org_id = ?1) ORDER BY email")?;
    let rows: Vec<Value> = stmt.query_map(params![org], |r| Ok(json!({"id": r.get::<_, String>(0)?, "org_id": r.get::<_, String>(1)?, "email": r.get::<_, String>(2)?, "role": r.get::<_, String>(3)?, "is_platform_admin": r.get::<_, i64>(4)? != 0, "disabled": r.get::<_, i64>(5)? != 0, "created_at": r.get::<_, i64>(6)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"users": rows})))
}

#[derive(Deserialize)]
struct CreateUserBody { email: String, password: String, role: String, #[serde(default)] org_id: Option<String>, #[serde(default)] platform_admin: bool }

async fn create_user(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<CreateUserBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let platform_admin = body.platform_admin && s.is_platform_admin;
    if body.role == "owner" && !s.is_platform_admin && !s.is_platform_admin { return Err(ApiError::forbidden("Only a platform administrator can create owners.")); }
    let org_id = write_org(&s, body.org_id.as_deref())?;
    if !s.is_platform_admin && org_id != s.org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    if body.role == "owner" && !s.is_platform_admin { return Err(ApiError::forbidden("Only a platform administrator can create owners.")); }
    let email = body.email.trim().to_ascii_lowercase();
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let org_exists: Option<i64> = conn.query_row("SELECT 1 FROM orgs WHERE id = ?1", params![org_id], |r| r.get(0)).optional()?;
    if org_exists.is_none() { return Err(ApiError::not_found("Organization not found.")); }
    let id = seed_user(&conn, &org_id, &email, &body.password, &body.role, platform_admin, now).map_err(ApiError::bad)?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "user.created", &id, "success", &format!("email={email}; role={}", body.role), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"id": id, "email": email, "role": body.role, "org_id": org_id, "is_platform_admin": platform_admin})))
}

#[derive(Deserialize)]
struct EnrollmentTokenBody { #[serde(default)] note: String, #[serde(default)] ttl_minutes: Option<i64>, #[serde(default)] org_id: Option<String> }

async fn create_enrollment_token(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<EnrollmentTokenBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let org_id = write_org(&s, body.org_id.as_deref())?;
    let ttl = body.ttl_minutes.unwrap_or(15);
    if !(1..=60).contains(&ttl) { return Err(ApiError::bad("ttl_minutes must be between 1 and 60.")); }
    let note = body.note.trim().chars().take(200).collect::<String>();
    let now = now_ms();
    let (token, hash) = new_token();
    let id = format!("enr-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    conn.execute("INSERT INTO enrollment_tokens(id, org_id, token_hash, created_by, created_at, expires_at, note) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![id, org_id, hash, s.user_id, now, now + ttl * 60_000, note])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "enrollment_token.created", &id, "success", &format!("ttl_minutes={ttl}; note={note}"), now).map_err(ApiError::internal)?;
    // The plaintext token is returned once and never stored or listed again.
    Ok(Json(json!({"id": id, "token": token, "expires_at": now + ttl * 60_000, "note": note, "single_use": true})))
}

async fn list_enrollment_tokens(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT id, org_id, created_by, created_at, expires_at, used_at, used_by_device_id, note FROM enrollment_tokens WHERE (?1 IS NULL OR org_id = ?1) ORDER BY created_at DESC LIMIT 200")?;
    let rows: Vec<Value> = stmt.query_map(params![org], |r| Ok(json!({"id": r.get::<_, String>(0)?, "org_id": r.get::<_, String>(1)?, "created_by": r.get::<_, String>(2)?, "created_at": r.get::<_, i64>(3)?, "expires_at": r.get::<_, i64>(4)?, "used_at": r.get::<_, Option<i64>>(5)?, "used_by_device_id": r.get::<_, Option<String>>(6)?, "note": r.get::<_, String>(7)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"tokens": rows})))
}

async fn list_devices_handler(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let devices = list_devices(&conn, org.as_deref(), now_ms(), st.online_window_ms).map_err(ApiError::internal)?;
    Ok(Json(json!({"devices": devices, "online_window_seconds": st.online_window_ms / 1000})))
}

async fn device_detail(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let device_row: Option<(String, String, String, i64)> = conn.query_row("SELECT device_id, org_id, policy_id, policy_version FROM devices WHERE device_id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?;
    let Some((device_id, org_id, policy_id, _)) = device_row else { return Err(ApiError::not_found("Device not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    let mut stmt = conn.prepare("SELECT payload_json FROM events WHERE device_id = ?1 AND org_id = ?2 ORDER BY timestamp DESC LIMIT 50")?;
    let events: Vec<Value> = stmt.query_map(params![device_id, org_id], |r| r.get::<_, String>(0)).map_err(ApiError::from)?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<Value>(&j).ok())).collect();
    let mut astmt = conn.prepare("SELECT id, action_type, parameters_json, reason, status, requested_by, approved_by, requested_at, approved_at, executed_at, result_message FROM actions WHERE device_id = ?1 AND org_id = ?2 ORDER BY requested_at DESC LIMIT 50")?;
    let actions: Vec<Value> = astmt.query_map(params![device_id, org_id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "action_type": r.get::<_, String>(1)?, "parameters": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(Value::Null), "reason": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "requested_by": r.get::<_, String>(5)?, "approved_by": r.get::<_, Option<String>>(6)?, "requested_at": r.get::<_, i64>(7)?, "approved_at": r.get::<_, Option<i64>>(8)?, "executed_at": r.get::<_, Option<i64>>(9)?, "result_message": r.get::<_, Option<String>>(10)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    let mut istmt = conn.prepare("SELECT i.id, i.title, i.severity, i.classification, i.status, i.last_seen FROM incidents i JOIN incident_devices d ON d.incident_id = i.id WHERE d.device_id = ?1 AND i.org_id = ?2 ORDER BY i.last_seen DESC LIMIT 20")?;
    let incidents: Vec<Value> = istmt.query_map(params![device_id, org_id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?, "classification": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "last_seen": r.get::<_, i64>(5)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    let devices = list_devices(&conn, Some(&org_id), now, st.online_window_ms).map_err(ApiError::internal)?;
    let view = devices.into_iter().find(|d| d.device_id == id);
    let policy = load_policy(&conn, &org_id, &policy_id).map_err(ApiError::internal)?;
    let policy_current_version = policy.as_ref().map(|p| p.version);
    let mut audit_stmt = conn.prepare("SELECT ts, actor, action, target, outcome, details FROM audit WHERE org_id = ?1 AND (target = ?2 OR details LIKE ?3) ORDER BY seq DESC LIMIT 30")?;
    let audit_rows: Vec<Value> = audit_stmt.query_map(params![org_id, device_id, format!("%{device_id}%")], |r| Ok(json!({"ts": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?, "action": r.get::<_, String>(2)?, "target": r.get::<_, String>(3)?, "outcome": r.get::<_, String>(4)?, "details": r.get::<_, String>(5)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"device": view, "events": events, "actions": actions, "incidents": incidents, "policy_current_version": policy_current_version, "device_audit": audit_rows})))
}

#[derive(Deserialize)]
struct RevokeBody { #[serde(default)] reason: String }

async fn revoke_device(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<RevokeBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let now = now_ms();
    let reason = if body.reason.trim().is_empty() { "Revoked by administrator".to_string() } else { clean_text(&body.reason, "reason", 200)? };
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String, Option<i64>)> = conn.query_row("SELECT org_id, cert_fingerprint, revoked_at FROM devices WHERE device_id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let Some((org_id, fp, revoked_at)) = row else { return Err(ApiError::not_found("Device not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    if revoked_at.is_some() { return Err(ApiError::conflict("This device is already revoked.")); }
    conn.execute("UPDATE devices SET revoked_at = ?1, revoked_reason = ?2 WHERE device_id = ?3", params![now, reason, id])?;
    conn.execute("INSERT OR REPLACE INTO revoked_certs(fingerprint, device_id, revoked_at, reason) VALUES (?1,?2,?3,?4)", params![fp, id, now, reason])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "device.revoked", &id, "success", &format!("reason={reason}"), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "device_id": id, "revoked_at": now})))
}

// ------------------------------------------------------------------ policies

async fn list_policies(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT p.org_id, p.policy_id, p.name, p.document_json, p.version, p.updated_at, p.updated_by, (SELECT COUNT(*) FROM devices d WHERE d.org_id = p.org_id AND d.policy_id = p.policy_id AND d.revoked_at IS NULL) FROM policies p WHERE (?1 IS NULL OR p.org_id = ?1) ORDER BY p.org_id, p.policy_id")?;
    let rows: Vec<Value> = stmt.query_map(params![org], |r| {
        let doc_json: String = r.get(3)?;
        let doc: Value = serde_json::from_str(&doc_json).unwrap_or(Value::Null);
        let hash = serde_json::from_str::<PolicyDocument>(&doc_json).ok().and_then(|d| policy_hash_of(&d).ok());
        Ok(json!({"org_id": r.get::<_, String>(0)?, "policy_id": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?, "document": doc, "hash": hash, "version": r.get::<_, i64>(4)?, "updated_at": r.get::<_, i64>(5)?, "updated_by": r.get::<_, String>(6)?, "assigned_devices": r.get::<_, i64>(7)?}))
    }).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"policies": rows})))
}

async fn save_policy(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>, Json(mut doc): Json<PolicyDocument>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let org_id = write_org(&s, q.org_id.as_deref())?;
    if !org_id.is_empty() && !s.is_platform_admin && org_id != s.org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let current: Option<(String, i64)> = conn.query_row("SELECT document_json, version FROM policies WHERE org_id = ?1 AND policy_id = ?2", params![org_id, doc.policy_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    doc.version = current.as_ref().map(|c| (c.1 + 1) as u32).unwrap_or(1);
    validate_policy(&doc).map_err(ApiError::bad)?;
    let json_doc = serde_json::to_string(&doc)?;
    if let Some((old_json, _)) = &current {
        // Keep the stored policy_id/name/version consistent with the document.
        let _ = old_json;
        conn.execute("UPDATE policies SET name = ?1, document_json = ?2, version = ?3, updated_at = ?4, updated_by = ?5 WHERE org_id = ?6 AND policy_id = ?7", params![doc.name, json_doc, doc.version, now, format!("user:{}", s.email), org_id, doc.policy_id])?;
    } else {
        conn.execute("INSERT INTO policies(policy_id, org_id, name, document_json, version, updated_at, updated_by) VALUES (?1,?2,?3,?4,?5,?6,?7)", params![doc.policy_id, org_id, doc.name, json_doc, doc.version, now, format!("user:{}", s.email)])?;
    }
    let hash = policy_hash_of(&doc).map_err(ApiError::internal)?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "policy.saved", &doc.policy_id, "success", &format!("version={}; hash={hash}", doc.version), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"policy_id": doc.policy_id, "org_id": org_id, "version": doc.version, "hash": hash, "document": doc})))
}

async fn get_policy(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org_id = write_org(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let doc = load_policy(&conn, &org_id, &id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::not_found("Policy not found."))?;
    let hash = policy_hash_of(&doc).map_err(ApiError::internal)?;
    Ok(Json(json!({"policy_id": id, "org_id": org_id, "version": doc.version, "hash": hash, "document": doc})))
}

#[derive(Deserialize)]
struct AssignBody { device_ids: Vec<String>, #[serde(default)] org_id: Option<String> }

async fn assign_policy(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<AssignBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    if body.device_ids.is_empty() || body.device_ids.len() > 500 { return Err(ApiError::bad("device_ids must contain 1-500 devices.")); }
    let org_id = write_org(&s, body.org_id.as_deref())?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let policy = load_policy(&conn, &org_id, &id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::not_found("Policy not found."))?;
    let mut assigned = 0usize;
    for device_id in &body.device_ids {
        let changed = conn.execute("UPDATE devices SET policy_id = ?1, policy_version = 0, policy_hash = NULL WHERE device_id = ?2 AND org_id = ?3 AND revoked_at IS NULL", params![id, device_id, org_id])?;
        if changed == 0 { return Err(ApiError::bad(format!("Device {device_id} is not an active device in this organization."))); }
        assigned += 1;
    }
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "policy.assigned", &id, "success", &format!("version={}; devices={assigned}", policy.version), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "policy_id": id, "assigned": assigned, "version": policy.version})))
}

// ------------------------------------------------------------------ events, incidents, actions

#[derive(Deserialize)]
struct EventQuery { #[serde(default)] org_id: Option<String>, #[serde(default)] device_id: Option<String>, #[serde(default)] severity: Option<String>, #[serde(default)] classification: Option<String>, #[serde(default)] category: Option<String>, #[serde(default)] q: Option<String>, #[serde(default)] limit: Option<i64> }

async fn list_events(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<EventQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let like = format!("%{}%", q.q.unwrap_or_default().trim().to_lowercase().replace('%', "").replace('_', ""));
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare(
        "SELECT payload_json FROM events WHERE (?1 IS NULL OR org_id = ?1) AND (?2 IS NULL OR device_id = ?2) AND (?3 IS NULL OR severity = ?3) AND (?4 IS NULL OR classification = ?4) AND (?5 IS NULL OR category = ?5) AND (?6 = '%%' OR lower(coalesce(title,'')) LIKE ?6 OR lower(payload_json) LIKE ?6) ORDER BY timestamp DESC LIMIT ?7"
    )?;
    let events: Vec<Value> = stmt.query_map(params![org, q.device_id, q.severity, q.classification, q.category, like, limit], |r| r.get::<_, String>(0)).map_err(ApiError::from)?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<Value>(&j).ok())).collect();
    Ok(Json(json!({"events": events, "limit": limit})))
}

#[derive(Deserialize)]
struct IncidentQuery { #[serde(default)] org_id: Option<String>, #[serde(default)] status: Option<String> }

async fn list_incidents(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<IncidentQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT id, org_id, rule_id, title, summary, indicator_kind, indicator_value, severity, classification, status, event_count, first_seen, last_seen, analyst_note, (SELECT GROUP_CONCAT(device_id, ',') FROM incident_devices d WHERE d.incident_id = incidents.id) FROM incidents WHERE (?1 IS NULL OR org_id = ?1) AND (?2 IS NULL OR status = ?2) ORDER BY CASE classification WHEN 'MALICIOUS' THEN 0 ELSE 1 END, last_seen DESC LIMIT 200")?;
    let rows: Vec<Value> = stmt.query_map(params![org, q.status], |r| {
        let devices: Option<String> = r.get(14)?;
        Ok(json!({"id": r.get::<_, String>(0)?, "org_id": r.get::<_, String>(1)?, "rule_id": r.get::<_, String>(2)?, "title": r.get::<_, String>(3)?, "summary": r.get::<_, String>(4)?, "indicator_kind": r.get::<_, String>(5)?, "indicator_value": r.get::<_, String>(6)?, "severity": r.get::<_, String>(7)?, "classification": r.get::<_, String>(8)?, "status": r.get::<_, String>(9)?, "event_count": r.get::<_, i64>(10)?, "first_seen": r.get::<_, i64>(11)?, "last_seen": r.get::<_, i64>(12)?, "analyst_note": r.get::<_, String>(13)?, "devices": devices.map(|d| d.split(',').map(|s| s.to_string()).collect::<Vec<_>>()).unwrap_or_default()}))
    }).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"incidents": rows})))
}

async fn incident_detail(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String, String, String, String, String, String, String, String, String, i64, i64, i64, String)> = conn.query_row("SELECT id, org_id, rule_id, title, summary, indicator_kind, indicator_value, severity, classification, status, event_count, first_seen, last_seen, analyst_note FROM incidents WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?, r.get(13)?))).optional()?;
    let Some((id, org_id, rule_id, title, summary, kind, value, severity, classification, status, event_count, first_seen, last_seen, analyst_note)) = row else { return Err(ApiError::not_found("Incident not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    let mut dstmt = conn.prepare("SELECT d.device_id, d.display_name, d.hostname, d.os, d.last_seen_at, d.revoked_at FROM incident_devices i JOIN devices d ON d.device_id = i.device_id WHERE i.incident_id = ?1")?;
    let devices: Vec<Value> = dstmt.query_map(params![id], |r| Ok(json!({"device_id": r.get::<_, String>(0)?, "display_name": r.get::<_, String>(1)?, "hostname": r.get::<_, String>(2)?, "os": r.get::<_, String>(3)?, "last_seen_at": r.get::<_, Option<i64>>(4)?, "revoked": r.get::<_, Option<i64>>(5)?.is_some()}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    let mut estmt = conn.prepare("SELECT e.payload_json FROM incident_events ie JOIN events e ON e.event_id = ie.event_id AND e.org_id = ?1 WHERE ie.incident_id = ?2 ORDER BY e.timestamp DESC LIMIT 200")?;
    let events: Vec<Value> = estmt.query_map(params![org_id, id], |r| r.get::<_, String>(0)).map_err(ApiError::from)?.filter_map(|r| r.ok().and_then(|j| serde_json::from_str::<Value>(&j).ok())).collect();
    Ok(Json(json!({"incident": {"id": id, "org_id": org_id, "rule_id": rule_id, "title": title, "summary": summary, "indicator_kind": kind, "indicator_value": value, "severity": severity, "classification": classification, "status": status, "event_count": event_count, "first_seen": first_seen, "last_seen": last_seen, "analyst_note": analyst_note}, "devices": devices, "events": events})))
}

#[derive(Deserialize)]
struct UpdateIncidentBody { status: String, #[serde(default)] note: String }

async fn update_incident(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<UpdateIncidentBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "analyst")?;
    if !matches!(body.status.as_str(), "open" | "investigating" | "contained" | "resolved" | "false_positive") { return Err(ApiError::bad("status must be open, investigating, contained, resolved or false_positive.")); }
    if body.note.chars().count() > 4000 { return Err(ApiError::bad("note is too long.")); }
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let org_id: Option<String> = conn.query_row("SELECT org_id FROM incidents WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
    let Some(org_id) = org_id else { return Err(ApiError::not_found("Incident not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    conn.execute("UPDATE incidents SET status = ?1, analyst_note = ?2, updated_at = ?3 WHERE id = ?4", params![body.status, body.note, now, id])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "incident.updated", &id, "success", &format!("status={}; note_len={}", body.status, body.note.chars().count()), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "id": id, "status": body.status, "updated_at": now})))
}

#[derive(Deserialize)]
struct ActionQuery { #[serde(default)] org_id: Option<String>, #[serde(default)] status: Option<String>, #[serde(default)] device_id: Option<String> }

async fn list_actions(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<ActionQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT id, org_id, device_id, action_type, parameters_json, reason, status, requested_by, approved_by, requested_at, approved_at, decision_note, dispatched_at, executed_at, result_message FROM actions WHERE (?1 IS NULL OR org_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR device_id = ?3) ORDER BY requested_at DESC LIMIT 200")?;
    let rows: Vec<Value> = stmt.query_map(params![org, q.status, q.device_id], |r| Ok(json!({
        "id": r.get::<_, String>(0)?, "org_id": r.get::<_, String>(1)?, "device_id": r.get::<_, String>(2)?, "action_type": r.get::<_, String>(3)?,
        "parameters": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(Value::Null), "reason": r.get::<_, String>(5)?, "status": r.get::<_, String>(6)?,
        "requested_by": r.get::<_, String>(7)?, "approved_by": r.get::<_, Option<String>>(8)?, "requested_at": r.get::<_, i64>(9)?, "approved_at": r.get::<_, Option<i64>>(10)?,
        "decision_note": r.get::<_, Option<String>>(11)?, "dispatched_at": r.get::<_, Option<i64>>(12)?, "executed_at": r.get::<_, Option<i64>>(13)?, "result_message": r.get::<_, Option<String>>(14)?,
    }))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"actions": rows})))
}

const ACTION_TYPES: [&str; 4] = ["block_destination", "block_app", "quarantine_file", "disable_startup"];

#[derive(Deserialize)]
struct RequestActionBody { device_id: String, action_type: String, parameters: Value, reason: String, #[serde(default)] org_id: Option<String> }

fn validate_action_params(action_type: &str, params: &Value) -> Result<(), String> {
    let obj = params.as_object().ok_or("parameters must be a JSON object.")?;
    let s = |k: &str| -> Option<&str> { obj.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|v| !v.is_empty()) };
    match action_type {
        "block_destination" => {
            let ip = s("ip").or_else(|| s("remote_ip"));
            let domain = s("domain");
            if ip.is_none() && domain.is_none() { return Err("block_destination needs parameters.ip or parameters.domain.".into()); }
            if let Some(ip) = ip { if ip.parse::<std::net::IpAddr>().is_err() { return Err("parameters.ip is not a valid IP address.".into()); } }
            if let Some(d) = domain { if d.len() > 253 || d.contains(char::is_whitespace) || !d.contains('.') { return Err("parameters.domain is not a valid domain.".into()); } }
            Ok(())
        }
        "block_app" => {
            let name = s("process_name").ok_or("block_app needs parameters.process_name.")?;
            if name.len() > 260 || name.contains(['/', '\\', '\0']) || name.contains("..") { return Err("parameters.process_name must be a plain executable name, not a path.".into()); }
            Ok(())
        }
        "quarantine_file" | "disable_startup" => {
            let path = s("path").ok_or("parameters.path is required.")?;
            if path.len() > 500 || path.contains('\0') || !(path.contains('/') || path.contains('\\')) { return Err("parameters.path must be an absolute file path.".into()); }
            if path == "/" || path == "\\" || path.ends_with(":\\") || path.ends_with(":/") { return Err("parameters.path must not be a filesystem root.".into()); }
            Ok(())
        }
        _ => Err("Unsupported action type.".into()),
    }
}

async fn request_action(State(st): State<AppState>, headers: HeaderMap, Json(body): Json<RequestActionBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "analyst")?;
    if !ACTION_TYPES.contains(&body.action_type.as_str()) { return Err(ApiError::bad(format!("Unsupported action type. Allowed: {}", ACTION_TYPES.join(", ")))); }
    validate_action_params(&body.action_type, &body.parameters).map_err(ApiError::bad)?;
    let reason = clean_text(&body.reason, "reason", 500)?;
    let org_id = write_org(&s, body.org_id.as_deref())?;
    if !s.is_platform_admin && org_id != s.org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let device: Option<(String, String, Option<i64>)> = conn.query_row("SELECT org_id, policy_id, revoked_at FROM devices WHERE device_id = ?1", params![body.device_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let Some((dev_org, policy_id, revoked)) = device else { return Err(ApiError::not_found("Device not found.")); };
    if dev_org != org_id { return Err(ApiError::forbidden("The device is not in this organization.")); }
    if revoked.is_some() { return Err(ApiError::conflict("The device is revoked.")); }
    let policy = load_policy(&conn, &org_id, &policy_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::internal("Device policy is missing."))?;
    if !policy.response.allow_remote_actions { return Err(ApiError::forbidden("The device policy does not allow remote actions.")); }
    if !policy.response.allowed_actions.iter().any(|a| a == &body.action_type) { return Err(ApiError::forbidden("The device policy does not allow this action type.")); }
    let id = format!("act-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let params_json = serde_json::to_string(&body.parameters)?;
    conn.execute("INSERT INTO actions(id, org_id, device_id, action_type, parameters_json, reason, status, requested_by, requested_at) VALUES (?1,?2,?3,?4,?5,?6,'requested',?7,?8)", params![id, org_id, body.device_id, body.action_type, params_json, reason, s.user_id, now])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "action.requested", &id, "pending_approval", &format!("device={}; type={}", body.device_id, body.action_type), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"id": id, "status": "requested", "requested_at": now})))
}

async fn approve_action(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<DecisionBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let now = now_ms();
    let note = body.note.trim().chars().take(500).collect::<String>();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String, String, String, Option<i64>)> = conn.query_row("SELECT org_id, device_id, status, requested_by, approved_at FROM actions WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).optional()?;
    let Some((org_id, device_id, status, requested_by, _)) = row else { return Err(ApiError::not_found("Action not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    if status != "requested" { return Err(ApiError::conflict(format!("Only requested actions can be approved (current status: {status})."))); }
    if requested_by == s.user_id {
        // Requirement: the approver must be a different person from the requester.
        let other_admins: i64 = conn.query_row("SELECT COUNT(*) FROM users WHERE org_id = ?1 AND disabled = 0 AND (role IN ('owner','admin') OR is_platform_admin = 1) AND id != ?2", params![org_id, s.user_id], |r| r.get(0)).unwrap_or(0);
        return Err(ApiError::forbidden(format!("You requested this action, so a different administrator must approve it. Other approvers available in this organization: {other_admins}.")));
    }
    let revoked: Option<i64> = conn.query_row("SELECT revoked_at FROM devices WHERE device_id = ?1", params![device_id], |r| r.get(0)).optional()?.flatten();
    if revoked.is_some() { return Err(ApiError::conflict("The device has been revoked.")); }
    conn.execute("UPDATE actions SET status = 'approved', approved_by = ?1, approved_at = ?2, decision_note = ?3 WHERE id = ?4", params![s.user_id, now, note, id])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "action.approved", &id, "success", &format!("requester={requested_by}; note={note}"), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "id": id, "status": "approved", "approved_at": now})))
}

#[derive(Deserialize, Default)]
struct DecisionBody { #[serde(default)] note: String }

async fn reject_action(State(st): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<DecisionBody>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let now = now_ms();
    let note = body.note.trim().chars().take(500).collect::<String>();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String)> = conn.query_row("SELECT org_id, status FROM actions WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let Some((org_id, status)) = row else { return Err(ApiError::not_found("Action not found.")); };
    if !s.is_platform_admin && s.org_id != org_id { return Err(ApiError::forbidden("You cannot access another organization.")); }
    if status != "requested" { return Err(ApiError::conflict(format!("Only requested actions can be rejected (current status: {status})."))); }
    conn.execute("UPDATE actions SET status = 'rejected', approved_by = ?1, approved_at = ?2, decision_note = ?3 WHERE id = ?4", params![s.user_id, now, note, id])?;
    audit_append(&conn, &org_id, &format!("user:{}", s.email), "action.rejected", &id, "success", &format!("note={note}"), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "id": id, "status": "rejected"})))
}

// ------------------------------------------------------------------ audit, reports

#[derive(Deserialize)]
struct AuditQuery { #[serde(default)] org_id: Option<String>, #[serde(default)] limit: Option<i64>, #[serde(default)] verify: Option<bool> }

async fn list_audit(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<AuditQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    require_role(&s, "admin")?;
    let org = scope(&s, q.org_id.as_deref())?;
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let mut stmt = conn.prepare("SELECT seq, org_id, ts, actor, action, target, outcome, details, prev_hash, hash FROM audit WHERE (?1 IS NULL OR org_id = ?1) ORDER BY seq DESC LIMIT ?2")?;
    let rows: Vec<Value> = stmt.query_map(params![org, limit], |r| Ok(json!({"seq": r.get::<_, i64>(0)?, "org_id": r.get::<_, String>(1)?, "ts": r.get::<_, i64>(2)?, "actor": r.get::<_, String>(3)?, "action": r.get::<_, String>(4)?, "target": r.get::<_, String>(5)?, "outcome": r.get::<_, String>(6)?, "details": r.get::<_, String>(7)?, "prev_hash": r.get::<_, String>(8)?, "hash": r.get::<_, String>(9)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    let verification = if q.verify.unwrap_or(false) {
        match org.as_deref() {
            Some(o) => verify_org_audit(&conn, o).map(|_| json!({"valid": true, "orgs_checked": 1})).unwrap_or_else(|e| json!({"valid": false, "error": e})),
            None => {
                // Each organization has its own hash chain; verify every chain that is in scope.
                let mut stmt = conn.prepare("SELECT DISTINCT org_id FROM audit ORDER BY org_id")?;
                let orgs: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(0))?.filter_map(|r| r.ok()).collect();
                let mut errors = Vec::new();
                for o in &orgs { if let Err(e) = verify_org_audit(&conn, o) { errors.push(format!("{o}: {e}")); } }
                json!({"valid": errors.is_empty(), "orgs_checked": orgs.len(), "errors": errors})
            }
        }
    } else { Value::Null };
    Ok(Json(json!({"audit": rows, "verification": verification})))
}

async fn report_summary(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let summary = overview(&conn, org.as_deref(), now).map_err(ApiError::internal)?;
    let org_filter = org.as_deref().unwrap_or("");
    let mut istmt = conn.prepare("SELECT id, title, severity, classification, status, event_count, last_seen FROM incidents WHERE (?1 = '' OR org_id = ?1) ORDER BY last_seen DESC LIMIT 20")?;
    let incident_rows: Vec<Value> = istmt.query_map(params![org_filter], |r| Ok(json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?, "classification": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "event_count": r.get::<_, i64>(5)?, "last_seen": r.get::<_, i64>(6)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    let mut astmt = conn.prepare("SELECT id, device_id, action_type, status, requested_at, executed_at FROM actions WHERE (?1 = '' OR org_id = ?1) ORDER BY requested_at DESC LIMIT 20")?;
    let action_rows: Vec<Value> = astmt.query_map(params![org_filter], |r| Ok(json!({"id": r.get::<_, String>(0)?, "device_id": r.get::<_, String>(1)?, "action_type": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?, "requested_at": r.get::<_, i64>(4)?, "executed_at": r.get::<_, Option<i64>>(5)?}))).map_err(ApiError::from)?.filter_map(|r| r.ok()).collect();
    Ok(Json(json!({"summary": summary, "top_incidents": incident_rows, "recent_actions": action_rows})))
}

async fn overview_handler(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<OrgQuery>) -> Result<Json<Value>, ApiError> {
    let s = authenticate(&st, &headers)?;
    let org = scope(&s, q.org_id.as_deref())?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let summary = overview(&conn, org.as_deref(), now).map_err(ApiError::internal)?;
    Ok(Json(summary))
}

// ------------------------------------------------------------------ agent routes (mTLS)

fn require_agent(id: MaybeIdentity, st: &AppState) -> Result<(AgentDevice, ClientIdentity), ApiError> {
    let identity = id.0.ok_or_else(|| ApiError::unauthorized("Agent routes require a verified client certificate."))?;
    let device = authenticate_agent(st, &identity)?;
    Ok((device, identity))
}

async fn agent_hello(State(st): State<AppState>, id: MaybeIdentity) -> Result<Json<Value>, ApiError> {
    let (device, _) = require_agent(id, &st)?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let policy = load_policy(&conn, &device.org_id, &device.policy_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::internal("Assigned policy is missing."))?;
    let hash = policy_hash_of(&policy).map_err(ApiError::internal)?;
    conn.execute("UPDATE devices SET last_seen_at = ?1 WHERE device_id = ?2", params![now, device.device_id])?;
    Ok(Json(json!({"device_id": device.device_id, "org_id": device.org_id, "server_time": now, "policy": policy, "policy_hash": hash, "policy_version": policy.version, "heartbeat_seconds": 30, "sync_seconds": 30})))
}

#[derive(Deserialize)]
struct HeartbeatBody {
    #[serde(default)] agent_version: String,
    #[serde(default)] hostname: String,
    #[serde(default)] os: String,
    policy_version: i64,
    #[serde(default)] policy_hash: Option<String>,
    #[serde(default)] sensors: Vec<SensorReport>,
    #[serde(default)] protected_paths: Vec<String>,
}
#[derive(Deserialize)]
struct SensorReport { sensor_id: String, active: bool, #[serde(default)] detail: String }

async fn agent_heartbeat(State(st): State<AppState>, id: MaybeIdentity, Json(body): Json<HeartbeatBody>) -> Result<Json<Value>, ApiError> {
    let (device, _) = require_agent(id, &st)?;
    let now = now_ms();
    if body.sensors.len() > 64 || body.protected_paths.len() > 100 { return Err(ApiError::bad("Heartbeat contains too many entries.")); }
    for s in &body.sensors {
        if s.sensor_id.len() > 40 || s.detail.chars().count() > 300 { return Err(ApiError::bad("Sensor report field is too long.")); }
    }
    for p in &body.protected_paths { if p.len() > 500 { return Err(ApiError::bad("Protected path is too long.")); } }
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let policy = load_policy(&conn, &device.org_id, &device.policy_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::internal("Assigned policy is missing."))?;
    let states: Vec<(String, bool)> = body.sensors.iter().map(|s| (s.sensor_id.clone(), s.active)).collect();
    let compliance = evaluate_compliance(&policy, &DeviceComplianceInput {
        policy_version: body.policy_version.max(0) as u32,
        policy_hash: body.policy_hash.clone(),
        sensor_states: states.clone(),
        protected_paths: body.protected_paths.clone(),
        agent_version: body.agent_version.clone(),
        last_heartbeat: Some(now),
        now,
        heartbeat_stale_after_ms: 90_000,
    });
    let compliance_json = serde_json::to_string(&json!({"compliant": compliance.compliant, "issues": compliance.issues, "evaluated_at": now}))?;
    let agent_version = if body.agent_version.trim().is_empty() { "unknown".to_string() } else { body.agent_version.chars().take(40).collect::<String>() };
    conn.execute(
        "UPDATE devices SET last_seen_at = ?1, agent_version = ?2, hostname = CASE WHEN ?3 = '' THEN hostname ELSE ?3 END, os = CASE WHEN ?4 = '' THEN os ELSE ?4 END, sensors_json = ?5, protected_paths_json = ?6, policy_version = ?7, policy_hash = ?8, policy_applied_at = CASE WHEN ?9 = 1 THEN ?10 ELSE policy_applied_at END, compliance_json = ?11 WHERE device_id = ?12",
        params![now, agent_version, body.hostname.chars().take(200).collect::<String>(), body.os.chars().take(40).collect::<String>(), serde_json::to_string(&body.sensors.iter().map(|s| json!({"sensor_id": s.sensor_id, "active": s.active, "detail": s.detail})).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into()), serde_json::to_string(&body.protected_paths).unwrap_or_else(|_| "[]".into()), body.policy_version, body.policy_hash, (body.policy_version == policy.version as i64 && body.policy_hash.as_deref() == Some(policy_hash_of(&policy).unwrap_or_default().as_str())) as i64, now, compliance_json, device.device_id],
    )?;
    let pending: i64 = conn.query_row("SELECT COUNT(*) FROM actions WHERE device_id = ?1 AND status = 'approved'", params![device.device_id], |r| r.get(0)).unwrap_or(0);
    Ok(Json(json!({"ok": true, "server_time": now, "compliance": {"compliant": compliance.compliant, "issues": compliance.issues}, "pending_actions": pending})))
}

#[derive(Deserialize)]
struct AgentEventsBody { events: Vec<CanonicalEvent> }

async fn agent_events(State(st): State<AppState>, id: MaybeIdentity, Json(body): Json<AgentEventsBody>) -> Result<Json<Value>, ApiError> {
    let (device, _) = require_agent(id, &st)?;
    if body.events.len() > 500 { return Err(ApiError::bad("At most 500 events can be sent in one batch.")); }
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let (inserted, incidents) = ingest_events_and_correlate(&conn, &device.org_id, &device.device_id, &body.events, now).map_err(ApiError::bad)?;
    conn.execute("UPDATE devices SET last_seen_at = ?1 WHERE device_id = ?2", params![now, device.device_id])?;
    Ok(Json(json!({"ok": true, "accepted": body.events.len(), "inserted": inserted, "cross_device_incidents": incidents, "server_time": now})))
}

async fn agent_actions(State(st): State<AppState>, id: MaybeIdentity) -> Result<Json<Value>, ApiError> {
    let (device, _) = require_agent(id, &st)?;
    let now = now_ms();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let policy = load_policy(&conn, &device.org_id, &device.policy_id).map_err(ApiError::internal)?.ok_or_else(|| ApiError::internal("Assigned policy is missing."))?;
    let mut stmt = conn.prepare("SELECT id, action_type, parameters_json, reason, approved_at FROM actions WHERE device_id = ?1 AND org_id = ?2 AND status = 'approved' ORDER BY approved_at ASC LIMIT 20")?;
    let actions: Vec<Value> = stmt.query_map(params![device.device_id, device.org_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<i64>>(4)?)))
        .map_err(ApiError::from)?.filter_map(|r| r.ok())
        .filter(|(_, action_type, _, _, _)| policy.response.allow_remote_actions && policy.response.allowed_actions.contains(action_type))
        .map(|(id, action_type, params_json, reason, approved_at)| json!({"id": id, "action_type": action_type, "parameters": serde_json::from_str::<Value>(&params_json).unwrap_or(Value::Null), "reason": reason, "approved_at": approved_at}))
        .collect();
    for a in &actions {
        if let Some(id) = a.get("id").and_then(|v| v.as_str()) {
            conn.execute("UPDATE actions SET dispatched_at = COALESCE(dispatched_at, ?1) WHERE id = ?2 AND status = 'approved'", params![now, id])?;
        }
    }
    Ok(Json(json!({"actions": actions, "server_time": now})))
}

#[derive(Deserialize)]
struct ActionResultBody { success: bool, #[serde(default)] message: String }

async fn agent_action_result(State(st): State<AppState>, id: MaybeIdentity, Path(action_id): Path<String>, Json(body): Json<ActionResultBody>) -> Result<Json<Value>, ApiError> {
    let (device, _) = require_agent(id, &st)?;
    let now = now_ms();
    let message = body.message.trim().chars().take(1000).collect::<String>();
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    let row: Option<(String, String, String)> = conn.query_row("SELECT org_id, device_id, status FROM actions WHERE id = ?1", params![action_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    let Some((org_id, owner, status)) = row else { return Err(ApiError::not_found("Action not found.")); };
    if owner != device.device_id || org_id != device.org_id { return Err(ApiError::forbidden("This action does not belong to the authenticated device.")); }
    if status != "approved" && status != "executed" && status != "failed" { return Err(ApiError::conflict(format!("Action is not awaiting execution (status: {status})."))); }
    if status == "approved" {
        let new_status = if body.success { "executed" } else { "failed" };
        conn.execute("UPDATE actions SET status = ?1, executed_at = ?2, result_message = ?3 WHERE id = ?4", params![new_status, now, message, action_id])?;
        audit_append(&conn, &org_id, &format!("device:{}", device.device_id), "action.result", &action_id, new_status, &format!("device_reported={}; message={message}", body.success), now).map_err(ApiError::internal)?;
        Ok(Json(json!({"ok": true, "id": action_id, "status": new_status})))
    } else {
        // Idempotent retry: report the already stored result.
        Ok(Json(json!({"ok": true, "id": action_id, "status": status, "already_recorded": true})))
    }
}

#[derive(Deserialize)]
struct RotateBody { csr_pem: String }

async fn agent_rotate(State(st): State<AppState>, id: MaybeIdentity, Json(body): Json<RotateBody>) -> Result<Json<Value>, ApiError> {
    let (device, identity) = require_agent(id, &st)?;
    if body.csr_pem.len() > 20_000 { return Err(ApiError::bad("CSR is too large.")); }
    let now = now_ms();
    let (cert_pem, ca_pem, fingerprint, not_after) = sign_agent_csr(&st.identity.ca, &device.device_id, &body.csr_pem, crate::tls::CERT_VALIDITY_DAYS).map_err(ApiError::bad)?;
    let conn = st.db.conn.lock().map_err(|_| ApiError::internal("Database lock poisoned."))?;
    // Re-check under the lock that this certificate is still the active one.
    let changed = conn.execute("UPDATE devices SET cert_fingerprint = ?1, cert_not_after = ?2 WHERE device_id = ?3 AND cert_fingerprint = ?4 AND revoked_at IS NULL", params![fingerprint, not_after, device.device_id, identity.fingerprint])?;
    if changed != 1 { return Err(ApiError::conflict("The agent certificate changed during rotation. Sign in again with the current certificate.")); }
    conn.execute("INSERT OR REPLACE INTO revoked_certs(fingerprint, device_id, revoked_at, reason) VALUES (?1,?2,?3,'rotated')", params![identity.fingerprint, device.device_id, now])?;
    audit_append(&conn, &device.org_id, &format!("device:{}", device.device_id), "device.certificate_rotated", &device.device_id, "success", &format!("old_fp={}..; new_fp={}..", &identity.fingerprint[..12.min(identity.fingerprint.len())], &fingerprint[..12.min(fingerprint.len())]), now).map_err(ApiError::internal)?;
    Ok(Json(json!({"ok": true, "cert_pem": cert_pem, "ca_pem": ca_pem, "not_after": not_after})))
}

/// Used by tests to build an org directly without the platform-admin flow.
pub fn test_seed_org(db: &Db, org_id: &str, name: &str) -> Result<(), String> {
    let conn = db.conn.lock().map_err(|_| "lock".to_string())?;
    match create_org_with_default_policy(&conn, org_id, name, "test", now_ms()) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("UNIQUE") => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn _unused(_: HashMap<String, String>) { let _ = CROSS_DEVICE_RULE_ID; }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_guard_locks_after_five_failures_and_expires_after_window() {
        let g = LoginGuard::new();
        let t0 = 1_000_000i64;
        for i in 0..4 { g.record_failure("a@b.c", t0 + i); }
        assert!(!g.locked("a@b.c", t0 + 5));
        g.record_failure("a@b.c", t0 + 5);
        assert!(g.locked("a@b.c", t0 + 6));
        assert!(!g.locked("other@b.c", t0 + 6), "one email does not lock another");
        let window = 15 * 60 * 1000i64;
        assert!(g.locked("a@b.c", t0 + window - 1), "still locked while five failures are inside the window");
        assert!(!g.locked("a@b.c", t0 + window), "lock ends when the oldest failure leaves the window");
        g.record_failure("a@b.c", t0 + window);
        g.reset("a@b.c");
        assert!(!g.locked("a@b.c", t0 + window));
        // Expired entries are removed from the map, so the guard does not grow forever.
        g.record_failure("x@y.z", t0);
        assert!(!g.locked("x@y.z", t0 + window));
        assert!(!g.inner.lock().unwrap().contains_key("x@y.z"));
    }

    #[test]
    fn login_guard_drops_expired_entries_when_many_emails_arrive() {
        let g = LoginGuard::new();
        let t0 = 2_000_000i64;
        for i in 0..10_001 { g.record_failure(&format!("u{i}@x.test"), t0); }
        assert_eq!(g.inner.lock().unwrap().len(), 10_001);
        g.record_failure("fresh@x.test", t0 + 15 * 60 * 1000);
        let map = g.inner.lock().unwrap();
        assert_eq!(map.len(), 1, "expired entries are dropped when the map is full");
        assert!(map.contains_key("fresh@x.test"));
    }

    #[test]
    fn db_lockout_survives_reopen_and_prunes_expired_rows() {
        let base = std::env::temp_dir().join(format!("guardpilot-fleet-lockout-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("fleet.db");
        let t0 = 5_000_000i64;
        {
            let db = Db::open(&path).unwrap();
            let conn = db.conn.lock().unwrap();
            for i in 0..4 { login_record_failure(&conn, "a@b.c", t0 + i).unwrap(); }
            assert!(!login_locked(&conn, "a@b.c", t0 + 5).unwrap());
            login_record_failure(&conn, "a@b.c", t0 + 5).unwrap();
            assert!(login_locked(&conn, "a@b.c", t0 + 6).unwrap());
            assert!(!login_locked(&conn, "other@b.c", t0 + 6).unwrap(), "one email does not lock another");
            login_record_failure(&conn, "old@b.c", t0).unwrap();
        }
        let window = crate::db::LOGIN_WINDOW_MS;
        {
            // Reopening the same file simulates a server restart.
            let db = Db::open(&path).unwrap();
            let conn = db.conn.lock().unwrap();
            assert!(login_locked(&conn, "a@b.c", t0 + window - 1).unwrap(), "lockout survives a restart");
            assert!(!login_locked(&conn, "a@b.c", t0 + window).unwrap(), "lock ends when the oldest failure leaves the window");
            // At t0 + window the rows recorded at t0 are outside the window; rows at t0+1..t0+5 are still inside.
            assert_eq!(crate::db::login_prune_expired(&conn, t0 + window).unwrap(), 2);
            let left: i64 = conn.query_row("SELECT COUNT(*) FROM login_failures", [], |r| r.get(0)).unwrap();
            assert_eq!(left, 4, "the four failures at t0+1..t0+5 are still inside the window");
            assert_eq!(crate::db::login_prune_expired(&conn, t0 + window + 10).unwrap(), 4);
            let left: i64 = conn.query_row("SELECT COUNT(*) FROM login_failures", [], |r| r.get(0)).unwrap();
            assert_eq!(left, 0, "expired rows are removed");
            login_record_failure(&conn, "a@b.c", t0 + window + 1).unwrap();
            login_reset(&conn, "a@b.c").unwrap();
            assert!(!login_locked(&conn, "a@b.c", t0 + window + 2).unwrap(), "a successful login clears failures");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn db_mfa_secret_enable_disable_round_trip() {
        let base = std::env::temp_dir().join(format!("guardpilot-fleet-mfa-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("fleet.db");
        let now = 6_000_000i64;
        let user_id = {
            let db = Db::open(&path).unwrap();
            let conn = db.conn.lock().unwrap();
            create_org_with_default_policy(&conn, "org-1", "Org", "test", now).unwrap();
            let id = seed_user(&conn, "org-1", "mfa@example.test", "Password-123!", "owner", true, now).unwrap();
            assert_eq!(user_mfa(&conn, &id).unwrap(), (None, false));
            set_user_mfa_secret(&conn, &id, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
            assert_eq!(user_mfa(&conn, &id).unwrap(), (Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()), false));
            enable_user_mfa(&conn, &id).unwrap();
            assert!(user_mfa(&conn, &id).unwrap().1);
            id
        };
        {
            let db = Db::open(&path).unwrap();
            let conn = db.conn.lock().unwrap();
            let (secret, enabled) = user_mfa(&conn, &user_id).unwrap();
            assert!(enabled, "MFA state survives a restart");
            assert_eq!(secret.as_deref(), Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
            disable_user_mfa(&conn, &user_id).unwrap();
            assert_eq!(user_mfa(&conn, &user_id).unwrap(), (None, false));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cookie_token_reads_only_the_session_cookie() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("theme=dark; fleet_session=abc123; other=1"));
        assert_eq!(cookie_token(&h).as_deref(), Some("abc123"));
        let mut empty = HeaderMap::new();
        empty.insert(header::COOKIE, HeaderValue::from_static("fleet_session=; theme=dark"));
        assert_eq!(cookie_token(&empty), None);
    }
}
