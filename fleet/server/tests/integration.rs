//! End-to-end Fleet integration test against a real server process with TLS admin listener and
//! mTLS agent listener. Verifies enrollment, single-use tokens, mTLS identity, policy delivery and
//! compliance, cross-device correlation, action approval rules, organization isolation, revocation,
//! certificate rotation and audit-chain verification.
use rcgen::{CertificateParams, DnType, KeyPair};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ServerGuard { child: Child, dir: PathBuf, admin: String, agent: String, ca_pem: String }
impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn new_csr() -> (String, String) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, "guardpilot-agent");
    let key = KeyPair::generate().unwrap();
    let csr = params.serialize_request(&key).unwrap().pem().unwrap();
    (csr, key.serialize_pem())
}

fn admin_http(ca_pem: &str) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    reqwest::Client::builder().add_root_certificate(ca).https_only(true).timeout(Duration::from_secs(15)).build().unwrap()
}
fn agent_http(ca_pem: &str, cert_pem: &str, key_pem: &str) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap();
    let combined = format!("{cert_pem}\n{key_pem}");
    let identity = reqwest::Identity::from_pem(combined.as_bytes()).unwrap();
    reqwest::Client::builder().add_root_certificate(ca).identity(identity).https_only(true).timeout(Duration::from_secs(15)).build().unwrap()
}

async fn call(client: &reqwest::Client, method: reqwest::Method, url: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut req = client.request(method, url);
    if let Some(t) = token { req = req.bearer_auth(t); }
    if let Some(b) = body { req = req.json(&b); }
    let resp = req.send().await.unwrap_or_else(|e| panic!("request to {url} failed: {e}"));
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
    (status, value)
}
async fn post(client: &reqwest::Client, url: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    call(client, reqwest::Method::POST, url, token, Some(body)).await
}
async fn get(client: &reqwest::Client, url: &str, token: Option<&str>) -> (u16, Value) {
    call(client, reqwest::Method::GET, url, token, None).await
}

async fn start_server() -> ServerGuard {
    let dir = std::env::temp_dir().join(format!("guardpilot-fleet-it-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    let admin_port = free_port();
    let agent_port = free_port();
    let admin = format!("https://127.0.0.1:{admin_port}");
    let agent = format!("https://127.0.0.1:{agent_port}");
    let exe = env!("CARGO_BIN_EXE_guardpilot-fleet-server");
    let child = Command::new(exe)
        .env("FLEET_DATA_DIR", &dir)
        .env("FLEET_ADMIN_BIND", format!("127.0.0.1:{admin_port}"))
        .env("FLEET_AGENT_BIND", format!("127.0.0.1:{agent_port}"))
        .env("FLEET_CONSOLE_DIST", dir.join("no-console"))
        .env("FLEET_ADMIN_EMAIL", "owner@example.test")
        .env("FLEET_ADMIN_PASSWORD", "Owner-Password-123!")
        .env("FLEET_ORG_NAME", "Alpha Org")
        .stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().expect("server binary starts");
    let ca_path = dir.join("tls").join("ca-cert.pem");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ca_pem = String::new();
    loop {
        if ca_path.exists() {
            ca_pem = std::fs::read_to_string(&ca_path).unwrap_or_default();
            if !ca_pem.is_empty() {
                let c = admin_http(&ca_pem);
                if let Ok(r) = c.get(format!("{admin}/api/health")).send().await { if r.status().is_success() { break; } }
            }
        }
        if Instant::now() > deadline { panic!("server did not become healthy in time"); }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    ServerGuard { child, dir, admin, agent, ca_pem }
}

async fn login(c: &reqwest::Client, admin: &str, email: &str, password: &str) -> String {
    let (s, v) = post(c, &format!("{admin}/api/auth/login"), None, json!({"email": email, "password": password})).await;
    assert_eq!(s, 200, "login failed: {v}");
    v["token"].as_str().unwrap().to_string()
}

async fn enroll_device(c: &reqwest::Client, admin: &str, owner_token: &str, name: &str) -> (String, String, String, String) {
    let (s, v) = post(c, &format!("{admin}/api/enrollment-tokens"), Some(owner_token), json!({"note": name, "ttl_minutes": 10})).await;
    assert_eq!(s, 200, "token: {v}");
    let enroll_token = v["token"].as_str().unwrap().to_string();
    let (csr, key) = new_csr();
    let (s, v) = post(c, &format!("{admin}/api/enroll"), None, json!({"token": enroll_token, "csr_pem": csr, "hostname": name, "os": "windows", "agent_version": "0.1.0"})).await;
    assert_eq!(s, 200, "enroll: {v}");
    (v["device_id"].as_str().unwrap().to_string(), v["cert_pem"].as_str().unwrap().to_string(), key, enroll_token)
}

#[tokio::test]
async fn fleet_end_to_end_enrollment_policy_correlation_actions_and_isolation() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv = start_server().await;
    let http = admin_http(&srv.ca_pem);
    let owner = login(&http, &srv.admin, "owner@example.test", "Owner-Password-123!").await;
    let owner_me = { let (s, v) = get(&http, &format!("{}/api/me", srv.admin), Some(&owner)).await; assert_eq!(s, 200); v };
    let org1 = owner_me["org_id"].as_str().unwrap().to_string();

    // --- enrollment and single-use token
    let (dev1, cert1, key1, token1) = enroll_device(&http, &srv.admin, &owner, "pc-one").await;
    let (csr2, _key2) = new_csr();
    let (s, _) = post(&http, &format!("{}/api/enroll", srv.admin), None, json!({"token": token1, "csr_pem": csr2, "hostname": "reuse", "os": "windows"})).await;
    assert!(s == 401 || s == 409, "a used enrollment token must be rejected, got {s}");
    let (s, _) = post(&http, &format!("{}/api/enroll", srv.admin), None, json!({"token": "not-a-real-token-1234567890", "csr_pem": csr2, "hostname": "bad", "os": "windows"})).await;
    assert_eq!(s, 401);
    // Enrollment requires the admin listener and rejects missing auth on admin APIs.
    let (s, _) = get(&http, &format!("{}/api/devices", srv.admin), None).await;
    assert_eq!(s, 401);

    // --- mTLS identity and hello
    let a1 = agent_http(&srv.ca_pem, &cert1, &key1);
    let (s, hello) = get(&a1, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(s, 200, "hello: {hello}");
    assert_eq!(hello["policy"]["policy_id"], "default");
    assert_eq!(hello["policy_version"], 1);
    let policy_hash_v1 = hello["policy_hash"].as_str().unwrap().to_string();

    // An agent client without a client certificate cannot use the mTLS listener.
    let no_cert = admin_http(&srv.ca_pem);
    let no_cert_res = no_cert.get(format!("{}/agent/hello", srv.agent)).send().await;
    assert!(no_cert_res.is_err() || !no_cert_res.unwrap().status().is_success(), "mTLS listener must reject clients without a certificate");

    // --- heartbeat and compliance
    let hb = |version: u32, hash: &str| json!({
        "agent_version": "0.1.0", "hostname": "pc-one", "os": "windows", "policy_version": version, "policy_hash": hash,
        "sensors": [{"sensor_id": "endpoint", "active": true, "detail": "ok"}, {"sensor_id": "network", "active": true, "detail": "ok"}, {"sensor_id": "file", "active": true, "detail": "ok"}],
        "protected_paths": []
    });
    let (s, hb_resp) = post(&a1, &format!("{}/agent/heartbeat", srv.agent), None, hb(1, &policy_hash_v1)).await;
    assert_eq!(s, 200, "{hb_resp}");
    assert_eq!(hb_resp["compliance"]["compliant"], true);
    let (_, devs) = get(&http, &format!("{}/api/devices", srv.admin), Some(&owner)).await;
    assert_eq!(devs["devices"][0]["online"], true);

    // --- central event ingestion and cross-device correlation
    let mk_event = |id: &str, ip: &str, ts: i64| json!({
        "event_id": id, "timestamp": ts, "source_platform": "windows", "sensor_id": "network", "event_category": "network", "event_type": "finding",
        "process_id": 123, "process_name": "demo.exe", "executable_path": null, "executable_hash": null, "parent_process_id": null,
        "source_ip": null, "destination_ip": ip, "destination_domain": null, "source_port": 50000, "destination_port": 4444, "protocol": "tcp",
        "evidence_references": ["rule R-NET-TEST"], "severity": "high", "confidence": 70, "risk_score": 65, "classification": "SUSPICIOUS",
        "detection_rule_id": "R-NET-TEST", "related_event_ids": [], "remediation_status": "none", "provenance": "observed", "device_id": null,
        "title": "Suspicious port connection", "summary": null, "schema_version": "1.0.0"
    });
    let now = chrono::Utc::now().timestamp_millis();
    let (s, r) = post(&a1, &format!("{}/agent/events", srv.agent), None, json!({"events": [mk_event("e1", "203.0.113.77", now - 1000)]})).await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["inserted"], 1);
    // Server forces the cert device id, ignoring any device claim in the body:
    let (_, evs) = get(&http, &format!("{}/api/events?device_id={dev1}", srv.admin), Some(&owner)).await;
    assert_eq!(evs["events"].as_array().unwrap().len(), 1);
    assert_eq!(evs["events"][0]["device_id"], dev1);
    let (dev2, cert2, key2, _) = enroll_device(&http, &srv.admin, &owner, "pc-two").await;
    let a2 = agent_http(&srv.ca_pem, &cert2, &key2);
    let (s, _) = get(&a2, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(s, 200);
    let (s, r) = post(&a2, &format!("{}/agent/events", srv.agent), None, json!({"events": [mk_event("e2", "203.0.113.77", now - 500)]})).await;
    assert_eq!(s, 200, "{r}");
    let (_, incs) = get(&http, &format!("{}/api/incidents", srv.admin), Some(&owner)).await;
    let list = incs["incidents"].as_array().unwrap();
    assert_eq!(list.len(), 1, "expected one correlated incident: {incs}");
    assert_eq!(list[0]["classification"], "SUSPICIOUS");
    assert_eq!(list[0]["devices"].as_array().unwrap().len(), 2);
    let incident_id = list[0]["id"].as_str().unwrap().to_string();
    let (s, detail) = get(&http, &format!("{}/api/incidents/{incident_id}", srv.admin), Some(&owner)).await;
    assert_eq!(s, 200);
    assert_eq!(detail["events"].as_array().unwrap().len(), 2);

    // --- malformed event is rejected
    let mut bad = mk_event("bad1", "not-an-ip", now);
    bad["destination_ip"] = json!("not-an-ip");
    let (s, _) = post(&a1, &format!("{}/agent/events", srv.agent), None, json!({"events": [bad]})).await;
    assert_eq!(s, 400);

    // --- policy update and delivery
    let (s, policies) = get(&http, &format!("{}/api/policies", srv.admin), Some(&owner)).await;
    assert_eq!(s, 200);
    let mut doc = policies["policies"][0]["document"].clone();
    doc["policy_id"] = json!("remote-response");
    doc["name"] = json!("Response enabled policy");
    doc["monitoring"]["interval_ms"] = json!(1500);
    doc["monitoring"]["profile"] = json!("intensive");
    doc["response"]["allow_remote_actions"] = json!(true);
    doc["response"]["allowed_actions"] = json!(["block_destination", "quarantine_file"]);
    let (s, saved) = post(&http, &format!("{}/api/policies", srv.admin), Some(&owner), doc.clone()).await;
    assert_eq!(s, 200, "save policy: {saved}");
    assert_eq!(saved["version"], 1);
    // Saving the same policy again increments the version.
    let (s, saved) = post(&http, &format!("{}/api/policies", srv.admin), Some(&owner), doc.clone()).await;
    assert_eq!(s, 200, "{saved}");
    assert_eq!(saved["version"], 2);
    let v2_hash = saved["hash"].as_str().unwrap().to_string();
    let (s, assigned) = post(&http, &format!("{}/api/policies/remote-response/assign", srv.admin), Some(&owner), json!({"device_ids": [dev1]})).await;
    assert_eq!(s, 200, "{assigned}");
    let (_, hello2) = get(&a1, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(hello2["policy_version"], 2);
    assert_eq!(hello2["policy_hash"], v2_hash);
    // Heartbeat still claiming the old policy must be non-compliant.
    let (_, stale) = post(&a1, &format!("{}/agent/heartbeat", srv.agent), None, hb(1, &policy_hash_v1)).await;
    assert_eq!(stale["compliance"]["compliant"], false);
    let (_, fresh) = post(&a1, &format!("{}/agent/heartbeat", srv.agent), None, hb(2, &v2_hash)).await;
    assert_eq!(fresh["compliance"]["compliant"], true);

    // --- users, roles and dual approval
    let (s, _) = post(&http, &format!("{}/api/users", srv.admin), Some(&owner), json!({"email": "analyst@example.test", "password": "Analyst-Password-123!", "role": "analyst"})).await;
    assert_eq!(s, 200);
    let analyst = login(&http, &srv.admin, "analyst@example.test", "Analyst-Password-123!").await;
    let action_body = json!({"device_id": dev1, "action_type": "quarantine_file", "parameters": {"path": "C:/Users/demo/Downloads/suspicious.exe"}, "reason": "Investigation INC-1 confirmed a suspicious file."});
    let (s, created) = post(&http, &format!("{}/api/actions", srv.admin), Some(&analyst), action_body.clone()).await;
    assert_eq!(s, 200, "request action: {created}");
    let action_id = created["id"].as_str().unwrap().to_string();
    // A viewer cannot request actions.
    let (s, _) = post(&http, &format!("{}/api/users", srv.admin), Some(&owner), json!({"email": "viewer@example.test", "password": "Viewer-Password-123!", "role": "viewer"})).await;
    assert_eq!(s, 200);
    let viewer = login(&http, &srv.admin, "viewer@example.test", "Viewer-Password-123!").await;
    let (s, _) = post(&http, &format!("{}/api/actions", srv.admin), Some(&viewer), action_body.clone()).await;
    assert_eq!(s, 403);
    let (s, _) = post(&http, &format!("{}/api/actions/{action_id}/approve", srv.admin), Some(&analyst), json!({"note": "self"})).await;
    assert_eq!(s, 403, "an analyst cannot approve actions at all");
    let (s, approved) = post(&http, &format!("{}/api/actions/{action_id}/approve", srv.admin), Some(&owner), json!({"note": "approved by owner"})).await;
    assert_eq!(s, 200, "{approved}");
    // The owner requests a second action and cannot approve it themselves.
    let (_, created2) = post(&http, &format!("{}/api/actions", srv.admin), Some(&owner), action_body.clone()).await;
    let action2 = created2["id"].as_str().unwrap().to_string();
    let (s, self_approve) = post(&http, &format!("{}/api/actions/{action2}/approve", srv.admin), Some(&owner), json!({"note": "self"})).await;
    assert_eq!(s, 403, "self-approval must be blocked: {self_approve}");
    // Policy does not allow the action for device 2 (default policy has remote actions off).
    let (s, _) = post(&http, &format!("{}/api/actions", srv.admin), Some(&analyst), json!({"device_id": dev2, "action_type": "block_destination", "parameters": {"ip": "203.0.113.9"}, "reason": "test policy gate"})).await;
    assert_eq!(s, 403);
    // Agent pulls the approved action and reports the real result.
    let (s, pulled) = get(&a1, &format!("{}/agent/actions", srv.agent), None).await;
    assert_eq!(s, 200, "{pulled}");
    assert_eq!(pulled["actions"].as_array().unwrap().len(), 1);
    assert_eq!(pulled["actions"][0]["id"], action_id);
    let (s, res) = post(&a1, &format!("{}/agent/actions/{action_id}/result", srv.agent), None, json!({"success": true, "message": "File moved to quarantine (test)"})).await;
    assert_eq!(s, 200, "{res}");
    let (_, acts) = get(&http, &format!("{}/api/actions", srv.admin), Some(&owner)).await;
    let stored = acts["actions"].as_array().unwrap().iter().find(|a| a["id"] == action_id).unwrap();
    assert_eq!(stored["status"], "executed");
    // Device 2 cannot report a result for device 1's action.
    let (s, _) = post(&a2, &format!("{}/agent/actions/{action_id}/result", srv.agent), None, json!({"success": true, "message": "spoof"})).await;
    assert_eq!(s, 403);

    // --- multi-organization isolation
    let (s, org2_resp) = post(&http, &format!("{}/api/orgs", srv.admin), Some(&owner), json!({"name": "Beta Org"})).await;
    assert_eq!(s, 200, "{org2_resp}");
    let org2 = org2_resp["id"].as_str().unwrap().to_string();
    let (s, _) = post(&http, &format!("{}/api/users", srv.admin), Some(&owner), json!({"email": "beta-owner@example.test", "password": "Beta-Owner-Password-123!", "role": "owner", "org_id": org2})).await;
    assert_eq!(s, 200);
    let beta = login(&http, &srv.admin, "beta-owner@example.test", "Beta-Owner-Password-123!").await;
    let (_, beta_devs) = get(&http, &format!("{}/api/devices", srv.admin), Some(&beta)).await;
    assert_eq!(beta_devs["devices"].as_array().unwrap().len(), 0, "beta must not see alpha devices");
    let (s, _) = get(&http, &format!("{}/api/devices/{dev1}", srv.admin), Some(&beta)).await;
    assert_eq!(s, 403);
    let (s, _) = get(&http, &format!("{}/api/events?org_id={org1}", srv.admin), Some(&beta)).await;
    assert_eq!(s, 403);
    let (s, _) = post(&http, &format!("{}/api/actions", srv.admin), Some(&beta), action_body.clone()).await;
    assert_eq!(s, 403, "beta cannot act on an alpha device");
    let (s, _) = get(&http, &format!("{}/api/audit", srv.admin), Some(&analyst)).await;
    assert_eq!(s, 403, "analysts cannot read the audit log");
    let (s, _) = post(&http, &format!("{}/api/enrollment-tokens", srv.admin), Some(&beta), json!({"org_id": org1})).await;
    assert_eq!(s, 403);

    // --- revocation blocks the agent immediately
    let (s, _) = post(&http, &format!("{}/api/devices/{dev2}/revoke", srv.admin), Some(&owner), json!({"reason": "Lost laptop"})).await;
    assert_eq!(s, 200);
    let (s, blocked) = get(&a2, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(s, 401, "revoked agent must be rejected: {blocked}");
    let (s, _) = post(&a2, &format!("{}/agent/events", srv.agent), None, json!({"events": []})).await;
    assert_eq!(s, 401);

    // --- certificate rotation: old cert stops working, new cert works
    let (csr_new, key_new) = new_csr();
    let (s, rotated) = post(&a1, &format!("{}/agent/rotate", srv.agent), None, json!({"csr_pem": csr_new})).await;
    assert_eq!(s, 200, "rotate: {rotated}");
    let cert_new = rotated["cert_pem"].as_str().unwrap().to_string();
    let (s, _) = get(&a1, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(s, 401, "old certificate must stop working after rotation");
    let a1_new = agent_http(&srv.ca_pem, &cert_new, &key_new);
    let (s, hello_new) = get(&a1_new, &format!("{}/agent/hello", srv.agent), None).await;
    assert_eq!(s, 200, "new certificate must work: {hello_new}");

    // --- overview and report use real stored data
    let (s, summary) = get(&http, &format!("{}/api/reports/summary", srv.admin), Some(&owner)).await;
    assert_eq!(s, 200);
    assert_eq!(summary["summary"]["endpoints"]["total"], 1);
    assert_eq!(summary["summary"]["endpoints"]["revoked"], 1);
    assert_eq!(summary["summary"]["open_incidents"], 1);
    assert_eq!(summary["summary"]["events_24h"], 2);

    // --- audit chain verification, including device lifecycle events
    let (s, audit) = get(&http, &format!("{}/api/audit?verify=true", srv.admin), Some(&owner)).await;
    assert_eq!(s, 200);
    assert_eq!(audit["verification"]["valid"], true, "audit chain must verify: {audit}");
    let actions: Vec<String> = audit["audit"].as_array().unwrap().iter().map(|a| a["action"].as_str().unwrap_or("").to_string()).collect();
    for expected in ["auth.login", "enrollment_token.created", "device.enrolled", "policy.saved", "policy.assigned", "action.requested", "action.approved", "action.result", "device.revoked", "device.certificate_rotated"] {
        assert!(actions.contains(&expected.to_string()), "audit is missing {expected}: {actions:?}");
    }
    let (_, beta_audit) = get(&http, &format!("{}/api/audit?verify=true", srv.admin), Some(&beta)).await;
    assert_eq!(beta_audit["verification"]["valid"], true);
    assert!(beta_audit["audit"].as_array().unwrap().iter().all(|a| a["org_id"] == org2.as_str()), "beta audit must contain only beta events");
}

#[tokio::test]
async fn fleet_session_cookie_security_headers_and_login_lockout() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv = start_server().await;
    let http = admin_http(&srv.ca_pem);

    // --- login sets an HttpOnly, Secure, SameSite=Strict cookie and the response has security headers
    let resp = http.post(format!("{}/api/auth/login", srv.admin))
        .json(&json!({"email": "owner@example.test", "password": "Owner-Password-123!"}))
        .send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let cookie = resp.headers().get("set-cookie").expect("Set-Cookie on login").to_str().unwrap().to_string();
    assert!(cookie.starts_with("fleet_session="), "cookie name: {cookie}");
    assert!(cookie.contains("HttpOnly") && cookie.contains("Secure") && cookie.contains("SameSite=Strict"), "cookie flags: {cookie}");
    let csp = resp.headers().get("content-security-policy").expect("CSP header").to_str().unwrap().to_string();
    assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"), "csp: {csp}");
    assert_eq!(resp.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    assert!(resp.headers().get("strict-transport-security").is_some());
    let body: Value = resp.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();

    // --- the cookie alone authenticates (no Authorization header)
    let session_cookie = cookie.split(';').next().unwrap().to_string();
    let me = http.get(format!("{}/api/me", srv.admin)).header("cookie", &session_cookie).send().await.unwrap();
    assert_eq!(me.status().as_u16(), 200, "cookie session must authenticate");
    let me_body: Value = me.json().await.unwrap();
    assert_eq!(me_body["email"], "owner@example.test");

    // --- logout revokes the session and clears the cookie
    let out = http.post(format!("{}/api/auth/logout", srv.admin)).header("cookie", &session_cookie).send().await.unwrap();
    assert_eq!(out.status().as_u16(), 200);
    assert!(out.headers().get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
    let after = http.get(format!("{}/api/me", srv.admin)).header("cookie", &session_cookie).send().await.unwrap();
    assert_eq!(after.status().as_u16(), 401, "a logged-out cookie must be rejected");
    // The revoked cookie token is also rejected as a bearer token; a fresh login works for API clients.
    let (s, _) = get(&http, &format!("{}/api/me", srv.admin), Some(&token)).await;
    assert_eq!(s, 401, "a logged-out token must not work as a bearer token either");
    let fresh = login(&http, &srv.admin, "owner@example.test", "Owner-Password-123!").await;
    let (s, _) = get(&http, &format!("{}/api/me", srv.admin), Some(&fresh)).await;
    assert_eq!(s, 200, "bearer API clients still work after a fresh login");

    // --- five failed sign-ins lock that email; the sixth attempt returns 429
    let email = "locked-out@example.test";
    for i in 0..4 {
        let (s, _) = post(&http, &format!("{}/api/auth/login", srv.admin), None, json!({"email": email, "password": "wrong-password"})).await;
        assert_eq!(s, 401, "attempt {i} should be rejected as bad credentials");
    }
    let (s, _) = post(&http, &format!("{}/api/auth/login", srv.admin), None, json!({"email": email, "password": "wrong-password"})).await;
    assert_eq!(s, 429, "fifth failure locks the email");
    let (s, v) = post(&http, &format!("{}/api/auth/login", srv.admin), None, json!({"email": email, "password": "wrong-password"})).await;
    assert_eq!(s, 429, "locked email stays blocked: {v}");
    // A different account is not affected by that lock.
    let (s, _) = post(&http, &format!("{}/api/auth/login", srv.admin), None, json!({"email": "owner@example.test", "password": "Owner-Password-123!"})).await;
    assert_eq!(s, 200, "other accounts are not locked by one email's failures");
}

#[tokio::test]
async fn fleet_totp_mfa_setup_login_and_disable() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv = start_server().await;
    let http = admin_http(&srv.ca_pem);
    let now_secs = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let token = login(&http, &srv.admin, "owner@example.test", "Owner-Password-123!").await;
    let (s, me) = get(&http, &format!("{}/api/me", srv.admin), Some(&token)).await;
    assert_eq!(s, 200);
    assert_eq!(me["mfa_enabled"], false, "MFA starts disabled: {me}");

    // --- start setup: secret and otpauth URL come back once, MFA is still disabled
    let (s, setup) = post(&http, &format!("{}/api/me/mfa/setup", srv.admin), Some(&token), json!({})).await;
    assert_eq!(s, 200, "setup failed: {setup}");
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert_eq!(secret.len(), 32, "base32 secret: {secret}");
    assert!(setup["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/GuardPilot%20Fleet:owner%40example.test?"));
    let (s, _) = post(&http, &format!("{}/api/me/mfa/enable", srv.admin), Some(&token), json!({"code": "abcdef"})).await;
    assert_eq!(s, 400, "a malformed code must not enable MFA");
    let (s, me) = get(&http, &format!("{}/api/me", srv.admin), Some(&token)).await;
    assert_eq!(me["mfa_enabled"], false, "MFA stays off after a bad code: {s} {me}");

    // --- enable with a valid code
    let code = guardpilot_fleet_server::mfa::totp(&secret, now_secs()).unwrap();
    let (s, v) = post(&http, &format!("{}/api/me/mfa/enable", srv.admin), Some(&token), json!({"code": code})).await;
    assert_eq!(s, 200, "enable failed: {v}");
    assert_eq!(v["mfa_enabled"], true);
    let (s, me) = get(&http, &format!("{}/api/me", srv.admin), Some(&token)).await;
    assert_eq!(s, 200);
    assert_eq!(me["mfa_enabled"], true, "me reports MFA enabled: {me}");

    // --- password alone is not enough; no session or cookie is issued
    let resp = http.post(format!("{}/api/auth/login", srv.admin))
        .json(&json!({"email": "owner@example.test", "password": "Owner-Password-123!"}))
        .send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    assert!(resp.headers().get("set-cookie").is_none(), "no cookie without the second factor");
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["mfa_required"], true, "login says MFA is required: {v}");
    assert!(v.get("token").is_none(), "no token without the second factor");
    // A wrong code is rejected and does not lock the account.
    let (s, v) = post(&http, &format!("{}/api/auth/login", srv.admin), None, json!({"email": "owner@example.test", "password": "Owner-Password-123!", "code": "abcdef"})).await;
    assert_eq!(s, 401, "wrong code must fail: {v}");
    assert_eq!(v["mfa_required"], true);
    // Correct code logs in normally (cookie + token).
    let code = guardpilot_fleet_server::mfa::totp(&secret, now_secs()).unwrap();
    let resp = http.post(format!("{}/api/auth/login", srv.admin))
        .json(&json!({"email": "owner@example.test", "password": "Owner-Password-123!", "code": code}))
        .send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp.headers().get("set-cookie").is_some(), "cookie is set after full login");
    let v: Value = resp.json().await.unwrap();
    let mfa_token = v["token"].as_str().unwrap().to_string();
    let (s, _) = get(&http, &format!("{}/api/me", srv.admin), Some(&mfa_token)).await;
    assert_eq!(s, 200);

    // --- disable needs both the password and a valid code
    let (s, _) = post(&http, &format!("{}/api/me/mfa/disable", srv.admin), Some(&mfa_token), json!({"password": "wrong-password", "code": code})).await;
    assert_eq!(s, 400, "wrong password must not disable MFA");
    let code = guardpilot_fleet_server::mfa::totp(&secret, now_secs()).unwrap();
    let (s, v) = post(&http, &format!("{}/api/me/mfa/disable", srv.admin), Some(&mfa_token), json!({"password": "Owner-Password-123!", "code": code})).await;
    assert_eq!(s, 200, "disable failed: {v}");
    assert_eq!(v["mfa_enabled"], false);
    // Password-only login works again, and the old secret is gone (new setup gives a new secret).
    let _ = login(&http, &srv.admin, "owner@example.test", "Owner-Password-123!").await;
    let (s, setup2) = post(&http, &format!("{}/api/me/mfa/setup", srv.admin), Some(&mfa_token), json!({})).await;
    assert_eq!(s, 200, "setup after disable: {setup2}");
    assert_ne!(setup2["secret"].as_str().unwrap(), secret, "a fresh secret is generated");
    let (s, me) = get(&http, &format!("{}/api/me", srv.admin), Some(&mfa_token)).await;
    assert_eq!(s, 200);
    assert_eq!(me["mfa_enabled"], false, "a pending secret does not enable MFA");
}
