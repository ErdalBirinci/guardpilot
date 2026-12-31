//! Fleet server TLS material: a private CA, the server certificate, and client certificate
//! signing for agent enrollment and rotation. Nothing here is shared or committed.
use rcgen::{BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const CERT_VALIDITY_DAYS: i64 = 365;

pub struct CaMaterial {
    pub cert: Certificate,
    pub key: KeyPair,
    pub cert_pem: String,
    pub key_pem: String,
}


pub struct ServerIdentity {
    pub ca: CaMaterial,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

fn ca_params() -> Result<CertificateParams, String> {
    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(DnType::OrganizationName, "GuardPilot Fleet");
    p.distinguished_name.push(DnType::CommonName, "GuardPilot Fleet Root CA");
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    Ok(p)
}

/// Set `not_before` to today and `not_after` to today plus `validity_days` (UTC dates, as rcgen needs).
fn set_validity(p: &mut CertificateParams, validity_days: i64) {
    let now = chrono::Utc::now();
    let expiry = now + chrono::Duration::days(validity_days);
    let ymd = |d: chrono::DateTime<chrono::Utc>| rcgen::date_time_ymd(
        d.format("%Y").to_string().parse().unwrap_or(2035),
        d.format("%m").to_string().parse().unwrap_or(1),
        d.format("%d").to_string().parse().unwrap_or(1),
    );
    p.not_before = ymd(now);
    p.not_after = ymd(expiry);
}

fn server_params(hostnames: &[String], validity_days: i64) -> Result<CertificateParams, String> {
    let mut sans: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    for h in hostnames { if !h.trim().is_empty() { sans.push(h.trim().to_string()); } }
    let mut p = CertificateParams::new(sans).map_err(|e| e.to_string())?;
    p.distinguished_name.push(DnType::OrganizationName, "GuardPilot Fleet");
    p.distinguished_name.push(DnType::CommonName, "GuardPilot Fleet Server");
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    set_validity(&mut p, validity_days);
    Ok(p)
}

/// Sign a new server certificate (hostnames, CERT_VALIDITY_DAYS) with the existing CA.
fn new_server_cert(ca: &CaMaterial, hostnames: &[String]) -> Result<(String, String), String> {
    let params = server_params(hostnames, CERT_VALIDITY_DAYS)?;
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.signed_by(&key, &ca.cert, &ca.key).map_err(|e| format!("Could not sign server certificate: {e}"))?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Read the `notAfter` time of the first certificate in a PEM string, in Unix milliseconds.
pub fn cert_not_after_ms(cert_pem: &str) -> Result<i64, String> {
    let der = pem_to_der(cert_pem)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).map_err(|e| format!("Server certificate is not valid X.509: {e}"))?;
    Ok(parsed.validity().not_after.timestamp() * 1000)
}

/// True when the certificate expires inside the renewal window (or is already expired).
pub fn needs_renewal(not_after_ms: i64, now_ms: i64, renew_days: i64) -> bool {
    not_after_ms - now_ms <= renew_days.max(0) * 86_400_000
}

fn load_ca(dir: &Path) -> Result<CaMaterial, String> {
    let ca_cert_pem = std::fs::read_to_string(dir.join("ca-cert.pem")).map_err(|e| format!("Could not read CA certificate: {e}"))?;
    let ca_key_pem = std::fs::read_to_string(dir.join("ca-key.pem")).map_err(|e| format!("Could not read CA key: {e}"))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(|e| format!("Stored CA key is not valid: {e}"))?;
    // Load the persisted CA parameters as the issuer handle. The saved CA PEM is what agents trust;
    // this handle only supplies issuer identity/key-usage fields for signing.
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem).map_err(|e| format!("Stored CA certificate is not valid: {e}"))?;
    let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| e.to_string())?;
    Ok(CaMaterial { cert: ca_cert, key: ca_key, cert_pem: ca_cert_pem, key_pem: ca_key_pem })
}

/// Renew the server certificate files in `dir` when they are missing, unreadable or inside the
/// renewal window. Uses the existing CA and never replaces it. Returns true when files changed.
/// A running server keeps serving the old certificate until it is restarted.
pub fn renew_server_files_if_needed(dir: &Path, hostnames: &[String], renew_days: i64, now_ms: i64) -> Result<bool, String> {
    let cert_path = dir.join("server-cert.pem");
    let key_path = dir.join("server-key.pem");
    let existing = std::fs::read_to_string(&cert_path).ok().filter(|_| key_path.exists());
    let needs = match &existing {
        Some(pem) => match cert_not_after_ms(pem) {
            Ok(not_after) => needs_renewal(not_after, now_ms, renew_days),
            Err(_) => true,
        },
        None => true,
    };
    if !needs { return Ok(false); }
    // Only renew when the CA already exists; first start is handled by load_or_create.
    if !(dir.join("ca-cert.pem").exists() && dir.join("ca-key.pem").exists()) { return Ok(false); }
    let ca = load_ca(dir)?;
    let (cert_pem, key_pem) = new_server_cert(&ca, hostnames)?;
    write_secret(&cert_path, &cert_pem)?;
    write_secret(&key_path, &key_pem)?;
    Ok(true)
}

fn client_params(cn: &str, not_after_days: i64) -> Result<CertificateParams, String> {
    if cn.is_empty() || cn.len() > 128 || !cn.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("Device id is not valid for a certificate common name.".into());
    }
    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    p.distinguished_name.push(DnType::OrganizationName, "GuardPilot Fleet");
    p.distinguished_name.push(DnType::CommonName, cn);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let now = chrono::Utc::now();
    let expiry = now + chrono::Duration::days(not_after_days);
    p.not_before = rcgen::date_time_ymd(now.format("%Y").to_string().parse().unwrap_or(2025), now.format("%m").to_string().parse().unwrap_or(1), now.format("%d").to_string().parse().unwrap_or(1));
    p.not_after = rcgen::date_time_ymd(expiry.format("%Y").to_string().parse().unwrap_or(2035), expiry.format("%m").to_string().parse().unwrap_or(1), expiry.format("%d").to_string().parse().unwrap_or(1));
    Ok(p)
}

/// Load existing CA and server identity from `dir`, or create them on first start.
/// An existing server certificate that is inside the renewal window (30 days) is replaced with a
/// new one signed by the same CA.
pub fn load_or_create(dir: &Path, hostnames: &[String]) -> Result<ServerIdentity, String> {
    Ok(load_or_create_with_renewal(dir, hostnames, DEFAULT_RENEW_DAYS)?.0)
}

pub const DEFAULT_RENEW_DAYS: i64 = 30;

/// Same as `load_or_create`, with an explicit renewal window. Returns the identity and whether the
/// server certificate was (re)generated on this call.
pub fn load_or_create_with_renewal(dir: &Path, hostnames: &[String], renew_days: i64) -> Result<(ServerIdentity, bool), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not create Fleet data directory: {e}"))?;
    let ca_cert_path = dir.join("ca-cert.pem");
    let ca_key_path = dir.join("ca-key.pem");
    let srv_cert_path = dir.join("server-cert.pem");
    let srv_key_path = dir.join("server-key.pem");
    if !(ca_cert_path.exists() && ca_key_path.exists()) {
        let params = ca_params()?;
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        write_secret(&ca_cert_path, &cert.pem())?;
        write_secret(&ca_key_path, &key.serialize_pem())?;
    }
    let ca = load_ca(dir)?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let existing_cert = if srv_cert_path.exists() && srv_key_path.exists() {
        std::fs::read_to_string(&srv_cert_path).ok()
    } else { None };
    let (server_cert_pem, server_key_pem, generated) = match existing_cert {
        Some(pem) if cert_not_after_ms(&pem).map(|na| !needs_renewal(na, now_ms, renew_days)).unwrap_or(false) => {
            let key_pem = std::fs::read_to_string(&srv_key_path).map_err(|e| e.to_string())?;
            (pem, key_pem, false)
        }
        _ => {
            let (cert_pem, key_pem) = new_server_cert(&ca, hostnames)?;
            write_secret(&srv_cert_path, &cert_pem)?;
            write_secret(&srv_key_path, &key_pem)?;
            (cert_pem, key_pem, true)
        }
    };
    Ok((ServerIdentity { ca, server_cert_pem, server_key_pem }, generated))
}

fn write_secret(path: &PathBuf, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Sign an agent CSR. The certificate CN is always the server-chosen device id.
pub fn sign_agent_csr(ca: &CaMaterial, device_id: &str, csr_pem: &str, validity_days: i64) -> Result<(String, String, String, i64), String> {
    if csr_pem.len() > 20_000 { return Err("CSR is too large.".into()); }
    let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(|_| "The certificate request (CSR) is not valid PEM.".to_string())?;
    // Keep only the agent's public key from the CSR. Subject, key usage and validity are chosen by
    // the server, so a device cannot request a different identity or longer lifetime.
    let signed_request = CertificateSigningRequestParams { params: client_params(device_id, validity_days)?, public_key: csr.public_key };
    let cert = signed_request.signed_by(&ca.cert, &ca.key).map_err(|e| format!("Could not sign agent certificate: {e}"))?;
    let not_after = chrono::Utc::now().timestamp_millis() + validity_days * 86_400_000;
    Ok((cert.pem(), ca.cert_pem.clone(), fingerprint_of_pem(&cert.pem())?, not_after))
}

/// SHA-256 fingerprint of a PEM certificate, lowercase hex.
pub fn fingerprint_of_pem(pem: &str) -> Result<String, String> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    let cert = certs.first().ok_or("No certificate found in PEM.")?;
    Ok(hex::encode(Sha256::digest(cert.as_ref())))
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    certs.into_iter().next().map(|c| c.as_ref().to_vec()).ok_or("No certificate found in PEM.".into())
}

fn key_to_der(pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    match rustls_pemfile::private_key(&mut reader).map_err(|e| e.to_string())? {
        Some(k) => Ok(k),
        None => Err("No private key found in PEM.".into()),
    }
}

fn server_config_from_pem(cert_chain_pem: &str, key_pem: &str, ca_pem: Option<&str>) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::Cursor::new(cert_chain_pem.as_bytes()))
        .collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    if certs.is_empty() { return Err("Server certificate chain is empty.".into()); }
    let key: PrivateKeyDer<'static> = key_to_der(key_pem)?;
    let builder = rustls::ServerConfig::builder();
    let cfg = if let Some(ca) = ca_pem {
        let ca_der = CertificateDer::from(pem_to_der(ca)?);
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).map_err(|e| format!("CA certificate rejected: {e}"))?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build().map_err(|e| e.to_string())?;
        builder.with_client_cert_verifier(verifier).with_single_cert(certs, key).map_err(|e| e.to_string())?
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key).map_err(|e| e.to_string())?
    };
    Ok(Arc::new(cfg))
}

/// Rustls config for the admin listener: server authentication only.
pub fn admin_tls_config(id: &ServerIdentity) -> Result<Arc<rustls::ServerConfig>, String> {
    server_config_from_pem(&id.server_cert_pem, &id.server_key_pem, None)
}

/// Rustls config for the agent listener: clients must present a certificate signed by the Fleet CA.
pub fn agent_tls_config(id: &ServerIdentity) -> Result<Arc<rustls::ServerConfig>, String> {
    server_config_from_pem(&id.server_cert_pem, &id.server_key_pem, Some(&id.ca.cert_pem))
}

/// Extract the client certificate CN and SHA-256 fingerprint from a verified TLS connection.
pub fn peer_identity(certs: Option<&[CertificateDer<'static>]>) -> Option<(String, String)> {
    let cert = certs?.first()?;
    let fp = hex::encode(Sha256::digest(cert.as_ref()));
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let cn = parsed.subject().iter_common_name().next()?.as_str().ok()?.to_string();
    Some((cn, fp))
}

#[allow(dead_code)]
fn _unused_key(_k: PrivatePkcs8KeyDer<'static>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_tls_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guardpilot-fleet-tls-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn renewal_window_logic() {
        let day = 86_400_000i64;
        let now = 1_800_000_000_000i64;
        assert!(needs_renewal(now + 29 * day, now, 30));
        assert!(needs_renewal(now + 30 * day, now, 30));
        assert!(needs_renewal(now - day, now, 30), "already expired certificates need renewal");
        assert!(!needs_renewal(now + 31 * day, now, 30));
        assert!(needs_renewal(now, now, 0), "zero window still renews expired certificates");
        assert!(!needs_renewal(now + day, now, 0));
    }

    #[test]
    fn renewal_replaces_server_cert_but_keeps_ca() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = temp_tls_dir("renew");
        let hosts = vec!["fleet.example.test".to_string()];
        let (first, generated) = load_or_create_with_renewal(&dir, &hosts, 30).unwrap();
        assert!(generated, "first start creates the server certificate");
        let ca_cert_before = std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap();
        let ca_key_before = std::fs::read_to_string(dir.join("ca-key.pem")).unwrap();
        let ca_fp_before = fingerprint_of_pem(&ca_cert_before).unwrap();
        let not_after_first = cert_not_after_ms(&first.server_cert_pem).unwrap();
        let now = chrono::Utc::now().timestamp_millis();
        assert!(not_after_first > now + 300 * 86_400_000, "new server cert lives about a year");
        assert!(!needs_renewal(not_after_first, now, DEFAULT_RENEW_DAYS));

        // Inside a normal window nothing changes.
        let (same, generated_again) = load_or_create_with_renewal(&dir, &hosts, 30).unwrap();
        assert!(!generated_again);
        assert_eq!(same.server_cert_pem, first.server_cert_pem);

        // A large renewal window forces renewal at startup.
        let (renewed, generated_third) = load_or_create_with_renewal(&dir, &hosts, 400).unwrap();
        assert!(generated_third, "certificate inside the window is replaced");
        assert_ne!(renewed.server_cert_pem, first.server_cert_pem);
        assert_eq!(std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap(), ca_cert_before, "CA certificate must not change");
        assert_eq!(std::fs::read_to_string(dir.join("ca-key.pem")).unwrap(), ca_key_before, "CA key must not change");
        assert_eq!(fingerprint_of_pem(&renewed.ca.cert_pem).unwrap(), ca_fp_before);
        let renewed_na = cert_not_after_ms(&renewed.server_cert_pem).unwrap();
        assert!(renewed_na > chrono::Utc::now().timestamp_millis() + 300 * 86_400_000);
        // The renewed certificate still builds valid rustls configs for both listeners.
        admin_tls_config(&renewed).unwrap();
        agent_tls_config(&renewed).unwrap();

        // The background check helper renews a cert that is in its window, then reports no change.
        let changed = renew_server_files_if_needed(&dir, &hosts, 400, chrono::Utc::now().timestamp_millis()).unwrap();
        assert!(changed);
        let renewed_pem = std::fs::read_to_string(dir.join("server-cert.pem")).unwrap();
        assert!(cert_not_after_ms(&renewed_pem).unwrap() > chrono::Utc::now().timestamp_millis() + 300 * 86_400_000);
        let changed_again = renew_server_files_if_needed(&dir, &hosts, 30, chrono::Utc::now().timestamp_millis()).unwrap();
        assert!(!changed_again);
        assert_eq!(std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap(), ca_cert_before);

        // A directory without a CA is left alone by the renewal helper.
        let empty = temp_tls_dir("noca");
        assert!(!renew_server_files_if_needed(&empty, &hosts, 30, chrono::Utc::now().timestamp_millis()).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn broken_server_cert_is_replaced() {
        let dir = temp_tls_dir("broken");
        let hosts: Vec<String> = vec![];
        load_or_create_with_renewal(&dir, &hosts, 30).unwrap();
        std::fs::write(dir.join("server-cert.pem"), "not a certificate").unwrap();
        let (id, generated) = load_or_create_with_renewal(&dir, &hosts, 30).unwrap();
        assert!(generated);
        assert!(cert_not_after_ms(&id.server_cert_pem).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
