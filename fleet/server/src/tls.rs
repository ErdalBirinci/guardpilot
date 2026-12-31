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

fn server_params(hostnames: &[String]) -> Result<CertificateParams, String> {
    let mut sans: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    for h in hostnames { if !h.trim().is_empty() { sans.push(h.trim().to_string()); } }
    let mut p = CertificateParams::new(sans).map_err(|e| e.to_string())?;
    p.distinguished_name.push(DnType::OrganizationName, "GuardPilot Fleet");
    p.distinguished_name.push(DnType::CommonName, "GuardPilot Fleet Server");
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.not_after = rcgen::date_time_ymd(2035, 1, 1);
    Ok(p)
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
pub fn load_or_create(dir: &Path, hostnames: &[String]) -> Result<ServerIdentity, String> {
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
    let ca_cert_pem = std::fs::read_to_string(&ca_cert_path).map_err(|e| e.to_string())?;
    let ca_key_pem = std::fs::read_to_string(&ca_key_path).map_err(|e| e.to_string())?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(|e| format!("Stored CA key is not valid: {e}"))?;
    // Load the persisted CA parameters as the issuer handle. The saved CA PEM is what agents trust;
    // this handle only supplies issuer identity/key-usage fields for signing.
    let ca_params = CertificateParams::from_ca_cert_pem(&ca_cert_pem).map_err(|e| format!("Stored CA certificate is not valid: {e}"))?;
    let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| e.to_string())?;
    let ca = CaMaterial { cert: ca_cert, key: ca_key, cert_pem: ca_cert_pem, key_pem: ca_key_pem };
    let (server_cert_pem, server_key_pem) = if srv_cert_path.exists() && srv_key_path.exists() {
        (std::fs::read_to_string(&srv_cert_path).map_err(|e| e.to_string())?, std::fs::read_to_string(&srv_key_path).map_err(|e| e.to_string())?)
    } else {
        let params = server_params(hostnames)?;
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = params.signed_by(&key, &ca.cert, &ca.key).map_err(|e| format!("Could not sign server certificate: {e}"))?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        write_secret(&srv_cert_path, &cert_pem)?;
        write_secret(&srv_key_path, &key_pem)?;
        (cert_pem, key_pem)
    };
    Ok(ServerIdentity { ca, server_cert_pem, server_key_pem })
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
