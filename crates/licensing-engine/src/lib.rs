//! Offline-capable product licensing and entitlements.
//!
//! Licenses are small Ed25519-signed JSON documents. No account, server call or online check is
//! required. If a license is missing, invalid or expired the product falls back to its free
//! baseline; a licensing failure never disables core local protection or hides critical findings.
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const LICENSE_FORMAT: &str = "guardpilot-license-v1";
/// Development/vendor public key. Replace with the production vendor key before selling licenses.
/// The matching private key is not part of this repository.
pub const LICENSE_PUBLIC_KEY_HEX: &str = "b18656e1a3b961de040306c91111f85c65bfeee1e3c043cb1aeb046ffa2e0b95";

pub const PRODUCT_HOME: &str = "home";
pub const PRODUCT_ADVANCED: &str = "advanced";
pub const PRODUCT_FLEET: &str = "fleet";

pub const EDITION_FREE: &str = "free";
pub const EDITION_PREMIUM: &str = "premium";
pub const EDITION_ADVANCED: &str = "advanced";
pub const EDITION_FLEET: &str = "fleet";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LicenseLimits {
    #[serde(default)]
    pub retention_days: Option<u32>,
    /// 0 or absent means no device limit.
    #[serde(default)]
    pub max_devices: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LicenseDocument {
    pub format: String,
    pub license_id: String,
    pub product: String,
    pub edition: String,
    #[serde(default)]
    pub subject: String,
    pub issued_at: i64,
    /// Unix epoch milliseconds; `None` means no fixed expiry.
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub limits: LicenseLimits,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LicenseStatus {
    pub product: String,
    pub edition: String,
    pub license_id: Option<String>,
    pub subject: Option<String>,
    pub valid: bool,
    pub expired: bool,
    pub expires_at: Option<i64>,
    pub reason: String,
    pub features: Vec<String>,
    pub limits: LicenseLimits,
    pub verified_offline: bool,
}

/// Entitlements for Home. Free keeps all critical detection, monitoring and protection features.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HomeEntitlements {
    pub edition: String,
    pub max_retention_days: u32,
    pub allowed_report_kinds: Vec<String>,
    pub local_ai_available: bool,
    pub extended_insights: bool,
    pub critical_alerts_always_on: bool,
    pub protection_actions_always_on: bool,
}

pub const ALL_REPORT_KINDS: [&str; 9] = [
    "daily_activity", "weekly_summary", "monthly_summary", "network_activity", "threat_detections",
    "application_security", "vulnerability_findings", "file_integrity", "remediation_history",
];
pub const FREE_REPORT_KINDS: [&str; 5] = [
    "daily_activity", "threat_detections", "network_activity", "file_integrity", "remediation_history",
];

pub fn default_public_key_hex() -> &'static str { LICENSE_PUBLIC_KEY_HEX }

fn canonical_signing_bytes(doc: &LicenseDocument) -> Result<Vec<u8>, String> {
    // Rebuild the signed subset so unknown fields cannot change the signed meaning.
    let unsigned = serde_json::json!({
        "format": doc.format,
        "license_id": doc.license_id,
        "product": doc.product,
        "edition": doc.edition,
        "subject": doc.subject,
        "issued_at": doc.issued_at,
        "expires_at": doc.expires_at,
        "features": doc.features,
        "limits": doc.limits,
    });
    let mut sorted = String::new();
    sorted.push_str(LICENSE_FORMAT);
    sorted.push('\n');
    sorted.push_str(&canonical_json(&unsigned)?);
    Ok(sorted.into_bytes())
}

fn canonical_json(value: &serde_json::Value) -> Result<String, String> {
    fn canon(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys { out.insert(k.clone(), canon(&m[k])); }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(a) => serde_json::Value::Array(a.iter().map(canon).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&canon(value)).map_err(|e| e.to_string())
}

fn parse_key(hex_key: Option<&str>) -> Result<VerifyingKey, String> {
    let value = hex_key.unwrap_or(LICENSE_PUBLIC_KEY_HEX).trim();
    let bytes = hex::decode(value).map_err(|_| "The license public key is not valid hex.".to_string())?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "The license public key must be 32 bytes.".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "The license public key is not a valid Ed25519 key.".to_string())
}

/// Sign a license document. Used by tests and vendor tooling; the private key stays outside the repository.
pub fn sign_license(mut doc: LicenseDocument, signing_key: &SigningKey) -> Result<String, String> {
    doc.format = LICENSE_FORMAT.to_string();
    doc.signature.clear();
    let bytes = canonical_signing_bytes(&doc)?;
    doc.signature = base64::engine::general_purpose::STANDARD.encode(signing_key.sign(&bytes).to_bytes());
    serde_json::to_string(&doc).map_err(|e| e.to_string())
}

/// Verify a license offline. Returns a status even when invalid; `valid == false` explains why.
pub fn verify_license(raw_json: &str, public_key_hex: Option<&str>, product: &str, now: i64) -> LicenseStatus {
    let base = |edition: &str, reason: &str| LicenseStatus {
        product: product.to_string(), edition: edition.to_string(), license_id: None, subject: None,
        valid: false, expired: false, expires_at: None, reason: reason.to_string(), features: vec![],
        limits: LicenseLimits { retention_days: None, max_devices: None }, verified_offline: true,
    };
    let doc: LicenseDocument = match serde_json::from_str(raw_json) {
        Ok(d) => d,
        Err(_) => return base(EDITION_FREE, "The license text is not valid JSON in the GuardPilot license format."),
    };
    if doc.format != LICENSE_FORMAT {
        return base(EDITION_FREE, "This file is not a GuardPilot license (format must be guardpilot-license-v1).");
    }
    let key = match parse_key(public_key_hex) {
        Ok(k) => k,
        Err(e) => return base(EDITION_FREE, &e),
    };
    let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(doc.signature.trim()) {
        Ok(b) if b.len() == 64 => b,
        _ => return base(EDITION_FREE, "The license signature is missing or malformed."),
    };
    let sig = Signature::from_slice(&sig_bytes).expect("length checked");
    let signed = match canonical_signing_bytes(&doc) { Ok(b) => b, Err(e) => return base(EDITION_FREE, &e) };
    if key.verify(&signed, &sig).is_err() {
        return base(EDITION_FREE, "The license signature is not valid for this GuardPilot license key.");
    }
    if doc.product != product {
        return base(EDITION_FREE, &format!("This license is for GuardPilot {} and cannot activate this product.", doc.product));
    }
    if doc.issued_at > now + 86_400_000 {
        return base(EDITION_FREE, "This license is not valid yet (issued in the future).");
    }
    let expired = doc.expires_at.map(|e| now > e).unwrap_or(false);
    let status = LicenseStatus {
        product: doc.product.clone(), edition: doc.edition.clone(), license_id: Some(doc.license_id.clone()),
        subject: if doc.subject.is_empty() { None } else { Some(doc.subject.clone()) },
        valid: !expired, expired, expires_at: doc.expires_at, reason: if expired {
            "The license has expired. Premium features are off and the free plan stays active.".to_string()
        } else { "License verified offline.".to_string() },
        features: doc.features.clone(), limits: doc.limits.clone(), verified_offline: true,
    };
    status
}

/// Status for a product with no license installed.
pub fn free_status(product: &str, reason: &str) -> LicenseStatus {
    LicenseStatus {
        product: product.to_string(), edition: if product == PRODUCT_HOME { EDITION_FREE.to_string() } else if product == PRODUCT_ADVANCED { "trial".into() } else { "community".into() },
        license_id: None, subject: None, valid: product != PRODUCT_HOME, expired: false, expires_at: None,
        reason: reason.to_string(), features: vec![], limits: LicenseLimits { retention_days: None, max_devices: None }, verified_offline: true,
    }
}

pub fn home_entitlements(status: &LicenseStatus) -> HomeEntitlements {
    let premium = status.product == PRODUCT_HOME && status.valid && status.edition == EDITION_PREMIUM;
    if premium {
        HomeEntitlements {
            edition: EDITION_PREMIUM.into(),
            max_retention_days: status.limits.retention_days.unwrap_or(365).max(1),
            allowed_report_kinds: ALL_REPORT_KINDS.iter().map(|s| s.to_string()).collect(),
            local_ai_available: true, extended_insights: true, critical_alerts_always_on: true, protection_actions_always_on: true,
        }
    } else {
        HomeEntitlements {
            edition: EDITION_FREE.into(),
            max_retention_days: 7,
            allowed_report_kinds: FREE_REPORT_KINDS.iter().map(|s| s.to_string()).collect(),
            local_ai_available: false, extended_insights: false, critical_alerts_always_on: true, protection_actions_always_on: true,
        }
    }
}

pub fn key_fingerprint(public_key_hex: Option<&str>) -> String {
    let key = public_key_hex.unwrap_or(LICENSE_PUBLIC_KEY_HEX);
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        // Deterministic test key; never used for real licenses.
        SigningKey::from_bytes(&[7u8; 32])
    }
    fn pubhex() -> String { hex::encode(key().verifying_key().to_bytes()) }

    fn doc(edition: &str, expires_at: Option<i64>) -> LicenseDocument {
        LicenseDocument {
            format: LICENSE_FORMAT.into(), license_id: "lic-test-1".into(), product: PRODUCT_HOME.into(),
            edition: edition.into(), subject: "Test User".into(), issued_at: 1_000, expires_at,
            features: vec!["local_ai".into()], limits: LicenseLimits { retention_days: Some(90), max_devices: None },
            signature: String::new(),
        }
    }

    #[test]
    fn valid_premium_license_unlocks_premium_and_keeps_free_basics() {
        let raw = sign_license(doc(EDITION_PREMIUM, Some(10_000)), &key()).unwrap();
        let st = verify_license(&raw, Some(&pubhex()), PRODUCT_HOME, 5_000);
        assert!(st.valid && !st.expired);
        let e = home_entitlements(&st);
        assert_eq!(e.edition, "premium");
        assert_eq!(e.max_retention_days, 90);
        assert!(e.local_ai_available);
        assert_eq!(e.allowed_report_kinds.len(), ALL_REPORT_KINDS.len());
        assert!(e.critical_alerts_always_on && e.protection_actions_always_on);
    }

    #[test]
    fn expired_license_falls_back_to_free_without_disabling_critical_protection() {
        let raw = sign_license(doc(EDITION_PREMIUM, Some(2_000)), &key()).unwrap();
        let st = verify_license(&raw, Some(&pubhex()), PRODUCT_HOME, 5_000);
        assert!(!st.valid && st.expired);
        let e = home_entitlements(&st);
        assert_eq!(e.edition, "free");
        assert_eq!(e.max_retention_days, 7);
        assert!(e.critical_alerts_always_on && e.protection_actions_always_on);
        assert!(!e.allowed_report_kinds.contains(&"monthly_summary".to_string()));
        assert!(e.allowed_report_kinds.contains(&"threat_detections".to_string()));
    }

    #[test]
    fn tampered_or_wrong_key_or_wrong_product_is_rejected() {
        let raw = sign_license(doc(EDITION_PREMIUM, None), &key()).unwrap();
        let tampered = raw.replace("Test User", "Other User");
        assert!(!verify_license(&tampered, Some(&pubhex()), PRODUCT_HOME, 5_000).valid);
        let wrong = SigningKey::from_bytes(&[9u8; 32]);
        let st = verify_license(&raw, Some(&hex::encode(wrong.verifying_key().to_bytes())), PRODUCT_HOME, 5_000);
        assert!(!st.valid);
        let st = verify_license(&raw, Some(&pubhex()), PRODUCT_ADVANCED, 5_000);
        assert!(!st.valid);
        assert!(!verify_license("not json", Some(&pubhex()), PRODUCT_HOME, 5_000).valid);
    }

    #[test]
    fn missing_license_means_free_home_status() {
        let st = free_status(PRODUCT_HOME, "No license installed.");
        assert!(!st.valid);
        let e = home_entitlements(&st);
        assert_eq!(e.edition, "free");
        assert!(e.critical_alerts_always_on);
    }
}
