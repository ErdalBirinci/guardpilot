//! Offline Home licensing helper.
//!
//! The free plan keeps every detection, monitor and protection action. Premium licenses only
//! unlock convenience features (longer history retention and extra report types). A missing,
//! invalid or expired license falls back to the free plan and never disables critical alerts or
//! protection actions.
use crate::state::{now_ms, AppState};
use guardpilot_licensing_engine as lic;
use guardpilot_licensing_engine::{HomeEntitlements, LicenseStatus};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseInfo {
    pub status: LicenseStatus,
    pub entitlements: HomeEntitlements,
    pub license_path: String,
    pub installed: bool,
    pub public_key_fingerprint: String,
}

pub fn license_path(state: &AppState) -> PathBuf {
    state.data_dir.join("license.json")
}

/// Verify license text offline. `None` means no license file is installed.
pub fn status_from_text(raw: Option<&str>, public_key_hex: Option<&str>, now: i64) -> LicenseStatus {
    match raw {
        Some(text) => lic::verify_license(text, public_key_hex, lic::PRODUCT_HOME, now),
        None => lic::free_status(lic::PRODUCT_HOME, "No license installed. The free plan is active."),
    }
}

pub fn read_status(state: &AppState) -> LicenseStatus {
    let raw = std::fs::read_to_string(license_path(state)).ok();
    status_from_text(raw.as_deref(), None, now_ms())
}

pub fn entitlements(state: &AppState) -> HomeEntitlements {
    lic::home_entitlements(&read_status(state))
}

pub fn info(state: &AppState) -> LicenseInfo {
    let path = license_path(state);
    let status = read_status(state);
    let entitlements = lic::home_entitlements(&status);
    LicenseInfo {
        status,
        entitlements,
        installed: path.exists(),
        license_path: path.to_string_lossy().to_string(),
        public_key_fingerprint: lic::key_fingerprint(None),
    }
}

/// Report kinds included in the free plan, for user-facing messages.
pub fn free_report_kinds() -> Vec<String> {
    lic::FREE_REPORT_KINDS.iter().map(|s| s.to_string()).collect()
}

/// True when the plan allows this report kind. Critical findings stay visible in the free
/// "threat_detections" report, which is always included in the free report list.
pub fn report_kind_allowed(ent: &HomeEntitlements, kind: &str) -> bool {
    ent.allowed_report_kinds.iter().any(|k| k == kind)
}

/// The number of days history is actually kept: the requested value, capped by the plan limit.
pub fn effective_retention_days(requested: u32, ent: &HomeEntitlements) -> u32 {
    requested.clamp(1, ent.max_retention_days.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardpilot_licensing_engine::{sign_license, LicenseDocument, LicenseLimits, EDITION_PREMIUM};

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }
    fn pub_hex() -> String {
        hex::encode(test_key().verifying_key().to_bytes())
    }
    fn premium(expires_at: Option<i64>) -> String {
        let doc = LicenseDocument {
            format: lic::LICENSE_FORMAT.into(),
            license_id: "lic-home-test".into(),
            product: lic::PRODUCT_HOME.into(),
            edition: EDITION_PREMIUM.into(),
            subject: "Test User".into(),
            issued_at: 1_000,
            expires_at,
            features: vec![],
            limits: LicenseLimits { retention_days: Some(90), max_devices: None },
            signature: String::new(),
        };
        sign_license(doc, &test_key()).unwrap()
    }

    #[test]
    fn free_plan_keeps_detection_and_actions_and_allows_core_reports() {
        let st = status_from_text(None, None, 5_000);
        let ent = lic::home_entitlements(&st);
        assert_eq!(ent.edition, "free");
        assert!(ent.critical_alerts_always_on && ent.protection_actions_always_on);
        assert_eq!(effective_retention_days(30, &ent), 7);
        assert!(report_kind_allowed(&ent, "threat_detections"));
        assert!(report_kind_allowed(&ent, "file_integrity"));
        assert!(report_kind_allowed(&ent, "network_activity"));
        assert!(!report_kind_allowed(&ent, "monthly_summary"));
        assert!(!report_kind_allowed(&ent, "application_security"));
    }

    #[test]
    fn invalid_or_expired_license_falls_back_to_free_without_losing_protection() {
        for (raw, now) in [("not a license".to_string(), 5_000), (premium(Some(2_000)), 5_000)] {
            let st = status_from_text(Some(&raw), Some(&pub_hex()), now);
            assert!(!st.valid);
            let ent = lic::home_entitlements(&st);
            assert_eq!(ent.edition, "free");
            assert!(ent.critical_alerts_always_on && ent.protection_actions_always_on);
            assert!(!report_kind_allowed(&ent, "monthly_summary"));
            assert!(report_kind_allowed(&ent, "threat_detections"));
        }
    }

    #[test]
    fn valid_premium_unlocks_reports_and_longer_retention() {
        let raw = premium(Some(10_000));
        let st = status_from_text(Some(&raw), Some(&pub_hex()), 5_000);
        assert!(st.valid);
        let ent = lic::home_entitlements(&st);
        assert_eq!(ent.edition, "premium");
        assert!(report_kind_allowed(&ent, "monthly_summary"));
        assert!(report_kind_allowed(&ent, "vulnerability_findings"));
        assert_eq!(effective_retention_days(30, &ent), 30);
        assert_eq!(effective_retention_days(9_999, &ent), 90);
        assert!(ent.critical_alerts_always_on && ent.protection_actions_always_on);
    }
}
