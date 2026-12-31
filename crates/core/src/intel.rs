//! Signed intelligence feeds and version-aware vulnerability matching.
//!
//! Package format (`guardpilot-feed-v1`):
//! ```json
//! {
//!   "format": "guardpilot-feed-v1",
//!   "version": "2026.12.1",
//!   "generatedAt": 1798500000000,
//!   "source": "example",
//!   "payload": { "items": [] },
//!   "signature": "<128 hex characters: Ed25519 over the signing string>"
//! }
//! ```
//! Signing string: `format + "\n" + version + "\n" + generatedAt + "\n" + sha256(canonical_payload_json)`.
//! `canonical_payload_json` is JSON with object keys sorted at every level. GuardPilot uses
//! `serde_json` without `preserve_order`, which produces sorted keys.

use crate::models::{EvidenceItem, FeedInfo, ThreatIntelItem, VulnFindingRow};
use crate::risk::cvss_severity;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const FEED_FORMAT: &str = "guardpilot-feed-v1";
/// GuardPilot starter feed-signing public key. The matching private key is held
/// outside the repository by the feed maintainer. Users may override this key in Settings.
pub const FEED_PUBLIC_KEY_HEX: &str = "e17c89ebba07fe09f1fb1233cc416c9b31e0991b86d582c01fe135b34a574214";
pub const VULN_FEED_STALE_AFTER_HOURS: i64 = 30 * 24;
pub const INTEL_FEED_STALE_AFTER_HOURS: i64 = 14 * 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedFeed {
    pub format: String,
    pub version: String,
    pub generated_at: i64,
    #[serde(default)]
    pub source: String,
    pub payload: Value,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelPayload {
    #[serde(default)]
    pub items: Vec<ThreatIntelInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelInput {
    /// "ip", "domain" or "sha256"
    pub kind: String,
    pub value: String,
    /// "malicious" or "suspicious"
    pub verdict: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    pub source: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

fn default_severity() -> String {
    "high".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityPayload {
    #[serde(default)]
    pub items: Vec<VulnerabilityInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityInput {
    pub cve_id: String,
    pub vendor: String,
    pub product: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub affected: Vec<VersionRange>,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub severity: Option<String>,
    pub summary: String,
    #[serde(default = "default_recommendation")]
    pub recommendation: String,
    #[serde(default = "default_source")]
    pub source: String,
}

fn default_recommendation() -> String {
    "Install the latest security update from the software publisher.".to_string()
}
fn default_source() -> String {
    "NVD".to_string()
}

/// A single affected-version range. Omitted bounds are open.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VersionRange {
    #[serde(default)]
    pub exact_version: Option<String>,
    #[serde(default)]
    pub introduced_including: Option<String>,
    #[serde(default)]
    pub introduced_excluding: Option<String>,
    #[serde(default)]
    pub fixed_in: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedFeed {
    pub kind: String,
    pub version: String,
    pub generated_at: i64,
    pub source: String,
    pub sha256: String,
    pub signer_fingerprint: String,
    pub payload: Value,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn key_fingerprint(public_key: &VerifyingKey) -> String {
    sha256_hex(public_key.as_bytes())[..16].to_string()
}

pub fn parse_public_key(value: &str) -> Result<VerifyingKey, String> {
    let clean = value.trim().trim_start_matches("0x");
    let bytes = hex::decode(clean).map_err(|_| "The feed public key is not valid hex.".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "The feed public key must be exactly 32 bytes (64 hex characters).".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "The feed public key is not a valid Ed25519 key.".to_string())
}

/// The built-in key is used unless the user configures another trusted key in Settings.
pub fn effective_public_key(configured: Option<&str>) -> Result<(VerifyingKey, bool), String> {
    if let Some(value) = configured.map(str::trim).filter(|v| !v.is_empty()) {
        return Ok((parse_public_key(value)?, true));
    }
    if FEED_PUBLIC_KEY_HEX.starts_with("__") {
        return Err("No feed verification key is configured. Add a trusted Ed25519 public key (hex) in Settings before importing a feed.".to_string());
    }
    Ok((parse_public_key(FEED_PUBLIC_KEY_HEX)?, false))
}

pub fn canonical_payload(payload: &Value) -> Result<String, String> {
    serde_json::to_string(payload).map_err(|e| format!("Could not serialize feed payload: {e}"))
}

pub fn signing_string(format: &str, version: &str, generated_at: i64, payload: &Value) -> Result<String, String> {
    let payload_hash = sha256_hex(canonical_payload(payload)?.as_bytes());
    Ok(format!("{format}\n{version}\n{generated_at}\n{payload_hash}"))
}

pub fn sign_feed(format: &str, version: &str, generated_at: i64, payload: &Value, signing_key: &ed25519_dalek::SigningKey) -> Result<String, String> {
    use ed25519_dalek::Signer;
    let message = signing_string(format, version, generated_at, payload)?;
    Ok(hex::encode(signing_key.sign(message.as_bytes()).to_bytes()))
}

/// Verify an imported package. `expected_kind` is "threat-intel" or "vulnerability".
pub fn verify_feed(raw_json: &str, expected_kind: &str, configured_public_key: Option<&str>) -> Result<VerifiedFeed, String> {
    let (key, _) = effective_public_key(configured_public_key)?;
    let raw_bytes = raw_json.as_bytes();
    let feed: SignedFeed = serde_json::from_str(raw_json).map_err(|e| format!("This is not a valid GuardPilot feed package: {e}"))?;
    if feed.format != FEED_FORMAT {
        return Err(format!("Unsupported feed format \"{}\". Expected \"{}\".", feed.format, FEED_FORMAT));
    }
    if feed.version.trim().is_empty() {
        return Err("The feed has no version.".to_string());
    }
    if feed.generated_at <= 0 {
        return Err("The feed has no valid generation time.".to_string());
    }
    let sig_bytes = hex::decode(feed.signature.trim()).map_err(|_| "The feed signature is not valid hex.".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "The feed signature must be 64 bytes.".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    let message = signing_string(&feed.format, &feed.version, feed.generated_at, &feed.payload)?;
    key.verify(message.as_bytes(), &signature)
        .map_err(|_| "The feed signature is not valid for the configured public key. Nothing was imported.".to_string())?;

    // Determine the payload kind by validating its shape. Feed kind is also recorded in payload.kind.
    let payload_kind = feed
        .payload
        .get("kind")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| {
            if feed.payload.get("itemKind").and_then(|v| v.as_str()) == Some("vulnerability") {
                "vulnerability".into()
            } else {
                "threat-intel".into()
            }
        });
    if payload_kind != expected_kind {
        return Err(format!("This package contains {payload_kind} data, not {expected_kind} data."));
    }
    let source = if !feed.source.trim().is_empty() {
        feed.source.clone()
    } else {
        feed.payload.get("source").and_then(|v| v.as_str()).unwrap_or("imported feed").to_string()
    };
    Ok(VerifiedFeed {
        kind: payload_kind,
        version: feed.version,
        generated_at: feed.generated_at,
        source,
        sha256: sha256_hex(raw_bytes),
        signer_fingerprint: key_fingerprint(&key),
        payload: feed.payload,
    })
}

pub fn parse_threat_items(feed: &VerifiedFeed) -> Result<Vec<ThreatIntelItem>, String> {
    let payload: ThreatIntelPayload = serde_json::from_value(feed.payload.clone()).map_err(|e| format!("Invalid threat-intelligence payload: {e}"))?;
    let mut out = Vec::new();
    for item in payload.items {
        let kind = item.kind.to_ascii_lowercase();
        if !matches!(kind.as_str(), "ip" | "domain" | "sha256") {
            return Err(format!("Unsupported indicator type \"{}\". Use ip, domain or sha256.", item.kind));
        }
        let value = item.value.trim().to_string();
        if value.is_empty() {
            return Err("A threat-intelligence item has an empty value.".to_string());
        }
        if kind == "ip" && value.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("\"{}\" is not a valid IP address.", value));
        }
        if kind == "sha256" && (value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit())) {
            return Err(format!("\"{}\" is not a valid SHA-256 hash.", value));
        }
        let verdict = item.verdict.to_ascii_lowercase();
        if !matches!(verdict.as_str(), "malicious" | "suspicious") {
            return Err(format!("Unsupported verdict \"{}\". Use malicious or suspicious.", item.verdict));
        }
        if item.source.trim().is_empty() {
            return Err("Every threat-intelligence item must name its source.".to_string());
        }
        out.push(ThreatIntelItem {
            id: uuid_like(&format!("{}:{}", kind, value.to_ascii_lowercase())),
            kind,
            value,
            verdict,
            severity: item.severity.to_ascii_lowercase(),
            source: item.source,
            description: item.description,
            expires_at: item.expires_at,
            feed_version: feed.version.clone(),
            imported_at: 0,
        });
    }
    Ok(out)
}

pub fn parse_vulnerability_items(feed: &VerifiedFeed) -> Result<Vec<VulnerabilityInput>, String> {
    let payload: VulnerabilityPayload = serde_json::from_value(feed.payload.clone()).map_err(|e| format!("Invalid vulnerability payload: {e}"))?;
    for item in &payload.items {
        if item.cve_id.trim().is_empty() || item.product.trim().is_empty() || item.vendor.trim().is_empty() {
            return Err("Every vulnerability needs cveId, vendor and product.".to_string());
        }
        if item.affected.is_empty() {
            return Err(format!("{} has no affected version ranges. GuardPilot will not match on a product name alone.", item.cve_id));
        }
        for range in &item.affected {
            if range.exact_version.is_none() && range.introduced_including.is_none() && range.introduced_excluding.is_none() && range.fixed_in.is_none() && range.last_affected.is_none() {
                return Err(format!("{} has an empty affected-version range. Version verification is required.", item.cve_id));
            }
        }
    }
    Ok(payload.items)
}

fn uuid_like(seed: &str) -> String {
    let hex = sha256_hex(seed.as_bytes());
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

fn normalize_name(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    parts: Vec<u64>,
}

fn parse_version(value: &str) -> Option<Version> {
    let trimmed = value.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+', ' ']).next().unwrap_or(trimmed);
    if core.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for p in core.split('.') {
        let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            return None;
        }
        parts.push(digits.parse::<u64>().ok()?);
    }
    while parts.len() > 1 && parts.last() == Some(&0) {
        parts.pop();
    }
    Some(Version { parts })
}

fn cmp_version(a: &Version, b: &Version) -> std::cmp::Ordering {
    let len = a.parts.len().max(b.parts.len());
    for i in 0..len {
        let av = a.parts.get(i).copied().unwrap_or(0);
        let bv = b.parts.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// True only when the installed version is verifiably inside the affected range.
/// Unparseable versions fail closed (no match) and are reported by the caller separately.
pub fn version_in_range(installed: &str, range: &VersionRange) -> bool {
    let Some(current) = parse_version(installed) else {
        return false;
    };
    if let Some(exact) = &range.exact_version {
        return parse_version(exact).map(|v| cmp_version(&current, &v) == std::cmp::Ordering::Equal).unwrap_or(false);
    }
    if let Some(v) = &range.introduced_including {
        match parse_version(v) {
            Some(bound) if cmp_version(&current, &bound) != std::cmp::Ordering::Less => {}
            _ => return false,
        }
    }
    if let Some(v) = &range.introduced_excluding {
        match parse_version(v) {
            Some(bound) if cmp_version(&current, &bound) == std::cmp::Ordering::Greater => {}
            _ => return false,
        }
    }
    if let Some(v) = &range.fixed_in {
        match parse_version(v) {
            Some(bound) if cmp_version(&current, &bound) == std::cmp::Ordering::Less => {}
            _ => return false,
        }
    }
    if let Some(v) = &range.last_affected {
        match parse_version(v) {
            Some(bound) if cmp_version(&current, &bound) != std::cmp::Ordering::Greater => {}
            _ => return false,
        }
    }
    true
}

/// True when an application name matches the vendor/product identity in a feed item.
/// This is identity matching only. Callers must also verify the installed version.
pub fn product_matches(app_name: &str, publisher: Option<&str>, item: &VulnerabilityInput) -> bool {
    let name = normalize_name(app_name);
    let product = normalize_name(&item.product);
    if product.len() < 3 {
        return false;
    }
    let raw_aliases: Vec<String> = std::iter::once(item.product.clone())
        .chain(item.aliases.iter().cloned())
        .filter(|a| normalize_name(a).len() >= 3)
        .collect();
    let names: Vec<String> = raw_aliases.iter().map(|a| normalize_name(a)).collect();
    let tokenize = |value: &str| -> Vec<String> {
        value.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(|w| w.to_ascii_lowercase()).collect()
    };
    // Match whole tokens or whole token sequences, not arbitrary substrings: "Acme Widget"
    // matches the alias "Widget", while "Notepad" must not match a product called "Note".
    let name_tokens = tokenize(app_name);
    let name_hit = raw_aliases.iter().enumerate().any(|(i, alias)| {
        if name == names[i] {
            return true;
        }
        let alias_tokens = tokenize(alias);
        !alias_tokens.is_empty()
            && alias_tokens.len() <= name_tokens.len()
            && name_tokens.windows(alias_tokens.len()).any(|w| w == alias_tokens.as_slice())
    });
    if !name_hit {
        return false;
    }
    // If both sides have a publisher/vendor name, require a token overlap. This blocks
    // unrelated products that happen to share a generic word such as "reader".
    if let Some(pub_name) = publisher {
        let p = normalize_name(pub_name);
        let v = normalize_name(&item.vendor);
        if !p.is_empty() && !v.is_empty() {
            let vendor_hit = p.contains(&v) || v.contains(&p) || p == "unknown" || p == "not available";
            if !vendor_hit {
                // Some products carry the vendor name in the product string itself.
                let product_carries_vendor = product.contains(&v) || names.iter().any(|a| a.contains(&v));
                if !product_carries_vendor {
                    return false;
                }
            }
        }
    }
    true
}

/// Match installed applications to verified feed items. Version ranges are mandatory.
pub fn match_vulnerabilities(
    feed: &VerifiedFeed,
    items: &[VulnerabilityInput],
    apps: &[(String, Option<String>, Option<String>)],
    now: i64,
) -> (Vec<VulnFindingRow>, Vec<EvidenceItem>) {
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    for (app_name, app_version, publisher) in apps {
        let Some(version) = app_version else {
            continue;
        };
        for item in items {
            if !product_matches(app_name, publisher.as_deref(), item) {
                continue;
            }
            if parse_version(version).is_none() {
                skipped.push(EvidenceItem::new(app_name.clone(), format!("Version \"{}\" could not be compared safely.", version)));
                continue;
            }
            if item.affected.iter().any(|r| version_in_range(version, r)) {
                let severity = item.severity.clone().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| cvss_severity(item.cvss).to_string());
                findings.push(VulnFindingRow {
                    id: uuid_like(&format!("{}:{}:{}", item.cve_id, normalize_name(app_name), version)),
                    cve_id: item.cve_id.clone(),
                    app_id: None,
                    app_name: app_name.clone(),
                    app_version: version.clone(),
                    severity,
                    cvss: item.cvss,
                    summary: item.summary.clone(),
                    recommendation: item.recommendation.clone(),
                    source: item.source.clone(),
                    feed_version: feed.version.clone(),
                    status: "open".to_string(),
                    detected_at: now,
                });
            }
        }
    }
    findings.sort_by(|a, b| b.cvss.unwrap_or(0.0).partial_cmp(&a.cvss.unwrap_or(0.0)).unwrap_or(std::cmp::Ordering::Equal));
    findings.dedup_by(|a, b| a.cve_id == b.cve_id && a.app_name == b.app_name && a.app_version == b.app_version);
    (findings, skipped)
}

pub fn feed_is_stale(kind: &str, generated_at: i64, now: i64) -> bool {
    let max_age = if kind == "vulnerability" { VULN_FEED_STALE_AFTER_HOURS } else { INTEL_FEED_STALE_AFTER_HOURS };
    now.saturating_sub(generated_at) > max_age * 3600 * 1000
}

pub fn feed_age_hours(generated_at: i64, now: i64) -> i64 {
    (now.saturating_sub(generated_at) / 3_600_000).max(0)
}

pub fn feed_info(feed: &VerifiedFeed, item_count: i64, imported_at: i64, now: i64) -> FeedInfo {
    FeedInfo {
        kind: feed.kind.clone(),
        version: feed.version.clone(),
        generated_at: feed.generated_at,
        imported_at,
        item_count,
        sha256: feed.sha256.clone(),
        signer_fingerprint: feed.signer_fingerprint.clone(),
        source: feed.source.clone(),
        stale: feed_is_stale(&feed.kind, feed.generated_at, now),
        age_hours: feed_age_hours(feed.generated_at, now),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn public_hex() -> String {
        hex::encode(key().verifying_key().to_bytes())
    }

    fn signed_payload(_kind: &str, version: &str, generated_at: i64, payload: Value) -> String {
        let sig = sign_feed(FEED_FORMAT, version, generated_at, &payload, &key()).unwrap();
        serde_json::json!({
            "format": FEED_FORMAT,
            "version": version,
            "generatedAt": generated_at,
            "source": "unit-test",
            "payload": payload,
            "signature": sig
        })
        .to_string()
    }

    #[test]
    fn valid_signature_is_accepted() {
        let raw = signed_payload("threat-intel", "2026.12.1", 1_000, serde_json::json!({"kind":"threat-intel","items":[]}));
        let v = verify_feed(&raw, "threat-intel", Some(&public_hex())).expect("verified");
        assert_eq!(v.version, "2026.12.1");
        assert_eq!(v.kind, "threat-intel");
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let raw = signed_payload("threat-intel", "2026.12.1", 1_000, serde_json::json!({"kind":"threat-intel","items":[]}));
        let bad = raw.replace("\"items\":[]", "\"items\":[{\"kind\":\"ip\"}]");
        assert!(verify_feed(&bad, "threat-intel", Some(&public_hex())).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let raw = signed_payload("threat-intel", "2026.12.1", 1_000, serde_json::json!({"kind":"threat-intel","items":[]}));
        let other = SigningKey::from_bytes(&[8u8; 32]);
        let other_hex = hex::encode(other.verifying_key().to_bytes());
        assert!(verify_feed(&raw, "threat-intel", Some(&other_hex)).is_err());
    }

    #[test]
    fn payload_kind_mismatch_is_rejected() {
        let raw = signed_payload("vulnerability", "2026.12.1", 1_000, serde_json::json!({"kind":"vulnerability","items":[]}));
        assert!(verify_feed(&raw, "threat-intel", Some(&public_hex())).is_err());
    }

    #[test]
    fn version_ranges_are_respected() {
        let range = VersionRange {
            exact_version: None,
            introduced_including: Some("1.0.0".into()),
            introduced_excluding: None,
            fixed_in: Some("2.0.0".into()),
            last_affected: None,
        };
        assert!(!version_in_range("0.9.9", &range));
        assert!(version_in_range("1.0.0", &range));
        assert!(version_in_range("1.9.7", &range));
        assert!(!version_in_range("2.0.0", &range));
        assert!(!version_in_range("2.0.1", &range));
        assert!(!version_in_range("unknown", &range));
    }

    #[test]
    fn version_comparison_handles_missing_segments() {
        assert!(version_in_range("1.2", &VersionRange { introduced_including: Some("1.2.0".into()), fixed_in: Some("1.2.1".into()), ..Default::default() }));
        assert!(!version_in_range("1.2.1", &VersionRange { introduced_including: Some("1.2.0".into()), fixed_in: Some("1.2.1".into()), ..Default::default() }));
    }

    #[test]
    fn product_name_alone_does_not_match_without_version() {
        let item = VulnerabilityInput {
            cve_id: "CVE-TEST-1".into(),
            vendor: "Acme".into(),
            product: "Widget".into(),
            aliases: vec![],
            affected: vec![VersionRange { exact_version: Some("1.0".into()), ..Default::default() }],
            cvss: Some(9.8),
            severity: None,
            summary: "Test".into(),
            recommendation: "Update".into(),
            source: "test".into(),
        };
        let feed = VerifiedFeed { kind: "vulnerability".into(), version: "t".into(), generated_at: 1, source: "test".into(), sha256: "x".into(), signer_fingerprint: "x".into(), payload: Value::Null };
        let (none, _) = match_vulnerabilities(&feed, std::slice::from_ref(&item), &[("Acme Widget".into(), None, Some("Acme".into()))], 10);
        assert!(none.is_empty());
        let (none, _) = match_vulnerabilities(&feed, std::slice::from_ref(&item), &[("Acme Widget".into(), Some("2.0".into()), Some("Acme".into()))], 10);
        assert!(none.is_empty());
        let (hit, _) = match_vulnerabilities(&feed, &[item], &[("Acme Widget".into(), Some("1.0".into()), Some("Acme".into()))], 10);
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].severity, "critical");
    }

    #[test]
    fn unrelated_publisher_blocks_name_match() {
        let item = VulnerabilityInput {
            cve_id: "CVE-TEST-2".into(),
            vendor: "Acme".into(),
            product: "Viewer".into(),
            aliases: vec![],
            affected: vec![VersionRange { exact_version: Some("1.0".into()), ..Default::default() }],
            cvss: Some(7.5),
            severity: None,
            summary: "Test".into(),
            recommendation: "Update".into(),
            source: "test".into(),
        };
        let feed = VerifiedFeed { kind: "vulnerability".into(), version: "t".into(), generated_at: 1, source: "test".into(), sha256: "x".into(), signer_fingerprint: "x".into(), payload: Value::Null };
        let (hit, _) = match_vulnerabilities(&feed, &[item], &[("Viewer".into(), Some("1.0".into()), Some("Other Corp".into()))], 10);
        assert!(hit.is_empty(), "an unrelated publisher must not be matched on product name alone");
    }
}
