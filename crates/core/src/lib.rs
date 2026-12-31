pub mod assistant;
pub mod correlation;
pub mod detection;
pub mod health;
pub mod intel;
pub mod models;
pub mod pdf;
pub mod risk;

/// SHA-256 of the documented ruleset file, compiled into the binary.
pub fn ruleset_hash() -> String {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../../../rules/detection-rules.json");
    hex::encode(Sha256::digest(bytes))
}

pub fn ruleset_version() -> &'static str {
    detection::RULE_VERSION
}

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
