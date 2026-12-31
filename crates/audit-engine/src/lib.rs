//! Tamper-evident audit hash chain shared by Fleet and other products.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditFields {
    pub ts: i64,
    pub org_id: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChainedAuditRecord {
    #[serde(flatten)]
    pub fields: AuditFields,
    pub prev_hash: String,
    pub hash: String,
}

fn field(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

/// Hash of prev hash + all audit fields with length prefixes, so field boundaries are unambiguous.
pub fn chain_hash(prev_hash: &str, f: &AuditFields) -> String {
    let mut h = Sha256::new();
    field(&mut h, prev_hash);
    field(&mut h, &f.ts.to_string());
    field(&mut h, &f.org_id);
    field(&mut h, &f.actor);
    field(&mut h, &f.action);
    field(&mut h, &f.target);
    field(&mut h, &f.outcome);
    field(&mut h, &f.details);
    hex::encode(h.finalize())
}

pub fn append(previous: Option<&ChainedAuditRecord>, fields: AuditFields) -> ChainedAuditRecord {
    let prev_hash = previous.map(|p| p.hash.clone()).unwrap_or_else(|| GENESIS_HASH.to_string());
    let hash = chain_hash(&prev_hash, &fields);
    ChainedAuditRecord { fields, prev_hash, hash }
}

/// Verify order and linkage of the full chain. Returns the first broken index on failure.
pub fn verify_chain(records: &[ChainedAuditRecord]) -> Result<(), (usize, String)> {
    let mut prev = GENESIS_HASH.to_string();
    for (i, r) in records.iter().enumerate() {
        if r.prev_hash != prev { return Err((i, "prev_hash does not match the previous record".into())); }
        let expected = chain_hash(&r.prev_hash, &r.fields);
        if expected != r.hash { return Err((i, "record hash does not match its content".into())); }
        prev = r.hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(i: i64) -> AuditFields {
        AuditFields { ts: i, org_id: "org-1".into(), actor: "user-1".into(), action: "policy_updated".into(), target: "default".into(), outcome: "success".into(), details: format!("version {i}") }
    }

    #[test]
    fn chain_builds_and_verifies() {
        let a = append(None, f(1));
        let b = append(Some(&a), f(2));
        let c = append(Some(&b), f(3));
        assert_eq!(a.prev_hash, GENESIS_HASH);
        assert_eq!(b.prev_hash, a.hash);
        verify_chain(&[a, b, c]).unwrap();
    }

    #[test]
    fn tampering_with_content_or_order_is_detected() {
        let a = append(None, f(1));
        let b = append(Some(&a), f(2));
        let mut tampered = b.clone(); tampered.fields.details = "changed".into();
        let err = verify_chain(&[a.clone(), tampered]).unwrap_err();
        assert_eq!(err.0, 1);
        assert!(verify_chain(&[b, a]).is_err());
    }

    #[test]
    fn field_boundaries_cannot_be_shifted() {
        let mut x = f(1); x.actor = "ab".into(); x.action = "c".into();
        let mut y = f(1); y.actor = "a".into(); y.action = "bc".into();
        assert_ne!(chain_hash(GENESIS_HASH, &x), chain_hash(GENESIS_HASH, &y));
    }
}
