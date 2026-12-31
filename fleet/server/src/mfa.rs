//! TOTP (RFC 6238) second factor for Fleet console accounts.
//! SHA-1, HMAC-SHA1, base32 and TOTP are implemented here so the server needs no extra crates.
//! Codes are 6 digits with a 30 second step; the previous and next step are accepted for clock drift.
use rand::RngCore;

pub const DIGITS: u32 = 6;
pub const PERIOD_SECS: u64 = 30;
pub const ISSUER: &str = "GuardPilot Fleet";
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// SHA-1 (FIPS 180-4).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA1 (RFC 2104).
pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(84);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            let idx = ((buffer >> (bits - 5)) & 31) as usize;
            out.push(ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 31) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for raw in input.chars() {
        let c = raw.to_ascii_uppercase();
        if c == '=' || c == ' ' || c == '-' || c == '\n' || c == '\r' || c == '\t' { continue; }
        let val = ALPHABET.iter().position(|&a| a as char == c).ok_or_else(|| "invalid base32 character".to_string())? as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}

/// Six-digit TOTP value for an RFC 4226 time step.
pub fn totp_code_for_step(key: &[u8], step: u64) -> u32 {
    let counter = step.to_be_bytes();
    let digest = hmac_sha1(key, &counter);
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    binary % 10u32.pow(DIGITS)
}

/// Code as a zero-padded string for a Unix time in seconds.
pub fn totp(secret_base32: &str, unix_secs: u64) -> Result<String, String> {
    let key = base32_decode(secret_base32)?;
    Ok(format!("{:0width$}", totp_code_for_step(&key, unix_secs / PERIOD_SECS), width = DIGITS as usize))
}

/// True when `code` matches the current step or one step before/after. Codes are compared in
/// constant time so timing does not reveal how many digits matched.
pub fn verify_totp(secret_base32: &str, code: &str, unix_secs: u64) -> bool {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) { return false; }
    let Ok(key) = base32_decode(secret_base32) else { return false; };
    if key.is_empty() { return false; }
    let step = unix_secs / PERIOD_SECS;
    let mut matched = false;
    for delta in [-1i64, 0, 1] {
        let Some(s) = step.checked_add_signed(delta) else { continue };
        let expected = format!("{:0width$}", totp_code_for_step(&key, s), width = DIGITS as usize);
        let a = expected.as_bytes();
        let b = code.as_bytes();
        let mut diff = 0u8;
        for i in 0..a.len() { diff |= a[i] ^ b[i]; }
        if diff == 0 { matched = true; }
    }
    matched
}

/// New random 160-bit secret encoded as base32 (32 characters, no padding).
pub fn new_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// otpauth URL for authenticator apps. Shown as text; GuardPilot does not render a QR code.
pub fn otpauth_url(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        percent_encode(issuer), percent_encode(account), secret, percent_encode(issuer), DIGITS, PERIOD_SECS
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(hex::encode(sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(hex::encode(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hex::encode(sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    }

    #[test]
    fn hmac_sha1_rfc2202_vector() {
        // RFC 2202 test case 2.
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(hex::encode(hmac_sha1(key, data)), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn base32_round_trip_and_rejection() {
        let bytes = b"12345678901234567890";
        assert_eq!(base32_encode(bytes), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(), bytes);
        assert_eq!(base32_decode("gezd gnbv-gy3t").unwrap(), base32_decode("GEZDGNBVGY3T").unwrap());
        assert!(base32_decode("not!valid").is_err());
    }

    #[test]
    fn totp_matches_rfc6238_vectors_truncated_to_six_digits() {
        // RFC 6238 uses the ASCII secret "12345678901234567890" (SHA-1).
        let secret = base32_encode(b"12345678901234567890");
        let cases: &[(u64, &str)] = &[
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ];
        for (t, expected) in cases {
            assert_eq!(totp(&secret, *t).unwrap(), *expected, "time {t}");
        }
    }

    #[test]
    fn verification_accepts_one_step_window_and_rejects_others() {
        let secret = new_secret();
        let now = 1_700_000_000u64;
        let current = totp(&secret, now).unwrap();
        assert!(verify_totp(&secret, &current, now));
        assert!(verify_totp(&secret, &totp(&secret, now - PERIOD_SECS).unwrap(), now), "previous step accepted");
        assert!(verify_totp(&secret, &totp(&secret, now + PERIOD_SECS).unwrap(), now), "next step accepted");
        assert!(!verify_totp(&secret, &totp(&secret, now - 3 * PERIOD_SECS).unwrap(), now), "old code rejected");
        assert!(!verify_totp(&secret, &totp(&secret, now + 3 * PERIOD_SECS).unwrap(), now), "far future code rejected");
        assert!(!verify_totp(&secret, "abcdef", now));
        assert!(!verify_totp(&secret, "12345", now));
        assert!(!verify_totp("", &current, now));
        assert!(!verify_totp("not base32!", &current, now));
    }

    #[test]
    fn otpauth_url_encodes_issuer_and_account() {
        let url = otpauth_url(ISSUER, "owner@example.com", "ABC123");
        assert!(url.starts_with("otpauth://totp/GuardPilot%20Fleet:owner%40example.com?"));
        assert!(url.contains("secret=ABC123"));
        assert!(url.contains("issuer=GuardPilot%20Fleet"));
        assert!(url.contains("digits=6"));
        assert!(url.contains("period=30"));
    }
}
