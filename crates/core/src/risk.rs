use serde::{Deserialize, Serialize};

/// Risk labels are deliberately coarse. They make no claim about intent.
pub fn risk_level(score: u8) -> &'static str {
    match score {
        0..=19 => "Very Low",
        20..=39 => "Low",
        40..=59 => "Medium",
        60..=79 => "High",
        _ => "Critical",
    }
}

/// Convert a CVSS base score to a severity label. Returns "unknown" for an absent score.
pub fn cvss_severity(score: Option<f64>) -> &'static str {
    match score {
        Some(v) if v >= 9.0 => "critical",
        Some(v) if v >= 7.0 => "high",
        Some(v) if v >= 4.0 => "medium",
        Some(v) if v > 0.0 => "low",
        _ => "unknown",
    }
}

pub fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn max_severity<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    items
        .into_iter()
        .max_by_key(|s| severity_rank(s))
        .unwrap_or("info")
        .to_string()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Classification {
    Normal,
    Suspicious,
    Malicious,
    Unknown,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Classification::Normal => "NORMAL",
            Classification::Suspicious => "SUSPICIOUS",
            Classification::Malicious => "MALICIOUS",
            Classification::Unknown => "UNKNOWN",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_bands_match_documentation() {
        assert_eq!(risk_level(0), "Very Low");
        assert_eq!(risk_level(19), "Very Low");
        assert_eq!(risk_level(20), "Low");
        assert_eq!(risk_level(39), "Low");
        assert_eq!(risk_level(40), "Medium");
        assert_eq!(risk_level(59), "Medium");
        assert_eq!(risk_level(60), "High");
        assert_eq!(risk_level(79), "High");
        assert_eq!(risk_level(80), "Critical");
        assert_eq!(risk_level(100), "Critical");
    }

    #[test]
    fn cvss_bands_are_separate_from_risk_score() {
        assert_eq!(cvss_severity(Some(9.8)), "critical");
        assert_eq!(cvss_severity(Some(7.5)), "high");
        assert_eq!(cvss_severity(Some(5.0)), "medium");
        assert_eq!(cvss_severity(None), "unknown");
    }
}
