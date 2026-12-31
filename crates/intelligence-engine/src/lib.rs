//! Intelligence and rule tooling shared by GuardPilot products:
//! - re-exports of verified local feed support from core (`guardpilot_core::intel`),
//! - custom detection rules with validation and safe evaluation,
//! - Sigma rule import for a documented, honest subset (simple selections),
//! - YARA rule import and literal-string scanning for a documented subset (no full YARA engine).
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use guardpilot_core::intel::{feed_info, verify_feed, feed_is_stale, feed_age_hours};

pub const CUSTOM_RULE_VERSION: &str = "1";
pub const MAX_REGEX_LEN: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// network | process | file | endpoint
    pub kind: String,
    /// Field must be in the supported field list.
    pub field: String,
    /// equals | contains | starts_with | ends_with | regex | in_list | exists
    pub operator: String,
    pub value: String,
    pub severity: String,
    #[serde(default)]
    pub classification: String,
    pub risk_score: u8,
    pub confidence: u8,
    #[serde(default)]
    pub enabled: bool,
    pub version: u32,
    #[serde(default)]
    pub author: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub const SUPPORTED_FIELDS: [&str; 13] = [
    "process_name", "command_line", "executable_path", "parent_name", "sha256",
    "destination_ip", "destination_domain", "destination_port", "protocol",
    "file_path", "event_type", "title", "classification",
];
pub const SUPPORTED_OPERATORS: [&str; 7] = ["equals", "contains", "starts_with", "ends_with", "regex", "in_list", "exists"];
const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "info"];

pub fn validate_rule(rule: &CustomRule) -> Result<(), String> {
    if rule.id.trim().is_empty() || rule.id.len() > 80 || !rule.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("Rule id must be 1-80 characters: letters, digits, dash or underscore.".into());
    }
    if rule.name.trim().is_empty() || rule.name.len() > 120 { return Err("Rule name must be 1-120 characters.".into()); }
    if rule.description.len() > 2000 { return Err("Description must be at most 2000 characters.".into()); }
    if !matches!(rule.kind.as_str(), "network" | "process" | "file" | "endpoint") { return Err("Rule kind must be network, process, file or endpoint.".into()); }
    if !SUPPORTED_FIELDS.contains(&rule.field.as_str()) { return Err(format!("Unsupported field \"{}\". Supported fields: {}.", rule.field, SUPPORTED_FIELDS.join(", "))); }
    if !SUPPORTED_OPERATORS.contains(&rule.operator.as_str()) { return Err(format!("Unsupported operator \"{}\".", rule.operator)); }
    if !SEVERITIES.contains(&rule.severity.as_str()) { return Err("Severity must be critical, high, medium, low or info.".into()); }
    if !matches!(rule.classification.as_str(), "SUSPICIOUS" | "UNKNOWN" | "NORMAL") {
        return Err("Custom rule classification must be SUSPICIOUS, UNKNOWN or NORMAL. Confirmed malicious labels require verified threat intelligence.".into());
    }
    if rule.risk_score > 100 || rule.confidence > 100 { return Err("risk_score and confidence must be 0-100.".into()); }
    if rule.operator != "exists" && rule.value.trim().is_empty() && rule.operator != "in_list" { return Err("Rule value must not be empty.".into()); }
    if rule.operator == "in_list" && rule.value.split(',').all(|s| s.trim().is_empty()) { return Err("in_list needs at least one comma-separated value.".into()); }
    if rule.operator == "regex" {
        if rule.value.len() > MAX_REGEX_LEN { return Err(format!("Regex is too long (maximum {MAX_REGEX_LEN} characters).")); }
        Regex::new(&rule.value).map_err(|e| format!("Regex is not valid: {e}"))?;
    }
    if rule.value.len() > 2000 { return Err("Rule value must be at most 2000 characters.".into()); }
    Ok(())
}

/// Evaluate a custom rule against a flat field map. Missing fields never match (except `exists` with false).
pub fn evaluate_rule(rule: &CustomRule, fields: &BTreeMap<String, String>) -> Result<bool, String> {
    validate_rule(rule)?;
    let actual = fields.get(&rule.field).map(|s| s.as_str());
    let want = rule.value.trim();
    let val = match rule.operator.as_str() {
        "exists" => actual.map(|s| !s.is_empty()).unwrap_or(false),
        "equals" => actual.map(|s| s.eq_ignore_ascii_case(want)).unwrap_or(false),
        "contains" => actual.map(|s| s.to_ascii_lowercase().contains(&want.to_ascii_lowercase())).unwrap_or(false),
        "starts_with" => actual.map(|s| s.to_ascii_lowercase().starts_with(&want.to_ascii_lowercase())).unwrap_or(false),
        "ends_with" => actual.map(|s| s.to_ascii_lowercase().ends_with(&want.to_ascii_lowercase())).unwrap_or(false),
        "in_list" => actual.map(|s| want.split(',').any(|x| x.trim().eq_ignore_ascii_case(s))).unwrap_or(false),
        "regex" => {
            let re = Regex::new(want).map_err(|e| format!("Regex is not valid: {e}"))?;
            actual.map(|s| re.is_match(s)).unwrap_or(false)
        }
        _ => false,
    };
    Ok(val)
}

pub fn rule_matches_kind(rule: &CustomRule, event_kind: &str) -> bool {
    rule.enabled && (rule.kind == event_kind || rule.kind == "endpoint")
}

// ---------------------------------------------------------------- Sigma subset import

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaImportResult {
    pub rule: CustomRule,
    pub mapped_fields: Vec<String>,
    pub warnings: Vec<String>,
    /// Always true in v0.1: import uses the documented simple-selection subset, not full Sigma.
    pub subset: bool,
}

fn sigma_field(field: &str) -> Option<&'static str> {
    match field {
        "CommandLine" => Some("command_line"),
        "Image" | "OriginalFileName" => Some("executable_path"),
        "ParentImage" => Some("parent_name"),
        "DestinationIp" => Some("destination_ip"),
        "DestinationDomain" | "QueryName" => Some("destination_domain"),
        "DestinationPort" => Some("destination_port"),
        "Protocol" => Some("protocol"),
        "TargetFilename" => Some("file_path"),
        "Hashes" => Some("sha256"),
        "User" => None,
        _ => None,
    }
}

fn sigma_level(level: &str) -> (&'static str, u8, u8) {
    match level.to_ascii_lowercase().as_str() {
        "critical" => ("critical", 85, 75),
        "high" => ("high", 70, 65),
        "medium" => ("medium", 50, 60),
        "low" => ("low", 30, 55),
        _ => ("info", 10, 50),
    }
}

fn wildcard_to_regex(value: &str) -> String {
    let mut out = String::from("(?i)^");
    for ch in value.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            c => { if "\\.^$+()[]{}|".contains(c) { out.push('\\'); } out.push(c); }
        }
    }
    out.push('$');
    out
}

/// Import a Sigma rule that uses one simple selection. Complex conditions and unsupported fields
/// return a clear error instead of being guessed. The result is an ordinary GuardPilot custom rule.
pub fn import_sigma_subset(yaml: &str, id_prefix: &str, now: i64) -> Result<SigmaImportResult, String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|e| format!("Sigma YAML is not valid: {e}"))?;
    let map = doc.as_mapping().ok_or("Sigma rule must be a YAML mapping.")?;
    let get = |k: &str| map.get(serde_yaml::Value::String(k.into())).and_then(|v| v.as_str()).unwrap_or("");
    let title = get("title");
    if title.trim().is_empty() { return Err("Sigma rule needs a title.".into()); }
    let detection = map.get(serde_yaml::Value::String("detection".into())).and_then(|v| v.as_mapping()).ok_or("Sigma rule needs a detection section.")?;
    let condition = detection.get(serde_yaml::Value::String("condition".into())).and_then(|v| v.as_str()).unwrap_or("selection").trim().to_ascii_lowercase();
    let selections: Vec<&str> = detection.keys().filter_map(|k| k.as_str()).filter(|k| *k != "condition" && *k != "timeframe").collect();
    if selections.is_empty() { return Err("Sigma rule has no selection.".into()); }
    let selection_name = if condition == "selection" || condition == "any of them" || condition.starts_with("any of ") && selections.len() == 1 {
        selections[0].to_string()
    } else {
        // Accept "selection" or "any of selection*" only when it resolves to a single selection.
        let matched: Vec<&str> = if let Some(rest) = condition.strip_prefix("any of ") {
            let pat = rest.trim();
            if let Some(prefix) = pat.strip_suffix('*') { selections.iter().filter(|s| s.starts_with(prefix)).copied().collect() } else { selections.clone() }
        } else { vec![] };
        if matched.len() == 1 { matched[0].to_string() }
        else { return Err(format!("Unsupported Sigma condition \"{condition}\". This build imports simple single-selection rules only.")); }
    };
    let sel = detection.get(serde_yaml::Value::String(selection_name)).and_then(|v| v.as_mapping()).ok_or("Sigma selection must be a mapping of fields to values.")?;
    // Modifiers like |contains, |endswith, |re, |all are handled only for the supported text operators.
    let mut mapped: Option<(String, String, String)> = None;
    let mut mapped_fields = Vec::new();
    let mut warnings = vec!["Sigma import uses a simple single-selection subset, not full Sigma evaluation.".to_string()];
    if sel.len() != 1 {
        return Err("Sigma selection must use exactly one field in this build. Split multiple conditions into separate rules or keep one field.".into());
    }
    for (k, v) in sel {
        let raw_field = k.as_str().ok_or("Sigma selection field must be text.")?;
        let mut parts = raw_field.split('|');
        let base = parts.next().unwrap_or("");
        let modifiers: Vec<&str> = parts.collect();
        let field = sigma_field(base).ok_or_else(|| format!("Sigma field \"{base}\" is not mapped in this build. Supported: CommandLine, Image, ParentImage, DestinationIp, DestinationDomain, QueryName, DestinationPort, Protocol, TargetFilename, Hashes."))?;
        let value = match v {
            serde_yaml::Value::String(s) => s.clone(),
            serde_yaml::Value::Number(n) => n.to_string(),
            serde_yaml::Value::Sequence(seq) => {
                let items: Vec<String> = seq.iter().map(|x| match x { serde_yaml::Value::String(s) => Ok(s.clone()), serde_yaml::Value::Number(n) => Ok(n.to_string()), _ => Err("Sigma list values must be text or numbers.") }).collect::<Result<_, _>>()?;
                if modifiers.contains(&"all") { return Err("Sigma 'all' value lists are not supported in this build.".into()); }
                if items.is_empty() { return Err("Sigma selection value list is empty.".into()); }
                warnings.push("A list of Sigma values was reduced to an in_list custom rule.".into());
                return finish_sigma(id_prefix, title, get("id"), get("description"), get("level"), field, "in_list", items.join(","), &modifiers, mapped_fields, warnings, now);
            }
            _ => return Err("Sigma selection values must be text, number or a list.".into()),
        };
        let op;
        let final_value;
        if modifiers.iter().any(|m| *m == "re") {
            op = "regex"; final_value = value;
        } else if modifiers.iter().any(|m| *m == "endswith") {
            op = "ends_with"; final_value = value.trim_end_matches('*').to_string();
        } else if modifiers.iter().any(|m| *m == "startswith") {
            op = "starts_with"; final_value = value.trim_end_matches('*').to_string();
        } else if modifiers.iter().any(|m| *m == "contains") {
            op = "contains"; final_value = value.trim_matches('*').to_string();
        } else if value.contains('*') || value.contains('?') {
            op = "regex"; final_value = wildcard_to_regex(&value);
            warnings.push("Wildcard value was converted to a case-insensitive regex.".into());
        } else {
            op = "equals"; final_value = value;
        }
        if !modifiers.is_empty() && !modifiers.iter().all(|m| matches!(*m, "contains" | "startswith" | "endswith" | "re" | "all")) {
            return Err(format!("Unsupported Sigma field modifier in \"{raw_field}\"."));
        }
        mapped_fields.push(field.to_string());
        mapped = Some((field.to_string(), op.to_string(), final_value));
    }
    let (field, op, value) = mapped.ok_or("Sigma selection is empty.")?;
    finish_sigma(id_prefix, title, get("id"), get("description"), get("level"), &field, &op, value, &[], mapped_fields, warnings, now)
}

#[allow(clippy::too_many_arguments)]
fn finish_sigma(id_prefix: &str, title: &str, sigma_id: &str, description: &str, level: &str, field: &str, op: &str, value: String, _mods: &[&str], mut mapped_fields: Vec<String>, mut warnings: Vec<String>, now: i64) -> Result<SigmaImportResult, String> {
    let (severity, risk, conf) = sigma_level(level);
    let kind = match field {
        "command_line" | "executable_path" | "parent_name" => "process",
        "destination_ip" | "destination_domain" | "destination_port" | "protocol" => "network",
        "file_path" | "sha256" => "file",
        _ => "endpoint",
    };
    if mapped_fields.is_empty() { mapped_fields.push(field.to_string()); }
    if sigma_id.trim().is_empty() { warnings.push("Sigma rule had no id; a local id was generated.".into()); }
    let base = sigma_id.trim().trim_start_matches("sigma-");
    let safe: String = if base.is_empty() { hex::encode(guardpilot_core::intel::sha256_hex(title.as_bytes()))[..10].to_string() }
            else { base.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(50).collect::<String>() };
        let rule_id = format!("{id_prefix}{safe}");
        let rule = CustomRule {
            id: rule_id, name: format!("Sigma: {}", title.trim()), description: description.to_string(),
        kind: kind.into(), field: field.into(), operator: op.into(), value, severity: severity.into(),
        classification: "SUSPICIOUS".into(), risk_score: risk, confidence: conf, enabled: false,
        version: 1, author: "Sigma import".into(), created_at: now, updated_at: now,
    };
    validate_rule(&rule)?;
    Ok(SigmaImportResult { rule, mapped_fields, warnings, subset: true })
}

// ---------------------------------------------------------------- YARA subset import

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct YaraString {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct YaraRule {
    pub name: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    pub strings: Vec<YaraString>,
    /// any | all
    pub condition: String,
}

pub const YARA_SUBSET_NOTE: &str = "GuardPilot YARA support is a documented subset: literal text strings with 'any of them' or 'all of them'. Hex strings, regexes, modifiers, modules and complex conditions are rejected on import.";

/// Parse one or more YARA rules that use literal strings and a simple condition.
pub fn parse_yara_subset(text: &str) -> Result<Vec<YaraRule>, String> {
    let mut rules = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // find "rule " at a word boundary
        let rest = &text[i..];
        let Some(pos) = rest.find("rule ") else { break; };
        let before_ok = pos == 0 || !rest[..pos].chars().last().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false);
        if !before_ok { i += pos + 5; continue; }
        let start = i + pos;
        let after = &text[start + 5..];
        let brace_rel = after.find('{').ok_or("YARA rule has no opening brace.")?;
        let header = after[..brace_rel].trim();
        let mut header_parts = header.split_whitespace();
        let name = header_parts.next().ok_or("YARA rule has no name.")?;
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { return Err(format!("Invalid YARA rule name \"{name}\".")); }
        let tags: Vec<String> = {
            let mut out = Vec::new();
            let mut in_tags = false;
            for token in header_parts {
                if !in_tags {
                    if token == ":" { in_tags = true; }
                    else if let Some(rest) = token.strip_prefix(':') { in_tags = true; if !rest.is_empty() { out.push(rest.to_string()); } }
                } else if token != ":" && !token.is_empty() { out.push(token.to_string()); }
            }
            out
        };
        // find matching closing brace with string awareness
        let body_start = start + 5 + brace_rel + 1;
        let mut j = body_start; let mut in_string = false; let mut in_comment = false; let mut depth = 1usize; let mut escaped = false;
        while j < bytes.len() && depth > 0 {
            let c = bytes[j] as char;
            if in_comment { if c == '\n' { in_comment = false; } j += 1; continue; }
            if in_string {
                if escaped { escaped = false; }
                else if c == '\\' { escaped = true; }
                else if c == '"' { in_string = false; }
                j += 1; continue;
            }
            match c { '"' => in_string = true, '{' => depth += 1, '}' => depth -= 1, '/' if j + 1 < bytes.len() && bytes[j + 1] as char == '/' => { in_comment = true; j += 1; }, _ => {} }
            j += 1;
        }
        if depth != 0 { return Err(format!("YARA rule {name} has an unclosed brace.")); }
        let body = &text[body_start..j - 1];
        let rule = parse_yara_body(name, &tags, body)?;
        rules.push(rule);
        i = j;
    }
    if rules.is_empty() { return Err("No YARA rules found. Expected: rule NAME { strings: $a = \"text\" condition: any of them }".into()); }
    Ok(rules)
}

fn parse_yara_body(name: &str, tags: &[String], body: &str) -> Result<YaraRule, String> {
    // Split section headers even when they share a line with content.
    let mut expanded = body.to_string();
    for header in ["meta:", "strings:", "condition:"] {
        expanded = expanded.replace(header, &format!("\n{header}\n"));
    }
    let body = expanded.as_str();
    let mut section = "";
    let mut meta = BTreeMap::new();
    let mut strings = Vec::new();
    let mut condition = String::new();
    for raw_line in body.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        let lower = line.to_ascii_lowercase();
        if lower == "meta:" { section = "meta"; continue; }
        if lower == "strings:" { section = "strings"; continue; }
        if lower.starts_with("condition:") { section = "condition"; condition = line["condition:".len()..].trim().trim_end_matches('}').trim().to_string(); continue; }
        match section {
            "meta" => {
                if let Some((k, v)) = line.split_once('=') {
                    let v = v.trim().trim_matches('"').to_string();
                    meta.insert(k.trim().to_string(), v);
                }
            }
            "strings" => {
                let Some((lhs, rhs)) = line.split_once('=') else { return Err(format!("YARA rule {name}: unsupported line in strings section: {line}")); };
                let lhs = lhs.trim();
                if !lhs.starts_with('$') { return Err(format!("YARA rule {name}: string identifier must start with $ (got {lhs}).")); }
                let rhs = rhs.trim().trim_end_matches(',');
                if !rhs.starts_with('"') || !rhs.ends_with('"') || rhs.len() < 2 {
                    return Err(format!("YARA rule {name}: only literal text strings are supported (got {rhs}). Hex strings and regexes are rejected."));
                }
                let inner = &rhs[1..rhs.len() - 1];
                if inner.ends_with("/i") || inner.ends_with("/s") { return Err(format!("YARA rule {name}: string modifiers are not supported in this subset.")); }
                if inner.is_empty() { return Err(format!("YARA rule {name}: empty string {lhs} is not allowed.")); }
                strings.push(YaraString { name: lhs.to_string(), value: unescape_yara(inner) });
            }
            "condition" => {
                condition.push(' ');
                condition.push_str(&lower);
            }
            _ => return Err(format!("YARA rule {name}: content before meta:/strings:/condition: is not supported.")),
        }
    }
    if strings.is_empty() { return Err(format!("YARA rule {name} has no strings.")); }
    let cond = condition.replace("of them", "").split_whitespace().collect::<Vec<_>>().join(" ");
    let normalized = match cond.as_str() {
        "any" | "1 of ($*)" => "any".to_string(),
        "all" => "all".to_string(),
        _ => return Err(format!("YARA rule {name}: unsupported condition \"{}\". Use 'any of them' or 'all of them'.", condition.trim())),
    };
    Ok(YaraRule { name: name.to_string(), tags: tags.to_vec(), meta, strings, condition: normalized })
}

fn unescape_yara(s: &str) -> String {
    let mut out = String::new(); let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'), Some('t') => out.push('\t'), Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'), Some('"') => out.push('"'), Some(other) => { out.push('\\'); out.push(other); }, None => out.push('\\'),
            }
        } else { out.push(c); }
    }
    out
}

/// Match literal strings against bytes. Returns true when the rule's simple condition is met.
pub fn yara_matches(rule: &YaraRule, data: &[u8]) -> bool {
    if rule.strings.is_empty() { return false; }
    let results: Vec<bool> = rule.strings.iter().map(|s| contains_bytes(data, s.value.as_bytes())).collect();
    if rule.condition == "all" { results.iter().all(|x| *x) } else { results.iter().any(|x| *x) }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() { return false; }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_rule_validation_blocks_bad_or_overbroad_rules() {
        let base = CustomRule { id: "rule-1".into(), name: "Test".into(), description: String::new(), kind: "network".into(), field: "destination_port".into(), operator: "equals".into(), value: "4444".into(), severity: "high".into(), classification: "SUSPICIOUS".into(), risk_score: 60, confidence: 60, enabled: true, version: 1, author: "test".into(), created_at: 1, updated_at: 1 };
        validate_rule(&base).unwrap();
        let mut bad = base.clone(); bad.classification = "MALICIOUS".into();
        assert!(validate_rule(&bad).unwrap_err().contains("threat intelligence"));
        let mut bad = base.clone(); bad.field = "evil_field".into();
        assert!(validate_rule(&bad).is_err());
        let mut bad = base.clone(); bad.operator = "regex".into(); bad.value = "(".into();
        assert!(validate_rule(&bad).is_err());
        let mut bad = base.clone(); bad.operator = "regex".into(); bad.value = "a".repeat(MAX_REGEX_LEN + 1);
        assert!(validate_rule(&bad).is_err());
    }

    #[test]
    fn custom_rule_evaluates_fields_safely() {
        let rule = CustomRule { id: "r1".into(), name: "Risky port".into(), description: String::new(), kind: "network".into(), field: "destination_port".into(), operator: "in_list".into(), value: "4444, 5555".into(), severity: "medium".into(), classification: "SUSPICIOUS".into(), risk_score: 40, confidence: 55, enabled: true, version: 1, author: "t".into(), created_at: 1, updated_at: 1 };
        let mut fields = BTreeMap::new(); fields.insert("destination_port".into(), "4444".into());
        assert!(evaluate_rule(&rule, &fields).unwrap());
        fields.insert("destination_port".into(), "443".into());
        assert!(!evaluate_rule(&rule, &fields).unwrap());
        let empty = BTreeMap::new();
        assert!(!evaluate_rule(&rule, &empty).unwrap());
    }

    #[test]
    fn sigma_simple_rule_imports_as_disabled_suspicious_custom_rule() {
        let yaml = r#"
title: Suspicious PowerShell Download
id: 1234-abcd
description: PowerShell downloading a file
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'Invoke-WebRequest'
  condition: selection
"#;
        let r = import_sigma_subset(yaml, "sigma-", 1000).unwrap();
        assert_eq!(r.rule.kind, "process");
        assert_eq!(r.rule.field, "command_line");
        assert_eq!(r.rule.operator, "contains");
        assert_eq!(r.rule.severity, "high");
        assert_eq!(r.rule.classification, "SUSPICIOUS");
        assert!(!r.rule.enabled);
        assert!(r.rule.id.starts_with("sigma-1234-abcd"));
        assert!(r.subset);
        validate_rule(&r.rule).unwrap();
    }

    #[test]
    fn sigma_complex_conditions_or_unknown_fields_are_rejected() {
        let complex = r#"
title: Complex
level: high
detection:
  selection:
    Image|endswith: '\cmd.exe'
  filter:
    User: 'SYSTEM'
  condition: selection and not filter
"#;
        assert!(import_sigma_subset(complex, "sigma-", 1).unwrap_err().contains("Unsupported Sigma condition"));
        let unknown = "title: X\nlevel: low\ndetection:\n  selection:\n    RegistryKey: 'HKLM'\n  condition: selection\n";
        assert!(import_sigma_subset(unknown, "sigma-", 1).unwrap_err().contains("not mapped"));
    }

    #[test]
    fn yara_subset_parses_and_scans_literals() {
        let text = r#"
rule TestEicarLike : test demo {
  meta:
    author = "unit test"
  strings:
    $a = "GUARDPILOT_TEST_STRING"
    $b = "second-literal"
  condition:
    all of them
}
"#;
        let rules = parse_yara_subset(text).unwrap();
        assert_eq!(rules.len(), 1);
        let r = &rules[0];
        assert_eq!(r.tags, vec!["test".to_string(), "demo".to_string()]);
        assert_eq!(r.condition, "all");
        assert!(yara_matches(r, b"xx GUARDPILOT_TEST_STRING xx second-literal yy"));
        assert!(!yara_matches(r, b"only GUARDPILOT_TEST_STRING here"));
        let unsupported = "rule Bad { strings: $a = { 4D 5A } condition: any of them }";
        assert!(parse_yara_subset(unsupported).unwrap_err().contains("only literal text strings"));
        let regex_rule = "rule Bad2 { strings: $a = /abc/ condition: any of them }";
        assert!(parse_yara_subset(regex_rule).is_err());
    }
}
