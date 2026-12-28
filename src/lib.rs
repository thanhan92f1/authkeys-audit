//! Audit OpenSSH `authorized_keys` files.
//!
//! ```
//! use authkeys_audit::{audit, Options};
//!
//! let text = "no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB ops@example.com\n";
//! let report = audit(text, &Options::default());
//! let key = &report.keys[0];
//! assert_eq!(key.algorithm.as_deref(), Some("ed25519"));
//! assert!(key.fingerprint.as_deref().unwrap().starts_with("SHA256:"));
//! ```

pub mod wire;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
}

/// One `name[="value"]` key option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyOption {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// One non-comment line of the file.
#[derive(Debug, Clone, Serialize)]
pub struct KeyEntry {
    pub line: usize,
    /// Type named on the line, e.g. `ssh-ed25519`.
    pub key_type: Option<String>,
    pub algorithm: Option<String>,
    pub bits: Option<u32>,
    pub fingerprint: Option<String>,
    pub comment: Option<String>,
    pub options: Vec<KeyOption>,
    pub security_key: bool,
    pub certificate: bool,
    pub findings: Vec<Finding>,
}

impl KeyEntry {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub keys: Vec<KeyEntry>,
}

impl Report {
    pub fn count(&self, severity: Severity) -> usize {
        self.keys
            .iter()
            .flat_map(|k| &k.findings)
            .filter(|f| f.severity == severity)
            .count()
    }
}

/// Audit settings.
#[derive(Debug, Clone)]
pub struct Options {
    /// RSA keys below this size are warnings (default 3072).
    pub min_rsa_bits: u32,
    /// RSA keys below this size are errors (default 2048).
    pub fail_rsa_bits: u32,
    /// Current time as Unix seconds, for `expiry-time` checks.
    pub now: i64,
}

impl Default for Options {
    fn default() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            min_rsa_bits: 3072,
            fail_rsa_bits: 2048,
            now,
        }
    }
}

/// Every finding code with its default severity and meaning.
pub const CODES: &[(&str, Severity, &str)] = &[
    (
        "invalid-line",
        Severity::Error,
        "line cannot be parsed as a key",
    ),
    (
        "invalid-base64",
        Severity::Error,
        "key data is not valid base64",
    ),
    ("invalid-key", Severity::Error, "key blob cannot be decoded"),
    (
        "type-mismatch",
        Severity::Error,
        "type on the line differs from the type inside the key",
    ),
    (
        "dsa-key",
        Severity::Error,
        "DSA keys are insecure and no longer supported by OpenSSH",
    ),
    (
        "rsa-too-small",
        Severity::Error,
        "RSA key below the error threshold (2048 bits)",
    ),
    (
        "rsa-small",
        Severity::Warning,
        "RSA key below the recommended size (3072 bits)",
    ),
    (
        "duplicate-key",
        Severity::Warning,
        "same key appears more than once; only the first line's options apply",
    ),
    (
        "unknown-option",
        Severity::Warning,
        "option not known to OpenSSH",
    ),
    ("expired", Severity::Warning, "expiry-time is in the past"),
    (
        "bad-expiry",
        Severity::Warning,
        "expiry-time cannot be parsed",
    ),
    (
        "unknown-key-type",
        Severity::Warning,
        "key type not recognised",
    ),
    (
        "no-restrictions",
        Severity::Info,
        "no from=, command= or restrict option",
    ),
    (
        "no-comment",
        Severity::Info,
        "no comment to identify the key owner",
    ),
    (
        "cert-authority",
        Severity::Info,
        "line trusts a certificate authority",
    ),
];

const KNOWN_OPTIONS: &[&str] = &[
    "agent-forwarding",
    "cert-authority",
    "command",
    "environment",
    "expiry-time",
    "from",
    "no-agent-forwarding",
    "no-port-forwarding",
    "no-pty",
    "no-touch-required",
    "no-user-rc",
    "no-x11-forwarding",
    "permitlisten",
    "permitopen",
    "port-forwarding",
    "principals",
    "pty",
    "restrict",
    "tunnel",
    "user-rc",
    "verify-required",
    "x11-forwarding",
];

fn looks_like_key_type(token: &str) -> bool {
    token.starts_with("ssh-")
        || token.starts_with("ecdsa-sha2-")
        || token.starts_with("sk-ssh-")
        || token.starts_with("sk-ecdsa-")
}

/// Split the leading option string (quotes may contain spaces and commas).
fn split_options(line: &str) -> (&str, &str) {
    let mut in_quote = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quote => escaped = true,
            '"' => in_quote = !in_quote,
            c if c.is_whitespace() && !in_quote => return (&line[..i], line[i..].trim_start()),
            _ => {}
        }
    }
    (line, "")
}

fn parse_options(text: &str) -> Vec<KeyOption> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    let mut push = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        let (name, value) = match raw.split_once('=') {
            Some((n, v)) => {
                let v = v.strip_prefix('"').unwrap_or(v);
                let v = v.strip_suffix('"').unwrap_or(v);
                (n, Some(v.replace("\\\"", "\"")))
            }
            None => (raw, None),
        };
        out.push(KeyOption {
            name: name.to_ascii_lowercase(),
            value,
        });
    };
    for c in text.chars() {
        if escaped {
            escaped = false;
            cur.push(c);
            continue;
        }
        match c {
            '\\' if in_quote => {
                escaped = true;
                cur.push(c);
            }
            '"' => {
                in_quote = !in_quote;
                cur.push(c);
            }
            ',' if !in_quote => {
                push(&cur);
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    push(&cur);
    out
}

/// Parse `YYYYMMDD[HHMM[SS]][Z]` into Unix seconds (interpreted as UTC).
pub fn parse_expiry(value: &str) -> Option<i64> {
    let v = value.strip_suffix('Z').unwrap_or(value);
    if !v.bytes().all(|b| b.is_ascii_digit()) || ![8, 12, 14].contains(&v.len()) {
        return None;
    }
    let num = |a: usize, b: usize| v[a..b].parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(4, 6)?, num(6, 8)?);
    let (hh, mm) = if v.len() >= 12 {
        (num(8, 10)?, num(10, 12)?)
    } else {
        (0, 0)
    };
    let ss = if v.len() == 14 { num(12, 14)? } else { 0 };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn finding(code: &'static str, message: impl Into<String>) -> Finding {
    let severity = CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, s, _)| *s)
        .unwrap_or(Severity::Warning);
    Finding {
        code,
        severity,
        message: message.into(),
    }
}

/// SHA256 fingerprint in OpenSSH format (`SHA256:` + unpadded base64).
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

fn parse_line(lineno: usize, line: &str, opts: &Options) -> KeyEntry {
    let mut entry = KeyEntry {
        line: lineno,
        key_type: None,
        algorithm: None,
        bits: None,
        fingerprint: None,
        comment: None,
        options: Vec::new(),
        security_key: false,
        certificate: false,
        findings: Vec::new(),
    };
    let first = line.split_whitespace().next().unwrap_or("");
    let rest = if looks_like_key_type(first) {
        line
    } else {
        let (o, rest) = split_options(line);
        entry.options = parse_options(o);
        rest
    };
    let mut parts = rest.splitn(3, char::is_whitespace);
    let (Some(kt), Some(b64)) = (parts.next(), parts.next()) else {
        entry.findings.push(finding(
            "invalid-line",
            "expected [options] keytype base64 [comment]",
        ));
        return entry;
    };
    entry.key_type = Some(kt.to_string());
    entry.comment = parts
        .next()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string);

    let blob = match STANDARD.decode(b64.trim()) {
        Ok(b) => b,
        Err(_) => {
            entry
                .findings
                .push(finding("invalid-base64", "key data is not valid base64"));
            return entry;
        }
    };
    entry.fingerprint = Some(fingerprint(&blob));
    match wire::decode(&blob) {
        Ok(info) => {
            if info.key_type != kt {
                entry.findings.push(finding(
                    "type-mismatch",
                    format!(
                        "line says {kt} but the key is {}; sshd rejects it",
                        info.key_type
                    ),
                ));
            }
            entry.algorithm = Some(info.algorithm.to_string());
            entry.bits = Some(info.bits);
            entry.security_key = info.security_key;
            entry.certificate = info.certificate;
            match info.algorithm {
                "dsa" => entry.findings.push(finding(
                    "dsa-key",
                    "DSA keys are limited to 1024 bits and were removed from OpenSSH",
                )),
                "rsa" if info.bits < opts.fail_rsa_bits => entry.findings.push(finding(
                    "rsa-too-small",
                    format!(
                        "RSA key has {} bits (minimum {})",
                        info.bits, opts.fail_rsa_bits
                    ),
                )),
                "rsa" if info.bits < opts.min_rsa_bits => entry.findings.push(finding(
                    "rsa-small",
                    format!(
                        "RSA key has {} bits; {} or more is recommended",
                        info.bits, opts.min_rsa_bits
                    ),
                )),
                _ => {}
            }
        }
        Err(wire::WireError::UnknownType(t)) => entry.findings.push(finding(
            "unknown-key-type",
            format!("key type {t:?} is not recognised"),
        )),
        Err(e) => entry.findings.push(finding("invalid-key", e.to_string())),
    }

    for o in &entry.options {
        if !KNOWN_OPTIONS.contains(&o.name.as_str()) {
            entry.findings.push(finding(
                "unknown-option",
                format!("unknown option {:?}; sshd refuses the whole line", o.name),
            ));
        }
        if o.name == "expiry-time" {
            match o.value.as_deref().and_then(parse_expiry) {
                Some(t) if t <= opts.now => entry.findings.push(finding(
                    "expired",
                    format!(
                        "expiry-time {} has passed; the key no longer works and can be removed",
                        o.value.as_deref().unwrap_or("")
                    ),
                )),
                Some(_) => {}
                None => entry.findings.push(finding(
                    "bad-expiry",
                    format!(
                        "cannot parse expiry-time {:?} (want YYYYMMDD[HHMM[SS]])",
                        o.value.as_deref().unwrap_or("")
                    ),
                )),
            }
        }
    }
    let has = |n: &str| entry.options.iter().any(|o| o.name == n);
    if has("cert-authority") {
        entry.findings.push(finding(
            "cert-authority",
            "trusts every certificate signed by this CA key",
        ));
    }
    if !has("from") && !has("command") && !has("restrict") {
        entry.findings.push(finding(
            "no-restrictions",
            "no from=, command= or restrict option",
        ));
    }
    if entry.comment.is_none() {
        entry.findings.push(finding(
            "no-comment",
            "no comment identifying the key owner",
        ));
    }
    entry
}

/// Audit the text of an `authorized_keys` file.
pub fn audit(text: &str, opts: &Options) -> Report {
    let mut keys = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut entry = parse_line(i + 1, line, opts);
        if let Some(fp) = &entry.fingerprint {
            if let Some(prev) = seen.get(fp) {
                entry.findings.push(finding(
                    "duplicate-key",
                    format!("same key as line {prev}; the options that apply depend on line order and from= matching, keep one line per key"),
                ));
            } else {
                seen.insert(fp.clone(), i + 1);
            }
        }
        entry
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        keys.push(entry);
    }
    Report { keys }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tests::{ed25519_blob, rsa_blob};

    fn opts() -> Options {
        Options {
            now: parse_expiry("20261228").unwrap(),
            ..Options::default()
        }
    }

    fn line(prefix: &str, blob: &[u8], comment: &str) -> String {
        let kt = if blob[4..].starts_with(b"ssh-rsa") {
            "ssh-rsa"
        } else {
            "ssh-ed25519"
        };
        format!("{prefix}{kt} {} {comment}", STANDARD.encode(blob))
    }

    fn codes(e: &KeyEntry) -> Vec<&'static str> {
        let mut c: Vec<_> = e.findings.iter().map(|f| f.code).collect();
        c.sort();
        c
    }

    #[test]
    fn options_with_quotes() {
        let o = parse_options(r#"from="192.0.2.0/24,198.51.100.7",command="echo \"a b\"",no-pty"#);
        assert_eq!(o.len(), 3);
        assert_eq!(o[0].value.as_deref(), Some("192.0.2.0/24,198.51.100.7"));
        assert_eq!(o[1].value.as_deref(), Some("echo \"a b\""));
        assert_eq!(
            o[2],
            KeyOption {
                name: "no-pty".into(),
                value: None
            }
        );
    }

    #[test]
    fn restricted_ed25519_is_clean() {
        let text = line(
            r#"from="192.0.2.0/24",restrict "#,
            &ed25519_blob(1),
            "ops@example.com",
        );
        let r = audit(&text, &opts());
        assert!(r.keys[0].findings.is_empty(), "{:?}", r.keys[0].findings);
        assert_eq!(r.keys[0].comment.as_deref(), Some("ops@example.com"));
    }

    #[test]
    fn rsa_sizes() {
        let o = opts();
        let small = audit(&line("restrict ", &rsa_blob(1024, 1), "a"), &o);
        assert_eq!(codes(&small.keys[0]), vec!["rsa-too-small"]);
        let mid = audit(&line("restrict ", &rsa_blob(2048, 1), "a"), &o);
        assert_eq!(codes(&mid.keys[0]), vec!["rsa-small"]);
        let ok = audit(&line("restrict ", &rsa_blob(4096, 1), "a"), &o);
        assert!(ok.keys[0].findings.is_empty());
    }

    #[test]
    fn duplicates_and_info() {
        let k = ed25519_blob(5);
        let text = format!(
            "{}\n# comment\n\n{}\n",
            line("", &k, ""),
            line("restrict ", &k, "x")
        );
        let r = audit(&text, &opts());
        assert_eq!(codes(&r.keys[0]), vec!["no-comment", "no-restrictions"]);
        assert_eq!(codes(&r.keys[1]), vec!["duplicate-key"]);
        assert!(r.keys[1].findings[0].message.contains("line 1"));
        assert_eq!(r.keys[1].line, 4);
    }

    #[test]
    fn expiry() {
        assert_eq!(parse_expiry("19700101"), Some(0));
        assert_eq!(parse_expiry("20000301120000Z"), Some(951_912_000));
        assert_eq!(parse_expiry("2026131"), None);
        assert_eq!(parse_expiry("20261301"), None);
        let o = opts();
        let past = audit(
            &line("restrict,expiry-time=\"20250101\" ", &ed25519_blob(2), "a"),
            &o,
        );
        assert_eq!(codes(&past.keys[0]), vec!["expired"]);
        let future = audit(
            &line("restrict,expiry-time=\"20300101\" ", &ed25519_blob(2), "a"),
            &o,
        );
        assert!(future.keys[0].findings.is_empty());
        let bad = audit(
            &line("restrict,expiry-time=soon ", &ed25519_blob(2), "a"),
            &o,
        );
        assert_eq!(codes(&bad.keys[0]), vec!["bad-expiry"]);
    }

    #[test]
    fn broken_lines() {
        let o = opts();
        assert_eq!(
            codes(&audit("ssh-ed25519\n", &o).keys[0])[0],
            "invalid-line"
        );
        assert!(
            codes(&audit("ssh-ed25519 !!!notbase64 x\n", &o).keys[0]).contains(&"invalid-base64")
        );
        let mismatched = format!("restrict ssh-rsa {} x", STANDARD.encode(ed25519_blob(1)));
        assert_eq!(
            codes(&audit(&mismatched, &o).keys[0]),
            vec!["type-mismatch"]
        );
        let unknown = audit(&line("restrict,bogus-opt ", &ed25519_blob(1), "x"), &o);
        assert_eq!(codes(&unknown.keys[0]), vec!["unknown-option"]);
        let truncated = format!(
            "restrict ssh-rsa {} x",
            STANDARD.encode(&rsa_blob(2048, 1)[..40])
        );
        assert_eq!(codes(&audit(&truncated, &o).keys[0]), vec!["invalid-key"]);
    }

    #[test]
    fn cert_authority() {
        let r = audit(
            &line("cert-authority,principals=\"ops\" ", &ed25519_blob(3), "ca"),
            &opts(),
        );
        assert_eq!(codes(&r.keys[0]), vec!["cert-authority", "no-restrictions"]);
    }

    #[test]
    fn fingerprint_format() {
        // Known vector: SHA256 of the empty string.
        assert_eq!(
            fingerprint(b""),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn codes_documented() {
        for (c, s, _) in CODES {
            assert_eq!(finding(c, "").severity, *s);
        }
    }
}
