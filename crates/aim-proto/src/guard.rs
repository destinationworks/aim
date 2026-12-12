//! Refuses messages that look like they carry credentials.
//!
//! This is a safety net, not a guarantee: it catches the common shapes of
//! keys and tokens so an agent cannot casually paste one to another computer.
//! The error names the rule, never the matched text.

use std::sync::OnceLock;

use regex::RegexSet;
use serde_json::Value;

use crate::names::is_forbidden_unicode;

const RULES: &[(&str, &str)] = &[
    (
        "private key block",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?:\s+BLOCK)?-----",
    ),
    (
        "AIM key",
        r"(?:^|[^A-Za-z0-9_-])aim[12]_[A-Za-z0-9_-]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "AIM PQC secret key bundle",
        r"(?:aim-kem-sec-v1|aim-sig-sec-v1|dk_b64|ml_dsa_87_pkcs8_b64|slh_dsa_sha2_256f_sk_b64)",
    ),
    (
        "OpenAI/Anthropic-style API key",
        r"(?:^|[^A-Za-z0-9_-])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "Stripe restricted key",
        r"(?:^|[^A-Za-z0-9_-])rk_live_[A-Za-z0-9]{16,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "GitHub token",
        r"(?:^|[^A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9]{30,512}|github_pat_[A-Za-z0-9_]{30,512})(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "GitLab token",
        r"(?:^|[^A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "npm token",
        r"(?:^|[^A-Za-z0-9_-])npm_[A-Za-z0-9]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "PyPI token",
        r"(?:^|[^A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "HuggingFace token",
        r"(?:^|[^A-Za-z0-9_-])hf_[A-Za-z0-9]{20,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "Slack token",
        r"(?:^|[^A-Za-z0-9_-])xox[abprs]-[A-Za-z0-9-]{10,512}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "AWS access key",
        r"(?:^|[^A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{16}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "Google API key",
        r"(?:^|[^A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35,64}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "JSON Web Token",
        r"(?:^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:$|[^A-Za-z0-9_-])",
    ),
    (
        "bearer or basic credential",
        r"(?i)\b(?:authorization:\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{16,}",
    ),
    (
        "credentialed URL",
        r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]{6,}@[^\s/]+",
    ),
    (
        "assigned secret",
        r#"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key)["']?\s*[:=]\s*["']?[^\s"'<>]{8,}"#,
    ),
];

fn rules() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        RegexSet::new(RULES.iter().map(|(_, pattern)| *pattern)).expect("valid guard rules")
    })
}

fn is_invisible_or_forbidden(c: char) -> bool {
    is_forbidden_unicode(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{FFFD}'
                | '\u{E0100}'..='\u{E01EF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn strip_invisible(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_invisible_or_forbidden(c))
        .collect()
}

/// Returns the name of the first rule `text` trips, if any.
pub fn find_secret(text: &str) -> Option<&'static str> {
    if let Some(m) = rules().matches(text).iter().next() {
        return Some(RULES[m].0);
    }
    if text.chars().any(is_invisible_or_forbidden) {
        let stripped = strip_invisible(text);
        return rules().matches(&stripped).iter().next().map(|i| RULES[i].0);
    }
    None
}

/// Scans arbitrary bytes (including non-UTF-8 binary blobs) for credential patterns.
pub fn find_secret_bytes(raw: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(raw);
    find_secret(&text)
}

/// Checks binary artifacts for credential patterns and terminal/display
/// controls without treating ordinary binary data as malformed text.
pub fn artifact_content_issue(raw: &[u8]) -> Option<&'static str> {
    if let Some(rule) = find_secret_bytes(raw) {
        return Some(rule);
    }

    if raw
        .windows(2)
        .any(|pair| pair[0] == 0x1b && matches!(pair[1], b'[' | b']' | b'P' | b'^' | b'_'))
    {
        return Some("ANSI escape sequence");
    }

    let Ok(text) = std::str::from_utf8(raw) else {
        return None;
    };
    for ch in text.chars() {
        if is_forbidden_unicode(ch) {
            return Some("invisible or BiDi Unicode character");
        }
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            return Some("control character");
        }
    }
    None
}

/// Checks every field of a message. `Err` names the field and the rule.
pub fn check_fields<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    for (field, text) in fields {
        if let Some(rule) = find_secret(text) {
            return Err(format!(
                "{field} looks like it contains a credential ({rule}); AIM never carries secrets. Remove it and send again."
            ));
        }
    }
    Ok(())
}

/// Recursively verifies every string key and string value inside a JSON payload
/// contains no forbidden control/Unicode characters and no credential patterns.
pub fn check_json_value(field: &str, value: &Value) -> Result<(), String> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => {
            if s.chars().any(|c| {
                (c.is_control() && !matches!(c, '\n' | '\t' | '\r')) || is_forbidden_unicode(c)
            }) {
                return Err(format!(
                    "{field} contains forbidden control or Unicode characters"
                ));
            }
            if let Some(rule) = find_secret(s) {
                return Err(format!(
                    "{field} looks like it contains a credential ({rule}); AIM never carries secrets."
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                check_json_value(field, item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.chars().any(|c| c.is_control() || is_forbidden_unicode(c)) {
                    return Err(format!(
                        "{field} key contains forbidden control or Unicode characters"
                    ));
                }
                if let Some(rule) = find_secret(k) {
                    return Err(format!(
                        "{field} looks like it contains a credential ({rule}); AIM never carries secrets."
                    ));
                }
                check_json_value(field, v)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_common_credentials() {
        let samples = [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "key is aim1_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
            "key is aim2_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghij",
            r#"{"version":"aim-kem-sec-v1","dk_b64":"abc"}"#,
            r#"{"version":"aim-sig-sec-v1","ml_dsa_87_pkcs8_b64":"abc","slh_dsa_sha2_256f_sk_b64":"xyz"}"#,
            "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
            "glpat-abcdefghijklmnopqrstuvwxyz",
            "npm_abcdefghijklmnopqrstuvwxyz012345",
            "hf_abcdefghijklmnopqrstuvwxyz012345",
            "xoxb-1234567890-abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyA-abcdefghijklmnopqrstuvwxyz012345",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            "postgres://alice:supersecretpass@db.example.internal/app",
            "password=correct-horse-battery",
            "API_KEY: \"0123456789abcdef\"",
            r#"{"password":"supersecretpassword123"}"#,
            "ghp_\u{200B}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{00AD}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{034F}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{180E}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{202E}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{2060}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{2066}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{FEFF}abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_\u{E0001}abcdefghijklmnopqrstuvwxyz0123456789",
        ];
        for sample in samples {
            assert!(find_secret(sample).is_some(), "missed: {sample}");
        }
        let binary_with_secret =
            b"\xff\xfe\x00ghp_\xe2\x81\xa0abcdefghijklmnopqrstuvwxyz0123456789\xff";
        assert!(find_secret_bytes(binary_with_secret).is_some());
    }

    #[test]
    fn leaves_ordinary_engineering_text_alone() {
        let samples = [
            "Clippy and 14 tests pass on 1234abcd; need macOS QA of the dialog.",
            "Use the Authorization header with a bearer key from the key file.",
            "token=short",
            "set password via the key file, never in the message",
            "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "commit 0000000000000000000000000000000000000000 deployed to host-a",
            "skip-checks were not used",
        ];
        for sample in samples {
            assert_eq!(find_secret(sample), None, "false positive: {sample}");
        }
    }

    #[test]
    fn artifact_guard_checks_text_controls_and_known_ansi_without_rejecting_binary() {
        assert_eq!(
            artifact_content_issue(b"ordinary log\nline two\tcolumn"),
            None
        );
        assert_eq!(
            artifact_content_issue("hidden\u{202e}text".as_bytes()),
            Some("invisible or BiDi Unicode character")
        );
        assert_eq!(
            artifact_content_issue(b"\x1b[31mred\x1b[0m"),
            Some("ANSI escape sequence")
        );
        assert_eq!(
            artifact_content_issue("text\u{009b}control".as_bytes()),
            Some("control character")
        );
        assert_eq!(
            artifact_content_issue(&[0x89, b'P', b'N', b'G', 0x00, 0xfe, 0x90, 0x9b]),
            None
        );
    }

    #[test]
    fn public_pqc_bundles_and_envelopes_do_not_trip_secret_guard() {
        let kem_sec = crate::crypto::MlKem1024SecretKeyBundle::generate().unwrap();
        let kem_pub = kem_sec.public_bundle().unwrap();
        let ek = kem_pub.encapsulation_key_bytes().unwrap();
        let env = crate::crypto::seal_envelope_mlkem1024(
            &ek,
            b"synthetic non-secret verification message",
            Some("macbook:agy:s1"),
            "ctx-1",
        )
        .unwrap();

        let kem_pub_json = serde_json::to_string(&kem_pub).unwrap();
        let env_json = serde_json::to_string(&env).unwrap();
        assert_eq!(find_secret(&kem_pub_json), None);
        assert_eq!(find_secret(&env_json), None);

        // Secret bundles MUST trip the guard if someone tries to send them.
        let kem_sec_json = serde_json::to_string(&kem_sec).unwrap();
        assert!(find_secret(&kem_sec_json).is_some());
    }

    #[test]
    fn pqc_base64url_with_embedded_or_leading_sk_hf_does_not_false_positive() {
        // Construct deterministic PQC-sized base64url strings containing sk-, hf_, ghp_, aim2_
        // both embedded mid-string and at index 0 of a 6170+ char signature/manifest.
        let embedded = format!(
            "{}sk-proj-abcdefghijklmnopqrstuvwxyz012345{}hf_abcdefghijklmnopqrstuvwxyz012345{}",
            "A".repeat(100),
            "B".repeat(100),
            "C".repeat(6000)
        );
        let leading = format!(
            "sk-proj-abcdefghijklmnopqrstuvwxyz012345{}",
            "D".repeat(600)
        );
        let leading_hf = format!("hf_abcdefghijklmnopqrstuvwxyz012345{}", "E".repeat(600));
        let manifest_like = serde_json::json!({
            "version": "aim-manifest-v1",
            "domain": "aim-message-v1",
            "ml_dsa_87_sig_b64": embedded,
            "slh_dsa_sha2_256f_sig_b64": leading,
            "kem_ciphertext_b64": leading_hf,
        });
        assert!(check_json_value("payload", &manifest_like).is_ok());
        assert_eq!(
            artifact_content_issue(manifest_like.to_string().as_bytes()),
            None
        );

        // Actual secret tokens in text/JSON MUST still be blocked.
        for real in [
            "token: sk-proj-abcdefghijklmnopqrstuvwxyz012345",
            "hf_abcdefghijklmnopqrstuvwxyz012345",
            "aim2_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghij",
            r#"{"leaked":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}"#,
        ] {
            assert!(find_secret(real).is_some(), "missed real secret: {real}");
        }
    }

    #[test]
    fn errors_name_the_field_not_the_secret() {
        let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let err = check_fields([("body", "fine"), ("payload", secret)]).unwrap_err();
        assert!(err.starts_with("payload"));
        assert!(err.contains("GitHub token"));
        assert!(!err.contains(secret));
    }
}
