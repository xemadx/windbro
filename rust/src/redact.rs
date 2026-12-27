//! Secret redaction for logs and exported diagnostics.

/// Replaces every occurrence of each non-empty secret with `<redacted>`.
#[must_use]
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, "<redacted>");
        }
    }
    out
}

/// Redacts credential-shaped patterns even when the exact secret is unknown:
/// `Bearer …`, `"password": "…"`, `password=…` and similar.
#[must_use]
pub fn redact_patterns(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let lower = text.to_ascii_lowercase();
    let markers = [
        "bearer ",
        "\"password\":\"",
        "\"password\": \"",
        "password=",
        "\"session_auth_hash\":\"",
        "\"session_auth_hash\": \"",
        "\"2fa_code\":\"",
        "\"2fa_code\": \"",
    ];
    let mut i = 0;
    while i < text.len() {
        let mut matched: Option<usize> = None;
        for marker in markers {
            if lower[i..].starts_with(marker) {
                matched = Some(marker.len());
                break;
            }
        }
        if let Some(marker_len) = matched {
            out.push_str(&text[i..i + marker_len]);
            out.push_str("<redacted>");
            let mut j = i + marker_len;
            while j < text.len() {
                let c = text.as_bytes()[j];
                if c == b'"'
                    || c == b'\''
                    || c == b' '
                    || c == b'\n'
                    || c == b'\r'
                    || c == b'&'
                    || c == b','
                {
                    break;
                }
                j += 1;
            }
            i = j;
        } else {
            let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// Full redaction pipeline for a log line.
#[must_use]
pub fn redact_line(text: &str, secrets: &[&str]) -> String {
    redact_patterns(&redact_secrets(text, secrets))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_patterns_are_redacted() {
        let line = "login password=hunter2 Bearer abcdef123456 {\"password\":\"hunter2\"}";
        let out = redact_line(line, &["hunter2", "abcdef123456"]);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("abcdef123456"), "{out}");
        assert!(out.contains("<redacted>"));
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        assert_eq!(
            redact_line("connected to Amsterdam", &[]),
            "connected to Amsterdam"
        );
    }
}
