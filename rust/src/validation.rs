//! Strict validation for every value that arrives from the network.

use crate::error::{Error, Result};

/// The only API domains WindBro will ever talk to. There is deliberately no
/// dynamic TXT lookup and no cached domain: a tampered cache must not be able
/// to redirect credentials.
pub const API_DOMAINS: [&str; 2] = ["windscribe.com", "totallyacdn.com"];

/// Suffixes a proxy hostname may end with. Anything else is rejected before
/// proxy credentials are sent anywhere near it.
pub const PROXY_HOST_SUFFIXES: [&str; 5] = [
    "windscribe.com",
    "totallyacdn.com",
    "whiskergalaxy.com",
    "deepstateplatypus.com",
    "staticnetcontent.com",
];

fn is_valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Validates DNS hostname syntax (no scheme, port, path or userinfo).
#[must_use]
pub fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2 && labels.iter().all(|l| is_valid_label(l))
}

/// Validates a proxy hostname against syntax and the suffix allowlist.
///
/// Returns the normalized (lower-case) hostname.
pub fn validate_proxy_hostname(host: &str) -> Result<String> {
    let normalized = host.trim().to_ascii_lowercase();
    if !is_valid_hostname(&normalized) {
        return Err(Error::Validation(format!(
            "proxy hostname has invalid syntax: {host:?}"
        )));
    }
    let allowed = PROXY_HOST_SUFFIXES.iter().any(|suffix| {
        normalized == *suffix
            || normalized
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    });
    if !allowed {
        return Err(Error::Validation(format!(
            "proxy hostname is not on the allowlist: {normalized}"
        )));
    }
    Ok(normalized)
}

/// Validates an API domain. Only the two hardcoded domains pass.
pub fn validate_api_domain(domain: &str) -> Result<&'static str> {
    API_DOMAINS
        .iter()
        .copied()
        .find(|d| *d == domain)
        .ok_or_else(|| Error::Validation(format!("API domain is not allowlisted: {domain}")))
}

/// Validates a token-like string (session hash, loc hash, alc entry).
pub fn validate_token(value: &str, field: &str, max_len: usize) -> Result<String> {
    if value.is_empty() || value.len() > max_len {
        return Err(Error::Validation(format!("{field} has an invalid length")));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'='))
    {
        return Err(Error::Validation(format!(
            "{field} contains unexpected characters"
        )));
    }
    Ok(value.to_owned())
}

/// Cleans a display string from the API: caps length, drops control chars.
#[must_use]
pub fn clean_display(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Validates a two-letter country code and returns it upper-case.
#[must_use]
pub fn clean_country_code(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() == 2 && trimmed.bytes().all(|b| b.is_ascii_alphabetic()) {
        trimmed.to_ascii_uppercase()
    } else {
        String::new()
    }
}

/// Bounds for the slider captcha, in Windscribe's 221-unit coordinate space.
pub mod captcha {
    use crate::error::{Error, Result};

    /// Width of the captcha coordinate space.
    pub const SPACE_WIDTH: i64 = 221;
    /// Maximum trail points accepted.
    pub const MAX_TRAIL: usize = 50;
    /// Maximum base64 length of one captcha image.
    pub const MAX_IMAGE_B64: usize = 700_000;
    /// Maximum decoded size of one captcha image.
    pub const MAX_IMAGE_BYTES: usize = 512 * 1024;

    /// Validates a captcha solution and drag trail.
    pub fn validate_solution(solution: i64, trail_x: &[i64], trail_y: &[i64]) -> Result<()> {
        if !(0..=SPACE_WIDTH).contains(&solution) {
            return Err(Error::Validation("captcha solution out of bounds".into()));
        }
        if trail_x.len() != trail_y.len() || trail_x.len() > MAX_TRAIL {
            return Err(Error::Validation(
                "captcha trail has an invalid length".into(),
            ));
        }
        if trail_x.iter().any(|x| !(0..=SPACE_WIDTH).contains(x))
            || trail_y.iter().any(|y| !(-50..=400).contains(y))
        {
            return Err(Error::Validation("captcha trail out of bounds".into()));
        }
        Ok(())
    }

    /// Validates one base64 captcha image: size cap, decodable, PNG or JPEG.
    pub fn validate_image_b64(value: &str) -> Result<()> {
        use base64::Engine as _;
        if value.is_empty() || value.len() > MAX_IMAGE_B64 {
            return Err(Error::Validation(
                "captcha image has an invalid size".into(),
            ));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|_| Error::Validation("captcha image is not valid base64".into()))?;
        if decoded.len() > MAX_IMAGE_BYTES {
            return Err(Error::Validation("captcha image is too large".into()));
        }
        let is_png = decoded.starts_with(&[0x89, b'P', b'N', b'G']);
        let is_jpeg = decoded.starts_with(&[0xFF, 0xD8, 0xFF]);
        if !is_png && !is_jpeg {
            return Err(Error::Validation("captcha image is not PNG or JPEG".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlisted_proxy_hosts_pass() {
        for host in [
            "ams-001.windscribe.com",
            "x.totallyacdn.com",
            "a.b.whiskergalaxy.com",
            "node.deepstateplatypus.com",
            "cdn.staticnetcontent.com",
            "AMS-001.Windscribe.COM",
        ] {
            assert!(validate_proxy_hostname(host).is_ok(), "{host}");
        }
    }

    #[test]
    fn hostile_proxy_hosts_are_rejected() {
        for host in [
            "evil.com",
            "windscribe.com.evil.com",
            "evilwindscribe.com",
            "windscribe.com@evil.com",
            "https://ams.windscribe.com",
            "ams.windscribe.com:443",
            "ams.windscribe.com/path",
            "-bad.windscribe.com",
            "bad-.windscribe.com",
            "a..windscribe.com",
            ".windscribe.com",
            "windscribe.com.",
            "",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(validate_proxy_hostname(host).is_err(), "{host}");
        }
    }

    #[test]
    fn api_domains_are_hardcoded() {
        assert!(validate_api_domain("windscribe.com").is_ok());
        assert!(validate_api_domain("totallyacdn.com").is_ok());
        assert!(validate_api_domain("evil.com").is_err());
        assert!(validate_api_domain("api.windscribe.com").is_err());
    }
}
