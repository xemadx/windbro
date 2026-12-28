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

/// Validates an opaque server token (session hash, loc hash, alc entry).
///
/// The real Windscribe session hash is NOT limited to `[A-Za-z0-9-_.=]`:
/// on Android beta.3 that allowlist rejected a genuine hash after a
/// correctly solved captcha, showing "session hash invalid" even though
/// the server had accepted the login. The original Python client accepts
/// the hash verbatim. We only require header-safe visible ASCII (no
/// space/control/CR/LF, so it can never break the Authorization header)
/// plus a generous length cap.
pub fn validate_token(value: &str, field: &str, max_len: usize) -> Result<String> {
    if value.is_empty() || value.len() > max_len {
        return Err(Error::Validation(format!("{field} has an invalid length")));
    }
    if !value.bytes().all(|b| (33..=126).contains(&b)) {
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

    /// Width of the captcha coordinate space (scene units).
    pub const SPACE_WIDTH: i64 = 221;
    /// The submitted solution is in original bitmap pixels
    /// (`x0 / scale`), so it can exceed the 221-unit scene width.
    pub const MAX_SOLUTION: i64 = 4096;
    /// Maximum trail points accepted.
    pub const MAX_TRAIL: usize = 50;
    /// Maximum base64 length of one captcha image.
    pub const MAX_IMAGE_B64: usize = 700_000;
    /// Maximum decoded size of one captcha image.
    pub const MAX_IMAGE_BYTES: usize = 512 * 1024;

    /// Validates a captcha solution and drag trail.
    pub fn validate_solution(solution: i64, trail_x: &[i64], trail_y: &[i64]) -> Result<()> {
        if !(0..=MAX_SOLUTION).contains(&solution) {
            return Err(Error::Validation("captcha solution out of bounds".into()));
        }
        if trail_x.len() != trail_y.len() || trail_x.len() > MAX_TRAIL {
            return Err(Error::Validation(
                "captcha trail has an invalid length".into(),
            ));
        }
        if trail_x.iter().any(|x| !(0..=SPACE_WIDTH).contains(x))
            || trail_y.iter().any(|y| !(-50..=2000).contains(y))
        {
            return Err(Error::Validation("captcha trail out of bounds".into()));
        }
        Ok(())
    }

    /// Exact slider-captcha geometry.
    ///
    /// Same semantics as the original client: scene is 221 units
    /// wide, `scale = 221 / bg.width`,
    /// scene height `bg.height * scale`; the piece is drawn at
    /// `(x0, top * scale)` sized `(piece.width * scale,
    /// piece.height * scale)` scene units, `top` in bitmap pixels,
    /// `x0` clamped to `[0, 221 - piece.width * scale]`. The
    /// solution is `round(x0 / scale)` bitmap pixels; trail x is
    /// rounded x0 and trail y the touch y, both scene units.
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Geometry {
        /// Scene units per bitmap pixel: `221 / background.width`.
        pub scale: f64,
        /// Scene height in units.
        pub scene_height: f64,
        /// Piece width in scene units.
        pub piece_width_units: f64,
        /// Piece height in scene units.
        pub piece_height_units: f64,
        /// Piece top in scene units (`top * scale`).
        pub piece_top_units: f64,
        /// Maximum piece x in scene units.
        pub max_x0: f64,
    }

    impl Geometry {
        /// Builds the geometry from bitmap dimensions and `top`.
        #[must_use]
        #[allow(clippy::missing_const_for_fn)]
        pub fn new(
            background_width: u32,
            background_height: u32,
            piece_width: u32,
            piece_height: u32,
            top: i64,
        ) -> Self {
            let scale = SPACE_WIDTH as f64 / f64::from(background_width.max(1));
            let piece_width_units = f64::from(piece_width) * scale;
            Self {
                scale,
                scene_height: f64::from(background_height) * scale,
                piece_width_units,
                piece_height_units: f64::from(piece_height) * scale,
                piece_top_units: top as f64 * scale,
                max_x0: (SPACE_WIDTH as f64 - piece_width_units).max(0.0),
            }
        }

        /// Clamps piece x to the scene.
        #[must_use]
        pub const fn clamp_x0(&self, x0: f64) -> f64 {
            x0.clamp(0.0, self.max_x0)
        }

        /// Submitted solution: original bitmap pixels.
        #[must_use]
        #[allow(clippy::cast_possible_truncation)]
        pub fn solution(&self, x0: f64) -> i64 {
            (self.clamp_x0(x0) / self.scale).round() as i64
        }

        /// Trail x: scene units.
        #[must_use]
        #[allow(clippy::cast_possible_truncation)]
        pub fn trail_x(&self, x0: f64) -> i64 {
            self.clamp_x0(x0).round() as i64
        }
    }

    /// Reads PNG/JPEG pixel dimensions from a base64 image header
    /// without decoding the whole image. `None` if unrecognized.
    #[must_use]
    pub fn image_dimensions_b64(value: &str) -> Option<(u32, u32)> {
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(value)
            .ok()?;
        if decoded.starts_with(&[0x89, b'P', b'N', b'G']) && decoded.len() >= 24 {
            let width = u32::from_be_bytes(decoded[16..20].try_into().ok()?);
            let height = u32::from_be_bytes(decoded[20..24].try_into().ok()?);
            return (width > 0 && height > 0).then_some((width, height));
        }
        if decoded.starts_with(&[0xFF, 0xD8]) {
            let mut i = 2_usize;
            while i + 9 < decoded.len() {
                if decoded[i] != 0xFF {
                    return None;
                }
                let marker = decoded[i + 1];
                let len = usize::from(u16::from_be_bytes([decoded[i + 2], decoded[i + 3]]));
                if len < 2 {
                    return None;
                }
                // SOF0..SOF15 except DHT (C4), JPG (C8), DAC (CC).
                if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
                    let height = u32::from(u16::from_be_bytes([decoded[i + 5], decoded[i + 6]]));
                    let width = u32::from(u16::from_be_bytes([decoded[i + 7], decoded[i + 8]]));
                    return (width > 0 && height > 0).then_some((width, height));
                }
                i += 2 + len;
            }
        }
        None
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
    fn captcha_geometry_matches_real_challenge() {
        // Background 442x260, piece 120x140, top=70, hole at x=300.
        let geo = captcha::Geometry::new(442, 260, 120, 140, 70);
        assert!((geo.scale - 0.5).abs() < 1e-9);
        assert!((geo.scene_height - 130.0).abs() < 1e-9);
        assert!((geo.piece_width_units - 60.0).abs() < 1e-9);
        assert!((geo.piece_height_units - 70.0).abs() < 1e-9);
        assert!((geo.piece_top_units - 35.0).abs() < 1e-9);
        assert!((geo.max_x0 - 161.0).abs() < 1e-9);
        assert_eq!(geo.solution(150.0), 300);
        assert_eq!(geo.trail_x(150.4), 150);
        assert_eq!(geo.solution(999.0), 322);
        assert!(captcha::validate_solution(300, &[0, 75, 150], &[70, 68, 70]).is_ok());
        assert!(captcha::validate_solution(4097, &[0], &[70]).is_err());
        assert!(captcha::validate_solution(300, &[300], &[70]).is_err());
    }

    #[test]
    fn captcha_image_dimensions_from_png_header() {
        use base64::Engine as _;
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13_u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&442_u32.to_be_bytes());
        png.extend_from_slice(&260_u32.to_be_bytes());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
        assert_eq!(captcha::image_dimensions_b64(&b64), Some((442, 260)));
        assert_eq!(captcha::image_dimensions_b64("not-base64!!"), None);
    }

    #[test]
    fn api_domains_are_hardcoded() {
        assert!(validate_api_domain("windscribe.com").is_ok());
        assert!(validate_api_domain("totallyacdn.com").is_ok());
        assert!(validate_api_domain("evil.com").is_err());
        assert!(validate_api_domain("api.windscribe.com").is_err());
    }
}
