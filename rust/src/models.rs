//! Data models shared by the API client, UI and helper.

use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// Slider captcha returned by the Windscribe API.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Captcha {
    /// Vertical offset of the slider piece, in Windscribe's 221-unit space.
    pub top: i64,
    /// Base64 background image.
    pub background_b64: String,
    /// Base64 slider-piece image.
    pub slider_b64: String,
}

impl fmt::Debug for Captcha {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Captcha")
            .field("top", &self.top)
            .field("background_b64", &"<redacted>")
            .field("slider_b64", &"<redacted>")
            .finish()
    }
}

/// Result of the first login step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthToken {
    /// Secure token for the session step, when supplied.
    pub token: Option<String>,
    /// Captcha the user must solve, when required.
    pub captcha: Option<Captcha>,
}

/// Authenticated Windscribe session. The hash is a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Session authentication hash.
    pub auth_hash: Zeroizing<String>,
    /// Account username.
    pub username: String,
    /// Whether the account is premium.
    pub is_premium: bool,
    /// Location-list hash.
    pub loc_hash: Option<String>,
    /// Bytes used in the current period.
    pub traffic_used: i64,
    /// Traffic allowance in bytes; negative means unlimited.
    pub traffic_max: i64,
    /// Access-control list tokens for the server list.
    pub alc: Vec<String>,
}

impl fmt::Debug for SessionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionInfo")
            .field("auth_hash", &"<redacted>")
            .field("username", &self.username)
            .field("is_premium", &self.is_premium)
            .field("loc_hash", &self.loc_hash)
            .field("traffic_used", &self.traffic_used)
            .field("traffic_max", &self.traffic_max)
            .field("alc_len", &self.alc.len())
            .finish()
    }
}

/// HTTPS proxy credentials. Never logged or persisted by WindBro.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyCreds {
    /// Proxy username.
    pub username: String,
    /// Proxy password.
    pub password: Zeroizing<String>,
}

impl fmt::Debug for ProxyCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCreds")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// One validated proxy hostname with its API weight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHost {
    /// Validated, allowlisted hostname.
    pub hostname: String,
    /// API weight; higher is preferred.
    pub weight: i64,
}

/// One Windscribe data center (a city group) with its proxy hosts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataCenter {
    /// Stable data-center id from the API.
    pub id: i64,
    /// ISO country code, upper-case.
    pub country_code: String,
    /// Country display name.
    pub country_name: String,
    /// City display name.
    pub city: String,
    /// Server nickname.
    pub nick: String,
    /// Whether this data center needs a premium account.
    pub pro_only: bool,
    /// Validated proxy hosts, best first, at most four.
    pub hosts: Vec<ProxyHost>,
}

impl DataCenter {
    /// Display label such as `Amsterdam – Canal`.
    #[must_use]
    pub fn display_name(&self) -> String {
        if self.nick.is_empty() {
            self.city.clone()
        } else {
            format!("{} – {}", self.city, self.nick)
        }
    }

    /// Hostnames in tunnel preference order.
    #[must_use]
    pub fn hostnames(&self) -> Vec<String> {
        self.hosts.iter().map(|h| h.hostname.clone()).collect()
    }
}
