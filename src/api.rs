//! Windscribe private-API client.
//!
//! This mirrors what the Windscribe browser extension does, with the user's
//! own account: `api.<domain>` for account calls, `assets.<domain>` for the
//! server list. Only the two hardcoded domains in
//! [`crate::validation::API_DOMAINS`] are ever contacted — no dynamic TXT
//! lookup, no cached domain — redirects are refused, TLS is verified by
//! rustls with WebPKI roots, and every response is size-capped and parsed
//! strictly. It can break if Windscribe changes the API, and their terms of
//! service may restrict it.

use crate::error::{Error, Result};
use crate::models::{AuthToken, Captcha, DataCenter, ProxyCreds, ProxyHost, SessionInfo};
use crate::validation::{
    API_DOMAINS, captcha, clean_country_code, clean_display, validate_proxy_hostname,
    validate_token,
};
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::Digest as _;
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const CLIENT_AUTH_SALT: &str = "952b4412f002315aa50751032fcaab03";
const SECURE_TOKEN_SALT: &str = "if_you_copy_this_you_might_die_a_painful_death";
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TUNNEL_HOSTS: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

fn client_auth_hash(time: u64) -> String {
    let digest = md5::compute(format!("{CLIENT_AUTH_SALT}{time}"));
    hex::encode(digest.0)
}

fn secure_token_signature(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update(SECURE_TOKEN_SALT.as_bytes());
    hex::encode(hasher.finalize())
}

fn signed_path(path: &str, time: u64, authenticated: bool) -> String {
    if authenticated {
        format!("{path}?platform=chrome&time={time}")
    } else {
        format!(
            "{path}?platform=chrome&time={time}&client_auth_hash={}",
            client_auth_hash(time)
        )
    }
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn as_i64(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(s)) => s.parse::<f64>().ok().map(|f| f as i64),
        Some(Value::Bool(b)) => Some(i64::from(*b)),
        _ => None,
    }
}

fn as_str(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

/// Parses the `AuthToken/login` response.
pub fn parse_auth_token(data: &Value) -> Result<AuthToken> {
    let obj = data
        .as_object()
        .ok_or_else(|| Error::InvalidResponse("auth token is not an object".into()))?;
    let captcha = match obj.get("captcha") {
        Some(Value::Object(cap)) => {
            let background = as_str(cap.get("background")).unwrap_or_default().to_owned();
            let slider = as_str(cap.get("slider")).unwrap_or_default().to_owned();
            captcha::validate_image_b64(&background)?;
            captcha::validate_image_b64(&slider)?;
            let top = as_i64(cap.get("top")).unwrap_or(0);
            if !(-50..=2000).contains(&top) {
                return Err(Error::InvalidResponse("captcha top out of bounds".into()));
            }
            Some(Captcha {
                top,
                background_b64: background,
                slider_b64: slider,
            })
        }
        _ => None,
    };
    let token = match obj.get("token") {
        Some(Value::String(s)) if !s.is_empty() => Some(validate_token(s, "secure token", 4096)?),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    };
    Ok(AuthToken { token, captcha })
}

/// Parses a `Session` response. `fallback_hash` is used when the API omits
/// the hash on refresh.
pub fn parse_session(data: &Value, fallback_hash: &str) -> Result<SessionInfo> {
    let obj = data
        .as_object()
        .ok_or_else(|| Error::InvalidResponse("session is not an object".into()))?;
    let hash = as_str(obj.get("session_auth_hash")).unwrap_or_default();
    let hash = if hash.is_empty() {
        fallback_hash.to_owned()
    } else {
        validate_token(hash, "session hash", 4096)?
    };
    if hash.is_empty() {
        return Err(Error::InvalidResponse("session hash is missing".into()));
    }
    let loc_hash = match as_str(obj.get("loc_hash")) {
        Some(s) if !s.is_empty() => Some(validate_token(s, "loc_hash", 1024)?),
        _ => None,
    };
    let mut alc = Vec::new();
    if let Some(Value::Array(items)) = obj.get("alc") {
        if items.len() > 64 {
            return Err(Error::InvalidResponse("alc list is too large".into()));
        }
        for item in items {
            if let Some(s) = item.as_str() {
                alc.push(validate_token(s, "alc entry", 512)?);
            }
        }
    }
    Ok(SessionInfo {
        auth_hash: Zeroizing::new(hash),
        username: clean_display(as_str(obj.get("username")).unwrap_or_default(), 128),
        is_premium: as_i64(obj.get("is_premium")).unwrap_or(0) != 0,
        loc_hash,
        traffic_used: as_i64(obj.get("traffic_used")).unwrap_or(0),
        traffic_max: as_i64(obj.get("traffic_max")).unwrap_or(-1),
        alc,
    })
}

/// Parses the `ServerCredentials` response (base64 username/password).
pub fn parse_credentials(data: &Value) -> Result<ProxyCreds> {
    let obj = data
        .as_object()
        .ok_or_else(|| Error::InvalidResponse("credentials are not an object".into()))?;
    let decode = |key: &str| -> Result<String> {
        let raw = as_str(obj.get(key))
            .ok_or_else(|| Error::InvalidResponse(format!("credentials missing {key}")))?;
        if raw.len() > 1024 {
            return Err(Error::InvalidResponse("credential is too large".into()));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|_| Error::InvalidResponse("credential is not valid base64".into()))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::InvalidResponse("credential is not UTF-8".into()))?;
        if text.is_empty() || text.len() > 256 || text.chars().any(char::is_control) {
            return Err(Error::InvalidResponse(
                "credential has an invalid shape".into(),
            ));
        }
        Ok(text)
    };
    Ok(ProxyCreds {
        username: decode("username")?,
        password: Zeroizing::new(decode("password")?),
    })
}

/// Parses the API `health` field: live load as a percent of
/// capacity (0 = idle, 100 = full; lower is emptier). Anything
/// outside 0..=100 is treated as absent, never clamped into a
/// fabricated number.
fn parse_load_pct(value: Option<&Value>) -> Option<u8> {
    match as_i64(value) {
        Some(n) if (0..=100).contains(&n) => u8::try_from(n).ok(),
        _ => None,
    }
}

/// Parses the server list, dropping any host that fails the allowlist.
pub fn parse_server_list(data: &Value) -> Result<Vec<DataCenter>> {
    let locations = data
        .as_array()
        .ok_or_else(|| Error::InvalidResponse("server list is not an array".into()))?;
    if locations.len() > 500 {
        return Err(Error::InvalidResponse("server list is too large".into()));
    }
    let mut out: Vec<DataCenter> = Vec::new();
    for loc in locations {
        let Some(loc) = loc.as_object() else { continue };
        let country_code = clean_country_code(as_str(loc.get("country_code")).unwrap_or_default());
        let country_name = clean_display(as_str(loc.get("name")).unwrap_or_default(), 80);
        let premium_only = as_i64(loc.get("premium_only")).unwrap_or(0) != 0;
        let Some(groups) = loc.get("groups").and_then(Value::as_array) else {
            continue;
        };
        if groups.len() > 200 {
            return Err(Error::InvalidResponse("too many server groups".into()));
        }
        for group in groups {
            let Some(group) = group.as_object() else {
                continue;
            };
            let mut hosts: Vec<ProxyHost> = Vec::new();
            if let Some(raw_hosts) = group.get("hosts").and_then(Value::as_array) {
                if raw_hosts.len() > 64 {
                    return Err(Error::InvalidResponse("too many hosts in a group".into()));
                }
                for raw in raw_hosts {
                    let Some(raw) = raw.as_object() else { continue };
                    let Some(hostname) = as_str(raw.get("hostname")) else {
                        continue;
                    };
                    // Hosts that fail validation are dropped, never used.
                    if let Ok(hostname) = validate_proxy_hostname(hostname) {
                        hosts.push(ProxyHost {
                            hostname,
                            weight: as_i64(raw.get("weight")).unwrap_or(1),
                            load_pct: parse_load_pct(raw.get("health")),
                        });
                    }
                }
            }
            if hosts.is_empty() {
                continue;
            }
            // Preference: API weight first, then emptier host
            // (lower load), then hostname for stability. Hosts
            // without load data sort after measured ones.
            hosts.sort_by(|a, b| {
                b.weight
                    .cmp(&a.weight)
                    .then_with(|| {
                        a.load_pct
                            .unwrap_or(u8::MAX)
                            .cmp(&b.load_pct.unwrap_or(u8::MAX))
                    })
                    .then_with(|| a.hostname.cmp(&b.hostname))
            });
            hosts.dedup_by(|a, b| a.hostname == b.hostname);
            hosts.truncate(MAX_TUNNEL_HOSTS);
            // Group load: the API's own group `health`; if absent,
            // the mean of its hosts' measured loads (still real
            // API data, never an estimate).
            let load_pct = parse_load_pct(group.get("health")).or_else(|| {
                let loads: Vec<u8> = hosts.iter().filter_map(|h| h.load_pct).collect();
                if loads.is_empty() {
                    None
                } else {
                    let sum: u32 = loads.iter().map(|n| u32::from(*n)).sum();
                    u8::try_from(sum / u32::try_from(loads.len()).unwrap_or(1)).ok()
                }
            });
            out.push(DataCenter {
                load_pct,
                id: as_i64(group.get("id")).unwrap_or(0),
                country_code: country_code.clone(),
                country_name: country_name.clone(),
                city: clean_display(as_str(group.get("city")).unwrap_or_default(), 80),
                nick: clean_display(as_str(group.get("nick")).unwrap_or_default(), 80),
                pro_only: premium_only || as_i64(group.get("pro")).unwrap_or(0) != 0,
                hosts,
            });
            if out.len() > 2000 {
                return Err(Error::InvalidResponse("too many data centers".into()));
            }
        }
    }
    out.sort_by(|a, b| {
        a.country_name
            .to_lowercase()
            .cmp(&b.country_name.to_lowercase())
            .then_with(|| a.city.to_lowercase().cmp(&b.city.to_lowercase()))
    });
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endpoint {
    Api,
    Assets,
}

/// Async Windscribe API client.
#[derive(Clone)]
pub struct WindscribeApi {
    client: reqwest::Client,
    /// Test-only base URL override (mock server). `None` in production.
    base_override: Option<String>,
}

impl WindscribeApi {
    fn install_crypto_provider() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    /// Creates a client with TLS verification, no redirects, no system
    /// proxy and strict timeouts.
    pub fn new() -> Result<Self> {
        Self::install_crypto_provider();
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .build()
            .map_err(|e| Error::Network(format!("could not build HTTP client: {e}")))?;
        Ok(Self {
            client,
            base_override: None,
        })
    }

    /// Creates a client pointed at a local mock server. Test use only.
    #[doc(hidden)]
    pub fn with_base_override(base: &str) -> Result<Self> {
        Self::install_crypto_provider();
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| Error::Network(format!("could not build HTTP client: {e}")))?;
        Ok(Self {
            client,
            base_override: Some(base.trim_end_matches('/').to_owned()),
        })
    }

    fn url(&self, endpoint: Endpoint, domain: &str, path: &str) -> String {
        if let Some(base) = &self.base_override {
            return format!("{base}/{path}");
        }
        let host = match endpoint {
            Endpoint::Api => format!("api.{domain}"),
            Endpoint::Assets => format!("assets.{domain}"),
        };
        format!("https://{host}/{path}")
    }

    async fn send_once(
        &self,
        domain: &str,
        endpoint: Endpoint,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        bearer: Option<&str>,
    ) -> Result<Value> {
        let url = self.url(endpoint, domain, path);
        let mut request = self.client.request(method, &url);
        if let Some(bearer) = bearer {
            request = request.header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        if let Some(body) = body {
            // The extension sends JSON with a text/plain content type.
            request = request
                .header(reqwest::header::CONTENT_TYPE, "text/plain;charset=UTF-8")
                .body(body.to_string());
        }
        let mut response = request.send().await.map_err(|e| {
            if e.is_connect() {
                Error::Network(format!("connect failed: {e}"))
            } else {
                Error::Network(format!("request failed: {e}"))
            }
        })?;
        let status = response.status();
        let mut bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| Error::Network(format!("could not read response: {e}")))?
        {
            if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(Error::InvalidResponse("response is too large".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&bytes);
        let parsed: Value = serde_json::from_str(&text).map_err(|_| {
            if status.is_server_error() {
                Error::Network(format!("HTTP {status} from {domain}"))
            } else {
                Error::InvalidResponse(format!("non-JSON response (HTTP {status})"))
            }
        })?;
        if let Some(obj) = parsed.as_object() {
            if let Some(code) = obj.get("errorCode") {
                let message = as_str(obj.get("errorMessage"))
                    .unwrap_or("unknown API error")
                    .to_owned();
                let description = as_str(obj.get("errorDescription"))
                    .unwrap_or_default()
                    .to_owned();
                let combined = if description.trim().is_empty() || description == message {
                    message
                } else {
                    format!("{message}: {description}")
                };
                return Err(Error::Api {
                    code: Some(code.to_string().trim_matches('"').to_owned()),
                    message: clean_display(&combined, 300),
                });
            }
            if let Some(data) = obj.get("data") {
                return Ok(data.clone());
            }
        }
        if status.is_client_error() || status.is_server_error() {
            return Err(Error::Api {
                code: Some(status.as_u16().to_string()),
                message: format!("HTTP {status}"),
            });
        }
        Ok(parsed)
    }

    async fn call(
        &self,
        endpoint: Endpoint,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        bearer: Option<&str>,
    ) -> Result<Value> {
        let mut last_error: Option<Error> = None;
        for domain in API_DOMAINS {
            match self
                .send_once(domain, endpoint, method.clone(), path, body, bearer)
                .await
            {
                Ok(value) => return Ok(value),
                // The API answered: do not retry credentials elsewhere.
                Err(e @ (Error::Api { .. } | Error::InvalidResponse(_))) => return Err(e),
                Err(e) => last_error = Some(e),
            }
            if self.base_override.is_some() {
                break;
            }
        }
        Err(last_error.unwrap_or_else(|| Error::Network("no API domain was reachable".into())))
    }

    /// First login step: request an auth token (and possibly a captcha).
    pub async fn request_auth_token(&self, username: &str, password: &str) -> Result<AuthToken> {
        let path = signed_path("AuthToken/login", now_seconds(), false);
        let body = json!({ "username": username, "password": password });
        let data = self
            .call(
                Endpoint::Api,
                reqwest::Method::POST,
                &path,
                Some(&body),
                None,
            )
            .await?;
        parse_auth_token(&data)
    }

    /// Second login step: create a session.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session(
        &self,
        username: &str,
        password: &str,
        secure_token: Option<&str>,
        captcha_solution: Option<i64>,
        trail_x: Option<&[i64]>,
        trail_y: Option<&[i64]>,
        two_factor: Option<&str>,
    ) -> Result<SessionInfo> {
        if let Some(solution) = captcha_solution {
            captcha::validate_solution(
                solution,
                trail_x.unwrap_or_default(),
                trail_y.unwrap_or_default(),
            )?;
        }
        let mut body = json!({
            "username": username,
            "password": password,
            "session_type_id": 2
        });
        if let Some(token) = secure_token {
            body["secure_token"] = json!(token);
            body["secure_token_sig"] = json!(secure_token_signature(token));
        }
        if let Some(solution) = captcha_solution {
            body["captcha_solution"] = json!(solution);
        }
        if let (Some(x), Some(y)) = (trail_x, trail_y) {
            body["captcha_trail"] = json!({ "x": x, "y": y });
        }
        if let Some(code) = two_factor {
            body["2fa_code"] = json!(code);
        }
        let path = signed_path("Session", now_seconds(), false);
        let data = self
            .call(
                Endpoint::Api,
                reqwest::Method::POST,
                &path,
                Some(&body),
                None,
            )
            .await?;
        parse_session(&data, "")
    }

    /// Refreshes session information.
    pub async fn get_session(&self, auth_hash: &str) -> Result<SessionInfo> {
        let path = signed_path("Session", now_seconds(), true);
        let data = self
            .call(
                Endpoint::Api,
                reqwest::Method::GET,
                &path,
                None,
                Some(auth_hash),
            )
            .await?;
        parse_session(&data, auth_hash)
    }

    /// Deletes the session server-side. Errors are returned so the caller can
    /// tell the user; local sign-out happens regardless.
    pub async fn delete_session(&self, auth_hash: &str) -> Result<()> {
        let path = signed_path("Session", now_seconds(), true);
        let body = json!({ "session_type_id": 2 });
        self.call(
            Endpoint::Api,
            reqwest::Method::DELETE,
            &path,
            Some(&body),
            Some(auth_hash),
        )
        .await
        .map(|_| ())
    }

    /// Reverse chain (beta.12): credentials fetched THROUGH the
    /// already-connected Aether SOCKS5 (remote DNS via socks5h), so
    /// the raw filtered network is never needed before leg 1 is up.
    pub async fn get_credentials_via_socks(
        &self,
        auth_hash: &str,
        socks_port: u16,
    ) -> Result<ProxyCreds> {
        Self::install_crypto_provider();
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
            .map_err(|e| Error::Network(format!("could not build SOCKS proxy: {e}")))?;
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .proxy(proxy)
            .https_only(true)
            .build()
            .map_err(|e| Error::Network(format!("could not build HTTP client: {e}")))?;
        let via = Self {
            client,
            base_override: None,
        };
        via.get_credentials(auth_hash).await
    }

    /// Fetches HTTPS proxy credentials for this session.
    pub async fn get_credentials(&self, auth_hash: &str) -> Result<ProxyCreds> {
        let path = signed_path("ServerCredentials", now_seconds(), true);
        let data = self
            .call(
                Endpoint::Api,
                reqwest::Method::GET,
                &path,
                None,
                Some(auth_hash),
            )
            .await?;
        parse_credentials(&data)
    }

    /// Fetches and validates the server list.
    pub async fn get_server_list(&self, session: &SessionInfo) -> Result<Vec<DataCenter>> {
        let loc_hash = session.loc_hash.as_deref().ok_or_else(|| {
            Error::InvalidResponse("session has no loc_hash; sign in again".into())
        })?;
        let mut path = format!(
            "serverlist/chrome/{}/{}",
            i32::from(session.is_premium),
            loc_hash
        );
        if !session.alc.is_empty() {
            path.push_str("?alc=");
            path.push_str(&session.alc.join(","));
        }
        let data = self
            .call(Endpoint::Assets, reqwest::Method::GET, &path, None, None)
            .await?;
        parse_server_list(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_is_stable() {
        assert_eq!(client_auth_hash(0).len(), 32);
        assert_eq!(secure_token_signature("token").len(), 64);
        assert!(signed_path("Session", 42, false).contains("client_auth_hash="));
        assert!(!signed_path("Session", 42, true).contains("client_auth_hash="));
    }

    #[test]
    fn server_list_drops_hostile_hosts() {
        let data = json!([{
            "name": "Netherlands",
            "country_code": "NL",
            "premium_only": 0,
            "groups": [{
                "id": 1, "city": "Amsterdam", "nick": "Canal", "pro": 0,
                "health": 12, "link_speed": "10000",
                "hosts": [
                    { "hostname": "ams-001.windscribe.com", "weight": 10, "health": 20 },
                    { "hostname": "evil.example.com", "weight": 99, "health": 1 },
                    { "hostname": "ams-002.windscribe.com", "weight": 5, "health": 4 }
                ]
            }]
        }]);
        let list = parse_server_list(&data).expect("parse");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].hostnames().len(), 2);
        assert_eq!(list[0].hosts[0].hostname, "ams-001.windscribe.com");
        // beta.15: group + host load (`health`) is parsed as-is.
        assert_eq!(list[0].load_pct, Some(12));
        assert_eq!(list[0].hosts[0].load_pct, Some(20));
        assert_eq!(list[0].hosts[1].load_pct, Some(4));
    }

    #[test]
    fn server_load_absent_or_invalid_is_none_not_fabricated() {
        let data = json!([{
            "name": "Germany", "country_code": "DE", "premium_only": 0,
            "groups": [
                { "id": 2, "city": "Frankfurt", "nick": "Castle", "pro": 0,
                  "hosts": [
                    { "hostname": "fra-001.windscribe.com", "weight": 1 },
                    { "hostname": "fra-002.windscribe.com", "weight": 1, "health": 140 }
                  ] },
                { "id": 3, "city": "Berlin", "nick": "Wall", "pro": 0,
                  "hosts": [
                    { "hostname": "ber-001.windscribe.com", "weight": 1, "health": 10 },
                    { "hostname": "ber-002.windscribe.com", "weight": 1, "health": 20 }
                  ] }
            ]
        }]);
        let list = parse_server_list(&data).expect("parse");
        let frankfurt = list.iter().find(|s| s.id == 2).expect("frankfurt");
        assert_eq!(frankfurt.load_pct, None);
        assert!(frankfurt.hosts.iter().all(|h| h.load_pct.is_none()));
        // No group health: mean of measured host loads (10, 20).
        let berlin = list.iter().find(|s| s.id == 3).expect("berlin");
        assert_eq!(berlin.load_pct, Some(15));
        // Emptier host is preferred at equal weight.
        assert_eq!(berlin.hosts[0].hostname, "ber-001.windscribe.com");
    }

    #[test]
    fn session_hash_with_real_world_characters() {
        // Regression: a genuine session hash may contain base64/other
        // visible-ASCII characters and exceed 512 chars. The old
        // [A-Za-z0-9-_.=] allowlist rejected it after a correct captcha.
        let hash = format!(
            "16816824-1-1549308123-AbC+/xYz==:q%7E{}",
            "aB3+/=".repeat(120)
        );
        let data = json!({
            "session_auth_hash": hash,
            "username": "emad",
            "is_premium": 0,
            "loc_hash": "loc+/hash=:42",
            "alc": ["alc+/1", "alc:2"]
        });
        let session = parse_session(&data, "").expect("parse");
        assert_eq!(&*session.auth_hash, hash.as_str());
        assert_eq!(session.loc_hash.as_deref(), Some("loc+/hash=:42"));
        // Header-unsafe values are still refused.
        for bad in ["a b", "a\r\nInjected: x", "a\tb"] {
            let data = json!({ "session_auth_hash": bad });
            assert!(parse_session(&data, "").is_err());
        }
    }

    #[test]
    fn credentials_must_be_base64() {
        let good = json!({
            "username": base64::engine::general_purpose::STANDARD.encode("user"),
            "password": base64::engine::general_purpose::STANDARD.encode("pass")
        });
        assert!(parse_credentials(&good).is_ok());
        let bad = json!({ "username": "!!!", "password": "!!!" });
        assert!(parse_credentials(&bad).is_err());
    }
}
