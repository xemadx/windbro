//! Dioxus Desktop UI — 100% Rust (RSX), no hand-written JavaScript.
//!
//! Persian RTL by default with an English toggle, real country flags, a
//! native slider + draggable piece captcha, clean circular power button,
//! non-blocking server pings, explicit exit, and honest connection status.

#![allow(clippy::large_types_passed_by_value)]

use crate::aether::{AetherProtocol, AetherScanMode, ScanResult};
use crate::error::Error;
use crate::flags::flag_svg;
use crate::i18n::Language;
use crate::ipc::HelperStatus;
use crate::models::{Captcha, DataCenter, SessionInfo};
use crate::service::Service;
use crate::state::ConnectionState;
use crate::traffic::{RateTracker, format_rate};
use crate::validation::captcha::{Geometry as CaptchaGeometry, image_dimensions_b64};
use dioxus::desktop::trayicon::{
    init_tray_icon,
    menu::{Menu, MenuItem, PredefinedMenuItem},
};
use dioxus::desktop::{
    Config, LogicalSize, WindowBuilder, WindowCloseBehaviour, use_tray_icon_event_handler,
    use_tray_menu_event_handler, use_window,
};
use dioxus::prelude::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const FONT_CSS: &str = include_str!("../assets/fonts.css");
const STYLE_CSS: &str = include_str!("../assets/style.css");
const LOGO_B64: &str = include_str!("../assets/logo.b64.txt");
/// Captcha stage width in CSS pixels. Fits min window width (420px) with margin.
const CAPTCHA_STAGE_WIDTH: f64 = 332.0;
const CAPTCHA_SPACE: f64 = 221.0;
const MAX_TRAIL: usize = 50;

const POWER_SVG: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v9"/><path d="M6.3 6.6a8 8 0 1 0 11.4 0"/></svg>"#;
const EXIT_SVG: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/></svg>"#;
const SEARCH_SVG: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m16.5 16.5 4.5 4.5"/></svg>"#;

/// Launches the desktop UI.
pub fn launch() {
    launch_sized(480.0, 800.0);
}

fn launch_sized(width: f64, height: f64) {
    let window = WindowBuilder::new()
        .with_title("بادبان — Badban")
        .with_inner_size(LogicalSize::new(width, height))
        .with_min_inner_size(LogicalSize::new(420.0, 660.0))
        .with_resizable(true);
    let mut config = Config::new()
        .with_window(window)
        .with_menu(None)
        // Closing the window quits the app cleanly instead of leaving a
        // hidden tunnel running in the tray.
        .with_close_behaviour(WindowCloseBehaviour::WindowCloses)
        .with_background_color((8, 14, 27, 255))
        .with_tray_icon_show_window_on_click(true);
    if let Some(icon) = app_icon() {
        config = config.with_icon(icon);
    }
    dioxus::LaunchBuilder::desktop()
        .with_cfg(config)
        .launch(App);
}

// ---------------------------------------------------------------------------
// Demo scenes (CI screenshots only; never compiled into release builds)
// ---------------------------------------------------------------------------

#[cfg(feature = "demo")]
static DEMO_SCENE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Launches the UI in a fake-data demo scene for screenshots.
#[cfg(feature = "demo")]
pub fn launch_demo(scene: String) {
    let _ = DEMO_SCENE.set(scene);
    launch_sized(480.0, 800.0);
}

#[cfg(feature = "demo")]
fn demo_scene() -> Option<String> {
    DEMO_SCENE.get().cloned()
}

#[cfg(not(feature = "demo"))]
const fn demo_scene() -> Option<String> {
    None
}

#[cfg(feature = "demo")]
fn demo_servers() -> Vec<DataCenter> {
    use crate::models::ProxyHost;
    let make =
        |id, code: &str, country: &str, city: &str, nick: &str, pro, host: &str, load_pct: u8| {
            DataCenter {
                id,
                country_code: code.into(),
                country_name: country.into(),
                city: city.into(),
                nick: nick.into(),
                pro_only: pro,
                load_pct: Some(load_pct),
                hosts: vec![ProxyHost {
                    hostname: host.into(),
                    weight: 1,
                    load_pct: Some(load_pct),
                }],
            }
        };
    vec![
        make(
            1,
            "NL",
            "Netherlands",
            "Amsterdam",
            "Canal",
            false,
            "ams-001.windscribe.com",
            6,
        ),
        make(
            2,
            "DE",
            "Germany",
            "Frankfurt",
            "Castle",
            false,
            "fra-001.windscribe.com",
            18,
        ),
        make(
            3,
            "GB",
            "United Kingdom",
            "London",
            "Crumpets",
            false,
            "lon-001.windscribe.com",
            9,
        ),
        make(
            4,
            "FR",
            "France",
            "Paris",
            "Jardin",
            true,
            "par-001.windscribe.com",
            34,
        ),
        make(
            5,
            "US",
            "United States",
            "New York",
            "Empire",
            false,
            "nyc-001.windscribe.com",
            52,
        ),
        make(
            6,
            "TR",
            "Turkey",
            "Istanbul",
            "Ottoman",
            true,
            "ist-001.windscribe.com",
            71,
        ),
    ]
}

#[cfg(not(feature = "demo"))]
const fn demo_servers() -> Vec<DataCenter> {
    Vec::new()
}

#[cfg(feature = "demo")]
#[allow(clippy::unnecessary_wraps)]
fn demo_session() -> Option<SessionInfo> {
    Some(SessionInfo {
        auth_hash: zeroize::Zeroizing::new("demo".into()),
        username: "emad".into(),
        is_premium: false,
        loc_hash: None,
        traffic_used: 0,
        traffic_max: -1,
        alc: Vec::new(),
    })
}

#[cfg(not(feature = "demo"))]
const fn demo_session() -> Option<SessionInfo> {
    None
}

#[cfg(feature = "demo")]
#[allow(clippy::unnecessary_wraps)]
fn demo_captcha() -> Option<Captcha> {
    Some(Captcha {
        top: 60,
        background_b64: include_str!("../assets/demo-captcha-bg.b64.txt")
            .trim()
            .to_owned(),
        slider_b64: include_str!("../assets/demo-captcha-piece.b64.txt")
            .trim()
            .to_owned(),
    })
}

#[cfg(not(feature = "demo"))]
const fn demo_captcha() -> Option<Captcha> {
    None
}

#[cfg(feature = "demo")]
fn demo_status(scene: Option<&str>) -> Option<HelperStatus> {
    let base = HelperStatus {
        state: ConnectionState::Disconnected,
        label: None,
        kill_switch_active: false,
        restarts: 0,
        log: Vec::new(),
        winner: None,
        winner_protocol: None,
        exit_kind: None,
    };
    match scene {
        Some("main-connected") => Some(HelperStatus {
            state: ConnectionState::Connected {
                public_ip: Some("198.44.142.207".into()),
            },
            label: Some("Netherlands — Amsterdam".into()),
            exit_kind: Some("warp".into()),
            ..base
        }),
        Some("aether-connected") => Some(HelperStatus {
            state: ConnectionState::Connected {
                public_ip: Some("104.28.10.20".into()),
            },
            label: Some("Aether · MASQUE HTTP/2".into()),
            exit_kind: Some("warp".into()),
            ..base
        }),
        Some("aether-failed") => Some(HelperStatus {
            state: ConnectionState::Failed {
                message: "Aether MASQUE HTTP/2 could not connect within 120s (attempt 4 failed: Aether not ready within 35s — [h2] data-plane validation timed out; edge accepts control but drops traffic)".into(),
            },
            label: Some("Aether · MASQUE HTTP/2".into()),
            ..base
        }),
        Some("reconnecting") => Some(HelperStatus {
            state: ConnectionState::Reconnecting,
            label: Some("Netherlands — Amsterdam".into()),
            restarts: 1,
            ..base
        }),
        Some(
            "main-disconnected" | "servers-ping" | "settings" | "aether" | "scanner" | "login"
            | "captcha" | "quality",
        ) => Some(base),
        _ => None,
    }
}

#[cfg(feature = "demo")]
fn demo_scan_results(scene: Option<&str>) -> Vec<ScanResult> {
    if scene == Some("scanner") {
        vec![
            ScanResult {
                endpoint: "162.159.192.1:443".into(),
                rtt_ms: 42.0,
                best: true,
                sni: None,
            },
            ScanResult {
                endpoint: "188.114.96.1:443".into(),
                rtt_ms: 67.0,
                best: false,
                sni: Some("cdnjs.cloudflare.com".into()),
            },
            ScanResult {
                endpoint: "162.159.193.1:443".into(),
                rtt_ms: 91.0,
                best: false,
                sni: None,
            },
        ]
    } else {
        Vec::new()
    }
}

#[cfg(not(feature = "demo"))]
fn demo_scan_results(_scene: Option<&str>) -> Vec<ScanResult> {
    Vec::new()
}

#[cfg(feature = "demo")]
fn demo_quality_report(scene: Option<&str>) -> Option<crate::quality::QualityReport> {
    if scene != Some("quality") {
        return None;
    }
    let protocol = |key: &str, label: &str, answered: usize, rtt: Option<f64>| {
        crate::quality::ProtocolQuality {
            protocol: key.into(),
            label: label.into(),
            answered,
            best_endpoint: rtt.map(|_| "162.159.192.1:443".into()),
            best_rtt_ms: rtt,
            best_sni: None,
            error: if answered == 0 {
                Some("no endpoint answered".into())
            } else {
                None
            },
        }
    };
    Some(crate::quality::QualityReport {
        dns_ms: Some(38.0),
        tcp_ping_ms: Some(92.0),
        jitter_ms: Some(9.0),
        tcp_loss_pct: 0.0,
        udp_ping_ms: Some(88.0),
        udp_loss_pct: 62.0,
        open_ports: vec![443, 80, 8443],
        protocols: vec![
            protocol("masque_h2", "MASQUE HTTP/2", 6, Some(104.0)),
            protocol("masque_h3", "MASQUE HTTP/3", 0, None),
            protocol("wireguard", "WireGuard", 0, None),
            protocol("gool", "gool", 4, Some(168.0)),
            protocol("mim", "mim", 3, Some(191.0)),
        ],
        grade: "good".into(),
        recommended_protocol: Some("masque_h2".into()),
        recommended_endpoint: Some("162.159.192.1:443".into()),
        recommended_rtt_ms: Some(104.0),
        reason: "udp_blocked".into(),
    })
}

#[cfg(not(feature = "demo"))]
fn demo_quality_report(_scene: Option<&str>) -> Option<crate::quality::QualityReport> {
    None
}

#[cfg(not(feature = "demo"))]
const fn demo_status(_scene: Option<&str>) -> Option<HelperStatus> {
    None
}

#[cfg(feature = "demo")]
fn demo_pings(scene: Option<&str>) -> HashMap<i64, Option<u32>> {
    if matches!(
        scene,
        Some("servers-ping" | "main-connected" | "settings" | "main-disconnected" | "reconnecting")
    ) {
        [
            (1, Some(84)),
            (2, Some(112)),
            (3, Some(141)),
            (4, Some(168)),
            (5, Some(238)),
            (6, None),
        ]
        .into_iter()
        .collect()
    } else {
        HashMap::new()
    }
}

#[cfg(not(feature = "demo"))]
fn demo_pings(_scene: Option<&str>) -> HashMap<i64, Option<u32>> {
    HashMap::new()
}

fn app_icon() -> Option<dioxus::desktop::tao::window::Icon> {
    const SIZE: u32 = 64;
    let rgba = include_bytes!("../assets/logo-64.rgba").to_vec();
    dioxus::desktop::tao::window::Icon::from_rgba(rgba, SIZE, SIZE).ok()
}

fn tray_icon() -> Option<dioxus::desktop::trayicon::Icon> {
    dioxus::desktop::trayicon::Icon::from_rgba(
        include_bytes!("../assets/logo-64.rgba").to_vec(),
        64,
        64,
    )
    .ok()
}

// ---------------------------------------------------------------------------
// State & pure helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pending {
    Connecting,
    Disconnecting,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flash {
    On,
    Off,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LoginStep {
    Credentials,
    Captcha,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PowerVisual {
    Off,
    On,
    Connecting,
    Stopping,
}

fn power_visual(pending: Option<Pending>, state: &ConnectionState, connected: bool) -> PowerVisual {
    if pending == Some(Pending::Disconnecting) {
        return PowerVisual::Stopping;
    }
    if pending == Some(Pending::Connecting) || state.is_busy() {
        return PowerVisual::Connecting;
    }
    if connected {
        PowerVisual::On
    } else {
        PowerVisual::Off
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Aether,
    Windscribe,
}

/// beta.14 tab lock (Emad): while connected / connecting /
/// reconnecting on one tab, the opposite tab is disabled and dimmed
/// until disconnect. The active tab itself stays enabled.
fn tab_locked(current: Tab, target: Tab, state: &ConnectionState, pending: bool) -> bool {
    current != target && (state.is_connected() || state.is_busy() || pending)
}

#[derive(Clone, Copy)]
struct UiSignals {
    screen: Signal<Screen>,
    language: Signal<Language>,
    error: Signal<Option<String>>,
    notice: Signal<Option<String>>,
    busy: Signal<bool>,
    session: Signal<Option<SessionInfo>>,
    servers: Signal<Vec<DataCenter>>,
    loading_servers: Signal<bool>,
    selected_id: Signal<Option<i64>>,
    username: Signal<String>,
    password: Signal<String>,
    two_factor: Signal<String>,
    show_password: Signal<bool>,
    needs_2fa: Signal<bool>,
    secure_token: Signal<Option<String>>,
    captcha: Signal<Option<Captcha>>,
    captcha_x: Signal<i64>,
    captcha_trail: Signal<Vec<(i64, i64)>>,
    captcha_dragging: Signal<bool>,
    captcha_grab: Signal<f64>,
    captcha_origin: Signal<(f64, f64)>,
    captcha_moved: Signal<bool>,
    login_step: Signal<LoginStep>,
    pings: Signal<HashMap<i64, Option<u32>>>,
    pinging: Signal<bool>,
    search: Signal<String>,
    status: Signal<Option<HelperStatus>>,
    speed: Signal<(f64, f64)>,
    pending: Signal<Option<Pending>>,
    flash: Signal<Option<Flash>>,
    favorites: Signal<Vec<i64>>,
    allow_lan: Signal<bool>,
    kill_switch: Signal<bool>,
    log_lines: Signal<Vec<String>>,
    show_log: Signal<bool>,
    show_settings: Signal<bool>,
    quitting: Signal<bool>,
    tray_disconnect: Signal<u32>,
    tray_quit: Signal<bool>,
    tab: Signal<Tab>,
    protocol: Signal<AetherProtocol>,
    scan_mode: Signal<AetherScanMode>,
    wg_strong: Signal<bool>,
    combined: Signal<bool>,
    reverse_combined: Signal<bool>,
    manual_endpoint: Signal<Option<String>>,
    scan_results: Signal<Vec<ScanResult>>,
    scanning: Signal<bool>,
    scan_log: Signal<Vec<String>>,
    helper_log_seen: Signal<Vec<String>>,
    quality_running: Signal<bool>,
    quality_report: Signal<Option<crate::quality::QualityReport>>,
    quality_log: Signal<Vec<String>>,
}

#[derive(Clone, PartialEq)]
enum Screen {
    Loading,
    Main,
}

fn image_data_uri(b64: &str) -> String {
    let mime = if b64.starts_with("/9j/") {
        "image/jpeg"
    } else {
        "image/png"
    };
    format!("data:{mime};base64,{b64}")
}

#[allow(clippy::option_option)]
const fn ping_class(ping: Option<Option<u32>>) -> &'static str {
    match ping {
        Some(Some(ms)) if ms < 150 => "ping good",
        Some(Some(ms)) if ms < 350 => "ping mid",
        Some(Some(_)) => "ping bad",
        _ => "ping none",
    }
}

/// Persian digits for the load percent (beta.15); Latin in English.
fn load_pct_label(load_pct: u8, lang: Language) -> String {
    match lang {
        Language::Fa => {
            let digits: String = load_pct
                .to_string()
                .chars()
                .map(|c| match c {
                    '0' => '۰',
                    '1' => '۱',
                    '2' => '۲',
                    '3' => '۳',
                    '4' => '۴',
                    '5' => '۵',
                    '6' => '۶',
                    '7' => '۷',
                    '8' => '۸',
                    '9' => '۹',
                    other => other,
                })
                .collect();
            format!("٪{digits}")
        }
        Language::En => format!("{load_pct}%"),
    }
}

/// Minimal load indicator (beta.15): four tiny bars + percent,
/// coloured by how busy the server is. Real API `health` data
/// only — rendered solely when the API supplied a value.
fn load_indicator(load_pct: u8, lang: Language, large: bool) -> Element {
    let level = DataCenter::load_level(load_pct);
    let filled = DataCenter::load_bars(load_pct);
    let label = load_pct_label(load_pct, lang);
    let title = match lang {
        Language::Fa => format!(
            "شلوغی سرور: {} — کمتر یعنی خلوت‌تر",
            load_pct_label(load_pct, lang)
        ),
        Language::En => format!("Server load: {load_pct}% — lower is emptier"),
    };
    let class = if large {
        format!("load load-{level} load-large")
    } else {
        format!("load load-{level}")
    };
    rsx! {
        span { class: "{class}", title: "{title}",
            span { class: "load-bars", aria_hidden: "true",
                for i in 1..=4_u8 {
                    span { class: if i <= filled { "load-bar on" } else { "load-bar" } }
                }
            }
            span { class: "load-num", "{label}" }
        }
    }
}

fn push_trail_pair(trail: &mut Vec<(i64, i64)>, point: (i64, i64)) {
    trail.push(point);
    if trail.len() > MAX_TRAIL {
        let extra = trail.len() - MAX_TRAIL;
        trail.drain(..extra);
    }
}

fn clean_detail(raw: &str) -> String {
    let mut text = raw.trim();
    for prefix in [
        "helper error: ",
        "tunnel engine error: ",
        "validation failed: ",
        "could not reach the Windscribe API: ",
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.trim();
        }
    }
    text.chars().take(220).collect()
}

/// Maps typed errors to clear, non-scary user messages in the current language.
fn describe_error(err: &Error, lang: Language) -> String {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    if err.is_two_factor_required() {
        return match err.api_code() {
            Some("1341") => t(
                "کد دو مرحله‌ای اشتباه است؛ کد تازه را وارد کن و دوباره ادامه بده.",
                "Incorrect 2FA code — enter the current code and continue.",
            )
            .to_owned(),
            _ => t(
                "این حساب ورود دو مرحله‌ای دارد؛ کد تأیید ۶ رقمی را وارد کن.",
                "This account uses two-factor authentication — enter your code.",
            )
            .to_owned(),
        };
    }
    match err {
        Error::Api { code, message } => {
            let lower = message.to_lowercase();
            if code.as_deref() == Some("703") || lower.contains("consecutive") {
                t(
                    "چند بار ورود ناموفق بود؛ چند دقیقه صبر کن و دوباره امتحان کن.",
                    "Too many failed sign-in attempts — wait a few minutes and retry.",
                )
                .to_owned()
            } else if matches!(code.as_deref(), Some("702" | "401" | "700"))
                || lower.contains("invalid credentials")
                || lower.contains("could not log in")
            {
                t(
                    "نام کاربری یا رمز عبور اشتباه است.",
                    "Wrong username or password.",
                )
                .to_owned()
            } else if lower.contains("captcha") {
                t(
                    "پازل امنیتی تأیید نشد.",
                    "Security puzzle was not accepted.",
                )
                .to_owned()
            } else if message.trim().is_empty() {
                t("سرور خطایی برگرداند.", "The server returned an error.").to_owned()
            } else {
                clean_detail(message)
            }
        }
        Error::Network(_) => t(
            "ارتباط با سرورهای Windscribe برقرار نشد. اینترنتت را بررسی کن و دوباره امتحان کن.",
            "Could not reach Windscribe servers. Check your internet and try again.",
        )
        .to_owned(),
        _ => friendly_raw(&err.to_string(), lang),
    }
}

fn friendly_raw(raw: &str, lang: Language) -> String {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let lower = raw.to_lowercase();
    if lower.contains("cancelled") || lower.contains("superseded") {
        return String::new();
    }
    if lower.contains("declined") || lower.contains("1223") {
        return t(
            "مجوز مدیر سیستم (UAC) داده نشد. برای ساخت تونل باید اجازهٔ ادمین را بزنی.",
            "Administrator permission was declined. Badban needs it to create the tunnel.",
        )
        .to_owned();
    }
    if lower.contains("http 407") {
        return t(
            "احراز هویت پروکسی رد شد. نشست ممکن است منقضی شده یا سرور PRO باشد؛ از حساب خارج و دوباره وارد شو یا سرور دیگری انتخاب کن.",
            "Proxy authentication failed (HTTP 407). Sign out and back in, or pick another server.",
        )
        .to_owned();
    }
    if lower.contains("http 403") {
        return t(
            "دسترسی به این سرور مجاز نیست (ممکن است سرور PRO روی حساب رایگان باشد). سرور دیگری انتخاب کن.",
            "This server is not available on your plan — choose another server.",
        )
        .to_owned();
    }
    if lower.contains("sing-box exited during startup") {
        let detail = clean_detail(raw);
        let short = detail
            .split(" — ")
            .nth(1)
            .unwrap_or(&detail)
            .trim_start_matches("stderr: ");
        return format!(
            "{} {}",
            t(
                "موتور تونل هنگام شروع خطا داد:",
                "Tunnel engine failed to start:"
            ),
            short
        );
    }
    if lower.contains("integrity") {
        return t(
            "فایل موتور سالم نیست یا تغییر کرده؛ نسخهٔ بادبان را دوباره نصب کن.",
            "Tunnel engine file integrity check failed — reinstall Badban.",
        )
        .to_owned();
    }
    if lower.contains("did not become ready") || lower.contains("tunnel adapter") {
        return t(
            "کارت شبکه مجازی تونل ساخته نشد. از نصب درست موتور و اجازهٔ مدیر مطمئن شو.",
            "The virtual tunnel adapter did not come up. Check installation and admin rights.",
        )
        .to_owned();
    }
    if lower.contains("aether") && lower.contains("integrity") {
        return t(
            "فایل هسته Aether سالم نیست یا تغییر کرده؛ نسخهٔ بادبان را دوباره نصب کن.",
            "Aether core integrity check failed — reinstall Badban.",
        )
        .to_owned();
    }
    if lower.contains("aether")
        && (lower.contains("not ready")
            || lower.contains("exited")
            || lower.contains("could not connect")
            || lower.contains("budget"))
    {
        // beta.14: bounded wait, named problem, clear next step —
        // never an endless spinner with no error.
        return format!(
            "{} {}",
            t(
                "ترنسپورت انتخابی در زمان محدود وصل نشد؛ شبکه‌ات احتمالاً این مسیر را می‌بندد یا کند می‌کند. پروتکل دیگری (gool یا MASQUE HTTP/3) یا اسکن اندپوینت را امتحان کن. جزئیات:",
                "The selected transport did not connect within the time limit; your network may block or throttle this path. Try another protocol (gool or MASQUE HTTP/3) or an endpoint scan. Detail:"
            ),
            clean_detail(raw)
        );
    }
    if lower.contains("not warp") {
        return t(
            "خروجی Aether وارپ نبود؛ اتصال برای امنیت قطع شد. دوباره امتحان کن.",
            "Aether exit was not WARP — disconnected for safety. Try again.",
        )
        .to_owned();
    }
    if lower.contains("did not start") || lower.contains("timed out") || lower.contains("timeout") {
        return t(
            "سرور انتخابی پاسخ نداد؛ اتصال را دوباره امتحان کن یا سرور دیگری انتخاب کن.",
            "The server did not respond in time — try connecting again or pick another server.",
        )
        .to_owned();
    }
    clean_detail(raw)
}

// ---------------------------------------------------------------------------
// Async actions (regular functions, so any number of buttons can call them)
// ---------------------------------------------------------------------------

fn quit_app(service: Option<Service>, mut s: UiSignals) {
    if (s.quitting)() {
        return;
    }
    s.quitting.set(true);
    spawn(async move {
        if let Some(service) = service {
            let _ = tokio::time::timeout(Duration::from_secs(5), service.shutdown()).await;
        }
        std::process::exit(0);
    });
}

fn disconnect_action(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.pending)() == Some(Pending::Disconnecting) {
        return;
    }
    s.pending.set(Some(Pending::Disconnecting));
    s.error.set(None);
    s.notice.set(None);
    let Some(service) = service.cloned() else {
        s.status.set(None);
        s.pending.set(None);
        return;
    };
    spawn(async move {
        match service.disconnect().await {
            Ok(new_status) => s.status.set(Some(new_status)),
            Err(err) => s.error.set(Some(describe_error(&err, lang))),
        }
        s.pending.set(None);
        s.flash.set(Some(Flash::Off));
        spawn(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            s.flash.set(None);
        });
    });
}

fn connect_action(service: Option<&Service>, lang: Language, mut s: UiSignals, server: DataCenter) {
    if (s.pending)() == Some(Pending::Disconnecting) {
        return;
    }
    if server.pro_only && (s.session)().is_some_and(|info| !info.is_premium) {
        s.notice.set(Some(
            lang.pick(
                "این سرور مخصوص اشتراک پریمیوم (PRO) است؛ یکی از سرورهای رایگان را انتخاب کن.",
                "This is a PRO server — choose one of your free servers.",
            )
            .to_owned(),
        ));
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    s.pending.set(Some(Pending::Connecting));
    s.selected_id.set(Some(server.id));
    s.error.set(None);
    s.notice.set(None);
    s.flash.set(None);
    let mut log = s.log_lines;
    log.with_mut(|lines| {
        lines.push(format!("connect requested: {}", server.display_name()));
    });
    spawn(async move {
        match service.connect(server).await {
            Ok(new_status) => {
                // Only apply if the user did not cancel while we were working.
                if (s.pending)() == Some(Pending::Connecting) {
                    s.status.set(Some(new_status));
                }
            }
            Err(err) => {
                if (s.pending)() == Some(Pending::Connecting) {
                    let msg = describe_error(&err, lang);
                    if !msg.is_empty() {
                        s.error.set(Some(msg));
                    }
                    s.flash.set(Some(Flash::Off));
                }
            }
        }
        if (s.pending)() == Some(Pending::Connecting) {
            s.pending.set(None);
        }
    });
}

fn connect_aether_action(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.pending)() == Some(Pending::Disconnecting) || (s.scanning)() {
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    s.pending.set(Some(Pending::Connecting));
    s.error.set(None);
    s.notice.set(None);
    s.flash.set(None);
    let protocol = (s.protocol)();
    let server = (s.selected_id)()
        .and_then(|id| (s.servers)().into_iter().find(|srv| srv.id == id))
        .or_else(|| (s.servers)().into_iter().next());
    if (s.reverse_combined)() && ((s.session)().is_none() || server.is_none()) {
        s.notice.set(Some(
            lang.pick(
                "ترکیب با Windscribe فقط بعد از ورود به حساب و انتخاب سرور در تب Windscribe فعال می‌شود.",
                "Combine with Windscribe needs a signed-in account and a selected server.",
            )
            .to_owned(),
        ));
        return;
    }
    s.log_lines.with_mut(|lines| {
        lines.push(format!("connect requested: Aether {}", protocol.label()));
    });
    spawn(async move {
        match service.connect_aether(server).await {
            Ok(new_status) => {
                if (s.pending)() == Some(Pending::Connecting) {
                    s.status.set(Some(new_status));
                }
            }
            Err(err) => {
                if (s.pending)() == Some(Pending::Connecting) {
                    let msg = describe_error(&err, lang);
                    if !msg.is_empty() {
                        s.error.set(Some(msg));
                    }
                    s.flash.set(Some(Flash::Off));
                }
            }
        }
        if (s.pending)() == Some(Pending::Connecting) {
            s.pending.set(None);
        }
    });
}

fn scan_action(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.scanning)() {
        return;
    }
    let state = (s.status)()
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    if state.is_connected() || state.is_busy() || (s.pending)().is_some() {
        s.notice.set(Some(
            lang.pick(
                "اسکن هنگام اتصال زنده ممکن نیست؛ اول قطع کن، بعد اسکن کن تا نتیجه شبکه واقعی را نشان بدهد نه داخل تونل را.",
                "Scanning while connected is blocked — disconnect first so results measure the real network.",
            )
            .to_owned(),
        ));
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    let protocol = (s.protocol)();
    let mode = (s.scan_mode)();
    s.scanning.set(true);
    s.scan_log.set(Vec::new());
    s.error.set(None);
    s.notice.set(Some(
        lang.pick(
            "در حال اسکن با هندشیک واقعی…",
            "Scanning with real handshakes…",
        )
        .to_owned(),
    ));
    spawn(async move {
        match service.scan_endpoints(protocol, mode).await {
            Ok(results) => {
                let count = results.len();
                s.scan_results.set(results);
                s.notice.set(Some(if count == 0 {
                    lang.pick(
                        "هیچ اندپوینتی جواب نداد؛ حالت اسکن قوی‌تر یا پروتکل دیگری را امتحان کن.",
                        "No endpoint answered — try a stronger scan mode or another protocol.",
                    )
                    .to_owned()
                } else {
                    format!(
                        "{} {count}",
                        lang.pick(
                            "اسکن تمام شد؛ اندپوینت پیدا شد:",
                            "Scan done; endpoints found:"
                        )
                    )
                }));
            }
            Err(err) => {
                let msg = describe_error(&err, lang);
                if !msg.is_empty() {
                    s.error.set(Some(msg));
                }
            }
        }
        s.scanning.set(false);
    });
}

fn power_click_action(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.quitting)() {
        return;
    }
    if (s.pending)() == Some(Pending::Disconnecting) {
        return;
    }
    let current_status = (s.status)();
    let state = current_status
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    let starting = (s.pending)() == Some(Pending::Connecting);
    let should_stop = state.is_connected() || state.is_busy() || starting;
    if should_stop {
        disconnect_action(service, lang, s);
        return;
    }
    if (s.tab)() == Tab::Aether {
        connect_aether_action(service, lang, s);
        return;
    }
    if (s.session)().is_none() {
        s.notice.set(Some(
            lang.pick(
                "برای تب Windscribe اول وارد حساب شو؛ تب Aether بدون حساب کار می‌کند.",
                "Sign in for the Windscribe tab — the Aether tab works without an account.",
            )
            .to_owned(),
        ));
        return;
    }

    let list = (s.servers)();
    let premium = (s.session)().is_some_and(|info| info.is_premium);
    let chosen = (s.selected_id)()
        .and_then(|id| list.iter().find(|srv| srv.id == id).cloned())
        .or_else(|| {
            list.iter()
                .find(|srv| !srv.pro_only || premium)
                .or_else(|| list.first())
                .cloned()
        });
    match chosen {
        Some(server) => connect_action(service, lang, s, server),
        None => s.error.set(Some(
            lang.pick(
                "فهرست سرورها خالی است؛ کمی صبر کن یا تازه‌سازی را بزن.",
                "Server list is still loading — try refresh.",
            )
            .to_owned(),
        )),
    }
}

async fn load_servers_into(service: &Service, lang: Language, mut s: UiSignals) {
    s.loading_servers.set(true);
    match service.load_servers().await {
        Ok((info, list)) => {
            let premium = info.is_premium;
            let settings_last = service.settings().last_server_id;
            s.session.set(Some(info));
            if (s.selected_id)().is_none() {
                let pick_id = settings_last
                    .filter(|id| list.iter().any(|srv| srv.id == *id))
                    .or_else(|| {
                        list.iter()
                            .find(|srv| !srv.pro_only || premium)
                            .map(|srv| srv.id)
                    })
                    .or_else(|| list.first().map(|srv| srv.id));
                s.selected_id.set(pick_id);
            }
            s.servers.set(list);
        }
        Err(err) => {
            s.error.set(Some(describe_error(&err, lang)));
        }
    }
    s.loading_servers.set(false);
}

fn finish_login(mut s: UiSignals, service: Service, info: SessionInfo, lang: Language) {
    s.session.set(Some(info));
    s.password.set(String::new());
    s.two_factor.set(String::new());
    s.captcha.set(None);
    s.secure_token.set(None);
    s.captcha_trail.set(Vec::new());
    s.captcha_dragging.set(false);
    s.captcha_x.set(0);
    s.login_step.set(LoginStep::Credentials);
    s.error.set(None);
    s.notice.set(None);
    s.busy.set(false);
    s.tab.set(Tab::Windscribe);
    s.screen.set(Screen::Main);
    spawn(async move {
        load_servers_into(&service, lang, s).await;
    });
}

fn start_credentials_login(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.busy)() {
        return;
    }
    let username = (s.username)();
    let password = (s.password)();
    if username.trim().is_empty() || password.is_empty() {
        s.error.set(Some(
            lang.pick(
                "نام کاربری و رمز عبور را وارد کن.",
                "Enter your username and password.",
            )
            .to_owned(),
        ));
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    s.busy.set(true);
    s.error.set(None);
    s.notice.set(None);

    spawn(async move {
        match service.request_auth_token(&username, &password).await {
            Ok(auth) => {
                if let Some(cap) = auth.captcha {
                    s.secure_token.set(auth.token);
                    s.captcha.set(Some(cap));
                    s.captcha_x.set(0);
                    s.captcha_trail.set(Vec::new());
                    s.login_step.set(LoginStep::Captcha);
                    s.busy.set(false);
                    s.notice.set(Some(
                        lang.pick(
                            "قطعه را با اسلایدر یا کشیدن تصویر به جای خالی ببر؛ با رها کردن خودکار بررسی می‌شود.",
                            "Slide the piece into the gap — releasing checks it automatically.",
                        )
                        .to_owned(),
                    ));
                    return;
                }

                let two_fa = (s.two_factor)();
                let two_fa_arg = (!two_fa.trim().is_empty()).then(|| two_fa.trim().to_owned());
                let result = service
                    .create_session(
                        &username,
                        &password,
                        auth.token.as_deref(),
                        None,
                        None,
                        None,
                        two_fa_arg.as_deref(),
                    )
                    .await;
                match result {
                    Ok(info) => finish_login(s, service, info, lang),
                    Err(err) => {
                        if err.is_two_factor_required() {
                            s.needs_2fa.set(true);
                        }
                        s.error.set(Some(describe_error(&err, lang)));
                        s.busy.set(false);
                    }
                }
            }
            Err(err) => {
                if err.is_two_factor_required() {
                    s.needs_2fa.set(true);
                }
                s.error.set(Some(describe_error(&err, lang)));
                s.busy.set(false);
            }
        }
    });
}

fn submit_captcha(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.busy)() || (s.quitting)() {
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    let Some(cap) = (s.captcha)() else {
        return;
    };

    let (bg_w, bg_h) = image_dimensions_b64(&cap.background_b64).unwrap_or((442, 260));
    let (pw, ph) = image_dimensions_b64(&cap.slider_b64).unwrap_or((120, 140));
    let geo = CaptchaGeometry::new(bg_w, bg_h, pw, ph, cap.top);
    let x0 = geo.clamp_x0((s.captcha_x)() as f64);
    let solution = geo.solution(x0);

    let mut trail = (s.captcha_trail)();
    if trail.is_empty() {
        let y = (geo.scene_height + 22.0).round() as i64;
        trail.push((geo.trail_x(x0), y.clamp(-50, 2000)));
    }
    let trail_x: Vec<i64> = trail.iter().map(|p| p.0).collect();
    let trail_y: Vec<i64> = trail.iter().map(|p| p.1).collect();
    let token = (s.secure_token)();
    let username = (s.username)();
    let password = (s.password)();
    let two_fa = (s.two_factor)();
    let two_fa_arg = (!two_fa.trim().is_empty()).then(|| two_fa.trim().to_owned());

    s.busy.set(true);
    s.captcha_dragging.set(false);
    s.error.set(None);
    s.notice.set(None);

    spawn(async move {
        let result = service
            .create_session(
                &username,
                &password,
                token.as_deref(),
                Some(solution),
                Some(&trail_x),
                Some(&trail_y),
                two_fa_arg.as_deref(),
            )
            .await;
        match result {
            Ok(info) => finish_login(s, service, info, lang),
            Err(err) if err.is_two_factor_required() => {
                s.captcha.set(None);
                s.secure_token.set(None);
                s.captcha_x.set(0);
                s.captcha_trail.set(Vec::new());
                s.needs_2fa.set(true);
                s.login_step.set(LoginStep::Credentials);
                s.notice.set(Some(describe_error(&err, lang)));
                s.busy.set(false);
            }
            Err(err) => {
                // Stay on the captcha step! Only go back to credentials for
                // 2FA or explicit user Back — never dump the user on page 1
                // just because a puzzle missed.
                match service.request_auth_token(&username, &password).await {
                    Ok(fresh) => {
                        if let Some(new_cap) = fresh.captcha {
                            s.captcha.set(Some(new_cap));
                            if fresh.token.is_some() {
                                s.secure_token.set(fresh.token);
                            }
                            s.captcha_x.set(0);
                            s.captcha_trail.set(Vec::new());
                            s.login_step.set(LoginStep::Captcha);
                            s.notice.set(Some(
                                lang.pick(
                                    "پازل قبلی پذیرفته نشد؛ یک کپچای تازه آماده شد، دوباره بکش.",
                                    "That puzzle missed — a fresh one is ready below.",
                                )
                                .to_owned(),
                            ));
                        } else {
                            s.captcha.set(None);
                            s.secure_token.set(fresh.token);
                            s.login_step.set(LoginStep::Credentials);
                            s.notice.set(Some(
                                lang.pick(
                                    "کپچا دیگر لازم نیست؛ دوباره دکمهٔ ورود را بزن.",
                                    "Captcha is no longer required — press Sign in again.",
                                )
                                .to_owned(),
                            ));
                        }
                    }
                    Err(refresh_err) => {
                        // Keep existing puzzle and offer manual refresh button.
                        s.error.set(Some(format!(
                            "{} — {}",
                            describe_error(&err, lang),
                            describe_error(&refresh_err, lang)
                        )));
                    }
                }
                s.busy.set(false);
            }
        }
    });
}

fn refresh_captcha_action(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    if (s.busy)() {
        return;
    }
    let Some(service) = service.cloned() else {
        return;
    };
    let username = (s.username)();
    let password = (s.password)();
    if password.is_empty() {
        s.login_step.set(LoginStep::Credentials);
        return;
    }
    s.busy.set(true);
    s.error.set(None);
    spawn(async move {
        match service.request_auth_token(&username, &password).await {
            Ok(auth) => {
                if let Some(cap) = auth.captcha {
                    s.captcha.set(Some(cap));
                } else {
                    s.login_step.set(LoginStep::Credentials);
                }
                if auth.token.is_some() {
                    s.secure_token.set(auth.token);
                }
                s.captcha_x.set(0);
                s.captcha_trail.set(Vec::new());
                s.notice.set(Some(
                    lang.pick("کپچای تازه آماده شد.", "Fresh captcha loaded.")
                        .to_owned(),
                ));
            }
            Err(err) => s.error.set(Some(describe_error(&err, lang))),
        }
        s.busy.set(false);
    });
}

/// Lines in `latest` that were not already shown from `seen`
/// (longest suffix/prefix overlap), so polling never duplicates.
fn fresh_log_lines(seen: &[String], latest: &[String]) -> Vec<String> {
    let max_overlap = seen.len().min(latest.len());
    for overlap in (0..=max_overlap).rev() {
        if seen[seen.len() - overlap..] == latest[..overlap] {
            return latest[overlap..].to_vec();
        }
    }
    latest.to_vec()
}

// ---------------------------------------------------------------------------
// Root component
// ---------------------------------------------------------------------------

#[component]
fn App() -> Element {
    let demo = demo_scene();
    let is_demo = demo.is_some();
    let demo_name = demo.as_deref();

    let service = use_hook(|| if is_demo { None } else { Service::new().ok() });
    let screen = use_signal(|| {
        if is_demo {
            Screen::Main
        } else {
            Screen::Loading
        }
    });
    let language = use_signal(|| {
        service.as_ref().map_or(Language::Fa, |s| {
            Language::from_code(&s.settings().language)
        })
    });
    let favorites = use_signal(|| {
        service
            .as_ref()
            .map_or_else(Vec::new, |s| s.settings().favorites)
    });
    let allow_lan =
        use_signal(|| is_demo || service.as_ref().is_none_or(|s| s.settings().allow_lan));
    let kill_switch = use_signal(|| service.as_ref().is_none_or(|s| s.settings().kill_switch));

    let mut s = UiSignals {
        screen,
        language,
        error: use_signal(|| Option::<String>::None),
        notice: use_signal(|| is_demo.then(|| "حالت نمایشی — داده‌های ساختگی".to_owned())),
        busy: use_signal(|| false),
        session: use_signal(|| {
            if is_demo && !matches!(demo_name, Some("login" | "captcha")) {
                demo_session()
            } else {
                None
            }
        }),
        servers: use_signal(|| if is_demo { demo_servers() } else { Vec::new() }),
        loading_servers: use_signal(|| false),
        selected_id: use_signal(|| is_demo.then_some(1)),
        username: use_signal(|| {
            if is_demo {
                "demo-user".into()
            } else {
                String::new()
            }
        }),
        password: use_signal(|| {
            if is_demo {
                "demo-pass".into()
            } else {
                String::new()
            }
        }),
        two_factor: use_signal(String::new),
        show_password: use_signal(|| false),
        needs_2fa: use_signal(|| false),
        secure_token: use_signal(|| {
            if demo_name == Some("captcha") {
                Some("demo-token".to_owned())
            } else {
                None
            }
        }),
        captcha: use_signal(|| {
            if demo_name == Some("captcha") {
                demo_captcha()
            } else {
                None
            }
        }),
        captcha_x: use_signal(|| 0_i64),
        captcha_trail: use_signal(Vec::<(i64, i64)>::new),
        captcha_dragging: use_signal(|| false),
        captcha_grab: use_signal(|| 0.0_f64),
        captcha_origin: use_signal(|| (0.0_f64, 0.0_f64)),
        captcha_moved: use_signal(|| false),
        login_step: use_signal(|| {
            if demo_name == Some("captcha") {
                LoginStep::Captcha
            } else {
                LoginStep::Credentials
            }
        }),
        pings: use_signal(|| demo_pings(demo_name)),
        pinging: use_signal(|| false),
        search: use_signal(String::new),
        status: use_signal(|| demo_status(demo_name)),
        speed: use_signal(|| {
            if demo_name == Some("main-connected") {
                (3.6 * 1024.0 * 1024.0, 512.0 * 1024.0)
            } else {
                (0.0_f64, 0.0_f64)
            }
        }),
        pending: use_signal(|| Option::<Pending>::None),
        flash: use_signal(|| {
            if demo_name == Some("main-connected") {
                Some(Flash::On)
            } else {
                None
            }
        }),
        favorites,
        allow_lan,
        kill_switch,
        log_lines: use_signal(|| {
            if demo_name == Some("settings") {
                vec!["demo: connected to Amsterdam".to_owned()]
            } else {
                Vec::new()
            }
        }),
        show_log: use_signal(|| matches!(demo_name, Some("settings" | "scanner"))),
        show_settings: use_signal(|| matches!(demo_name, Some("settings" | "scanner" | "quality"))),
        quitting: use_signal(|| false),
        tray_disconnect: use_signal(|| 0_u32),
        tray_quit: use_signal(|| false),
        tab: use_signal(|| match demo_name {
            Some(
                "aether" | "aether-connected" | "aether-reverse" | "scanner" | "aether-failed"
                | "quality",
            ) => Tab::Aether,
            Some(_) => Tab::Windscribe,
            None => service.as_ref().map_or(Tab::Aether, |svc| {
                if svc.settings().active_tab == "windscribe" {
                    Tab::Windscribe
                } else {
                    Tab::Aether
                }
            }),
        }),
        protocol: use_signal(|| {
            service.as_ref().map_or(AetherProtocol::MasqueH2, |svc| {
                AetherProtocol::from_key(&svc.settings().aether_protocol)
            })
        }),
        scan_mode: use_signal(|| {
            service.as_ref().map_or(AetherScanMode::Turbo, |svc| {
                AetherScanMode::from_key(&svc.settings().aether_scan_mode)
            })
        }),
        wg_strong: use_signal(|| service.as_ref().is_none_or(|svc| svc.settings().wg_strong)),
        combined: use_signal(|| {
            service
                .as_ref()
                .is_none_or(|svc| svc.settings().windscribe_combined)
        }),
        reverse_combined: use_signal(|| {
            if is_demo {
                matches!(
                    demo_name,
                    Some("aether" | "aether-connected" | "aether-reverse")
                )
            } else {
                service
                    .as_ref()
                    .is_some_and(|svc| svc.settings().aether_windscribe_combined)
            }
        }),
        manual_endpoint: use_signal(|| {
            if demo_name == Some("scanner") {
                Some("162.159.192.1:443".to_owned())
            } else {
                service.as_ref().and_then(|svc| {
                    let settings = svc.settings();
                    settings
                        .manual_endpoint_for(AetherProtocol::from_key(&settings.aether_protocol))
                })
            }
        }),
        scan_results: use_signal(|| demo_scan_results(demo_name)),
        scanning: use_signal(|| false),
        scan_log: use_signal(|| {
            if demo_name == Some("scanner") {
                vec![
                    "scan start protocol=masque_h2 mode=turbo".to_owned(),
                    "candidate ok 162.159.192.1:443 rtt=42ms".to_owned(),
                    "best gateway 162.159.192.1:443 rtt=42ms".to_owned(),
                ]
            } else {
                Vec::new()
            }
        }),
        helper_log_seen: use_signal(Vec::<String>::new),
        quality_running: use_signal(|| false),
        quality_report: use_signal(|| demo_quality_report(demo_name)),
        quality_log: use_signal(Vec::<String>::new),
    };

    let lang = (s.language)();
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);

    // Window + tray icon. Tray always offers Show, Disconnect and Full Exit.
    let window = use_window();
    let _tray_guard = use_hook(|| {
        let menu = Menu::new();
        let show = MenuItem::with_id("show", "نمایش بادبان", true, None);
        let disc = MenuItem::with_id("disconnect", "قطع اتصال", true, None);
        let quit = MenuItem::with_id("quit", "خروج کامل از بادبان", true, None);
        let _ = menu.append_items(&[&show, &disc, &PredefinedMenuItem::separator(), &quit]);
        init_tray_icon(menu, tray_icon())
    });
    {
        let window = window.clone();
        let mut tray_disconnect = s.tray_disconnect;
        let mut tray_quit = s.tray_quit;
        use_tray_menu_event_handler(move |event| match event.id.0.as_str() {
            "show" => {
                window.window.set_visible(true);
                window.window.set_focus();
            }
            "disconnect" => {
                let next = tray_disconnect() + 1;
                tray_disconnect.set(next);
            }
            "quit" => tray_quit.set(true),
            _ => {}
        });
    }
    {
        use_tray_icon_event_handler(move |event| {
            if matches!(
                event,
                dioxus::desktop::trayicon::TrayIconEvent::Click { .. }
            ) {
                window.window.set_visible(true);
                window.window.set_focus();
            }
        });
    }
    {
        let service = service.clone();
        use_effect(move || {
            let tick = (s.tray_disconnect)();
            if tick > 0 && !is_demo {
                let service = service.clone();
                spawn(async move {
                    if let Some(service) = service {
                        let _ = service.disconnect().await;
                    }
                });
            }
        });
    }
    {
        let service = service.clone();
        use_effect(move || {
            if (s.tray_quit)() {
                quit_app(service.clone(), s);
            }
        });
    }

    // Initial session load: stored session -> Main immediately, then servers.
    {
        let service = service.clone();
        use_future(move || {
            let service = service.clone();
            async move {
                if is_demo {
                    return;
                }
                let Some(service) = service else {
                    s.error
                        .set(Some("Could not open Badban data directory.".to_owned()));
                    s.screen.set(Screen::Main);
                    return;
                };
                // Aether tab is the default and needs no account;
                // a stored Windscribe session loads in the background.
                s.screen.set(Screen::Main);
                if service.stored_session().is_some() {
                    load_servers_into(&service, lang, s).await;
                }
            }
        });
    }

    // Status polling while helper exists: sequential (never overlapping),
    // short pipe timeout inside service.status(), so zero pile-up.
    {
        let service = service.clone();
        use_future(move || {
            let service = service.clone();
            async move {
                if is_demo {
                    return;
                }
                loop {
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    if let Some(service) = &service {
                        for line in service.take_progress() {
                            s.log_lines.with_mut(|lines| {
                                lines.push(line.clone());
                                if lines.len() > 120 {
                                    let extra = lines.len() - 120;
                                    lines.drain(..extra);
                                }
                            });
                            if (s.scanning)() {
                                s.scan_log.with_mut(|lines| {
                                    lines.push(line.clone());
                                    if lines.len() > 80 {
                                        let extra = lines.len() - 80;
                                        lines.drain(..extra);
                                    }
                                });
                            }
                            if (s.quality_running)() {
                                s.quality_log.with_mut(|lines| {
                                    lines.push(line);
                                    if lines.len() > 80 {
                                        let extra = lines.len() - 80;
                                        lines.drain(..extra);
                                    }
                                });
                            }
                        }
                        let latest = service.status().await;
                        if let Some(latest) = latest {
                            // Merge helper progress lines (attempts,
                            // winner) without duplicating the tail.
                            let seen = (s.helper_log_seen)();
                            let fresh = fresh_log_lines(&seen, &latest.log);
                            if !fresh.is_empty() {
                                s.log_lines.with_mut(|lines| {
                                    lines.extend(fresh);
                                    if lines.len() > 120 {
                                        let extra = lines.len() - 120;
                                        lines.drain(..extra);
                                    }
                                });
                            }
                            s.helper_log_seen.set(latest.log.clone());
                            let was_connected = (s.status)()
                                .as_ref()
                                .is_some_and(|st| st.state.is_connected());
                            let now_connected = latest.state.is_connected();
                            s.status.set(Some(latest));
                            if now_connected && !was_connected {
                                s.flash.set(Some(Flash::On));
                                spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(1200)).await;
                                    s.flash.set(None);
                                });
                            }
                        }
                    }
                }
            }
        });
    }

    // Live speed from TUN adapter counters once a second while connected.
    {
        use_future(move || async move {
            if is_demo {
                return;
            }
            let mut tracker = RateTracker::default();
            let mut last = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let connected = (s.status)()
                    .as_ref()
                    .is_some_and(|current| current.state.is_connected());
                if !connected {
                    tracker.reset();
                    s.speed.set((0.0, 0.0));
                    last = Instant::now();
                    continue;
                }
                let now = Instant::now();
                let elapsed = now.duration_since(last).as_secs_f64();
                last = now;
                if let Some(counters) = crate::platform::tun_counters() {
                    s.speed.set(tracker.sample(counters, elapsed));
                } else {
                    tracker.reset();
                    s.speed.set((0.0, 0.0));
                }
            }
        });
    }

    let toggle_language = {
        let service = service.clone();
        move |_| {
            let next = match (s.language)() {
                Language::Fa => Language::En,
                Language::En => Language::Fa,
            };
            s.language.set(next);
            if let Some(service) = &service {
                let _ = service.update_settings(|settings| {
                    settings.language = next.code().into();
                });
            }
        }
    };

    let exit_click = {
        let service = service.clone();
        move |_| quit_app(service.clone(), s)
    };

    let root_class = if is_demo { "app demo-mode" } else { "app" };

    rsx! {
        style { "{FONT_CSS}" }
        style { "{STYLE_CSS}" }
        div {
            class: "{root_class}",
            dir: lang.dir(),
            lang: lang.code(),
            header { class: "topbar",
                div { class: "logo-box",
                    img { class: "logo", src: "data:image/png;base64,{LOGO_B64}", alt: "Badban" }
                }
                div { class: "brand",
                    div { class: "brand-title", {t("بادبان", "Badban")} }
                    div { class: "brand-sub",
                        {t("Aether و Windscribe در یک اپ", "Aether + Windscribe in one app")}
                    }
                }
                div { class: "spacer" }
                button { class: "chip-btn", onclick: toggle_language,
                    {t("English", "فارسی")}
                }
                button {
                    class: "exit-btn",
                    disabled: (s.quitting)(),
                    title: t("قطع اتصال و خروج کامل", "Disconnect and quit completely"),
                    onclick: exit_click,
                    span { class: "icon-inline", dangerous_inner_html: EXIT_SVG }
                    if (s.quitting)() {
                        {t("در حال خروج…", "Exiting…")}
                    } else {
                        {t("خروج", "Exit")}
                    }
                }
            }
            if let Some(message) = (s.error)() {
                div { class: "alert error",
                    span { class: "alert-msg", "{message}" }
                    button {
                        class: "alert-close",
                        aria_label: t("بستن", "Dismiss"),
                        onclick: move |_| s.error.set(None),
                        "×"
                    }
                }
            }
            if let Some(message) = (s.notice)() {
                div { class: "alert notice",
                    span { class: "alert-msg", "{message}" }
                    button {
                        class: "alert-close",
                        aria_label: t("بستن", "Dismiss"),
                        onclick: move |_| s.notice.set(None),
                        "×"
                    }
                }
            }
            match (s.screen)() {
                Screen::Loading => rsx! {
                    div { class: "login-wrap",
                        div { class: "empty", style: "margin: auto;",
                            div { class: "spinner" }
                            {t("در حال آماده‌سازی…", "Starting up…")}
                        }
                    }
                },
                Screen::Main => main_view(s, lang, service.as_ref()),
            }
            footer { class: "footer",
                span { "Badban {crate::VERSION}" }
                span { {t("خروج یا بستن پنجره، اتصال را کاملاً آزاد می‌کند", "Closing the app fully disconnects the tunnel")} }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Login + captcha views
// ---------------------------------------------------------------------------

fn captcha_drag_shield(lang: Language, service: Option<Service>, mut s: UiSignals) -> Element {
    let Some(cap) = (s.captcha)() else {
        return rsx! {};
    };
    let (bg_w, bg_h) = image_dimensions_b64(&cap.background_b64).unwrap_or((442, 260));
    let (pw, ph) = image_dimensions_b64(&cap.slider_b64).unwrap_or((120, 140));
    let geo = CaptchaGeometry::new(bg_w, bg_h, pw, ph, cap.top);
    let stage_scale = CAPTCHA_STAGE_WIDTH / CAPTCHA_SPACE;

    rsx! {
        div {
            class: "drag-shield",
            onmousemove: move |evt| {
                if !(s.captcha_dragging)() {
                    return;
                }
                let cx = evt.client_coordinates().x;
                let cy = evt.client_coordinates().y;
                let (stage_left, stage_top) = (s.captcha_origin)();
                let piece_left_css = cx - stage_left - (s.captcha_grab)();
                let x_scene = geo.clamp_x0(piece_left_css / stage_scale);
                let next_x = x_scene.round() as i64;
                if (next_x - (s.captcha_x)()).abs() >= 1 {
                    s.captcha_moved.set(true);
                }
                s.captcha_x.set(next_x);
                let y_scene = (cy - stage_top).round() as i64;
                let point = (geo.trail_x(x_scene), y_scene.clamp(-50, 2000));
                s.captcha_trail.with_mut(|trail| push_trail_pair(trail, point));
            },
            onmouseup: move |_| {
                if !(s.captcha_dragging)() {
                    return;
                }
                s.captcha_dragging.set(false);
                if (s.captcha_moved)() {
                    submit_captcha(service.as_ref(), lang, s);
                }
            },
        }
    }
}

fn login_view(mut s: UiSignals, lang: Language, service: Option<Service>) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let step = (s.login_step)();

    let back_to_credentials = move |_| {
        s.captcha.set(None);
        s.secure_token.set(None);
        s.captcha_trail.set(Vec::new());
        s.captcha_dragging.set(false);
        s.captcha_x.set(0);
        s.login_step.set(LoginStep::Credentials);
        s.notice.set(None);
        s.error.set(None);
    };

    if step == LoginStep::Captcha {
        if let Some(cap) = (s.captcha)() {
            let bg = image_data_uri(&cap.background_b64);
            let piece = image_data_uri(&cap.slider_b64);
            let (bg_w, bg_h) = image_dimensions_b64(&cap.background_b64).unwrap_or((442, 260));
            let (pw, ph) = image_dimensions_b64(&cap.slider_b64).unwrap_or((120, 140));
            let geo = CaptchaGeometry::new(bg_w, bg_h, pw, ph, cap.top);
            let stage_scale = CAPTCHA_STAGE_WIDTH / CAPTCHA_SPACE;
            let x_scene = geo.clamp_x0((s.captcha_x)() as f64);
            let piece_left = x_scene * stage_scale;
            let piece_top = geo.piece_top_units * stage_scale;
            let piece_w = geo.piece_width_units * stage_scale;
            let piece_h = geo.piece_height_units * stage_scale;
            let stage_h = geo.scene_height * stage_scale;
            let max_x = geo.max_x0.floor() as i64;
            let max_x = max_x.max(1);
            let progress_pct = ((s.captcha_x)() as f64) / (max_x as f64) * 100.0;

            let service_for_range = service.clone();
            let service_for_confirm = service.clone();
            let service_for_refresh = service.clone();

            return rsx! {
                div { class: "login-wrap",
                    div { class: "card login-card",
                        span { class: "step-badge", {t("مرحله ۲ از ۲ · تأیید امنیتی", "Step 2 of 2 · Security check")} }
                        h2 { {t("پازل را به جای خالی بکش", "Slide the piece into place")} }
                        p { class: "card-desc",
                            {t("قطعه یا دکمهٔ اسلایدر را بکش تا روی جای خالی قرار بگیرد. با رها کردن خودکار بررسی می‌شود.",
                               "Drag the piece or slider knob to the gap. Releasing checks it automatically.")}
                        }
                        div { class: "captcha-box",
                            div { class: "captcha-board",
                                div {
                                    class: "captcha-stage",
                                    style: "width: {CAPTCHA_STAGE_WIDTH}px; height: {stage_h:.1}px;",
                                    onmousedown: move |evt| {
                                        if (s.busy)() {
                                            return;
                                        }
                                        let cx = evt.client_coordinates().x;
                                        let cy = evt.client_coordinates().y;
                                        let ex = evt.element_coordinates().x;
                                        let ey = evt.element_coordinates().y;
                                        let stage_left = cx - ex;
                                        let stage_top = cy - ey;
                                        let current_piece_css = geo.clamp_x0((s.captcha_x)() as f64) * stage_scale;
                                        let piece_screen_left = stage_left + current_piece_css;
                                        s.captcha_grab.set(cx - piece_screen_left);
                                        s.captcha_origin.set((stage_left, stage_top));
                                        s.captcha_moved.set(false);
                                        s.captcha_trail.set(Vec::new());
                                        let x_now = geo.clamp_x0((cx - piece_screen_left) / stage_scale);
                                        let y_now = ((cy - stage_top).round() as i64).clamp(-50, 2000);
                                        s.captcha_trail.with_mut(|trail| push_trail_pair(trail, (geo.trail_x(x_now), y_now)));
                                        s.captcha_dragging.set(true);
                                    },
                                    img { class: "captcha-bg", src: "{bg}", alt: "captcha background", draggable: false }
                                    img {
                                        class: "captcha-piece",
                                        src: "{piece}",
                                        style: "left: {piece_left:.2}px; top: {piece_top:.2}px; width: {piece_w:.2}px; height: {piece_h:.2}px;",
                                        draggable: false,
                                        alt: "captcha piece",
                                    }
                                }
                                div { class: "slider-shell",
                                    div { class: "range-wrap",
                                        input {
                                            class: "captcha-range",
                                            r#type: "range",
                                            dir: "ltr",
                                            min: "0",
                                            max: "{max_x}",
                                            step: "1",
                                            value: "{(s.captcha_x)()}",
                                            style: "--progress: {progress_pct:.1}%;",
                                            disabled: (s.busy)(),
                                            aria_label: t("اسلایدر کپچا", "Captcha slider"),
                                            oninput: move |evt| {
                                                if let Ok(val) = evt.value().parse::<i64>() {
                                                    let x_val = val.clamp(0, max_x);
                                                    s.captcha_x.set(x_val);
                                                    s.captcha_moved.set(true);
                                                    let base_y = (geo.scene_height + 22.0).round() as i64;
                                                    let y_var = (x_val % 5) - 2;
                                                    let pair = (geo.trail_x(x_val as f64), (base_y + y_var).clamp(-50, 2000));
                                                    s.captcha_trail.with_mut(|trail| push_trail_pair(trail, pair));
                                                }
                                            },
                                            onchange: move |_| {
                                                if !(s.busy)() && (s.captcha_moved)() {
                                                    submit_captcha(service_for_range.as_ref(), lang, s);
                                                }
                                            },
                                        }
                                    }
                                    div { class: "slider-labels",
                                        span { {t("شروع", "Start")} }
                                        span { {t("جای خالی", "Target gap")} }
                                    }
                                }
                            }
                            div { class: "captcha-hint",
                                {t("با موس یا لمس اسلایدر پایین را بکش؛ یا خود تصویر بالا را جابه‌جا کن.",
                                   "Drag the slider below or move the image directly.")}
                            }
                        }
                        button {
                            class: "btn-primary",
                            disabled: (s.busy)(),
                            onclick: move |_| submit_captcha(service_for_confirm.as_ref(), lang, s),
                            if (s.busy)() {
                                span { class: "mini-spinner" }
                                {t("در حال بررسی و ورود…", "Checking and signing in…")}
                            } else {
                                {t("تأیید و ادامه", "Confirm and continue")}
                            }
                        }
                        div { class: "btn-row",
                            button {
                                class: "btn-ghost",
                                disabled: (s.busy)(),
                                onclick: move |_| refresh_captcha_action(service_for_refresh.as_ref(), lang, s),
                                {t("کپچای جدید", "New puzzle")}
                            }
                            button {
                                class: "btn-ghost",
                                disabled: (s.busy)(),
                                onclick: back_to_credentials,
                                {t("بازگشت به ورود", "Back to sign in")}
                            }
                        }
                    }
                }
                {captcha_drag_shield(lang, service, s)}
            };
        }
    }

    let submit_creds = {
        let service = service.clone();
        move |_| start_credentials_login(service.as_ref(), lang, s)
    };
    let service_key_user = service.clone();
    let service_key_pass = service.clone();
    let service_key_tfa = service;
    let toggle_pass = move |_| s.show_password.set(!(s.show_password)());
    let toggle_2fa = move |_| {
        let next = !(s.needs_2fa)();
        s.needs_2fa.set(next);
        if !next {
            s.two_factor.set(String::new());
        }
    };
    let pass_type = if (s.show_password)() {
        "text"
    } else {
        "password"
    };
    let pass_label = if (s.show_password)() {
        t("پنهان", "Hide")
    } else {
        t("نمایش", "Show")
    };

    rsx! {
        div { class: "login-wrap",
            div { class: "card login-card",
                span { class: "step-badge", {t("ورود به حساب Windscribe", "Windscribe account")} }
                h2 { {t("سلام! وارد حسابت شو", "Sign in to Badban")} }
                p { class: "card-desc",
                    {t("برای اتصال کاملاً امن وارد حساب Windscribe خودت شو.",
                       "Sign in to your Windscribe account to connect.")}
                }
                div { class: "field",
                    label { {t("نام کاربری", "Username")} }
                    div { class: "input-wrap",
                        input {
                            r#type: "text",
                            value: "{(s.username)()}",
                            autocomplete: "username",
                            spellcheck: "false",
                            disabled: (s.busy)(),
                            placeholder: "Windscribe username",
                            oninput: move |evt| s.username.set(evt.value()),
                            onkeydown: move |evt| {
                                if evt.key() == Key::Enter {
                                    start_credentials_login(service_key_user.as_ref(), lang, s);
                                }
                            },
                        }
                    }
                }
                div { class: "field",
                    label { {t("رمز عبور", "Password")} }
                    div { class: "input-wrap has-toggle",
                        input {
                            r#type: "{pass_type}",
                            value: "{(s.password)()}",
                            autocomplete: "current-password",
                            disabled: (s.busy)(),
                            placeholder: "••••••••",
                            oninput: move |evt| s.password.set(evt.value()),
                            onkeydown: move |evt| {
                                if evt.key() == Key::Enter {
                                    start_credentials_login(service_key_pass.as_ref(), lang, s);
                                }
                            },
                        }
                        button {
                            class: "pass-toggle",
                            r#type: "button",
                            onclick: toggle_pass,
                            "{pass_label}"
                        }
                    }
                }
                if (s.needs_2fa)() {
                    div { class: "field",
                        label { {t("کد تأیید دو مرحله‌ای (2FA)", "Two-factor code (2FA)")} }
                        div { class: "input-wrap",
                            input {
                                r#type: "text",
                                value: "{(s.two_factor)()}",
                                inputmode: "numeric",
                                autocomplete: "one-time-code",
                                disabled: (s.busy)(),
                                placeholder: "123456",
                                oninput: move |evt| s.two_factor.set(evt.value()),
                                onkeydown: move |evt| {
                                    if evt.key() == Key::Enter {
                                        start_credentials_login(service_key_tfa.as_ref(), lang, s);
                                    }
                                },
                            }
                        }
                    }
                }
                div { class: "form-links",
                    button { class: "link-btn accent", r#type: "button", onclick: toggle_2fa,
                        if (s.needs_2fa)() {
                            {t("حذف کد دو مرحله‌ای", "Remove 2FA field")}
                        } else {
                            {t("کد دو مرحله‌ای دارید؟", "Have a 2FA code?")}
                        }
                    }
                }
                button {
                    class: "btn-primary",
                    disabled: (s.busy)(),
                    onclick: submit_creds,
                    if (s.busy)() {
                        span { class: "mini-spinner" }
                        {t("در حال ورود…", "Signing in…")}
                    } else {
                        {t("ادامه و ورود", "Continue")}
                    }
                }
                p { class: "privacy-note",
                    {t("رمز عبور ذخیره نمی‌شود؛ فقط کلید نشست به‌صورت رمزشده در ویندوز نگهداری می‌شود.",
                       "Password is never saved; only the session key is kept encrypted by Windows.")}
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Main view
// ---------------------------------------------------------------------------

fn selected_server(s: &UiSignals) -> Option<DataCenter> {
    let servers = (s.servers)();
    (s.selected_id)()
        .and_then(|id| servers.iter().find(|srv| srv.id == id).cloned())
        .or_else(|| servers.first().cloned())
}

fn selected_hint(s: &UiSignals, lang: Language) -> String {
    let chosen = selected_server(s);
    chosen.as_ref().map_or_else(
        || {
            lang.pick("سرورها در حال بارگذاری…", "Loading servers…")
                .to_owned()
        },
        |srv| format!("{} · {}", srv.country_name, srv.display_name()),
    )
}

#[allow(clippy::option_option)]
fn ping_label_for(t_ping: Option<Option<u32>>, no_reply: &str) -> String {
    match t_ping {
        Some(Some(ms)) => format!("{ms} ms"),
        Some(None) => no_reply.to_owned(),
        None => "-".to_owned(),
    }
}

fn run_diagnostics(service: Option<&Service>, lang: Language, mut s: UiSignals) {
    let Some(service) = service else {
        return;
    };
    match service.export_diagnostics(&(s.log_lines)()) {
        Ok(path) => s.notice.set(Some(format!(
            "{} {path}",
            lang.pick("گزارش تشخیص ذخیره شد:", "Diagnostics saved:")
        ))),
        Err(err) => s.error.set(Some(describe_error(&err, lang))),
    }
}

const fn protocol_desc(protocol: AetherProtocol, lang: Language) -> &'static str {
    match protocol {
        AetherProtocol::MasqueH2 => lang.pick(
            "TCP روی پورت ۴۴۳؛ مطمئن‌ترین روی شبکه فیلترشده",
            "TCP on port 443; most reliable on filtered networks",
        ),
        AetherProtocol::MasqueH3 => lang.pick(
            "QUIC/UDP؛ سریع‌تر اگر UDP باز باشد",
            "QUIC/UDP; faster when UDP passes",
        ),
        AetherProtocol::Wireguard => lang.pick(
            "وایرگارد مستقیم روی UDP؛ سبک و سریع",
            "Direct WireGuard over UDP; light and fast",
        ),
        AetherProtocol::Gool => lang.pick(
            "وایرگارد داخل MASQUE؛ خروجی متفاوت از WARP معمولی",
            "WireGuard inside MASQUE; different exit than plain WARP",
        ),
        AetherProtocol::Mim => lang.pick(
            "MASQUE داخل MASQUE؛ دو لایه، خروجی متفاوت",
            "MASQUE inside MASQUE; two layers, different exit",
        ),
    }
}

fn aether_tab_view(mut s: UiSignals, lang: Language, service: Option<&Service>) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let state = (s.status)()
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    let locked = state.is_connected() || state.is_busy() || (s.pending)().is_some();
    let manual = (s.manual_endpoint)();
    rsx! {
        if (s.session)().is_some() {
            div { class: "servers-card reverse-card",
                    div { class: "endpoint-card",
                        div { class: "setting-item",
                            div {
                                div { class: "setting-text", {t("ترکیب با Windscribe", "Combine with Windscribe")} }
                                div { class: "setting-desc",
                                    {t("اول Aether وصل می‌شود، بعد Windscribe روی آن سوار می‌شود؛ خروجی نهایی Windscribe است و فقط TCP رد می‌شود. سرور از تب Windscribe انتخاب می‌شود.",
                                       "Aether connects first, then Windscribe rides on top; final exit is Windscribe, TCP only. Server is chosen in the Windscribe tab.")}
                                }
                            }
                            input {
                                r#type: "checkbox",
                                checked: (s.reverse_combined)(),
                                disabled: locked,
                                onchange: {
                                    let service = service.cloned();
                                    move |evt: Event<FormData>| {
                                        let value = evt.checked();
                                        s.reverse_combined.set(value);
                                        if let Some(svc) = &service {
                                            let _ = svc.update_settings(|st| {
                                                st.aether_windscribe_combined = value;
                                            });
                                        }
                                    }
                                },
                            }
                        }
                    }
            }
        }
        div { class: "servers-card",
            div { class: "section-row",
                span { class: "section-title", {t("پروتکل اتصال", "Connection protocol")} }
                span { class: "section-meta", {t("بدون نیاز به حساب · UDP فعال", "No account · UDP on")} }
            }
            div { class: "section-desc",
                {t("پروتکلی که انتخاب می‌کنی دقیقاً همان وصل می‌شود؛ جابه‌جایی خاموش ندارد. پیش‌فرض MASQUE HTTP/2 است.",
                   "The selected protocol is exactly the one that connects; no silent switching. Default is MASQUE HTTP/2.")}
            }
            div { class: "server-list",
                for protocol in AetherProtocol::ALL {
                    {
                        let selected = (s.protocol)() == protocol;
                        let service_row = service.cloned();
                        rsx! {
                            div {
                                key: "{protocol.key()}",
                                class: if selected { "server selected" } else { "server" },
                                onclick: move |_| {
                                    if locked {
                                        s.notice.set(Some(t(
                                            "برای عوض‌کردن پروتکل اول قطع کن؛ اتصال زنده دست نمی‌خورد.",
                                            "Disconnect before changing protocol; the live connection is untouched.",
                                        ).to_owned()));
                                        return;
                                    }
                                    s.protocol.set(protocol);
                                    s.scan_results.set(Vec::new());
                                    if let Some(svc) = &service_row {
                                        let _ = svc.update_settings(|settings| {
                                            settings.aether_protocol = protocol.key().into();
                                        });
                                        s.manual_endpoint.set(
                                            svc.settings().manual_endpoint_for(protocol),
                                        );
                                    }
                                },
                                div { class: "proto-radio", if selected { "●" } else { "○" } }
                                div { class: "server-main",
                                    div { class: "server-name",
                                        "{protocol.label()}"
                                        if protocol == AetherProtocol::MasqueH2 {
                                            span { class: "badge fast", {t("پیش‌فرض", "DEFAULT")} }
                                        }
                                    }
                                    div { class: "server-meta proto-desc", {protocol_desc(protocol, lang)} }
                                }
                            }
                        }
                    }
                }
                div { class: "endpoint-card",
                    div { class: "setting-text", {t("اندپوینت", "Endpoint")} }
                    if let Some(endpoint) = manual {
                        div { class: "setting-desc",
                            {t("اندپوینت دستی ذخیره‌شده (اولویت دارد؛ اسکن خودکار انجام نمی‌شود):",
                               "Saved manual endpoint (has priority; no auto-scan):")}
                        }
                        div { class: "endpoint-line", "{endpoint}" }
                    } else {
                        div { class: "setting-desc",
                            {t("خودکار: هنگام اتصال خودش بهترین اندپوینت را با هندشیک واقعی اسکن و انتخاب می‌کند. مبهم‌سازی هوشمند (noize/fragment) هم خودکار تست و ترکیب می‌شود.",
                               "Automatic: on connect it scans for the best endpoint with real handshakes. Smart obfuscation (noize/fragment) is tested and combined automatically.")}
                        }
                    }
                    button {
                        class: "tool-btn",
                        onclick: move |_| s.show_settings.set(true),
                        {t("اسکنر اندپوینت و تنظیمات", "Endpoint scanner & settings")}
                    }
                }
            }
        }
    }
}

fn scanner_section(mut s: UiSignals, lang: Language, service: Option<&Service>) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let state = (s.status)()
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    let connected = state.is_connected() || state.is_busy() || (s.pending)().is_some();
    let manual = (s.manual_endpoint)();
    let results = (s.scan_results)();
    let service_scan = service.cloned();
    let service_cancel = service.cloned();
    let service_clear = service.cloned();
    rsx! {
        div { class: "settings-section",
            div { class: "setting-text", {t("اسکنر اندپوینت", "Endpoint scanner")} }
            div { class: "setting-desc",
                {t("هسته Aether با هندشیک واقعی اندپوینت‌های پروتکل انتخابی را اسکن می‌کند. بهترین را انتخاب کن تا اتصال بعدی دقیقاً با همان IP باشد؛ پاک‌کردنش یعنی بازگشت به اسکن خودکار.",
                   "The Aether core scans endpoints for the selected protocol with real handshakes. Pick one to pin it; clearing returns to auto-scan.")}
            }
            div { class: "scan-modes",
                for mode in AetherScanMode::ALL {
                    {
                        let selected = (s.scan_mode)() == mode;
                        let service_mode = service.cloned();
                        rsx! {
                            button {
                                key: "{mode.key()}",
                                class: if selected { "mode-chip selected" } else { "mode-chip" },
                                disabled: (s.scanning)(),
                                onclick: move |_| {
                                    s.scan_mode.set(mode);
                                    if let Some(svc) = &service_mode {
                                        let _ = svc.update_settings(|settings| {
                                            settings.aether_scan_mode = mode.key().into();
                                        });
                                    }
                                },
                                "{mode.key()}"
                            }
                        }
                    }
                }
            }
            div { class: "setting-desc",
                {t("turbo سریع‌ترین است؛ ironclad کندترین و مطمئن‌ترین (تونل واقعی باز می‌کند و درخواست واقعی می‌فرستد).",
                   "turbo is fastest; ironclad is slowest and most certain (opens a real tunnel and sends a real request).")}
            }
            if connected {
                div { class: "setting-desc warn",
                    {t("اسکن هنگام اتصال زنده ممکن نیست؛ اول قطع کن.",
                       "Scanning while connected is blocked — disconnect first.")}
                }
            }
            div { class: "tool-row",
                if (s.scanning)() {
                    button {
                        class: "tool-btn",
                        onclick: move |_| {
                            if let Some(svc) = &service_cancel {
                                svc.cancel_scan();
                            }
                        },
                        span { class: "mini-spinner" }
                        {t("لغو اسکن", "Cancel scan")}
                    }
                } else {
                    button {
                        class: "tool-btn primary",
                        disabled: connected,
                        onclick: move |_| scan_action(service_scan.as_ref(), lang, s),
                        {t("شروع اسکن", "Start scan")}
                    }
                }
            }
            if let Some(endpoint) = manual {
                div { class: "endpoint-card",
                    div { class: "setting-desc",
                        {t("اندپوینت دستی ذخیره‌شده (اولویت دارد؛ اسکن خودکار انجام نمی‌شود):",
                           "Saved manual endpoint (has priority; no auto-scan):")}
                    }
                    div { class: "endpoint-line", "{endpoint}" }
                    button {
                        class: "tool-btn",
                        onclick: move |_| {
                            s.manual_endpoint.set(None);
                            if let Some(svc) = &service_clear {
                                let _ = svc.clear_manual_endpoint();
                            }
                            s.notice.set(Some(t(
                                "اندپوینت دستی پاک شد؛ از حالا اسکن خودکار انجام می‌شود.",
                                "Manual endpoint cleared; auto-scan is back on.",
                            ).to_owned()));
                        },
                        {t("پاک‌کردن اندپوینت", "Clear endpoint")}
                    }
                }
            }
            if !results.is_empty() {
                div { class: "setting-text", {t("نتیجه‌ها (سریع‌ترین اول)", "Results (fastest first)")} }
                for result in &results {
                    {
                        let endpoint = result.endpoint.clone();
                        let rtt = result.rtt_ms;
                        let service_use = service.cloned();
                        rsx! {
                            div { key: "{endpoint}", class: "server",
                                div { class: "server-main",
                                    div { class: "server-name endpoint-name",
                                        "{endpoint}"
                                        if result.best {
                                            span { class: "badge fast", {t("بهترین", "BEST")} }
                                        }
                                    }
                                    div { class: "server-meta", "{rtt:.0} ms" }
                                }
                                button {
                                    class: "row-connect",
                                    onclick: move |_| {
                                        let protocol = (s.protocol)();
                                        if let Some(svc) = &service_use {
                                            match svc.save_manual_endpoint(protocol, &endpoint, rtt) {
                                                Ok(_) => {
                                                    s.manual_endpoint.set(Some(endpoint.clone()));
                                                    s.notice.set(Some(t(
                                                        "اندپوینت دستی ذخیره شد و اولویت دارد.",
                                                        "Manual endpoint saved and has priority.",
                                                    ).to_owned()));
                                                }
                                                Err(err) => {
                                                    s.error.set(Some(describe_error(&err, lang)));
                                                }
                                            }
                                        } else {
                                            s.manual_endpoint.set(Some(endpoint.clone()));
                                        }
                                    },
                                    {t("استفاده از این", "Use this")}
                                }
                            }
                        }
                    }
                }
            }
            if !(s.scan_log)().is_empty() {
                div { class: "setting-text", {t("لاگ زنده اسکن", "Live scan log")} }
                div { class: "log",
                    for line in (s.scan_log)() {
                        div { "{line}" }
                    }
                }
            }
        }
    }
}

/// Internet-quality analysis section (beta.14) in Settings.
/// Blocked with a clear warning while a tunnel is live — it never
/// disconnects the user; measurements must describe the real
/// internet, not the inside of the tunnel.
fn quality_section(mut s: UiSignals, lang: Language, service: Option<&Service>) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let state = (s.status)()
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    let tunnel_live = state.is_connected() || state.is_busy() || (s.pending)().is_some();
    let running = (s.quality_running)();
    let report = (s.quality_report)();
    let service_run = service.cloned();
    let service_apply = service.cloned();
    let fmt_ms = |value: Option<f64>| -> String {
        value.map_or_else(|| "—".into(), |ms| format!("{ms:.0} ms"))
    };
    rsx! {
        div { class: "settings-section",
            div { class: "setting-text", {t("بررسی کیفیت اینترنت", "Internet quality check")} }
            div { class: "setting-desc",
                {t("DNS، پینگ/جیتر/پکت‌لاس TCP و UDP، پورت‌ها و هر پنج ترنسپورت (MASQUE HTTP/2 و HTTP/3، WireGuard، gool، mim) با اسکن واقعی بررسی می‌شود و بهترین اتصال برای اینترنت تو پیشنهاد می‌شود.",
                   "Checks DNS, TCP/UDP ping, jitter and packet loss, common ports, and all five transports (MASQUE HTTP/2 and HTTP/3, WireGuard, gool, mim) with real scans, then recommends the best connection for your internet.")}
            }
            if tunnel_live {
                div { class: "quality-warn",
                    {t("الان متصلی؛ برای بررسی واقعی اینترنت اول قطع کن. این ابزار اتصال فعال را قطع نمی‌کند و وسط اتصال اجرا نمی‌شود تا نتیجه، اینترنت واقعی تو باشد نه داخل تونل.",
                       "You are connected — disconnect first for a real measurement. This tool never drops your active connection and does not run inside the tunnel.")}
                }
            }
            button {
                class: "quality-btn",
                disabled: running || tunnel_live || service.is_none(),
                onclick: move |_| {
                    if (s.quality_running)() {
                        return;
                    }
                    let Some(service) = service_run.clone() else {
                        return;
                    };
                    s.quality_running.set(true);
                    s.quality_log.set(Vec::new());
                    s.quality_report.set(None);
                    spawn(async move {
                        match service.analyze_quality().await {
                            Ok(report) => s.quality_report.set(Some(report)),
                            Err(err) => s.error.set(Some(describe_error(&err, lang))),
                        }
                        s.quality_running.set(false);
                    });
                },
                if running {
                    span { class: "mini-spinner" }
                    {t("در حال بررسی… (ممکن است یکی دو دقیقه طول بکشد)", "Analyzing… (may take a minute or two)")}
                } else {
                    {t("بررسی کیفیت اینترنت", "Check internet quality")}
                }
            }
            if running && !(s.quality_log)().is_empty() {
                div { class: "log",
                    for line in (s.quality_log)() {
                        div { "{line}" }
                    }
                }
            }
            if let Some(report) = report {
                div { class: "quality-grade",
                    span { class: "quality-grade-label", {t("کیفیت اینترنت تو:", "Your internet quality:")} }
                    span { class: "quality-grade-value",
                        {match report.grade.as_str() {
                            "excellent" => t("عالی", "Excellent"),
                            "good" => t("خوب", "Good"),
                            "fair" => t("متوسط", "Fair"),
                            _ => t("ضعیف", "Poor"),
                        }}
                    }
                }
                div { class: "quality-grid",
                    div { class: "quality-cell", span { "DNS" } strong { "{fmt_ms(report.dns_ms)}" } }
                    div { class: "quality-cell", span { {t("پینگ TCP", "TCP ping")} } strong { "{fmt_ms(report.tcp_ping_ms)}" } }
                    div { class: "quality-cell", span { {t("جیتر", "Jitter")} } strong { "{fmt_ms(report.jitter_ms)}" } }
                    div { class: "quality-cell", span { {t("پکت‌لاس TCP", "TCP loss")} } strong { "{report.tcp_loss_pct:.0}%" } }
                    div { class: "quality-cell", span { {t("پینگ UDP", "UDP ping")} } strong { "{fmt_ms(report.udp_ping_ms)}" } }
                    div { class: "quality-cell", span { {t("پکت‌لاس UDP", "UDP loss")} } strong { "{report.udp_loss_pct:.0}%" } }
                }
                div { class: "setting-desc",
                    {t("پورت‌های TCP باز:", "Open TCP ports:")}
                    " "
                    {if report.open_ports.is_empty() {
                        t("هیچ‌کدام جواب نداد", "none answered").to_owned()
                    } else {
                        report.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                    }}
                }
                div { class: "quality-protocols",
                    for item in &report.protocols {
                        div { class: "quality-proto",
                            span { class: "quality-proto-name", "{item.label}" }
                            if item.answered > 0 {
                                span { class: "quality-proto-ok",
                                    "{item.answered} "
                                    {t("اندپوینت جواب داد · بهترین", "answered · best")}
                                    " {fmt_ms(item.best_rtt_ms)}"
                                }
                            } else {
                                span { class: "quality-proto-bad",
                                    {t("جواب نداد روی اینترنت تو", "did not answer on your internet")}
                                }
                            }
                        }
                    }
                }
                if let (Some(protocol_key), Some(endpoint)) = (&report.recommended_protocol, &report.recommended_endpoint) {
                    div { class: "quality-recommend",
                        div { class: "quality-recommend-title",
                            {t("بهترین اتصال برای اینترنت تو:", "Best connection for your internet:")}
                            " "
                            {AetherProtocol::from_key(protocol_key).label()}
                            " · {endpoint} · {fmt_ms(report.recommended_rtt_ms)}"
                        }
                        div { class: "setting-desc",
                            {match report.reason.as_str() {
                                "udp_blocked" => t("UDP روی اینترنت تو بسته یا خیلی خراب است؛ ترنسپورت TCP (MASQUE HTTP/2) پایدارتر است و IP خروجی ثابت می‌ماند.",
                                                    "UDP is blocked or very lossy on your internet; a TCP transport (MASQUE HTTP/2) is more stable and keeps the exit IP fixed."),
                                "udp_lossy" => t("UDP پکت‌لاس دارد؛ ترنسپورت TCP برای پایداری و ثابت‌ماندن IP بهتر است، حتی اگر کمی کندتر باشد.",
                                                  "UDP has packet loss; a TCP transport is better for stability and a fixed IP, even if slightly slower."),
                                "only_working" => t("فقط همین ترنسپورت روی اینترنت تو جواب داد.",
                                                     "This is the only transport that answered on your internet."),
                                _ => t("سریع‌ترین ترنسپورت جواب‌دهنده روی اینترنت توست.",
                                        "It is the fastest answering transport on your internet."),
                            }}
                        }
                        button {
                            class: "quality-apply",
                            onclick: {
                                let protocol = AetherProtocol::from_key(protocol_key);
                                let endpoint = endpoint.clone();
                                let rtt = report.recommended_rtt_ms.unwrap_or(0.0);
                                move |_| {
                                    s.protocol.set(protocol);
                                    s.manual_endpoint.set(Some(endpoint.clone()));
                                    s.tab.set(Tab::Aether);
                                    if let Some(service) = &service_apply {
                                        let _ = service.update_settings(|settings| {
                                            settings.aether_protocol = protocol.key().into();
                                            settings.active_tab = "aether".into();
                                        });
                                        let _ = service.save_manual_endpoint(protocol, &endpoint, rtt);
                                    }
                                    s.notice.set(Some(t(
                                        "پیشنهاد اعمال شد: پروتکل و بهترین اندپوینت ذخیره شد. حالا در تب Aether دکمه اتصال را بزن.",
                                        "Applied: protocol and best endpoint saved. Press connect on the Aether tab.",
                                    ).to_owned()));
                                    s.show_settings.set(false);
                                }
                            },
                            {t("اعمال پیشنهاد", "Apply recommendation")}
                        }
                    }
                } else {
                    div { class: "quality-warn",
                        {t("هیچ ترنسپورتی روی اینترنت تو جواب نداد. قدم بعدی: اینترنت/وای‌فای را عوض کن، دوباره اسکن کن، یا اگر حساب Windscribe داری ترکیب با Windscribe را امتحان کن.",
                           "No transport answered on your internet. Next: change network/Wi-Fi, scan again, or try Combine with Windscribe if you have an account.")}
                    }
                }
            }
        }
    }
}

fn main_view(mut s: UiSignals, lang: Language, service: Option<&Service>) -> Element {
    let service = service.cloned();
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let current_status = (s.status)();
    let state = current_status
        .as_ref()
        .map_or(ConnectionState::Disconnected, |st| st.state.clone());
    let connected = state.is_connected() && (s.pending)() != Some(Pending::Disconnecting);
    let visual = power_visual((s.pending)(), &state, connected);

    let (power_btn_class, power_ring_class, hero_class) = match visual {
        PowerVisual::Off => {
            let h = if matches!(state, ConnectionState::Failed { .. }) {
                "card hero hero-fail"
            } else {
                "card hero"
            };
            ("power-btn", "power-ring", h)
        }
        PowerVisual::On => ("power-btn on", "power-ring on", "card hero hero-on"),
        PowerVisual::Connecting => ("power-btn busy", "power-ring busy", "card hero hero-busy"),
        PowerVisual::Stopping => ("power-btn stop", "power-ring busy", "card hero hero-busy"),
    };
    let hero_class = match (s.flash)() {
        Some(Flash::On) => format!("{hero_class} flash-on"),
        Some(Flash::Off) => format!("{hero_class} flash-off"),
        None => hero_class.to_owned(),
    };
    let state_chip_class = match visual {
        PowerVisual::Off => {
            if matches!(state, ConnectionState::Failed { .. }) {
                "state-chip fail"
            } else {
                "state-chip"
            }
        }
        PowerVisual::On => "state-chip on",
        PowerVisual::Connecting | PowerVisual::Stopping => "state-chip busy",
    };

    let status_label = current_status
        .as_ref()
        .and_then(|st| st.label.clone())
        .unwrap_or_default();

    let (status_title, status_sub, state_chip_text) = match visual {
        PowerVisual::Stopping => (
            t("در حال قطع اتصال…", "Disconnecting…").to_owned(),
            t(
                "تونل و فیلترهای شبکه در حال برداشته شدن هستند.",
                "Removing tunnel and firewall rules.",
            )
            .to_owned(),
            t("در حال قطع", "Stopping").to_owned(),
        ),
        PowerVisual::Connecting => {
            let sub = match &state {
                ConnectionState::Reconnecting => t(
                    "اتصال افتاد؛ دارد به همان سرور وصل می‌شود. برای لغو دکمه را بزن.",
                    "Connection dropped — reconnecting. Press button to cancel.",
                ),
                _ => t(
                    "در حال برقراری تونل امن… برای لغو می‌توانی دکمه را بزنی.",
                    "Establishing secure tunnel… Press button to cancel.",
                ),
            };
            (
                if matches!(state, ConnectionState::Reconnecting) {
                    t("در حال اتصال دوباره…", "Reconnecting…").to_owned()
                } else {
                    t("در حال اتصال…", "Connecting…").to_owned()
                },
                sub.to_owned(),
                t("در حال اتصال", "Connecting").to_owned(),
            )
        }
        PowerVisual::On => (
            t("متصل شدی", "Connected").to_owned(),
            if status_label.is_empty() {
                t(
                    "ترافیک سیستم از مسیر امن عبور می‌کند.",
                    "Traffic is flowing through the tunnel.",
                )
                .to_owned()
            } else {
                status_label
            },
            t("متصل", "Online").to_owned(),
        ),
        PowerVisual::Off => match &state {
            ConnectionState::Failed { .. } => (
                t("اتصال برقرار نشد", "Connection failed").to_owned(),
                t(
                    "علت و قدم بعدی در باکس زیر آمده است.",
                    "The reason and next steps are in the box below.",
                )
                .to_owned(),
                t("خطا", "Failed").to_owned(),
            ),
            _ => (
                t("آماده اتصال", "Ready to connect").to_owned(),
                if (s.tab)() == Tab::Aether {
                    format!(
                        "Aether · {} · {}",
                        (s.protocol)().label(),
                        if (s.manual_endpoint)().is_some() {
                            t("اندپوینت دستی", "manual endpoint")
                        } else {
                            t("اسکن خودکار بهترین اندپوینت", "auto-scan best endpoint")
                        }
                    )
                } else {
                    selected_hint(&s, lang)
                },
                t("قطع", "Offline").to_owned(),
            ),
        },
    };

    let public_ip = match &state {
        ConnectionState::Connected { public_ip } => public_ip.clone(),
        _ => None,
    };
    let kill_active = current_status
        .as_ref()
        .is_some_and(|st| st.kill_switch_active);

    let account_line = if (s.tab)() == Tab::Aether {
        format!("Aether · {}", t("بدون حساب", "no account"))
    } else {
        (s.session)().map_or_else(
            || t("در حال بارگذاری حساب…", "Loading account…").to_owned(),
            |info| {
                let plan = if info.is_premium {
                    t("پریمیوم", "Premium")
                } else {
                    t("رایگان", "Free")
                };
                let name = if info.username.is_empty() {
                    t("حساب Windscribe", "Windscribe account").to_owned()
                } else {
                    info.username
                };
                format!("{name} · {plan}")
            },
        )
    };

    let exit_line = current_status.as_ref().and_then(|st| {
        st.exit_kind.as_deref().map(|kind| match kind {
            "warp" => t("خروجی: WARP · UDP فعال", "Exit: WARP · UDP on").to_owned(),
            "windscribe_reverse" => t(
                "خروجی: Windscribe روی Aether · فقط TCP",
                "Exit: Windscribe over Aether · TCP only",
            )
            .to_owned(),
            "windscribe_tcp_fallback" => t(
                "حالت پشتیبان TCP-only (Aether وصل نشد) · UDP خاموش",
                "TCP-only fallback (Aether failed) · UDP off",
            )
            .to_owned(),
            _ => t("خروجی: Windscribe · فقط TCP", "Exit: Windscribe · TCP only").to_owned(),
        })
    });
    let winner_line = current_status.as_ref().and_then(|st| {
        st.winner.as_ref().map(|winner| {
            format!(
                "{} {} · {}",
                t("ترکیب برنده:", "Winning combo:"),
                winner.combo_label(),
                winner.endpoint.as_deref().unwrap_or("-")
            )
        })
    });

    let list = (s.servers)();
    let premium = (s.session)().is_some_and(|info| info.is_premium);
    let no_reply = t("بدون پاسخ", "No reply");

    let query = (s.search)().to_lowercase();
    let ping_map = (s.pings)();
    let favs = (s.favorites)();
    let mut visible: Vec<DataCenter> = list
        .iter()
        .filter(|srv| {
            query.is_empty()
                || srv.country_name.to_lowercase().contains(&query)
                || srv.city.to_lowercase().contains(&query)
                || srv.nick.to_lowercase().contains(&query)
                || srv.country_code.to_lowercase().contains(&query)
        })
        .cloned()
        .collect();
    visible.sort_by(|a, b| {
        let a_pro = a.pro_only && !premium;
        let b_pro = b.pro_only && !premium;
        a_pro
            .cmp(&b_pro)
            .then_with(|| {
                let fa = favs.contains(&a.id);
                let fb = favs.contains(&b.id);
                fb.cmp(&fa)
            })
            .then_with(|| {
                let pa = ping_map.get(&a.id).copied().flatten().unwrap_or(u32::MAX);
                let pb = ping_map.get(&b.id).copied().flatten().unwrap_or(u32::MAX);
                pa.cmp(&pb)
            })
            .then_with(|| a.country_name.cmp(&b.country_name))
            .then_with(|| a.city.cmp(&b.city))
    });
    let fastest_id = visible
        .iter()
        .filter_map(|srv| {
            ping_map
                .get(&srv.id)
                .copied()
                .flatten()
                .map(|ms| (ms, srv.id))
        })
        .min_by_key(|(ms, _)| *ms)
        .map(|(_, id)| id);

    // Action handlers.
    let ping_click = {
        let service = service.clone();
        move |_| {
            if (s.pinging)() {
                return;
            }
            let Some(service) = service.clone() else {
                return;
            };
            let current_list = (s.servers)();
            if current_list.is_empty() {
                return;
            }
            s.pinging.set(true);
            spawn(async move {
                let results =
                    tokio::time::timeout(Duration::from_secs(11), service.ping_all(&current_list))
                        .await;
                match results {
                    Ok(map) => s.pings.set(map),
                    Err(_) => s.notice.set(Some(
                        t(
                            "پینگ طول کشید؛ دوباره امتحان کن.",
                            "Ping timed out — try again.",
                        )
                        .to_owned(),
                    )),
                }
                s.pinging.set(false);
            });
        }
    };

    let fastest_click = {
        let service = service.clone();
        move |_| {
            if (s.pending)().is_some() {
                return;
            }
            let current_list = (s.servers)();
            if current_list.is_empty() {
                return;
            }
            // Pick best ping from existing results, else run a quick ping first.
            let existing = (s.pings)();
            let best_now = current_list
                .iter()
                .filter(|srv| !srv.pro_only || premium)
                .filter_map(|srv| {
                    existing
                        .get(&srv.id)
                        .copied()
                        .flatten()
                        .map(|ms| (ms, srv.clone()))
                })
                .min_by_key(|(ms, _)| *ms)
                .map(|(_, srv)| srv);
            if let Some(server) = best_now {
                s.selected_id.set(Some(server.id));
                connect_action(service.as_ref(), lang, s, server);
                return;
            }
            let Some(service) = service.clone() else {
                return;
            };
            s.pinging.set(true);
            s.notice.set(None);
            spawn(async move {
                let map =
                    tokio::time::timeout(Duration::from_secs(11), service.ping_all(&current_list))
                        .await
                        .ok();
                s.pinging.set(false);
                if let Some(map) = map {
                    let best = current_list
                        .iter()
                        .filter(|srv| !srv.pro_only || premium)
                        .filter_map(|srv| {
                            map.get(&srv.id)
                                .copied()
                                .flatten()
                                .map(|ms| (ms, srv.clone()))
                        })
                        .min_by_key(|(ms, _)| *ms)
                        .map(|(_, srv)| srv);
                    match best {
                        Some(server) => {
                            s.pings.set(map);
                            s.selected_id.set(Some(server.id));
                            connect_action(Some(&service), lang, s, server);
                        }
                        None => s.notice.set(Some(
                            t(
                                "هیچ سروری به پینگ پاسخ نداد.",
                                "No server answered the ping.",
                            )
                            .to_owned(),
                        )),
                    }
                } else {
                    s.notice
                        .set(Some(t("زمان پینگ تمام شد.", "Ping timed out.").to_owned()));
                }
            });
        }
    };

    let refresh_click = {
        let service = service.clone();
        move |_| {
            if (s.loading_servers)() {
                return;
            }
            let Some(service) = service.clone() else {
                return;
            };
            s.error.set(None);
            spawn(async move {
                load_servers_into(&service, lang, s).await;
            });
        }
    };

    let sign_out_click = {
        let service = service.clone();
        move |_| {
            if (s.busy)() {
                return;
            }
            let Some(service) = service.clone() else {
                return;
            };
            s.busy.set(true);
            spawn(async move {
                let _ = service.sign_out().await;
                s.session.set(None);
                s.servers.set(Vec::new());
                s.status.set(None);
                s.captcha.set(None);
                s.secure_token.set(None);
                s.login_step.set(LoginStep::Credentials);
                s.busy.set(false);
                s.show_settings.set(false);
                s.tab.set(Tab::Windscribe);
                s.screen.set(Screen::Main);
            });
        }
    };

    let toggle_settings = move |_| s.show_settings.set(!(s.show_settings)());
    let toggle_log = move |_| s.show_log.set(!(s.show_log)());

    let service_for_power = service.clone();
    let service_for_diag_a = service.clone();
    let service_for_diag_b = service.clone();
    rsx! {
        div { class: "{hero_class}",
            div { class: "hero-top",
                div { class: "{state_chip_class}",
                    span { class: "state-dot" }
                    span { "{state_chip_text}" }
                }
                div { class: "plan-pill", "{account_line}" }
            }
            div { class: "hero-center",
                div { class: "{power_ring_class}",
                    button {
                        class: "{power_btn_class}",
                        r#type: "button",
                        aria_label: t("دکمه اتصال و قطع", "Connect or disconnect"),
                        onclick: move |_| power_click_action(service_for_power.as_ref(), lang, s),
                        span { class: "icon-inline", dangerous_inner_html: POWER_SVG }
                    }
                }
                div { class: "status-title", "{status_title}" }
                div { class: "status-sub", "{status_sub}" }
                if (s.tab)() == Tab::Windscribe {
                    if let Some(load_pct) = selected_server(&s).and_then(|srv| srv.load_pct) {
                        div { class: "hero-load",
                            span { class: "hero-load-label",
                                {t("شلوغی سرور انتخابی", "Selected server load")}
                            }
                            {load_indicator(load_pct, lang, true)}
                        }
                    }
                }
                if let Some(ip) = public_ip {
                    div { class: "ip-line", "{ip}" }
                }
                if connected {
                    if let Some(line) = exit_line {
                        div { class: "exit-line", "{line}" }
                    }
                    if let Some(line) = winner_line {
                        div { class: "winner-line", "{line}" }
                    }
                }
                if connected && pending_is_none(&s) {
                    div { class: "speed-row",
                        span { class: "speed-pill", "↓ {format_rate((s.speed)().0)}" }
                        span { class: "speed-pill up", "↑ {format_rate((s.speed)().1)}" }
                    }
                }
                if kill_active && connected {
                    div { class: "kill-note",
                        {t("کیل‌سوییچ فعال است (فقط افت اتصال)", "Kill switch active (on tunnel drop)")}
                    }
                }
                if matches!(visual, PowerVisual::Connecting) {
                    if let Some(line) = (s.log_lines)().last() {
                        div { class: "connect-progress", "{line}" }
                    }
                }
            }
        }
        if let ConnectionState::Failed { message } = &state {
            div { class: "error-box",
                div { class: "error-box-title",
                    {t("اتصال برقرار نشد", "Connection failed")}
                }
                div { class: "error-box-reason", "{friendly_raw(message, lang)}" }
                div { class: "error-box-next",
                    {t("قدم بعدی: ۱) پروتکل دیگری را امتحان کن (مثلاً gool یا MASQUE HTTP/3) ۲) در تنظیمات «اسکنر اندپوینت» را بزن و بهترین اندپوینت را انتخاب کن ۳) اگر حساب Windscribe داری «ترکیب با Windscribe» را روشن کن. جزئیات کامل در لاگ و گزارش تشخیص هست.",
                       "Next steps: 1) try another protocol (gool or MASQUE HTTP/3) 2) run the endpoint scanner in Settings and pick the best endpoint 3) if you have a Windscribe account, enable Combine with Windscribe. Full detail is in the log / diagnostics.")}
                }
            }
        }

        div { class: "tab-bar",
            button {
                class: if (s.tab)() == Tab::Aether { "tab-btn selected" } else if tab_locked((s.tab)(), Tab::Aether, &state, (s.pending)().is_some()) { "tab-btn tab-locked" } else { "tab-btn" },
                disabled: tab_locked((s.tab)(), Tab::Aether, &state, (s.pending)().is_some()),
                title: if tab_locked((s.tab)(), Tab::Aether, &state, (s.pending)().is_some()) { t("اول قطع کن؛ تا وقتی متصلی نمی‌شود وارد تب دیگر شد.", "Disconnect first — the other tab is locked while connected.") } else { "" },
                onclick: {
                    let service = service.clone();
                    move |_| {
                        if (s.tab)() == Tab::Aether {
                            return;
                        }
                        let state = (s.status)()
                            .as_ref()
                            .map_or(ConnectionState::Disconnected, |st| st.state.clone());
                        if state.is_connected() || state.is_busy() || (s.pending)().is_some() {
                            s.notice.set(Some(t(
                                "برای عوض‌کردن تب اول قطع کن؛ تب فعال همان است که وصل می‌شود.",
                                "Disconnect before switching tabs; the active tab is the one that connects.",
                            ).to_owned()));
                            return;
                        }
                        s.tab.set(Tab::Aether);
                        s.error.set(None);
                        if let Some(svc) = &service {
                            let _ = svc.update_settings(|settings| {
                                settings.active_tab = "aether".into();
                            });
                        }
                    }
                },
                span { class: "tab-title", "Aether" }
                span { class: "tab-sub", {t("مستقیم با WARP · بدون حساب", "Direct WARP · no account")} }
            }
            button {
                class: if (s.tab)() == Tab::Windscribe { "tab-btn selected" } else if tab_locked((s.tab)(), Tab::Windscribe, &state, (s.pending)().is_some()) { "tab-btn tab-locked" } else { "tab-btn" },
                disabled: tab_locked((s.tab)(), Tab::Windscribe, &state, (s.pending)().is_some()),
                title: if tab_locked((s.tab)(), Tab::Windscribe, &state, (s.pending)().is_some()) { t("اول قطع کن؛ تا وقتی متصلی نمی‌شود وارد تب دیگر شد.", "Disconnect first — the other tab is locked while connected.") } else { "" },
                onclick: move |_| {
                        if (s.tab)() == Tab::Windscribe {
                            return;
                        }
                        let state = (s.status)()
                            .as_ref()
                            .map_or(ConnectionState::Disconnected, |st| st.state.clone());
                        if state.is_connected() || state.is_busy() || (s.pending)().is_some() {
                            s.notice.set(Some(t(
                                "برای عوض‌کردن تب اول قطع کن؛ تب فعال همان است که وصل می‌شود.",
                                "Disconnect before switching tabs; the active tab is the one that connects.",
                            ).to_owned()));
                            return;
                        }
                        s.tab.set(Tab::Windscribe);
                        s.error.set(None);
                        if let Some(svc) = &service {
                            let _ = svc.update_settings(|settings| {
                                settings.active_tab = "windscribe".into();
                            });
                        }
                },
                span { class: "tab-title", "Windscribe" }
                span { class: "tab-sub", {t("با حساب خودت", "With your account")} }
            }
        }

        if (s.tab)() == Tab::Aether {
            {aether_tab_view(s, lang, service.as_ref())}
        } else if (s.session)().is_none() {
            {login_view(s, lang, service.clone())}
        } else {
        div { class: "servers-card",
            div { class: "section-row",
                span { class: "section-title", {t("سرورها", "Servers")} }
                span { class: "section-meta",
                    if (s.loading_servers)() {
                        {t("در حال دریافت…", "Loading…")}
                    } else {
                        "{visible.len()}"
                    }
                }
            }
            div { class: "search-box",
                span { class: "icon-inline", dangerous_inner_html: SEARCH_SVG }
                input {
                    r#type: "text",
                    placeholder: t("جست‌وجوی کشور یا شهر…", "Search country or city…"),
                    value: "{(s.search)()}",
                    oninput: move |evt| s.search.set(evt.value()),
                }
            }
            div { class: "tool-row",
                button {
                    class: "tool-btn",
                    disabled: (s.pinging)() || list.is_empty(),
                    onclick: ping_click,
                    if (s.pinging)() {
                        span { class: "mini-spinner" }
                        {t("پینگ…", "Pinging…")}
                    } else {
                        {t("پینگ همه", "Ping all")}
                    }
                }
                button {
                    class: "tool-btn",
                    disabled: (s.pinging)() || list.is_empty() || (s.pending)().is_some(),
                    onclick: fastest_click,
                    {t("سریع‌ترین", "Fastest")}
                }
                button {
                    class: "tool-btn",
                    disabled: (s.loading_servers)(),
                    onclick: refresh_click,
                    {t("تازه‌سازی", "Refresh")}
                }
            }
            div { class: "server-list",
                if (s.loading_servers)() && visible.is_empty() {
                    div { class: "empty",
                        div { class: "spinner" }
                        {t("در حال گرفتن فهرست سرورها…", "Loading servers…")}
                    }
                } else if visible.is_empty() {
                    div { class: "empty",
                        {t("سروری پیدا نشد.", "No matching servers.")}
                    }
                }
                for server in &visible {
                    {server_row(server, s, lang, service.clone(), fastest_id, no_reply)}
                }
            }
        }

        }

        div { class: "bottom-wrap",
            div { class: "settings-bar",
                button { class: "link-btn accent", onclick: toggle_settings,
                    {t("تنظیمات و گزارش", "Settings & logs")}
                }
                div { class: "spacer" }
                button { class: "link-btn", onclick: move |_| run_diagnostics(service_for_diag_a.as_ref(), lang, s),
                    {t("گزارش تشخیص", "Diagnostics")}
                }
            }
        }
        if (s.show_settings)() {
            div { class: "sheet-layer",
                div { class: "sheet-backdrop", onclick: move |_| s.show_settings.set(false) }
                div { class: "settings-sheet",
                    div { class: "sheet-header",
                        span { class: "sheet-title", {t("تنظیمات و گزارش", "Settings & logs")} }
                        div { class: "spacer" }
                        button { class: "chip-btn", onclick: move |_| s.show_settings.set(false), {t("بستن", "Close")} }
                    }
                    div { class: "setting-item",
                        div {
                            div { class: "setting-text", {t("کیل‌سوییچ (محافظ افت اتصال)", "Kill switch")} }
                            div { class: "setting-desc",
                                {t("اگر تونل وسط کار بریزد اینترنت مستقیم را موقتاً می‌بندد؛ با «قطع» یا «خروج» کاملاً آزاد می‌شود.",
                                   "Blocks direct internet only on an unexpected tunnel drop. Always released on Stop or Exit.")}
                            }
                        }
                        input {
                            r#type: "checkbox",
                            checked: (s.kill_switch)(),
                            onchange: {
                                let service = service.clone();
                                move |evt: Event<FormData>| {
                                    let value = evt.checked();
                                    s.kill_switch.set(value);
                                    if let Some(service) = &service {
                                        let _ = service.update_settings(|st| st.kill_switch = value);
                                    }
                                }
                            },
                        }
                    }
                    div { class: "setting-item",
                        div {
                            div { class: "setting-text", {t("دسترسی به شبکه خانگی (LAN)", "Direct LAN access")} }
                            div { class: "setting-desc",
                                {t("اجازه می‌دهد پرینتر و دستگاه‌های داخل خانه بدون پروکسی دیده شوند.", "Keep local devices reachable directly.")}
                            }
                        }
                        input {
                            r#type: "checkbox",
                            checked: (s.allow_lan)(),
                            onchange: {
                                let service = service.clone();
                                move |evt: Event<FormData>| {
                                    let value = evt.checked();
                                    s.allow_lan.set(value);
                                    if let Some(service) = &service {
                                        let _ = service.update_settings(|st| st.allow_lan = value);
                                    }
                                }
                            },
                        }
                    }
                    div { class: "setting-desc",
                        {t("این تنظیمات بین هر دو تب مشترک است.",
                           "These settings are shared between both tabs.")}
                    }
                    {quality_section(s, lang, service.as_ref())}
                    div { class: "setting-item",
                        div {
                            div { class: "setting-text", {t("ترکیب با Aether برای UDP (تب Windscribe)", "Combine with Aether for UDP (Windscribe tab)")} }
                            div { class: "setting-desc",
                                {t("روشن (پیش‌فرض): از Windscribe رد می‌شود و بعد با Aether از WARP بیرون می‌آید؛ UDP فعال و IP خروجی، IP وارپ است. اگر Aether خراب شود خودکار به TCP-only برمی‌گردد. خاموش: فقط Windscribe و فقط TCP.",
                                   "On (default): Windscribe then Aether/WARP exit; UDP on, exit IP is WARP. Automatic TCP-only fallback. Off: Windscribe TCP only.")}
                            }
                        }
                        input {
                            r#type: "checkbox",
                            checked: (s.combined)(),
                            onchange: {
                                let service = service.clone();
                                move |evt: Event<FormData>| {
                                    let value = evt.checked();
                                    s.combined.set(value);
                                    if let Some(service) = &service {
                                        let _ = service.update_settings(|st| {
                                            st.windscribe_combined = value;
                                        });
                                    }
                                }
                            },
                        }
                    }
                    div { class: "setting-item",
                        div {
                            div { class: "setting-text", {t("وایرگارد قوی", "Strong WireGuard")} }
                            div { class: "setting-desc",
                                {t("خودش ترکیب‌های مبهم‌سازی (gfw و aggressive)، اندپوینت‌های اسکن‌شده و پورت‌های جایگزین مثل ۴۵۰۰ را یکی‌یکی تست می‌کند تا وصل شود؛ ترکیب برنده ذخیره می‌شود. روی شبکه‌ای که UDP وایرگارد را کامل می‌بندد ممکن است باز هم وصل نشود؛ آن‌وقت MASQUE HTTP/2 مطمئن‌تر است.",
                                   "Automatically tests obfuscation profiles (gfw/aggressive), scanned endpoints and alternative ports like 4500; the winning combo is saved. On networks that fully block WireGuard UDP it may still fail — MASQUE HTTP/2 is safer there.")}
                            }
                        }
                        input {
                            r#type: "checkbox",
                            checked: (s.wg_strong)(),
                            onchange: {
                                let service = service.clone();
                                move |evt: Event<FormData>| {
                                    let value = evt.checked();
                                    s.wg_strong.set(value);
                                    if let Some(service) = &service {
                                        let _ = service.update_settings(|st| st.wg_strong = value);
                                    }
                                }
                            },
                        }
                    }
                    {scanner_section(s, lang, service.as_ref())}
                    div { class: "setting-desc",
                        {t("Aether یک برنامه جدا و دست‌نخورده با لایسنس AGPL-3.0 است؛ سورس: github.com/CluvexStudio/Aether",
                           "Aether is a separate unmodified AGPL-3.0 program; source: github.com/CluvexStudio/Aether")}
                    }
                    div { class: "settings-actions",
                        button { class: "link-btn", onclick: toggle_log,
                            {t("نمایش لاگ", "Toggle log")}
                        }
                        button { class: "link-btn", onclick: move |_| run_diagnostics(service_for_diag_b.as_ref(), lang, s),
                            {t("ذخیره گزارش تشخیص", "Save diagnostics")}
                        }
                        button { class: "link-btn", disabled: (s.busy)(), onclick: sign_out_click,
                            {t("خروج از حساب Windscribe", "Sign out of account")}
                        }
                    }
                    if (s.show_log)() {
                        div { class: "log",
                            for line in (s.log_lines)() {
                                div { "{line}" }
                            }
                            if (s.log_lines)().is_empty() {
                                div { "No log entries yet." }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn pending_is_none(s: &UiSignals) -> bool {
    (s.pending)().is_none()
}

fn server_row(
    server: &DataCenter,
    mut s: UiSignals,
    lang: Language,
    service: Option<Service>,
    fastest_id: Option<i64>,
    no_reply: &str,
) -> Element {
    let id = server.id;
    let is_fav = (s.favorites)().contains(&id);
    let ping = (s.pings)().get(&id).copied();
    let ping_text = ping_label_for(ping, no_reply);
    let flag = flag_svg(&server.country_code);
    let is_selected = (s.selected_id)() == Some(id);
    let connected = (s.status)()
        .as_ref()
        .is_some_and(|st| st.state.is_connected());
    let is_live = connected
        && (s.status)()
            .as_ref()
            .and_then(|st| st.label.as_deref())
            .is_some_and(|lbl| lbl.starts_with(&server.country_name));

    let row_class = if is_live {
        "server live"
    } else if is_selected {
        "server selected"
    } else {
        "server"
    };

    let server_for_click = server.clone();
    let service_for_star = service.clone();
    let service_for_row_btn = service;
    let is_fastest = fastest_id == Some(id);

    rsx! {
        div {
            key: "{id}",
            class: "{row_class}",
            onclick: move |_| s.selected_id.set(Some(id)),
            div { class: "flag",
                if let Some(svg) = flag {
                    div { dangerous_inner_html: "{svg}" }
                } else {
                    div { class: "flag-fallback", "•" }
                }
            }
            div { class: "server-main",
                div { class: "server-name",
                    "{server.country_name}"
                    if server.pro_only {
                        span { class: "badge", "PRO" }
                    }
                    if is_fastest {
                        span { class: "badge fast", {lang.pick("سریع", "BEST")} }
                    }
                }
                div { class: "server-meta", "{server.display_name()}" }
            }
            if let Some(load_pct) = server.load_pct {
                {load_indicator(load_pct, lang, false)}
            }
            span { class: ping_class(ping), "{ping_text}" }
            button {
                class: if is_fav { "star fav" } else { "star" },
                aria_label: lang.pick("علاقه‌مندی", "Favorite"),
                onclick: move |evt| {
                    evt.stop_propagation();
                    let mut next = (s.favorites)();
                    if next.contains(&id) {
                        next.retain(|f| *f != id);
                    } else {
                        next.push(id);
                    }
                    s.favorites.set(next.clone());
                    if let Some(svc) = &service_for_star {
                        let _ = svc.update_settings(|st| st.favorites = next);
                    }
                },
                if is_fav { "★" } else { "☆" }
            }
            if is_selected && !is_live {
                button {
                    class: "row-connect",
                    onclick: move |evt| {
                        evt.stop_propagation();
                        connect_action(service_for_row_btn.as_ref(), lang, s, server_for_click.clone());
                    },
                    if (s.pending)().is_some() {
                        "···"
                    } else {
                        {lang.pick("اتصال", "Connect")}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod ui_tests {
    use super::{
        LoginStep, Pending, PowerVisual, Tab, describe_error, friendly_raw, power_visual,
        push_trail_pair, tab_locked,
    };
    use crate::error::Error;
    use crate::i18n::Language;
    use crate::state::ConnectionState;

    #[test]
    fn opposite_tab_locked_only_while_live() {
        // beta.14: connected on Aether -> Windscribe locked, and
        // vice versa; after disconnect both are free again.
        let connected = ConnectionState::Connected { public_ip: None };
        assert!(tab_locked(Tab::Aether, Tab::Windscribe, &connected, false));
        assert!(tab_locked(Tab::Windscribe, Tab::Aether, &connected, false));
        assert!(!tab_locked(Tab::Aether, Tab::Aether, &connected, false));
        assert!(tab_locked(
            Tab::Aether,
            Tab::Windscribe,
            &ConnectionState::Reconnecting,
            false
        ));
        assert!(tab_locked(
            Tab::Aether,
            Tab::Windscribe,
            &ConnectionState::Disconnected,
            true
        ));
        assert!(!tab_locked(
            Tab::Aether,
            Tab::Windscribe,
            &ConnectionState::Disconnected,
            false
        ));
        assert!(!tab_locked(
            Tab::Windscribe,
            Tab::Aether,
            &ConnectionState::Disconnected,
            false
        ));
    }

    #[test]
    fn power_visual_states() {
        let off = ConnectionState::Disconnected;
        let on = ConnectionState::Connected { public_ip: None };
        assert_eq!(power_visual(None, &off, false), PowerVisual::Off);
        assert_eq!(power_visual(None, &on, true), PowerVisual::On);
        assert_eq!(
            power_visual(None, &ConnectionState::Connecting, false),
            PowerVisual::Connecting
        );
        assert_eq!(
            power_visual(Some(Pending::Disconnecting), &off, false),
            PowerVisual::Stopping
        );
        // During Pending::Connecting user sees Connecting and can still cancel.
        assert_eq!(
            power_visual(Some(Pending::Connecting), &off, false),
            PowerVisual::Connecting
        );
    }

    #[test]
    fn login_steps_are_distinct() {
        assert_ne!(LoginStep::Credentials, LoginStep::Captcha);
    }

    #[test]
    fn trail_keeps_last_50_aligned_points() {
        let mut trail = Vec::new();
        for i in 0..120_i64 {
            push_trail_pair(&mut trail, (i % 221, (i % 150) + 100));
        }
        assert_eq!(trail.len(), 50);
        let last = trail.last().copied();
        assert!(last.is_some_and(|p| p.0 == 119));
    }

    #[test]
    fn error_messages_are_friendly() {
        let two_fa = Error::Api {
            code: Some("1340".into()),
            message: "2fa required".into(),
        };
        assert!(two_fa.is_two_factor_required());
        assert!(describe_error(&two_fa, Language::Fa).contains("دو مرحله‌ای"));

        let wrong_pw = Error::Api {
            code: Some("702".into()),
            message: "Could not log in with provided credentials".into(),
        };
        assert_eq!(
            describe_error(&wrong_pw, Language::En),
            "Wrong username or password."
        );

        let proxy_403 = "helper error: tunnel engine error: proxy CONNECT returned HTTP 403";
        assert!(friendly_raw(proxy_403, Language::Fa).contains("PRO"));
        assert_eq!(friendly_raw("connection superseded", Language::Fa), "");
    }
}
