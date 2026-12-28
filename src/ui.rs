//! Dioxus Desktop UI — 100% Rust (RSX), no hand-written JavaScript.
//!
//! Persian RTL by default with an English toggle, real flag SVGs, slider
//! captcha, server search/ping/favorites, tray with close-to-tray, and a
//! status that only shows Connected after the helper's real proxy probe.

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
/// Captcha stage width in CSS pixels; Windscribe's coordinate space is 221.
const CAPTCHA_STAGE_WIDTH: f64 = 368.0;
const CAPTCHA_SPACE: f64 = 221.0;

/// Launches the desktop UI.
pub fn launch() {
    launch_sized(500.0, 780.0);
}

fn launch_sized(width: f64, height: f64) {
    let window = WindowBuilder::new()
        .with_title("Badban — بادبان")
        .with_inner_size(LogicalSize::new(width, height))
        .with_min_inner_size(LogicalSize::new(420.0, 620.0))
        .with_resizable(true);
    let mut config = Config::new()
        .with_window(window)
        .with_menu(None)
        .with_close_behaviour(WindowCloseBehaviour::WindowHides)
        .with_background_color((7, 11, 22, 255))
        .with_tray_icon_show_window_on_click(true);
    if let Some(icon) = app_icon() {
        config = config.with_icon(icon);
    }
    dioxus::LaunchBuilder::desktop()
        .with_cfg(config)
        .launch(App);
}

/// Demo scene requested via `--demo <scene>` (CI screenshots only;
/// compiled in only with the `demo` feature, never in releases).
#[cfg(feature = "demo")]
static DEMO_SCENE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Launches the UI in a fake-data demo scene for screenshots.
/// No network, no credentials, no helper: every value is invented
/// and the UI carries a visible demo label.
#[cfg(feature = "demo")]
pub fn launch_demo(scene: String) {
    let _ = DEMO_SCENE.set(scene);
    // Fits CI runner working areas so screenshots show the whole app.
    launch_sized(520.0, 720.0);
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
        |id, code: &str, country: &str, city: &str, nick: &str, pro, host: &str| DataCenter {
            id,
            country_code: code.into(),
            country_name: country.into(),
            city: city.into(),
            nick: nick.into(),
            pro_only: pro,
            hosts: vec![ProxyHost {
                hostname: host.into(),
                weight: 1,
            }],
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
        ),
        make(
            2,
            "DE",
            "Germany",
            "Frankfurt",
            "Castle",
            false,
            "fra-001.windscribe.com",
        ),
        make(
            3,
            "GB",
            "United Kingdom",
            "London",
            "Crumpets",
            false,
            "lon-001.windscribe.com",
        ),
        make(
            4,
            "FR",
            "France",
            "Paris",
            "Jardin",
            true,
            "par-001.windscribe.com",
        ),
        make(
            5,
            "US",
            "United States",
            "New York",
            "Empire",
            false,
            "nyc-001.windscribe.com",
        ),
        make(
            6,
            "TR",
            "Turkey",
            "Istanbul",
            "Ottoman",
            true,
            "ist-001.windscribe.com",
        ),
    ]
}

#[cfg(not(feature = "demo"))]
const fn demo_servers() -> Vec<DataCenter> {
    Vec::new()
}

#[cfg(feature = "demo")]
#[allow(clippy::unnecessary_wraps)] // non-demo stub below returns None
fn demo_session() -> Option<SessionInfo> {
    Some(SessionInfo {
        auth_hash: zeroize::Zeroizing::new("demo".into()),
        username: "demo-user".into(),
        is_premium: true,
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
#[allow(clippy::unnecessary_wraps)] // non-demo stub below returns None
fn demo_captcha() -> Option<Captcha> {
    Some(Captcha {
        top: 54,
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
    let label = Some("Netherlands — Amsterdam – Canal".to_owned());
    match scene {
        Some("main-connected") => Some(HelperStatus {
            state: ConnectionState::Connected {
                public_ip: Some("203.0.113.7".into()),
            },
            label,
            kill_switch_active: true,
            restarts: 0,
        }),
        Some("reconnecting") => Some(HelperStatus {
            state: ConnectionState::Reconnecting,
            label,
            kill_switch_active: true,
            restarts: 1,
        }),
        Some("main-disconnected" | "servers-ping" | "settings") => Some(HelperStatus {
            state: ConnectionState::Disconnected,
            label: None,
            kill_switch_active: false,
            restarts: 0,
        }),
        _ => None,
    }
}

#[cfg(not(feature = "demo"))]
const fn demo_status(_scene: Option<&str>) -> Option<HelperStatus> {
    None
}

#[cfg(feature = "demo")]
fn demo_pings(scene: Option<&str>) -> HashMap<i64, Option<u32>> {
    if matches!(scene, Some("servers-ping" | "main-connected" | "settings")) {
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

/// App/window/tray icon: the Badban logo, embedded as raw RGBA.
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

/// Optimistic click feedback, set synchronously in the click handler.
///
/// Set before any async work, so the status card reacts the instant the
/// user clicks instead of when the helper finally answers (UAC plus
/// engine start plus a real probe can take seconds). It is also the
/// debounce guard: while a pending action exists, further
/// connect/disconnect clicks are ignored rather than queued.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Connecting,
    Disconnecting,
}

/// One-shot result flash on the power button + hero card: green tick and
/// halo the moment a connection lands, red cross and halo the moment it
/// drops, then back to the normal white button. Cleared by a timer in
/// the completion handler; never blocks the click.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flash {
    On,
    Off,
}

/// Toggle-switch knob position, derived *only* from the real
/// pending/helper state — there is no separate local toggle state
/// that could desync ("گیج نزنه"): rapid clicks are debounced by
/// `pending`, and the knob always shows where the connection
/// actually is: off, in-between (connecting/reconnecting/
/// disconnecting), or on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TogglePos {
    Off,
    Mid,
    On,
}

const fn toggle_position(
    pending: Option<Pending>,
    state: &ConnectionState,
    connected: bool,
) -> TogglePos {
    match pending {
        Some(_) => TogglePos::Mid,
        None if connected => TogglePos::On,
        None if state.is_busy() => TogglePos::Mid,
        None => TogglePos::Off,
    }
}

#[derive(Clone, PartialEq)]
enum Screen {
    Loading,
    Login,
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

#[component]
fn App() -> Element {
    let demo = demo_scene();
    let is_demo = demo.is_some();
    let demo_name = demo.as_deref();
    let service = use_hook(|| Service::new().ok());
    let mut screen = use_signal(|| match demo_name {
        Some("login" | "captcha") => Screen::Login,
        Some(_) => Screen::Main,
        None => Screen::Loading,
    });
    let mut language = use_signal(|| {
        service.as_ref().map_or(Language::Fa, |s| {
            Language::from_code(&s.settings().language)
        })
    });
    let mut error = use_signal(|| Option::<String>::None);
    let notice =
        use_signal(|| is_demo.then(|| "حالت نمایشی (demo) — همه داده‌ها ساختگی‌اند".to_owned()));
    let busy = use_signal(|| false);
    let log_lines = use_signal(|| {
        if demo_name == Some("settings") {
            vec![
                "demo: connected to Netherlands — Amsterdam".to_owned(),
                "demo: watchdog probe ok, exit IP 203.0.113.7".to_owned(),
            ]
        } else {
            Vec::new()
        }
    });
    let show_log = use_signal(|| demo_name == Some("settings"));

    // Login state.
    let username = use_signal(|| {
        if is_demo {
            "demo-user".to_owned()
        } else {
            String::new()
        }
    });
    let password = use_signal(|| {
        if is_demo {
            "demo-password".to_owned()
        } else {
            String::new()
        }
    });
    let two_factor = use_signal(String::new);
    let secure_token = use_signal(|| Option::<String>::None);
    let captcha = use_signal(|| {
        if demo_name == Some("captcha") {
            demo_captcha()
        } else {
            None
        }
    });
    let captcha_x = use_signal(|| 0_i64);
    let captcha_dragging = use_signal(|| false);
    let captcha_trail = use_signal(Vec::<(i64, i64)>::new);

    // Main state.
    let mut session = use_signal(|| if is_demo { demo_session() } else { None });
    let mut servers = use_signal(|| if is_demo { demo_servers() } else { Vec::new() });
    let pings = use_signal(|| demo_pings(demo_name));
    let pinging = use_signal(|| false);
    let search = use_signal(String::new);
    let mut selected_id = use_signal(|| is_demo.then_some(1));
    let mut status = use_signal(|| demo_status(demo_name));
    let speed = use_signal(|| {
        if demo_name == Some("main-connected") {
            (18.6 * 1024.0 * 1024.0, 4.2 * 1024.0 * 1024.0)
        } else {
            (0.0_f64, 0.0_f64)
        }
    });
    let pending = use_signal(|| Option::<Pending>::None);
    let flash = use_signal(|| {
        if demo_name == Some("main-connected") {
            Some(Flash::On)
        } else {
            None
        }
    });
    let favorites = use_signal(|| {
        if is_demo {
            vec![1]
        } else {
            service
                .as_ref()
                .map_or_else(Vec::new, |s| s.settings().favorites)
        }
    });
    let allow_lan =
        use_signal(|| is_demo || service.as_ref().is_some_and(|s| s.settings().allow_lan));
    let kill_switch =
        use_signal(|| is_demo || service.as_ref().is_some_and(|s| s.settings().kill_switch));

    let lang = language();
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);

    // Tray icon with Show / Quit.
    let window = use_window();
    // Keep the tray guard alive for the whole app lifetime: dropping
    // it removes the icon/menu, which made right-click Exit vanish.
    let _tray_guard = use_hook(|| {
        let menu = Menu::new();
        let show = MenuItem::with_id("show", "نمایش Badban", true, None);
        let quit = MenuItem::with_id("quit", "خروج", true, None);
        let _ = menu.append_items(&[&show, &PredefinedMenuItem::separator(), &quit]);
        init_tray_icon(menu, tray_icon())
    });
    {
        let window = window.clone();
        use_tray_menu_event_handler(move |event| match event.id.0.as_str() {
            "show" => {
                window.window.set_visible(true);
                window.window.set_focus();
            }
            "quit" => std::process::exit(0),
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

    // Initial load: stored session -> server list, else login.
    {
        let service = service.clone();
        use_future(move || {
            let service = service.clone();
            async move {
                if is_demo {
                    return;
                }
                let Some(service) = service.clone() else {
                    error.set(Some("Badban could not open its data directory.".into()));
                    screen.set(Screen::Login);
                    return;
                };
                if service.stored_session().is_none() {
                    screen.set(Screen::Login);
                    return;
                }
                match service.load_servers().await {
                    Ok((info, list)) => {
                        session.set(Some(info));
                        if let Some(last) = service.settings().last_server_id {
                            selected_id.set(Some(last));
                        }
                        servers.set(list);
                        screen.set(Screen::Main);
                    }
                    Err(err) => {
                        error.set(Some(err.to_string()));
                        screen.set(Screen::Login);
                    }
                }
            }
        });
    }

    // Status polling while the helper exists.
    {
        let service = service.clone();
        use_future(move || {
            let service = service.clone();
            async move {
                if is_demo {
                    return;
                }
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let Some(service) = &service {
                        if let Some(current) = service.status().await {
                            status.set(Some(current));
                        }
                    }
                }
            }
        });
    }

    // Live speed from the TUN adapter's own counters, once a second
    // while connected. No Clash API listener, no extra local port.
    {
        let mut speed = speed;
        use_future(move || async move {
            if is_demo {
                return;
            }
            let mut tracker = RateTracker::default();
            let mut last = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let connected = status()
                    .as_ref()
                    .is_some_and(|current| current.state.is_connected());
                if !connected {
                    tracker.reset();
                    speed.set((0.0, 0.0));
                    last = Instant::now();
                    continue;
                }
                let now = Instant::now();
                let elapsed = now.duration_since(last).as_secs_f64();
                last = now;
                if let Some(counters) = crate::platform::tun_counters() {
                    speed.set(tracker.sample(counters, elapsed));
                } else {
                    tracker.reset();
                    speed.set((0.0, 0.0));
                }
            }
        });
    }

    let push_log = move |line: String| {
        let mut log_lines = log_lines;
        log_lines.with_mut(|lines| {
            lines.push(line);
            if lines.len() > 200 {
                lines.drain(..lines.len() - 200);
            }
        });
    };

    let toggle_language = {
        let service = service.clone();
        move |_| {
            let next = match language() {
                Language::Fa => Language::En,
                Language::En => Language::Fa,
            };
            language.set(next);
            if let Some(service) = &service {
                let _ = service.update_settings(|settings| {
                    settings.language = next.code().into();
                });
            }
        }
    };

    rsx! {
        style { "{FONT_CSS}" }
        style { "{STYLE_CSS}" }
        div {
            class: "app",
            dir: lang.dir(),
            lang: lang.code(),
            header {
                img { class: "logo", src: "data:image/png;base64,{LOGO_B64}", alt: "Badban" }
                div {
                    div { class: "title", "Badban — بادبان" }
                    div { class: "subtitle",
                        {t("کلاینت غیررسمی Windscribe — پروکسی HTTPS",
                           "Unofficial Windscribe client — HTTPS proxy")}
                    }
                }
                div { class: "spacer" }
                button { class: "chip-btn", onclick: toggle_language,
                    {t("English", "فارسی")}
                }
            }
            if let Some(message) = error() {
                div { class: "error", "{message}" }
            }
            if let Some(message) = notice() {
                div { class: "notice", "{message}" }
            }
            match screen() {
                Screen::Loading => rsx! {
                    div { class: "login-wrap",
                        div { class: "empty",
                            div { class: "spinner", style: "margin: 0 auto 14px;" }
                            {t("در حال بارگذاری…", "Loading…")}
                        }
                    }
                },
                Screen::Login => login_view(
                    service, lang, busy, error, notice, screen, session, servers,
                    selected_id, username, password, two_factor, secure_token, captcha,
                    captcha_x, captcha_dragging, captcha_trail, push_log,
                ),
                Screen::Main => main_view(
                    service, lang, busy, error, notice, screen, session, servers,
                    pings, pinging, search, selected_id, status, speed, pending, flash, favorites, allow_lan,
                    kill_switch, log_lines, show_log, push_log,
                ),
            }
            footer {
                span { "WindBro {crate::VERSION}" }
                span { "·" }
                span { "sing-box {crate::ipc::SING_BOX_VERSION}" }
                div { class: "spacer" }
                span {
                    {t("بدون امضای کد — SmartScreen ممکن است هشدار بدهد",
                       "Unsigned build — SmartScreen may warn")}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn login_view(
    service: Option<Service>,
    lang: Language,
    mut busy: Signal<bool>,
    mut error: Signal<Option<String>>,
    mut notice: Signal<Option<String>>,
    mut screen: Signal<Screen>,
    mut session: Signal<Option<SessionInfo>>,
    mut servers: Signal<Vec<DataCenter>>,
    mut selected_id: Signal<Option<i64>>,
    mut username: Signal<String>,
    mut password: Signal<String>,
    mut two_factor: Signal<String>,
    mut secure_token: Signal<Option<String>>,
    mut captcha: Signal<Option<Captcha>>,
    mut captcha_x: Signal<i64>,
    mut captcha_dragging: Signal<bool>,
    mut captcha_trail: Signal<Vec<(i64, i64)>>,
    push_log: impl Fn(String) + Copy + 'static,
) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let captcha_state = captcha();

    let submit = {
        let service = service;
        move |_| {
            let Some(service) = service.clone() else {
                error.set(Some("service unavailable".into()));
                return;
            };
            if username().trim().is_empty() || password().is_empty() {
                error.set(Some(
                    t(
                        "نام کاربری و رمز عبور را وارد کن.",
                        "Enter username and password.",
                    )
                    .into(),
                ));
                return;
            }
            busy.set(true);
            error.set(None);
            notice.set(None);
            spawn(async move {
                // Step 1: auth token (+ captcha) when we do not have one yet.
                if secure_token().is_none() && captcha().is_none() {
                    match service.request_auth_token(&username(), &password()).await {
                        Ok(auth) => {
                            secure_token.set(auth.token);
                            if let Some(cap) = auth.captcha {
                                captcha.set(Some(cap));
                                captcha_x.set(0);
                                captcha_trail.set(Vec::new());
                                busy.set(false);
                                notice.set(Some(
                                    t(
                                        "قطعه را بکش تا روی جای خالی قرار بگیرد، بعد دوباره ورود را بزن.",
                                        "Drag the piece into the gap, then press Sign in again.",
                                    )
                                    .into(),
                                ));
                                return;
                            }
                        }
                        Err(err) => {
                            busy.set(false);
                            error.set(Some(err.to_string()));
                            return;
                        }
                    }
                }
                // Step 2: create the session.
                let trail = captcha_trail();
                let trail_x: Vec<i64> = trail.iter().map(|p| p.0).collect();
                let trail_y: Vec<i64> = trail.iter().map(|p| p.1).collect();
                let solution = captcha().map(|cap| {
                    let (bg_w, bg_h) =
                        image_dimensions_b64(&cap.background_b64).unwrap_or((221, 130));
                    let (piece_w, piece_h) =
                        image_dimensions_b64(&cap.slider_b64).unwrap_or((60, 70));
                    CaptchaGeometry::new(bg_w, bg_h, piece_w, piece_h, cap.top)
                        .solution(captcha_x() as f64)
                });
                let code = two_factor();
                let result = service
                    .create_session(
                        &username(),
                        &password(),
                        secure_token().as_deref(),
                        solution,
                        if trail_x.is_empty() {
                            None
                        } else {
                            Some(&trail_x)
                        },
                        if trail_y.is_empty() {
                            None
                        } else {
                            Some(&trail_y)
                        },
                        if code.trim().is_empty() {
                            None
                        } else {
                            Some(code.trim())
                        },
                    )
                    .await;
                match result {
                    Ok(info) => {
                        push_log(format!("signed in as {}", info.username));
                        password.set(String::new());
                        two_factor.set(String::new());
                        captcha.set(None);
                        secure_token.set(None);
                        match service.load_servers().await {
                            Ok((info, list)) => {
                                session.set(Some(info));
                                if let Some(last) = service.settings().last_server_id {
                                    selected_id.set(Some(last));
                                }
                                servers.set(list);
                                screen.set(Screen::Main);
                            }
                            Err(err) => error.set(Some(err.to_string())),
                        }
                    }
                    Err(err) => {
                        // A failed attempt invalidates token/captcha.
                        captcha.set(None);
                        secure_token.set(None);
                        error.set(Some(err.to_string()));
                    }
                }
                busy.set(false);
            });
        }
    };

    let captcha_element = captcha_state.map(|cap| {
        let bg = image_data_uri(&cap.background_b64);
        let piece = image_data_uri(&cap.slider_b64);
        // Exact geometry: scene 221 units wide, piece sized/placed by
        // the real bitmap scale (see validation::captcha::Geometry).
        let (bg_w, bg_h) = image_dimensions_b64(&cap.background_b64).unwrap_or((221, 130));
        let (piece_w, piece_h) = image_dimensions_b64(&cap.slider_b64).unwrap_or((60, 70));
        let geo = CaptchaGeometry::new(bg_w, bg_h, piece_w, piece_h, cap.top);
        let stage_scale = CAPTCHA_STAGE_WIDTH / CAPTCHA_SPACE;
        let piece_left = geo.clamp_x0(captcha_x() as f64) * stage_scale;
        let piece_top = geo.piece_top_units * stage_scale;
        let piece_width = geo.piece_width_units * stage_scale;
        let piece_height = geo.piece_height_units * stage_scale;
        let scene_height = geo.scene_height;
        rsx! {
            div { class: "captcha-box",
                div {
                    class: "captcha-stage",
                    style: "background-image: url({bg}); width: {CAPTCHA_STAGE_WIDTH}px; aspect-ratio: 221 / {scene_height}; margin: 0 auto;",
                    onmousedown: move |evt| {
                        captcha_dragging.set(true);
                        let x = geo.clamp_x0(evt.element_coordinates().x / stage_scale);
                        captcha_x.set(x.round() as i64);
                        let y = (evt.element_coordinates().y / stage_scale).round() as i64;
                        captcha_trail.set(vec![(geo.trail_x(x), y.clamp(-50, 2000))]);
                    },
                    onmousemove: move |evt| {
                        if captcha_dragging() {
                            let coords = evt.element_coordinates();
                            let x = geo.clamp_x0(coords.x / stage_scale);
                            let y = (coords.y / stage_scale).round() as i64;
                            captcha_x.set(x.round() as i64);
                            captcha_trail.with_mut(|trail| {
                                if trail.len() < 50 {
                                    trail.push((geo.trail_x(x), y.clamp(-50, 2000)));
                                }
                            });
                        }
                    },
                    onmouseup: move |_| captcha_dragging.set(false),
                    onmouseleave: move |_| captcha_dragging.set(false),
                    img {
                        class: "captcha-piece",
                        src: "{piece}",
                        style: "left: {piece_left}px; top: {piece_top}px; width: {piece_width}px; height: {piece_height}px;",
                        draggable: false,
                    }
                }
                div { class: "captcha-hint",
                    {t("قطعه‌ی پازل را بکش و روی جای درست رها کن",
                       "Drag the puzzle piece into place")}
                }
            }
        }
    });

    if let Some(element) = captcha_element {
        // Captcha is its own step after pressing Sign in — never
        // squeezed into the login form (which pushed the button
        // off-screen with no scroll).
        return rsx! {
            div { class: "login-wrap",
                div { class: "card login-card",
                    h2 { {t("حل کپچا", "Solve the captcha")} }
                    p {
                        {t("قطعه را روی جای درست بکش و بعد دکمه‌ی تأیید و ورود را بزن.",
                           "Drag the piece into place, then press Confirm and sign in.")}
                    }
                    {element}
                    button {
                        class: "btn",
                        disabled: busy(),
                        onclick: submit,
                        if busy() {
                            {t("در حال ورود…", "Signing in…")}
                        } else {
                            {t("تأیید و ورود", "Confirm and sign in")}
                        }
                    }
                    button {
                        class: "btn secondary",
                        disabled: busy(),
                        onclick: move |_| {
                            captcha.set(None);
                            secure_token.set(None);
                            captcha_trail.set(Vec::new());
                        },
                        {t("بازگشت", "Back")}
                    }
                }
            }
        };
    }

    rsx! {
        div { class: "login-wrap",
            div { class: "card login-card",
                h2 { {t("ورود به Windscribe", "Sign in to Windscribe")} }
                p {
                    {t("رمز عبور و کد دو مرحله‌ای هیچ‌وقت ذخیره یا لاگ نمی‌شوند؛ فقط هش نشست با DPAPI ویندوز نگهداری می‌شود.",
                       "Your password and 2FA code are never stored or logged; only the session hash is kept, DPAPI-encrypted.")}
                }
                div { class: "field",
                    label { {t("نام کاربری", "Username")} }
                    input {
                        value: "{username}",
                        autocomplete: "username",
                        oninput: move |evt| username.set(evt.value()),
                    }
                }
                div { class: "field",
                    label { {t("رمز عبور", "Password")} }
                    input {
                        r#type: "password",
                        value: "{password}",
                        autocomplete: "current-password",
                        oninput: move |evt| password.set(evt.value()),
                    }
                }
                div { class: "field",
                    label { {t("کد دو مرحله‌ای (اگر داری)", "2FA code (if enabled)")} }
                    input {
                        value: "{two_factor}",
                        inputmode: "numeric",
                        autocomplete: "one-time-code",
                        oninput: move |evt| two_factor.set(evt.value()),
                    }
                }
                button {
                    class: "btn",
                    disabled: busy(),
                    onclick: submit,
                    if busy() {
                        {t("در حال ورود…", "Signing in…")}
                    } else {
                        {t("ورود", "Sign in")}
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn main_view(
    service: Option<Service>,
    lang: Language,
    mut busy: Signal<bool>,
    mut error: Signal<Option<String>>,
    mut notice: Signal<Option<String>>,
    mut screen: Signal<Screen>,
    mut session: Signal<Option<SessionInfo>>,
    mut servers: Signal<Vec<DataCenter>>,
    mut pings: Signal<HashMap<i64, Option<u32>>>,
    mut pinging: Signal<bool>,
    mut search: Signal<String>,
    mut selected_id: Signal<Option<i64>>,
    mut status: Signal<Option<HelperStatus>>,
    speed: Signal<(f64, f64)>,
    mut pending: Signal<Option<Pending>>,
    mut flash: Signal<Option<Flash>>,
    mut favorites: Signal<Vec<i64>>,
    mut allow_lan: Signal<bool>,
    mut kill_switch: Signal<bool>,
    log_lines: Signal<Vec<String>>,
    mut show_log: Signal<bool>,
    push_log: impl Fn(String) + Copy + 'static,
) -> Element {
    let t = move |fa: &'static str, en: &'static str| lang.pick(fa, en);
    let current_status = status();
    let state = current_status
        .as_ref()
        .map_or(ConnectionState::Disconnected, |s| s.state.clone());
    let connected = state.is_connected() && pending() != Some(Pending::Disconnecting);
    let helper_busy = state.is_busy();
    let state_busy = state.is_busy() || busy() || pending().is_some();
    let public_ip = match &state {
        ConnectionState::Connected { public_ip } => public_ip.clone(),
        _ => None,
    };
    let status_label = current_status
        .as_ref()
        .and_then(|s| s.label.clone())
        .unwrap_or_default();

    let (status_title, status_sub) = match pending() {
        // Instant feedback, ahead of the helper's real state.
        Some(Pending::Connecting) => (
            t("در حال اتصال…", "Connecting…"),
            t(
                "در حال انتخاب سریع‌ترین هاست و برقراری اتصال…",
                "Picking the fastest host and connecting…",
            )
            .to_owned(),
        ),
        Some(Pending::Disconnecting) => (
            t("در حال قطع…", "Disconnecting…"),
            t("در حال بستن تونل…", "Closing the tunnel…").to_owned(),
        ),
        None => match &state {
            ConnectionState::Disconnected => (
                t("قطع است", "Disconnected"),
                t(
                    "یک سرور انتخاب کن و دکمه‌ی اتصال را بزن.",
                    "Pick a server and press connect.",
                )
                .to_owned(),
            ),
            ConnectionState::Connecting => (
                t("در حال اتصال…", "Connecting…"),
                t(
                    "منتظر تأیید مدیر سیستم و تست واقعی مسیر پروکسی هستیم.",
                    "Waiting for admin approval and a real proxy-path probe.",
                )
                .to_owned(),
            ),
            ConnectionState::Connected { .. } => (t("متصل است", "Connected"), status_label),
            ConnectionState::Reconnecting => (
                t("در حال اتصال دوباره…", "Reconnecting…"),
                t(
                    "اتصال افتاد؛ دارد به همان سرور دوباره وصل می‌شود. برای قطع کامل دکمه را بزن.",
                    "Connection dropped; reconnecting to the same server. Press the button to disconnect.",
                )
                .to_owned(),
            ),
            ConnectionState::Failed { message } => {
                (t("اتصال ناموفق بود", "Connection failed"), message.clone())
            }
        },
    };

    let connect_to = {
        let service = service.clone();
        move |server: DataCenter| {
            if pending().is_some() {
                return; // debounce: one action at a time, never queued
            }
            let Some(service) = service.clone() else {
                return;
            };
            pending.set(Some(Pending::Connecting));
            busy.set(true);
            error.set(None);
            notice.set(None);
            selected_id.set(Some(server.id));
            push_log(format!(
                "connecting to {} — {}",
                server.country_name,
                server.display_name()
            ));
            spawn(async move {
                let result_flash = match service.connect(server).await {
                    Ok(new_status) => {
                        push_log(format!("helper state: {:?}", new_status.state));
                        let landed = new_status.state.is_connected();
                        status.set(Some(new_status));
                        if landed { Flash::On } else { Flash::Off }
                    }
                    Err(err) => {
                        push_log(format!("connect failed: {err}"));
                        error.set(Some(err.to_string()));
                        Flash::Off
                    }
                };
                pending.set(None);
                busy.set(false);
                flash.set(Some(result_flash));
                spawn(async move {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    if flash() == Some(result_flash) {
                        flash.set(None);
                    }
                });
            });
        }
    };

    let power_click = {
        let service = service.clone();
        let mut connect_to = connect_to.clone();
        move |_| {
            if pending().is_some() {
                return; // debounce: ignore clicks while an action runs
            }
            // Manual disconnect always wins — including while the
            // watchdog is reconnecting on its own. (Previously the
            // busy state swallowed the click and the user could not
            // stop an automatic reconnect.)
            if connected || helper_busy {
                let Some(service) = service.clone() else {
                    return;
                };
                pending.set(Some(Pending::Disconnecting));
                busy.set(true);
                spawn(async move {
                    match service.disconnect().await {
                        Ok(new_status) => status.set(Some(new_status)),
                        Err(err) => error.set(Some(err.to_string())),
                    }
                    pending.set(None);
                    busy.set(false);
                    flash.set(Some(Flash::Off));
                    spawn(async move {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        if flash() == Some(Flash::Off) {
                            flash.set(None);
                        }
                    });
                });
                return;
            }
            let list = servers();
            let chosen = selected_id()
                .and_then(|id| list.iter().find(|s| s.id == id).cloned())
                .or_else(|| list.first().cloned());
            match chosen {
                Some(server) => connect_to(server),
                None => error.set(Some(
                    t(
                        "سروری برای اتصال نیست.",
                        "No server available to connect to.",
                    )
                    .into(),
                )),
            }
        }
    };

    let ping_click = {
        let service = service.clone();
        move |_| {
            let Some(service) = service.clone() else {
                return;
            };
            pinging.set(true);
            let list = servers();
            spawn(async move {
                let results = service.ping_all(&list).await;
                pings.set(results);
                pinging.set(false);
            });
        }
    };

    let fastest_click = {
        let mut connect_to = connect_to.clone();
        move |_| {
            let list = servers();
            let ping_map = pings();
            let best = list
                .iter()
                .filter_map(|s| ping_map.get(&s.id).copied().flatten().map(|ms| (ms, s)))
                .min_by_key(|(ms, _)| *ms)
                .map(|(_, s)| s.clone());
            match best {
                Some(server) => connect_to(server),
                None => notice.set(Some(
                    t(
                        "اول «پینگ همه» را بزن تا سریع‌ترین سرور معلوم شود.",
                        "Run “Ping all” first so the fastest server is known.",
                    )
                    .into(),
                )),
            }
        }
    };

    let refresh_click = {
        let service = service.clone();
        move |_| {
            let Some(service) = service.clone() else {
                return;
            };
            busy.set(true);
            spawn(async move {
                match service.load_servers().await {
                    Ok((info, list)) => {
                        session.set(Some(info));
                        servers.set(list);
                    }
                    Err(err) => error.set(Some(err.to_string())),
                }
                busy.set(false);
            });
        }
    };

    let sign_out_click = {
        let service = service.clone();
        move |_| {
            let Some(service) = service.clone() else {
                return;
            };
            busy.set(true);
            spawn(async move {
                match service.sign_out().await {
                    Ok(()) => {
                        session.set(None);
                        servers.set(Vec::new());
                        status.set(None);
                        screen.set(Screen::Login);
                    }
                    Err(err) => {
                        // Local session is cleared even if the server call failed.
                        session.set(None);
                        servers.set(Vec::new());
                        status.set(None);
                        screen.set(Screen::Login);
                        error.set(Some(err.to_string()));
                    }
                }
                busy.set(false);
            });
        }
    };

    let diagnostics_click = {
        let service = service.clone();
        move |_| {
            let Some(service) = service.clone() else {
                return;
            };
            match service.export_diagnostics(&log_lines()) {
                Ok(path) => notice.set(Some(format!(
                    "{} {path}",
                    t("فایل تشخیص ذخیره شد:", "Diagnostics saved to:")
                ))),
                Err(err) => error.set(Some(err.to_string())),
            }
        }
    };

    // Filter + sort: favorites first, then by ping, then name.
    let query = search().to_lowercase();
    let ping_map = pings();
    let favs = favorites();
    let mut visible: Vec<DataCenter> = servers()
        .into_iter()
        .filter(|s| {
            query.is_empty()
                || s.country_name.to_lowercase().contains(&query)
                || s.city.to_lowercase().contains(&query)
                || s.nick.to_lowercase().contains(&query)
                || s.country_code.to_lowercase().contains(&query)
        })
        .collect();
    visible.sort_by(|a, b| {
        let fav_a = favs.contains(&a.id);
        let fav_b = favs.contains(&b.id);
        fav_b
            .cmp(&fav_a)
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
        .filter_map(|s| ping_map.get(&s.id).copied().flatten().map(|ms| (ms, s.id)))
        .min_by_key(|(ms, _)| *ms)
        .map(|(_, id)| id);

    let account_line = session().map_or_else(String::new, |info| {
        let plan = if info.is_premium {
            t("پریمیوم", "Premium")
        } else {
            t("رایگان", "Free")
        };
        format!("{} · {plan}", info.username)
    });

    let reconnecting = matches!(state, ConnectionState::Reconnecting);
    let hero_class = match flash() {
        Some(Flash::On) => "card hero hero-on flash-on",
        Some(Flash::Off) => "card hero flash-off",
        None if connected => "card hero hero-on",
        None if reconnecting => "card hero hero-reconnecting",
        None => "card hero",
    };
    let toggle_pos = toggle_position(pending(), &state, connected);
    let toggle_class = match (toggle_pos, flash()) {
        (TogglePos::On, Some(Flash::On)) => "toggle-switch on flash-on",
        (TogglePos::On, _) => "toggle-switch on",
        (TogglePos::Mid, _) => "toggle-switch mid",
        (TogglePos::Off, Some(Flash::Off)) => "toggle-switch off flash-off",
        (TogglePos::Off, _) => "toggle-switch off",
    };
    let toggle_badge = match toggle_pos {
        TogglePos::On => "✓",
        TogglePos::Off => "✕",
        TogglePos::Mid => "",
    };
    let toggle_checked = if toggle_pos == TogglePos::On {
        "true"
    } else {
        "false"
    };

    rsx! {
        div { class: "{hero_class}",
            div { class: "status-row",
                button {
                    class: "{toggle_class}",
                    r#type: "button",
                    role: "switch",
                    aria_checked: "{toggle_checked}",
                    aria_label: t("اتصال بادبان", "Badban connection"),
                    onclick: power_click,
                    span { class: "toggle-label label-on", {t("وصل", "ON")} }
                    span { class: "toggle-label label-off", {t("قطع", "OFF")} }
                    span { class: "toggle-knob",
                        img {
                            class: "toggle-logo",
                            src: "data:image/png;base64,{LOGO_B64}",
                            alt: "Badban",
                        }
                        if toggle_pos != TogglePos::Mid {
                            span { class: "toggle-badge", "{toggle_badge}" }
                        }
                    }
                }
                div {
                    div { class: "status-title", "{status_title}" }
                    div { class: "status-sub",
                        "{status_sub}"
                        if let Some(ip) = public_ip {
                            br {}
                            {t("آی‌پی خروجی: ", "Exit IP: ")}
                            span { class: "ip", "{ip}" }
                        }
                        if let Some(current) = &current_status {
                            if current.kill_switch_active {
                                br {}
                                {t("کیل‌سوییچ فعال است", "Kill switch is active")}
                            }
                        }
                        if connected && pending().is_none() {
                            div { class: "speed-row",
                                span { class: "speed-pill", "↓ {format_rate(speed().0)}" }
                                span { class: "speed-pill up", "↑ {format_rate(speed().1)}" }
                            }
                        }
                    }
                }
                div { class: "spacer" }
                div { class: "account-line", "{account_line}" }
            }
        }
        div { class: "toolbar",
            div { class: "search",
                span { "🔍" }
                input {
                    placeholder: t("جست‌وجوی کشور یا شهر…", "Search country or city…"),
                    value: "{search}",
                    oninput: move |evt| search.set(evt.value()),
                }
            }
            button { class: "btn secondary", disabled: pinging(), onclick: ping_click,
                if pinging() {
                    {t("در حال پینگ…", "Pinging…")}
                } else {
                    {t("پینگ همه", "Ping all")}
                }
            }
            button { class: "btn", disabled: state_busy, onclick: fastest_click,
                {t("سریع‌ترین", "Fastest")}
            }
            button { class: "btn secondary", disabled: busy(), onclick: refresh_click,
                {t("تازه‌سازی", "Refresh")}
            }
        }
        div { class: "server-list",
            if visible.is_empty() {
                div { class: "empty",
                    {t("سروری پیدا نشد.", "No servers found.")}
                }
            }
            for server in visible {
                {
                    let id = server.id;
                    let is_fav = favs.contains(&id);
                    let ping = ping_map.get(&id).copied();
                    let ping_text = match ping {
                        Some(Some(ms)) => format!("{ms} ms"),
                        Some(None) => t("بدون پاسخ", "no reply").to_owned(),
                        None => "—".to_owned(),
                    };
                    let flag = flag_svg(&server.country_code);
                    let mut connect_to_row = connect_to.clone();
                    let server_for_click = server.clone();
                    let service_for_fav = service.clone();
                    rsx! {
                        div {
                            key: "{id}",
                            class: if selected_id() == Some(id) { "server selected" } else { "server" },
                            onclick: move |_| {
                                selected_id.set(Some(id));
                                if !connected {
                                    connect_to_row(server_for_click.clone());
                                }
                            },
                            div { class: "flag",
                                if let Some(svg) = flag {
                                    div { dangerous_inner_html: svg }
                                } else {
                                    div { class: "flag-fallback", "🌐" }
                                }
                            }
                            div { class: "server-main",
                                div { class: "server-name",
                                    "{server.country_name}"
                                    if server.pro_only {
                                        " "
                                        span { class: "badge", "PRO" }
                                    }
                                    if fastest_id == Some(id) {
                                        " "
                                        span { class: "badge fast", {t("سریع‌ترین", "FASTEST")} }
                                    }
                                }
                                div { class: "server-meta", "{server.display_name()}" }
                            }
                            span { class: ping_class(ping), "{ping_text}" }
                            button {
                                class: if is_fav { "star fav" } else { "star" },
                                onclick: move |evt| {
                                    evt.stop_propagation();
                                    let mut next = favorites();
                                    if next.contains(&id) {
                                        next.retain(|fav| *fav != id);
                                    } else {
                                        next.push(id);
                                    }
                                    favorites.set(next.clone());
                                    if let Some(service) = &service_for_fav {
                                        let _ = service.update_settings(|settings| {
                                            settings.favorites = next;
                                        });
                                    }
                                },
                                if is_fav { "★" } else { "☆" }
                            }
                        }
                    }
                }
            }
        }
        div { class: "card", style: "padding: 13px 18px;",
            div { class: "settings",
                label { class: "toggle",
                    input {
                        r#type: "checkbox",
                        checked: kill_switch(),
                        onchange: {
                            let service = service.clone();
                            move |evt: Event<FormData>| {
                                let value = evt.checked();
                                kill_switch.set(value);
                                if let Some(service) = &service {
                                    let _ = service.update_settings(|s| s.kill_switch = value);
                                }
                            }
                        },
                    }
                    {t("کیل‌سوییچ (قطع ترافیک هنگام افت موتور)", "Kill switch (block traffic if the engine drops)")}
                }
                label { class: "toggle",
                    input {
                        r#type: "checkbox",
                        checked: allow_lan(),
                        onchange: {
                            let service = service;
                            move |evt: Event<FormData>| {
                                let value = evt.checked();
                                allow_lan.set(value);
                                if let Some(service) = &service {
                                    let _ = service.update_settings(|s| s.allow_lan = value);
                                }
                            }
                        },
                    }
                    {t("دسترسی مستقیم به شبکه‌ی محلی (LAN)", "Direct LAN access")}
                }
                div { class: "spacer" }
                button { class: "chip-btn", onclick: diagnostics_click,
                    {t("خروجی تشخیص", "Diagnostics")}
                }
                button {
                    class: "chip-btn",
                    onclick: move |_| show_log.set(!show_log()),
                    {t("لاگ", "Log")}
                }
                button { class: "chip-btn", disabled: busy(), onclick: sign_out_click,
                    {t("خروج از حساب", "Sign out")}
                }
            }
            if show_log() {
                div { class: "log", style: "margin-top: 12px;",
                    for line in log_lines() {
                        div { "{line}" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod toggle_tests {
    use super::{Pending, TogglePos, toggle_position};
    use crate::state::ConnectionState;

    #[test]
    fn knob_position_follows_real_state_only() {
        let off = ConnectionState::Disconnected;
        let on = ConnectionState::Connected { public_ip: None };
        // Settled states.
        assert_eq!(toggle_position(None, &off, false), TogglePos::Off);
        assert_eq!(toggle_position(None, &on, true), TogglePos::On);
        // Helper-driven transitions sit in the middle, never fake-on.
        assert_eq!(
            toggle_position(None, &ConnectionState::Connecting, false),
            TogglePos::Mid
        );
        assert_eq!(
            toggle_position(None, &ConnectionState::Reconnecting, false),
            TogglePos::Mid
        );
        // A click in flight is mid from either direction, so rapid
        // repeat clicks (debounced by pending) cannot flip it around.
        assert_eq!(
            toggle_position(Some(Pending::Connecting), &off, false),
            TogglePos::Mid
        );
        assert_eq!(
            toggle_position(Some(Pending::Disconnecting), &on, false),
            TogglePos::Mid
        );
        // Failed is off, honestly.
        assert_eq!(
            toggle_position(
                None,
                &ConnectionState::Failed {
                    message: "x".into()
                },
                false
            ),
            TogglePos::Off
        );
    }
}
