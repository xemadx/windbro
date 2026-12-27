# WindBro for Windows — Rust redesign (work in progress)

Unofficial Windscribe client for Windows, rewritten from scratch in
**100% Rust** (application code and UI; Dioxus Desktop + WebView2). It routes
the whole PC through Windscribe's HTTPS proxy servers on port 443 using the
pinned sing-box engine, for networks that block normal VPN protocols.

> Status: active development on the `rust-redesign` branch. The Python
> version remains on `main`. Do not treat this branch as a finished release
> until CI is green and a tagged build is published.

## Design goals

- Persian RTL UI by default, English toggle, real country flag SVGs.
- Login with username/password, 2FA and the slider captcha.
- Only the session hash is stored, encrypted with Windows DPAPI. The
  password, 2FA code and proxy credentials are never stored or logged.
- Hardcoded API domains only; strict proxy-hostname allowlist.
- No local proxy inbound, no process-name tunnel bypass: only the exact
  WindBro and sing-box executable paths go direct.
- Non-admin UI; an elevated helper (UAC) owns the tunnel only while
  connected, verifies engine hashes, and applies the kill switch.
- sing-box **1.14.11** (latest stable), downloaded in CI from the official
  release and verified against a pinned SHA-256 before bundling.

## Layout

- `src/` — Rust application (API, config generation, helper, UI).
- `assets/flags/` — vendored flag-icons SVGs (MIT).
- `assets/fonts/` — Vazirmatn woff2 subsets (OFL).
- `installer/` — NSIS per-machine installer.
- `.github/workflows/` — Windows CI: fmt, clippy, tests, sing-box config
  check, installer + portable zip with SHA256SUMS.

## Honest limitations

- UDP is blocked while connected (the HTTPS proxy carries TCP only), so
  some games and calls will not work.
- This uses Windscribe's private client API with your own account. It can
  break if Windscribe changes that API, and their terms of service may
  restrict it; your account could be limited or banned. Use at your own
  risk.
- Builds are not code-signed yet, so Windows SmartScreen will warn.
- No software is literally bug-free. The goal here is zero known bugs with
  strict CI gates; real-hardware testing still matters.

## License

GPL-3.0-or-later. Third-party components keep their own licenses; see
`THIRD-PARTY-NOTICES.md`.

## خلاصه فارسی

WindBro نسخه Rust (بتا) کلاینت غیررسمی Windscribe برای ویندوز است؛ ترافیک کل
سیستم از پروکسی HTTPS روی پورت ۴۴۳ با sing-box 1.14.11 رد می‌شود. رابط کاربری
فارسی راست‌چین با پرچم کشورها، ورود با کپچای کشویی و کد دومرحله‌ای، پینگ و
سریع‌ترین سرور، کیل‌سوییچ WFP و ذخیره نشست با DPAPI دارد. رمز عبور هرگز ذخیره
نمی‌شود. نصب‌کننده امضای کد ندارد و ویندوز ممکن است هشدار SmartScreen نشان دهد.

اندازه‌های اندازه‌گیری‌شده در CI (ویندوز): نصب‌کننده حدود ۲۵ مگابایت، نسخه
قابل‌حمل حدود ۳۵ مگابایت (بیشتر حجم، خود sing-box است). جزئیات و محدودیت‌ها
در `docs/SECURITY.md`.
