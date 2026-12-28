# Changelog

## 2.0.0-beta.2 — captcha geometry fix

- Slider captcha now uses the exact bitmap geometry: piece sized and
  placed by the real scale (221 / background width), stage aspect from
  the real background, solution submitted in bitmap pixels. The fixed
  83px piece, cropped background and scene-unit solution made the
  captcha unsolvable.

## 2.0.0-beta.1 — Rust redesign (in development)

- Complete rewrite in 100% Rust (Dioxus Desktop UI, Persian RTL + English).
- Real country flag SVGs, server search, ping-all with TLS handshakes,
  favorites and recent servers.
- sing-box 1.14.11 (latest stable) + Wintun 0.14.1, hash-pinned in CI and
  verified again by the helper before every launch.
- Security fixes versus the Python build: no process-name tunnel bypass,
  no local proxy inbound, hardcoded API domains, strict proxy-hostname
  allowlist, DPAPI session storage, non-admin UI with an elevated helper,
  kill switch, verified-connected status via a real proxy probe.
- NSIS per-machine installer and portable zip from GitHub Actions, with
  SHA256SUMS.
