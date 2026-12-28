# Changelog

## 2.0.0-beta.7 — connection watchdog, pinned host, honest status

- **No more fake "Connected".** beta.6 only checked that the sing-box
  process was alive; if the proxy dropped the session or the network
  changed, the engine stayed up and the app kept showing Connected
  while nothing flowed. A watchdog now probes through the session's
  pinned host every 20s (one small CONNECT, open connections
  untouched). Three consecutive failures — or the engine dying —
  flip the UI to an animated "Reconnecting…" and reconnect
  automatically to the *same* host with bounded backoff
  (1s→30s cap, 10 attempts, then an honest failure). Pressing the
  power button during reconnect disconnects for real; a manual
  disconnect never auto-reconnects.
- **One pinned host, pinned IP.** The first host that connects is
  fixed for the whole session — hostname *and* resolved IP.
  Reconnects and watchdog probes reuse that exact server instead of
  re-resolving DNS (which could land on a different server and
  change the exit IP). Establishment fallbacks are dropped after
  the first success; nothing rotates mid-session (still no urltest).
- **Exit IP stays honest.** If Windscribe rotates the egress IP
  server-side, the watchdog probe sees it and the displayed IP
  updates in place — no restart. Client-side pinning cannot stop a
  server that assigns a different egress IP per connection; that
  part is Windscribe's, and the app now says so instead of hiding it.
- **TCP keepalive 30s/15s** on the proxy outbound (sing-box default
  is 5m/75s): idle CONNECT streams keep their NAT mapping instead of
  being silently dropped, and dead peers are detected quickly.
- **Badban toggle switch.** The round power button is now a proper
  toggle: the Badban logo rides the knob, off/on are unmistakable
  (قطع/وصل labels, green ✓ badge when on, ✕ when off), connecting
  and reconnecting park the knob in the middle with a spinner ring,
  and the knob position is derived only from the real connection
  state — rapid repeat clicks are debounced and cannot desync it.
- The probe itself is now a direct CONNECT+TLS to the pinned IP
  (certificate still verified against the hostname) with two
  independent IP endpoints, so one endpoint's outage cannot make a
  healthy tunnel look dead.

## 2.0.0-beta.6 — stable exit IP, faster upload, live speed

- **No more urltest.** beta.5 (like the Python original) probed hosts
  every minute with `interrupt_exist_connections: true`, so the exit IP
  could change mid-session and every live connection was killed on each
  switch — Telegram uploads crawled and the app kept dropping to
  "Connecting...". Now the fastest host is chosen before connecting by a
  real TLS-handshake ping and stays fixed for the whole session;
  fallback to the next host happens only while connecting.
- TUN MTU 9000 → 1400: this tunnel is TCP-in-TCP (HTTP CONNECT over
  TLS), so a 9000-byte inner MSS made every outer loss stall a huge
  chunk of the inner stream, collapsing upload. 1400 aligns inner and
  outer segments.
- Removed the `sniff` rule (no route rule needed it; fake-IP already
  maps domains) and lowered the engine log to `warn` (no per-connection
  disk writes).
- Live download/upload speed in the status card, read once a second
  from the TUN adapter's own counters — no extra local port.
- Instant click feedback: the status card flips to Connecting…/
  Disconnecting… with a spinner the moment you click (heavy work stays
  async/off the UI thread), repeat clicks are debounced instead of
  queued, and host pings run concurrently with the credentials fetch.
- Redesigned UI: large central power button — green ✓ with a halo flash
  on connect, red ✕ with a halo flash on disconnect, then back to the
  normal white button — cleaner server cards, speed pills, and premium
  spacing/typography/shadows.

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
