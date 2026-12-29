# Changelog

## 2.0.0-beta.9 — DNS hijack order fix, real traffic test in CI

- **DNS to a private router resolver is hijacked again.** beta.8
  moved `hijack-dns` (and the TCP-53 reject) *after* the
  `ip_is_private -> direct` LAN rule, so with the default
  `allow_lan=true` every DNS query to a home-router resolver
  (192.168.1.1, the common case) bypassed fake-IP entirely: DNS
  leaked to the router/ISP and filtered/poisoned answers made
  sites fail to open while the direct proxy probe still reported
  "Connected". Rule order is now process_path direct (Badban /
  sing-box only), then UDP-53 hijack, TCP-53 reject, then LAN
  direct, IPv6 reject, UDP reject — the same order as the Python
  original, beta.7 and Android. A unit test pins hijack/reject
  before the private rule.
- **CI now tests real traffic, not just TUN creation.** The
  Windows workflow runs the shipped config shape against a local
  mock CONNECT proxy and proves, from a non-bypassed process:
  DNS via a nonexistent private resolver (192.168.99.53) returns
  a fake-IP, the NCSI domain resolves for real via `dns-direct`,
  HTTP and HTTPS to a fake-IP return real content, HTTPS via
  ordinary system DNS works, and the mock log shows authenticated
  `CONNECT example.com:80/443` + `example.org:443`. The beta.8
  smoke only asserted the TUN adapter existed, which is how the
  DNS order bug shipped green.

## 2.0.0-beta.8 — full lifecycle rewrite, real slider captcha, clean UI

Fixes from real-world testing of beta.7 (login/captcha traps, connect never
succeeding, UI freeze on ping/status, toggle unable to disconnect, and
internet staying blocked after disconnect):

- **Tunnel engine actually connects now.** sing-box writes logs to
  `log.output` (`engine.log`), not stdout, and at `warn` level never prints
  `"sing-box started"`. beta.7 waited 20s per host for that string on
  stdout, killed healthy engines four times in a row, and reported failure.
  beta.8 verifies readiness from the live process + real `Badban` TUN
  interface, checks `is_current` during startup, logs stderr/stdout to null
  (logs go to the file), and surfaces the redacted log tail on failure.
- **Connect is non-blocking and cancelable; Disconnect always wins.**
  Helper `Connect` now runs on a background generation-guarded worker and
  answers IPC immediately with `Connecting`. Named pipe uses unlimited
  instances with a thread per connection and overlapped IO read/write
  deadlines on both client and server. The UI never holds `helper` mutex
  across pipe IO; status polls are sequential with a 2.5s timeout, so pipe
  stalls cannot pile up threads and freeze ping or the window.
- **Disconnect / Exit cannot strand internet.** `disconnect` bumps
  `connect_epoch` before taking `action_lock`, so an older in-flight
  connect can never be sent after a manual disconnect. If a helper fails
  to answer Disconnect in 4s (or Shutdown on exit), its process is
  terminated — Windows closes its Job Object (killing sing-box) and its
  dynamic WFP session (removing kill-switch filters). DNS cache is flushed.
- **Kill switch no longer blocks your own browsing or locks PC on error.**
  Old WFP filters at `ALE_AUTH_CONNECT` permitted only Badban and sing-box,
  blocking every other app's connect — even into the TUN adapter — and
  stayed active on `Failed`. New filters explicitly permit TUN-interface
  traffic (`FWPM_CONDITION_INTERFACE_INDEX` for the live TUN index), engine
  and UI, loopback, DHCP and optional LAN, blocking only non-tunnel bypass.
  They are installed only once TUN exists and removed on disconnect,
  failed connect, reconnect-budget exhaustion and exit.
- **Helper lifetime bound to UI + explicit Exit everywhere.** Helper
  receives `--parent <ui_pid>` and exits cleanly (tunnel + kill switch
  removed) within ~0.5s if the UI closes, crashes or is killed in Task
  Manager, plus exits after 90s idle when disconnected. Window `X` now
  closes the app cleanly instead of hiding forever; an `Exit` button is
  always in the top bar, and the tray menu has Show, Disconnect and Full
  Exit.
- **Real slider captcha and forward-moving login flow.** Added a native
  `input[type=range]` slider (LTR-aligned with piece `left`) with track
  fill and knob that auto-submits on release, plus dragging the piece
  itself with grab-offset math and a full-window drag shield (leaving the
  image no longer drops the drag or jumps the piece). Trail keeps a
  sliding window of the last 50 `(x, y)` pairs of equal length. Failed
  puzzles **stay on the captcha step** and load a fresh captcha in place
  instead of bouncing back to page 1. 2FA error codes `1340`/`1341` show
  the 2FA field without losing credentials; `two_factor` is also sent with
  captcha solutions like the official extension. Once a session is
  created, the app moves to the main screen immediately (server list
  loads in background with retry — no false bounce back to login).
  Also fixed `errorDescription` from Windscribe being dropped, and
  session hashes longer than 512 bytes being rejected from local storage.
- **Cleaner UI and calmer server list.** Replaced the large sliding toggle
  with a clean circular power button and status chip, free servers sorted
  before PRO on free accounts, clicking a row selects instead of
  immediately launching UAC/connect (explicit `Connect` button on selected
  row), settings moved to a modal sheet so the server list never gets
  squished, scary SmartScreen footer removed, friendly Persian error text
  for common failures, and a cleaner demo captcha image.
- **Startup diagnostics and CI runtime smoke.** Engine stderr is captured
  (ANSI-stripped, redacted) and shown on early exit instead of an opaque
  `exit code: 1`, and a redacted `helper.log` is written and included in
  diagnostics export. CI now runs the real sing-box binary (`run`, not just
  `check`) against the shipped config shape and asserts the TUN adapter is
  created and the process stays alive.
- **DNS and installer polish.** DNS hijack restricted to UDP port 53 (TCP
  53 rejected so non-DNS streams no longer spam `bad header bits`
  unpack errors); NCSI/proxy domains resolve through a direct DNS server
  (`dns-direct`, `detour: direct`) so Windows connectivity check works even
  when proxy DNS is slow. Installer stops running old `Badban.exe` /
  `sing-box.exe` before overwriting files on upgrade.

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
