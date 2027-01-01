## 2.0.0-beta.15 — real Windscribe server load indicator

- The server-list API carries a real load figure: the `health`
  field on each group/host is the server load as a percent of
  capacity (0 = idle, 100 = full; lower is emptier), verified
  against the live API (200/201 groups measured, values 0-56 at
  check time). Badban now parses it (group value, host values;
  out-of-range or absent stays absent — no fabricated numbers).
- Minimal chic indicator, like the official app: four tiny bars
  plus a coloured percent (green < 30%, amber 30-59%, red >= 60%)
  next to the ping in every server row, and a slightly larger
  "selected server load" pill in the hero card on the Windscribe
  tab. It refreshes with the server list (Refresh button).
- Host preference at equal API weight now picks the emptier host
  first. Everything from beta.14 (stability/IP pinning, tab lock,
  quality check) is unchanged.
- CI: fresh install, upgrade over published beta.14, full test
  suite, screenshots of the server list / hero with the load
  indicator.

## 2.0.0-beta.14 — stable IP, MASQUE HTTP/2 fix, tab lock, quality check

- Stability first: no periodic mechanism reconnects or reselects a
  live session. Watchdog probes are observation/logging only (a
  blocked probe endpoint no longer kills a working tunnel after a
  few minutes); reconnect happens only on hard death (engine /
  bridge process or TUN adapter gone), always to the same pinned
  host/chain/gateway. Combined mode no longer falls back to
  TCP-only Windscribe mid-session (that changed the exit IP);
  reverse-chain reconnect reuses the pinned Windscribe host+IP
  without re-probing or re-resolving; Aether runs with
  `--no-quick-reconnect` and the session gateway is captured from
  the core log and forced on reconnect. Provider/core IP rotation
  is logged by name with old -> new IP, never silently.
- MASQUE HTTP/2 fix: the scan could succeed only with an
  alternative SNI, then the forced-peer connect used the default
  SNI and was reset forever. The proven SNI is now parsed from the
  scan log and pinned with the endpoint (`--masque-sni`). The smart
  ladder also rotates the scanned endpoints instead of burning all
  combos on one dead best gateway. Connecting is bounded
  (auto-scan 50s + ladder budget 120s) with live progress and a
  Persian error box naming the problem and the next steps.
- Tab lock: while connected/connecting on Aether, the Windscribe
  tab is disabled and dimmed (and vice versa) until disconnect.
- Internet quality check in Settings: DNS, TCP/UDP ping, jitter,
  packet loss, common ports and a real handshake scan of all five
  transports, with a grade, per-transport results and an applyable
  recommendation (protocol + best endpoint). Blocked with a clear
  warning while connected; it never drops the active connection.
- Keepalive: h2 PING 15s with a 60s pong deadline (brief stalls no
  longer tear the tunnel down), inner TCP keepalive 30s, sing-box
  TCP keepalive 30s/15s unchanged. Timestamped complete logs name
  every drop, probe failure, gateway/IP change and reconnect.
- CI: multi-minute stability test through the real TUN with
  periodic traffic, exit IP at start/middle/end, latency samples
  and proof of zero reconnects; hard-death reconnect test to the
  same pinned host; fresh install, upgrade over published
  beta.13, screenshots (both tab-lock directions, error box,
  quality panel).

## 2.0.0-beta.13 — WARP probe IP-first, survives Aether reconnect

- Fix from Emad's beta.12 diagnostics: Aether connected with
  `warp on` but the domain SOCKS5 probe timed out and the 30s
  attempt deadline killed the tunnel while Aether reconnected
  itself after a keepalive broken pipe.
- Probe now CONNECTs 1.1.1.1:443 first (no in-tunnel DNS), TLS
  SNI www.cloudflare.com, trace warp=on; domain form fallback;
  each stage names itself in diagnostics.
- Attempt deadline extends (bounded +60s) when the Aether log
  shows warp-on / socks listening / tunnel validated again.
- CI: fresh install, upgrade over published beta.12, real
  reverse-chain TUN traffic, all protocols, screenshots.

## 2.0.0-beta.12 — reverse chain actually connects (Aether first)

- Fix: Aether alone connected but «ترکیب با Windscribe» never did.
  beta.11 fetched Windscribe credentials and pinged its hosts on
  the raw network BEFORE Aether started, probed hosts one by one,
  let sing-box resolve the proxy hostname with the local resolver
  despite the detour, and restarted the whole Aether ladder when
  the Windscribe leg failed.
- Now Aether connects first and proves WARP; only then are
  credentials fetched THROUGH Aether (direct only as fallback),
  all hosts probed in parallel through it, and the winning host
  resolved by DoH through it and pinned by IPv4 (TLS still
  verifies the hostname). A Windscribe-leg failure names that leg
  and never restarts Aether.
- CI: fresh install, upgrade over published beta.11, reverse-chain
  TUN traffic, screenshots.

## 2.0.0-beta.11 — reverse chain: Aether first, Windscribe on top

- Aether tab: after signing in to Windscribe, a «ترکیب با Windscribe»
  toggle appears. Aether connects first with the selected protocol,
  then the selected Windscribe server rides on top of it; the final
  exit is Windscribe (TCP only, UDP rejected on the last leg).
- The chain is verified by a real probe through both legs before
  Connected is shown; watchdog and reconnect keep the same chain.
- CI: fresh install, upgrade over published beta.10, reverse-chain
  TUN traffic through real Aether + mock Windscribe proxy, and
  screenshots including the new toggle.

# Changelog

## 2.0.0-beta.10 — complete dual-tab app: Aether (default) + Windscribe

Windows port of Android beta.16, keeping the beta.9 UI/UX (Persian
RTL, circular power button, logo only on app/tray icon):

- **Two tabs, active tab connects, shared settings.** Aether is the
  default tab and needs no account; the Windscribe tab keeps login
  (captcha/2FA), flagged servers, ping and the pinned-host session.
  Switching tabs or protocol while connected is blocked with a clear
  notice; the live connection is never touched.
- **All five Aether protocols** (no Tor/Psiphon): MASQUE HTTP/2
  (default), MASQUE HTTP/3, WireGuard, gool, mim. Exactly the
  selected protocol connects — no silent switching.
- **Endpoint scanner** using the core's own `--scan` real
  handshakes (turbo/balanced/thorough/verified/ironclad) with live
  log and RTT results. **Auto-scan on connect** when no manual
  endpoint is saved; a **manual endpoint always has priority** and
  clearing it returns to automatic. Scanning while connected is
  blocked so results measure the real network.
- **Strong WireGuard + smart engine:** noize/fragment/opener
  combinations, alternative ports (4500, 2408, 500, 1701, 4443,
  8443) and scanned-endpoint rotation are tested and combined
  automatically; the winning combo is saved and tried first next
  time, with the full ladder as re-search.
- **Combined Windscribe+Aether mode** (default on): MASQUE HTTP/2
  through a local CONNECT bridge to the pinned Windscribe proxy,
  then WARP — UDP for calls/games, WARP exit IP, automatic fallback
  to TCP-only Windscribe with a clear label/log line.
- `--tls-verify` is mandatory on every Aether invocation and ECH is
  never enabled. Aether is the **unmodified official v2.5.0 binary**
  run as a separate AGPL-3.0 process with pinned SHA-256 (zip and
  exe); its license/notices ship in `engine/`, Tor/Psiphon helpers
  do not ship, and the kill switch + sing-box `process_path` permit
  exactly `aether.exe`.
- Connected is only reported after a real probe: SOCKS5 TCP+TLS
  WARP trace (`warp=on`) for Aether/combined, proxy CONNECT for
  Windscribe. The watchdog probes the same path and reconnects
  exactly what was connected (winning combo / pinned host).
- CI: all five protocols probed end-to-end (WARP + real UDP DNS +
  download speed), real TUN traffic through Aether (DNS hijack,
  HTTPS, WARP exit, UDP DNS), fresh install, upgrade over the
  published beta.9 setup, demo screenshots of every UI state, and a
  prerelease with installer/portable/SHA256SUMS/screenshots.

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
