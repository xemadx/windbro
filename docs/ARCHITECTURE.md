# Architecture

```
┌──────────────────────────── Badban.exe (user) ───────────────────────────┐
│ Dioxus Desktop UI (Rust RSX)  ──  Service layer  ──  Windscribe API       │
│ Persian RTL / English, flags, captcha, server list, ping, tray           │
│ Session hash only, DPAPI-encrypted. Password/2FA/creds never stored.     │
└──────────────────────────────┬────────────────────────────────────────────┘
                               │ named pipe (random name, ACL, client
                               │ PID + executable path validated)
┌──────────────────────────────▼────────────────────────────────────────────┐
│ Badban.exe --helper (administrator, UAC, only while connected)           │
│ Re-validates hostnames/creds · verifies engine hashes · kill switch ·    │
│ writes config to a protected random file, deletes it after engine start ·│
│ supervises sing-box (Job Object kill-on-close, restart on crash) ·        │
│ probes the real proxy path before reporting Connected · watchdog probes  │
│ the pinned host every 20s, refreshes the displayed exit IP on server-    │
│ side rotation, and reconnects to the same pinned host (bounded backoff)  │
│ when the path is truly dead — never a fake Connected, and a manual       │
│ disconnect (generation bump) always wins over reconnect                  │
└──────────────────────────────┬────────────────────────────────────────────┘
                               ▼
                    sing-box 1.14.11 TUN (Wintun)
                    fake-IP DNS + DoH over proxy, UDP rejected,
                    final outbound = HTTPS proxy :443, no local inbound
```

## Trust boundaries

- The API and server list are untrusted input: size caps, strict parsing,
  hostname allowlist, no redirects, TLS verification.
- IPC input is untrusted: the helper re-validates everything and only
  launches the hash-verified engine from the install directory.
- The UI never runs elevated; the helper never renders UI and exits on
  shutdown/disconnect request from the validated client.


## beta.10: dual-tab Aether + Windscribe

The UI has two tabs (Aether default, Windscribe) with shared
settings; the active tab connects. The endpoint scanner runs the
unmodified Aether core (`--scan`, real handshakes) in the UI process
(no UAC just to scan) and is blocked while connected. On connect
with no manual endpoint, the service auto-scans (turbo, bounded),
builds the smart/strong attempt ladder (winner first), and sends one
validated plan to the helper. The helper owns Aether + sing-box +
the combined-mode CONNECT bridge as separate processes under Job
Objects, probes the SOCKS5 WARP exit before the TUN comes up, and
the watchdog reconnects exactly the winning combo / pinned host.
Combined mode is Aether MASQUE HTTP/2 through the local bridge to
the pinned Windscribe HTTPS proxy, then WARP, with automatic
TCP-only fallback. Aether identity/config live in the protected
ProgramData directory; scanner identity in the user data directory.
