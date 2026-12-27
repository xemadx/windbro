# Security model and honest limitations

## What is protected

- Password and 2FA are sent only to the two hardcoded Windscribe API
  domains over verified TLS, never stored, never logged.
- Only the session hash persists, DPAPI-encrypted for the current user.
- Proxy credentials live in memory and in a short-lived config file inside
  an ACL-protected directory; the file is deleted once the engine starts.
- Proxy hostnames must pass a suffix allowlist before credentials are sent.
- Engine binaries are hash-verified in CI and again before every launch.
- No local proxy inbound; no process-name bypass. Only the exact WindBro
  and sing-box executable paths go direct.
- `Connected` requires a successful probe through the proxy.

## Limitations (stated plainly)

- Kill switch: when enabled, Windows Firewall/WFP rules keep traffic
  blocked if the engine dies while the helper is alive. If the helper
  itself is killed, rules are removed with its session and traffic can go
  direct until WindBro is reopened. This is not a guarantee against a
  hostile local administrator or malware running as the user.
- DPAPI protects the session at rest; malware running as the same user can
  ask DPAPI to decrypt it. That is inherent to DPAPI.
- The API impersonates the browser extension (private API). Windscribe may
  change it or restrict accounts that use it.
- Builds are not code-signed yet; SmartScreen will warn. Verify SHA256SUMS
  from the GitHub release.
- UDP is rejected while connected; LAN destinations bypass the tunnel only
  when the user enables that option.

## Dependency advisories

CI runs cargo-audit (Windows target) and cargo-deny. rustls is kept on the
latest patched 0.23.x. A small reviewed ignore list lives in
`.cargo/audit.toml` / `deny.toml`: `time` (RFC 2822 stack exhaustion via
wry's cookie code; WindBro never parses untrusted RFC 2822 dates), `rand`
0.7 (unsound only with a custom logger calling `rand::rng()`; none is
installed), and unmaintained transitive build crates with no runtime code.
