# Third-party notices

WindBro itself is GPL-3.0-or-later. It bundles or depends on:

- **sing-box 1.14.11** (SagerNet) — GPL-3.0-or-later. The official Windows
  amd64 release archive is downloaded in CI, verified against a pinned
  SHA-256, and `sing-box.exe` + `libcronet.dll` are bundled unmodified.
  License text ships in `engine/LICENSE-sing-box`.
- **Aether 2.5.0** (CluvexStudio) — AGPL-3.0. The official Windows
  x86_64 release archive is downloaded in CI, verified against pinned
  SHA-256 hashes (archive and `aether.exe`), and the unmodified
  binary is bundled as a **separate process** in `engine/aether.exe`;
  no Aether code is linked into Badban. License and third-party
  notices ship in `engine/LICENSE-aether` and
  `engine/THIRD-PARTY-NOTICES-aether`. Source:
  https://github.com/CluvexStudio/Aether. The archive's Tor (lyrebird)
  and Psiphon helper binaries are deliberately not bundled.
- **Wintun 0.14.1** (WireGuard LLC) — prebuilt-binaries license. The amd64
  `wintun.dll` is bundled unmodified; license ships in
  `engine/LICENSE-wintun`.
- **flag-icons 7.5.0** (Panayiotis Lipiridis) — MIT. Country flag SVGs are
  vendored under `assets/flags/`; license at `assets/flags/LICENSE-flag-icons`.
- **Vazirmatn** (Rastikerdar) — SIL Open Font License 1.1. woff2 subsets are
  vendored under `assets/fonts/`; license at `assets/fonts/LICENSE-vazirmatn`.
- **Dioxus / Dioxus Desktop** — MIT OR Apache-2.0.
- **WebView2 Runtime** (Microsoft) — required at runtime, not bundled or
  redistributed by WindBro.
- Rust crates listed in `Cargo.lock` — each under its own license, checked
  in CI with cargo-deny.
- The Windscribe API logic is a Rust port of the approach used by
  `acylicide/access` and the original WindBro (GPL-3.0-or-later). WindBro is
  not affiliated with or endorsed by Windscribe or sing-box.
