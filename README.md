**English** · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

# AmneziaRust

A minimal unofficial macOS menu bar client for Amnezia Premium `.conf` files
using the **AmneziaWG 3.1** protocol, written in Rust.

No Network Extension, no paid Apple Developer Program, no proxies, no per-app
setup: import your `.conf`, press **Connect**, and all Mac traffic goes through
the VPN via a root helper and macOS `utun`.

Not affiliated with or endorsed by AmneziaVPN.

## Features

- Import official Amnezia Premium `.conf` files from
  [cp.amnezia.org](https://cp.amnezia.org/).
- AmneziaWG 3.1 obfuscation parameters (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`,
  `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`,
  `RandomTrailers`, `DisableCookies`) via the vendored
  [AmneziaWG-RS](https://github.com/RunaRoo/AmneziaWG-RS) engine.
- Strict config validation: unknown keys, unsupported values and malformed
  parameters are rejected with an error (never silently ignored).
- Multiple profiles, switchable from the menu bar; profiles are stored in the
  macOS Keychain.
- Connect / Disconnect from the menu bar with live status, handshake state and
  RX/TX traffic counters.
- Full CLI (`amnezia`, see [docs/CLI.md](docs/CLI.md)): the canonical,
  automation-ready interface — every feature, `--json` output, stable error
  codes and exit codes; built for humans and AI agents alike. The menu bar
  is a thin frontend over the same code.
- Split tunneling: full tunnel from config, or only your own IPv4/IPv6 address
  list from a `.txt` file (one IP or `IP/prefix` per line).
- IPv4 and IPv6 endpoints, addresses, routes and DNS.
- Automatic recovery after macOS sleep/wake (reconnects with up to 3 retries).
- Small menu bar icon only: no Dock icon, no window.

## Requirements

- macOS 12+ (tested on macOS 26.7.3, Apple Silicon arm64).
- Xcode Command Line Tools (`xcode-select --install`).
- Internet access during install; Rust is installed automatically if missing.
- Your own Amnezia Premium `.conf` file.

No Xcode project, no Apple Developer Program, no Network Extension entitlement
and no notarization are required.

## Install with one command

Open Terminal and run:

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash
```

The script:

1. Downloads the source into `~/Applications/AmneziaRust` (override with
   `AMNEZIARS_INSTALL_DIR`; if your GitHub repo path differs, set
   `AMNEZIARS_REPO=user/repo`).
2. Installs Rust via rustup if `cargo` is not found.
3. Builds `AmneziaRust.app` and the root helper binary.
4. Asks for your Mac password once to install the helper LaunchDaemon
   (`dev.amneziars.helper`).
5. Opens the app in the menu bar.

If no Apple Development signing identity exists on your Mac, the build signs
the app ad-hoc automatically. The app works; macOS may ask for Keychain access
after an update in that case (see [docs/KEYCHAIN.md](docs/KEYCHAIN.md)).

### Uninstall with one command

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash -s -- --uninstall
```

This stops and removes the helper LaunchDaemon and fixed helper files, and
removes `~/Applications/AmneziaRust`. Your imported profiles and preferences
are left in Keychain / Application Support and can be deleted separately.

### Installer options

```bash
curl -fsSL .../scripts/install.sh | bash -s -- --no-helper   # skip root helper install
curl -fsSL .../scripts/install.sh | bash -s -- --dir ~/somewhere
```

Or run from a checkout:

```bash
git clone https://github.com/mikakostoev/amnezia-rs.git
cd amnezia-rs
./scripts/install.sh
```

## Usage

1. Click the `○ AWG` icon in the menu bar.
2. **Import .conf...** → choose your Amnezia Premium `.conf` file.
3. **Connect**. The first time, if the helper is not installed, macOS asks for
   your password and the helper is installed automatically.
4. `◐ AWG` means connecting, `● AWG` means connected. The menu shows the
   profile name, traffic counters, handshake age and split mode.
5. **Disconnect** restores routes and DNS; **Quit** disconnects and exits.

Profiles are stored in Keychain service `dev.amneziars.menubar.profiles.v2`;
non-secret preferences live in
`~/Library/Application Support/AmneziaRust/prefs.json`.

## CLI (canonical interface)

Everything is available from the terminal via the `amnezia` binary shipped
inside the app bundle (`AmneziaRust.app/Contents/MacOS/amnezia`; symlink it
into your `PATH` for convenience). Full reference: [docs/CLI.md](docs/CLI.md).

```bash
amnezia profile add --file ~/vpn.conf   # validate + import + select
amnezia connect                          # connect selected profile
amnezia --json status | jq '{state, iface}'
amnezia --json check ~/vpn.conf          # validate without connecting
amnezia split custom --cidr 10.0.0.0/8
amnezia doctor                           # aggregated diagnostics
amnezia helper status
```

Automation contract: `--json` prints exactly one JSON object;
exit codes are `0` ok · `1` failed · `2` usage · `3` helper unavailable ·
`4` invalid input; errors never contain secret material. Passing any
argument to the menu-bar binary delegates to the same CLI
(`amnezia-menubar check file.conf` still works).

### Verify the tunnel

```bash
curl --noproxy '*' https://ifconfig.me   # should show the VPN server IP
ping -c 3 1.1.1.1
scutil --dns | head -n 20
```

After Disconnect, `ifconfig.me` shows your normal IP again.

Test the real path without any proxy environment variables:

```bash
curl --noproxy '*' https://ifconfig.me
curl https://ifconfig.me
```

## How it works

```text
┌────────────────────────────┐
│  AmneziaRust.app (Rust)    │  menu bar UI, profiles, Keychain
│  no window, no Dock icon   │  no embedded engine, no proxy
└─────────────┬──────────────┘
              │ Unix socket /var/run/amneziars-helper.sock
              │ newline JSON, fixed ops: ping/status/connect/disconnect/stats
              ▼
┌────────────────────────────┐
│  amneziars-helper (root)   │  LaunchDaemon, runs as root
│  Rust + utun + engine      │  UTUN via PF_SYSTEM, routing, DNS
└─────────────┬──────────────┘
              │ AmneziaWG 3.1 (UDP)
              ▼
        Amnezia Premium server
```

- The app is a pure helper client; all VPN work happens in the helper.
- `utun` interfaces require root, so the helper is a legacy `launchd`
  LaunchDaemon (`/Library/LaunchDaemons/dev.amneziars.helper.plist`). This
  works on macOS 12+ without Developer ID signing.
- No `sudo NOPASSWD`, no shell interpolation, no arbitrary commands/paths from
  the UI, fixed IPC command set, peer UID check, socket mode `0600`.
- Configs and keys are passed over the authenticated socket only while
  connecting, kept in helper memory, zeroized on drop, never persisted by the
  helper and never logged. `PrivateKey`, `PresharedKey` and
  `HeaderProtectionKey` must never appear in logs, issues or commits.
- Crash-recovery journal (`/var/run/amneziars-helper/state.json`, no secrets)
  restores stale routes/DNS on helper start; launchd `KeepAlive` restarts a
  crashed helper.
- `/0` `AllowedIPs` is installed as two `/1` routes so the system default route
  is never overwritten; the VPN server endpoint is pinned to the original
  gateway/interface so tunnel traffic does not loop.

## Security notes

- Never paste `.conf` contents into chat, logs, issues or commits.
- The helper log `/var/log/amneziars-helper.log` is root-only (`0640`) and
  contains state/error kinds only, not keys or config text.
- The helper is installed to `/usr/local/libexec/amneziars-helper`
  (root:wheel `0755`); the socket is owned by your user, mode `0600`.
- Full security model and residual risks: [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md).

## Troubleshooting

- **`Helper not installed`**: click **Install Helper (admin)...** or press
  **Connect**; enter your Mac password once.
- **Helper installed but not responding**: check
  `/var/log/amneziars-helper.log` (needs root) and
  `launchctl print system/dev.amneziars.helper`.
- **Keychain prompt once after update**: only when the app is ad-hoc signed or
  the signing identity changed; see [docs/KEYCHAIN.md](docs/KEYCHAIN.md).
  Re-import your `.conf` once after the `.v2` Keychain migration.
- **VPN connects but IP does not change**: quit the official AmneziaVPN app
  first; it may install conflicting `utun` routes. Also make sure no system
  SOCKS proxy is enabled for your network service.
- **After sleep/wake**: the helper reconnects automatically (up to 3 retries).
  If the network was not ready, use **Disconnect** then **Connect**.
- **Wi-Fi/Ethernet switch while awake** is not automatically recovered yet;
  Disconnect/Connect if traffic stalls.
- **Reset network state after a hard crash**: the helper's startup journal
  reconciles stale routes/DNS. If the network still looks broken, reboot the
  Mac rather than hand-editing routes.

## Honest limitations

- Local, unsigned/self-signed/distribution via GitHub only; no notarized
  release build or DMG yet.
- Network Extension was intentionally dropped (requires paid Apple Developer
  Program); `utun` + root helper is used instead.
- One tunnel at a time; no Gateway API, no subscription management, no
  auto-update.
- Split tunneling is address/domain-based only (no per-app routing); custom (only listed via tunnel) and exclude (full tunnel except listed) modes.
- IPv6-only networks depend on the network's IPv6 routing/DNS and a reachable
  IPv6 endpoint; not verified live on an IPv6-only network yet.
- Routes/DNS use fixed-argv `/sbin/route` and `/usr/sbin/networksetup` (no
  shell); native `PF_ROUTE`/`SCDynamicStore` APIs are future work.
- Engine gaps P3/P4/P5 (`KeepaliveTimeout`, per-use range re-sampling,
  AWG-only admit gate) remain open; `KeepaliveTimeout` is reported as a warning.
- Client code-signature pinning of IPC peers is not implemented yet.
- Official AmneziaVPN must not be connected at the same time.

## Repository layout

```text
app/                  Rust menu bar app (objc2 + AppKit) and make-app.sh
utun-proto/           Rust helper library/binaries (utun-helper, utun-ctl) + tests
vendor/amneziawg-rs/  Vendored AmneziaWG-RS engine (Apache-2.0, patched)
helper/launchd/       LaunchDaemon plist template
spike/                Early loopback engine spike (developer test)
scripts/              install.sh, install-helper.sh, check_no_secrets.sh, ...
docs/                 architecture, protocol, engine patches, audit reports
```

Useful crates are built separately (there is no top-level workspace):

```bash
cargo test --manifest-path utun-proto/Cargo.toml
cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib --no-default-features --features amnezia
cargo test --manifest-path app/Cargo.toml
./app/make-app.sh
bash scripts/check_no_secrets.sh
```

## Documentation

- [docs/CLI.md](docs/CLI.md) — CLI reference: commands, JSON contract, exit codes, agent recipes
- [docs/MENUBAR.md](docs/MENUBAR.md) — app usage and behavior
- [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md) — helper protocol and security model
- [docs/ARCHITECTURE_UTUN_REPORT.md](docs/ARCHITECTURE_UTUN_REPORT.md) — architecture and verification
- [docs/ENGINE_PATCHES.md](docs/ENGINE_PATCHES.md) — vendored engine modifications
- [docs/KEYCHAIN.md](docs/KEYCHAIN.md) — Keychain storage and signing
- [docs/PUBLICATION_AUDIT.md](docs/PUBLICATION_AUDIT.md) — pre-publication audit

## License

Apache License 2.0 — see [LICENSE](LICENSE). Third-party and vendored
components are described in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
