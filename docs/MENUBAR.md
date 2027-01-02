# AmneziaRust menu bar app

A small app with no window: just an icon in the macOS menu bar. It is a thin
client for the root AmneziaWG `utun` helper: all tunnel work happens in the
helper process, and the app talks to it only over the Unix socket
(`/var/run/amneziars-helper.sock`). There is no Network Extension, no SOCKS or
system-proxy fallback, no embedded engine in the app, and no paid Apple
Developer Program requirement.

## Prerequisites

- macOS arm64 (Apple Silicon). Tested on macOS 26.7.3 arm64; the helper
  LaunchDaemon itself works on macOS 12+.
- Rust toolchain (`cargo`, `rustc`) to build the helper and the app.
- One AmneziaWG `.conf` file on your disk. Never paste its contents into chat,
  logs, issues or commits.
- No Xcode project, no paid Apple Developer Program account, no Network
  Extension entitlement, and no notarization are needed. If a local Apple
  Development signing identity exists in the login Keychain, `app/make-app.sh`
  uses it so rebuilds keep Keychain access without prompts; otherwise it falls
  back to ad-hoc signing (see `docs/KEYCHAIN.md`).
- One-command install: `scripts/install.sh` (see `README.md`).

## Build and run

From the repo root:

```bash
# 1. Build the helper binary that "Install Helper (admin)..." installs
cargo build --release --manifest-path utun-proto/Cargo.toml

# 2. Build AmneziaRust.app (auto-detects a local Apple Development identity;
#    falls back to ad-hoc signing with a warning if none is available)
./app/make-app.sh

# 3. Launch the menu bar app
open AmneziaRust.app
```

An icon appears at the top right. There is no Dock icon and no window; that is
normal, the app lives only in the menu bar.

## First-time setup: install the helper

Click the menu bar icon and choose **Install Helper (admin)...** once.

- macOS asks for your administrator password. The app runs
  `scripts/install-helper.sh --as-root --allowed-uid <your-uid>` through the
  administrator prompt.
- The script installs a fixed-path root LaunchDaemon:
  - `/usr/local/libexec/amneziars-helper` (`root:wheel`, `0755`)
  - `/Library/LaunchDaemons/dev.amneziars.helper.plist` (`root:wheel`, `0644`)
  - `/var/log/amneziars-helper.log` (`root:wheel`, `0640`)
  - socket `/var/run/amneziars-helper.sock` (created by the helper, mode
    `0600`, owned by your allowed uid)
- The helper runs as root, accepts connections only from your uid, and
  launchd restarts it if it crashes (`KeepAlive`). On restart it reconciles
  any stale tunnel state from its journal.
- You install the helper only once. If you rebuild the helper binary, run
  **Install Helper (admin)...** again to replace it.

Terminal alternative (owner-run, not for agents): `scripts/install-helper.sh`
as your normal user installs via interactive `sudo`; `scripts/install-helper.sh
--uninstall` removes the service and fixed files.

## Menu items

- **Install Helper (admin)...** — one-time administrator install/update of the
  root helper LaunchDaemon (see above).
- **Import .conf...** — pick an AmneziaWG Premium `.conf` file. The profile is
  validated and stored in the macOS Keychain. Bad configs show an error without
  revealing secrets; config text and keys are never logged.
- **Profiles** — submenu to switch the active profile or remove a saved
  profile (removing deletes it from the Keychain).
- **Connect / Disconnect** — send `connect` / `disconnect` to the helper over
  the Unix socket. When connected the helper creates the `utun` interface,
  applies routes and DNS, and runs the VPN; Disconnect removes them and
  restores the network.
- **Split tunneling** — submenu:
  - **Full tunnel** — all traffic matching the config's `AllowedIPs` goes
    through the VPN, as written in the config.
  - **Only my addresses (from .txt file)...** — pick a text file with one IP
    or `IP/prefix` per line (for example `192.168.1.0/24`). Only those
    addresses go through the VPN; everything else goes direct. IPs and subnets
    only (no domains).
- **Status icon and traffic** — the icon shows the current state
  (disconnected / connecting / connected), and the menu shows status plus
  in/out traffic counters reported by the helper.
- **Quit** — disconnects the active tunnel (if connected) and exits, so the
  network is restored.

## Profiles, preferences and Keychain

- Profiles (the full `.conf` text, including keys) are stored in the macOS
  Keychain. Only this app reads them.
- Non-secret preferences (such as the selected profile and split-tunneling
  choices) are stored separately as ordinary preferences; no keys or config
  text go there.
- The app is signed with a stable local Apple Development identity, so
  rebuilding it at the same path keeps the same Keychain designated
  requirement and does not trigger a password prompt. If that identity is
  missing the build fails; `AMNEZIARS_SIGN_ADHOC=1` is an explicit
  development-only fallback that does cause prompts after rebuilds.
- Profiles use Keychain service `dev.amneziars.menubar.profiles.v2` and
  `prefs.json` has `storage_version: 2`. On the first launch after upgrading
  from an older ad-hoc build, the old profile names are cleared without
  reading the old Keychain items and the menu shows **Re-import your .conf
  once (Keychain storage upgraded)**. Re-import the `.conf` once; old
  `dev.amneziars.menubar.profiles` items are left orphaned and can optionally
  be removed in Keychain Access. See `docs/KEYCHAIN.md`.
- The helper log `/var/log/amneziars-helper.log` is root-only (`0640`) and
  records state, counters and error kinds only — never keys, config contents
  or endpoint credentials.

## How traffic works now

While connected, the helper is the only component that touches the tunnel.
It sets system routes and DNS, so **every** app goes through the VPN
automatically — browsers, terminal programs (`curl`, `opencode`, ...), and
anything else. There is nothing to export in `~/.zshrc` and no per-app proxy
setting to configure.

Quick checks while connected:

```bash
curl --noproxy '*' https://ifconfig.me   # should show the Amnezia server IP
ping -c 3 1.1.1.1
scutil --dns | head -n 20
```

After Disconnect or Quit, `ifconfig.me` shows your normal home IP again and
the routes/DNS are restored.

## Honest limits

- **Sleep/wake recovery:** the helper listens for macOS sleep/wake events via
  IOKit and automatically stops and restarts the active tunnel with the same
  config after wake: one attempt about 1.5 s after wake plus up to 3 retries.
  This
  depends on the network being ready after wake; if the network is not ready,
  use Disconnect then Connect. There is no automatic Wi-Fi/Ethernet switch
  recovery guarantee while the Mac is awake yet.
- **IPv6 is supported:** IPv6 `Endpoint`, IPv6
  interface addresses, IPv6 `AllowedIPs` routes and IPv6 DNS are handled. On an
  IPv6-only network, connectivity still depends on the network's IPv6 default
  route/DNS and a reachable IPv6 endpoint; verify traffic if you use one.
- **DNS is applied with fixed-argv `/usr/sbin/networksetup`** (no shell
  interpolation), not native `SCDynamicStore` APIs; restoration is best effort.
- **Helper crash recovery:** launchd restarts the helper (`KeepAlive`) and the
  helper's journal reconciles stale utun/routes/DNS state on startup. The
  active VPN session itself drops on a crash and must be reconnected from the
  app. If the network still looks broken after a hard crash and launchd does
  not recover it, reboot the Mac rather than hand-editing routes.
- **Split tunneling is address-based only:** IPs and `IP/prefix` subnets from
  a `.txt` file; no domain names and no per-app routing.
- **Not notarized / no Developer ID:** this is a locally signed build for your
  own Mac only. On another Mac you must rebuild it with an identity available
  there, and Gatekeeper may require right-click Open or System Settings →
  Privacy & Security → Open Anyway. A different identity or Mac may trigger a
  Keychain prompt and require re-importing the `.conf` once (see
  `docs/KEYCHAIN.md`). It is not suitable for distribution, and `SMAppService`
  packaging is not used.
- Multiple simultaneous tunnels are not supported.

## Troubleshooting

- **Install Helper fails with "helper binary not found"** — build the helper
  first: `cargo build --release --manifest-path utun-proto/Cargo.toml`.
- **App cannot connect to the helper** — check the service and socket:
  `launchctl print system/dev.amneziars.helper` and
  `ls -l /var/run/amneziars-helper.sock`; then run
  `scripts/install-helper.sh --uninstall` and reinstall from the app.
- **Keychain password prompt / old profiles after update** — see
  `docs/KEYCHAIN.md`. Re-import your `.conf` once after the storage upgrade;
  ensure builds use the stable identity, not ad-hoc.
- **Helper log** — `/var/log/amneziars-helper.log` (root-only; use `sudo tail`
  from your terminal if needed). It never contains keys or config text.
- **CLI diagnostics** — prefer the canonical CLI (full reference:
  `docs/CLI.md`): `amnezia doctor`, `amnezia --json status`,
  `amnezia helper status`. The menu bar and the CLI share one service
  layer, so CLI profile/split changes appear here immediately. For raw
  IPC probing only: `utun-proto/target/release/utun-ctl ping|status|stats|connect <path>|disconnect`.
