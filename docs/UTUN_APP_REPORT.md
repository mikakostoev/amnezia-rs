# AmneziaRust utun app — final report

Status: the menubar app, the root helper, the IPC extensions, the crash
journal and the packaging/install flow are implemented and built. Static
checks, unit/integration tests and the synthetic CLI check pass. The real
tunnel itself was already live-tested successfully through the helper
prototype. What is still left is the **owner-run live GUI and admin-install
test**, because agents must not run sudo, root commands or administrator
prompts.

All dates and tool versions for this work: macOS 26.7.3 arm64, rustc 1.98,
cargo. No real `.conf` file is stored in the repository; no keys, config text
or secrets are printed by the app or helper.

## 1. What now exists

### Menubar app (`app/`, `AmneziaRust.app`)

- A pure thin client of the root helper. It talks only over the Unix socket
  `/var/run/amneziars-helper.sock` (newline-delimited JSON: `ping`, `status`,
  `connect`, `disconnect`).
- Removed: `app/src/tunnel_manager.rs`, `app/app.entitlements`, and all
  Network Extension, SOCKS/system-proxy and embedded-engine code. There is no
  Network Extension, no proxy fallback, no paid Apple Developer account and no
  restricted entitlement.
- English-only menu and messages:
  - status line + traffic counters + state icon (`○`, `◐`, `●`)
  - **Import .conf...**
  - **Profiles** submenu (select a profile, remove current profile)
  - **Connect / Disconnect**
  - **Split tunneling** submenu: **Full tunnel** and **Only my addresses (from
    .txt file)...**
  - **Install Helper (admin)...**
  - **Quit** (disconnects the active tunnel before exiting)
- **Keychain profiles:** full `.conf` text is stored in the macOS Keychain
  (`security-framework`, generic password; service
  `dev.amneziars.menubar.profiles`, account = profile name). Multiple profiles
  are supported. Removing a profile deletes it from the Keychain.
- **Non-secret preferences:** `~/Library/Application Support/AmneziaRust/prefs.json`
  stores only profile names, the selected name and split-tunneling CIDRs. No
  config text or keys are stored there. Writes are atomic.
- **Split tunneling:**
  - Full tunnel sends only the config's own `AllowedIPs` (normal behavior).
  - Custom mode reads a `.txt` file with one IP or `IP/prefix` per line,
    normalizes them, and sends `allowed_ips` plus `apply_dns: false` to the
    helper. Only those addresses are routed through the VPN; the helper does
    not replace system DNS in this mode. IPs/subnets only — no domains, no
    per-app routing.
- **Admin install:** the app runs `/usr/bin/osascript -e 'do shell script ...
  with administrator privileges'` with a fixed-argv command:
  `/bin/bash <repo>/scripts/install-helper.sh --as-root --allowed-uid <uid>`.
  The shell path is single-quoted and the AppleScript string is escaped;
  control characters are rejected. The app locates the repo root from its
  bundle path (`AmneziaRust.app/Contents/MacOS/amnezia-menubar`), so keep the
  built bundle at the repo root for the admin install button to work.
- Ad-hoc signed, `LSUIElement` (menu-bar only, no Dock icon), bundle id
  `dev.amneziars.menubar`, minimum macOS 12.0, arm64, no entitlements and no
  hardened runtime.
- CLI check mode: `amnezia-menubar /path/to/file.conf` validates a config and
  prints a safe summary (no keys, no config text).

### Root helper (`utun-proto/`)

- `utun-helper serve --socket /var/run/amneziars-helper.sock --allowed-uid <uid>`
  runs as root via launchd, creates a `utun` interface, applies routes and DNS
  with fixed-argv system tools, runs the AmneziaWG engine, and accepts IPC
  only from the allowed uid. The socket is mode `0600` and owned by that uid.
- **IPC request extensions** (kept `deny_unknown_fields`, new fields optional
  with serde defaults):
  - `allowed_ips: Option<Vec<String>>` — replaces the config's AllowedIPs
    before network configuration and engine start. Entries must be CIDRs
    (bare IPs and whitespace are rejected); errors name only the key/index and
    never echo input values.
  - `apply_dns: Option<bool>` — `false` skips helper DNS changes (`--skip-dns`
    behavior on the CLI is unchanged).
- **Crash-recovery journal:** `/var/run/amneziars-helper/state.json` (directory
  `0700`, file `0600`, atomic write, symlink/owner/mode checks, structured
  validation). It records only non-secret state: interface name, route
  deletion argv arrays and original DNS snapshot. It is written after network
  configuration succeeds and removed after clean cleanup; it is retained if
  cleanup is incomplete. On helper startup, before binding the socket, stale
  state is replayed in reverse using fixed programs (`/sbin/route`,
  `/usr/sbin/networksetup`) with an injectable runner for tests. Invalid
  journal state is discarded safely.
- **Status semantics:** the helper reports `connected` before the handshake;
  the app shows "Connecting..." until `handshake_age_s >= 0`.
- **launchd:** `helper/launchd/dev.amneziars.helper.plist` has `RunAtLoad=true`,
  `KeepAlive=true`, fixed program arguments and an `<ALLOWED_UID>` placeholder
  rendered by the installer. The helper does not log keys/config text.

### Install flow and packaging (`scripts/`, `helper/`)

- `scripts/install-helper.sh` has two modes:
  - Normal user mode: interactive `sudo`, installs fixed paths.
  - `--as-root --allowed-uid UID` (used by the app's admin prompt): requires
    euid 0 and a nonzero numeric allowed uid, calls **no** sudo, ignores
    `HELPER_BIN`, and installs only the fixed repo build
    (`utun-proto/target/release/utun-helper`) to fixed paths.
  - Fixed installed paths: `/usr/local/libexec/amneziars-helper`
    (`root:wheel 0755`), `/Library/LaunchDaemons/dev.amneziars.helper.plist`
    (`root:wheel 0644`), log `/var/log/amneziars-helper.log`
    (`root:wheel 0640`). It reloads/bootstraps the daemon.
  - `--uninstall` remains available (owner-run).
- `app/make-app.sh` builds release app + helper binaries, assembles and
  ad-hoc signs `AmneziaRust.app`, and verifies the signature.
- `scripts/check_no_secrets.sh` scans the app crate too (18 files) and passes.
- Obsolete `tunnel/` and `tunnel-core/` directories were deleted. Docs updated:
  `docs/MENUBAR.md`, `docs/UTUN_PROTO.md`, and a superseded note in
  `docs/SYSTEM_TUNNEL_PLAN.md`.
- Recon/design notes kept: `docs/RECON_KEYCHAIN_APP.md`,
  `docs/RECON_HELPER_IPC.md`.

## 2. Verification status

Passed in this phase (all on disk now):

- `cargo check --manifest-path app/Cargo.toml` → exit 0 (re-checked for this
  report; only 5 pre-existing vendor dead-code warnings).
- `cargo check --manifest-path utun-proto/Cargo.toml` → exit 0 (re-checked;
  same 5 vendor warnings).
- `cargo test --manifest-path utun-proto/Cargo.toml` → 37 passed, 0 failed
  (`config_tests` 20, `ipc_tests` 8, `journal_tests` 9).
- `cargo build --manifest-path utun-proto/Cargo.toml` → exit 0.
- `cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib
  --no-default-features --features amnezia` → 15 passed, 0 failed.
- `cargo build --manifest-path app/Cargo.toml` → exit 0.
- App unit tests: 5/5 passed (AppleScript escaping, split file parser, etc.).
- `./app/make-app.sh` → exit 0; `AmneziaRust.app` regenerated; ad-hoc
  `codesign --verify --strict` OK; no entitlements; arm64.
- `bash -n` on all scripts (including `app/make-app.sh`) → OK.
- `scripts/check_no_secrets.sh` → OK (scanned 18 files).
- `plutil -lint helper/launchd/dev.amneziars.helper.plist` → OK.
- Synthetic `.conf` CLI check against the bundled binary succeeded: valid
  fake config accepted with a sanitized summary (no key material printed); an
  all-zero-key fixture was correctly rejected by strict validation. The
  fixture lived only in `/tmp` and was deleted.
- Static grep: no `NetworkExtension`, `NETunnelProvider`, `NEVPNManager`,
  `TunnelManager`, `start_socks5`, `apply_system_proxy`, `socks`,
  `proxy_settings`, `nblib_awg` or `wireguard` identifiers in `app/src` or
  `app/Cargo.toml`. (The doc comment mentions "Network Extension" as text.)
- `tunnel/` and `tunnel-core/` absent; `app/src` contains only `helper.rs`,
  `keychain.rs`, `main.rs`, `prefs.rs`; `app/src/tunnel_manager.rs` and
  `app/app.entitlements` absent.
- `scripts/install-helper.sh --as-root --allowed-uid 501` as non-root → exit 2
  with a clear refusal message and no files changed. Post-check confirmed no
  `/Library/LaunchDaemons/dev.amneziars.helper.plist`, no
  `/usr/local/libexec/amneziars/`, no `/var/run/amneziars-helper.sock`.
- No `*.conf` files exist in the repo (synthetic fixture only in `/tmp`).
- Prior live helper/prototype test succeeded: `utun4` created, `0/1` + `128/1`
  routes via `utun4`, endpoint bypassed via `en0`, DNS applied, public IP
  changed, ping and DNS worked, Ctrl-C restored the network.

Not run by agents (by design; needs the owner):

- Running the app's **Install Helper (admin)...** path (osascript admin prompt,
  install to `/usr/local/libexec` and `/Library/LaunchDaemons`, launchd
  bootstrap).
- Live root helper under launchd: daemon start/restart, KeepAlive, real crash
  journal recovery.
- Live GUI import/connect/disconnect/quit with a real `.conf`.
- Live custom split-tunneling mode and its DNS behavior.
- Sleep/wake and network-change behavior.

## 3. Owner steps: use the app end-to-end

Run these from the repository root `<repo>`. Keep
`AmneziaRust.app` in the repo root (the admin install button finds the
install script and helper build relative to the app bundle).

1. **Build the app and helper bundle**
   ```bash
   ./app/make-app.sh
   ```
2. **Launch the app**
   ```bash
   open AmneziaRust.app
   ```
   Look for the `○ AWG` icon at the top right; there is no Dock icon and no
   window.
3. **Install the helper once**
   Click the menu bar icon → **Install Helper (admin)...** → enter your Mac
   password once at the macOS prompt. Wait for the "installed" status. If you
   later rebuild the helper binary, click this again to replace it.
4. **Import your config**
   Menu → **Import .conf...** → choose your file (for example `example.conf`). The
   app validates it and saves it in the Keychain; the menu shows
   `Profile: nl - ready | full tunnel`. (You can import more than one profile
   and switch via **Profiles**; switching requires disconnecting first.)
5. **Connect and check traffic**
   Menu → **Connect**. Wait for the solid `● AWG` / `Connected:` line with
   counters. In a terminal:
   ```bash
   curl --noproxy '*' https://ifconfig.me   # should show the VPN server IP
   ping -c 3 1.1.1.1
   curl --noproxy '*' https://example.com   # terminal works with no exports
   ```
   No `http_proxy`, `ALL_PROXY` or `/etc/hosts` changes are needed; routes and
   DNS are system-wide while connected.
6. **Optional: test custom split tunneling**
   Create a temporary text file such as `addresses.txt` containing one IP or
   `IP/prefix` per line, e.g. `192.0.2.0/24`. With the tunnel disconnected
   (or reconnect if active), choose **Split tunneling → Only my addresses
   (from .txt file)...** and pick the file, then **Connect**. Only those
   addresses go through the VPN; the helper does not replace system DNS in
   this mode. Return to **Split tunneling → Full tunnel** and reconnect for
   normal full-tunnel behavior.
7. **Restore the network**
   Menu → **Disconnect** (or **Quit**, which disconnects first). Verify
   `curl --noproxy '*' https://ifconfig.me` shows your normal IP again and
   `scutil --dns` is back to normal.
8. **Sleep/wake caveat**
   There is no automatic sleep/wake or Wi-Fi-change recovery yet. After waking
   or switching networks, check traffic; if the tunnel is stuck, use
   **Disconnect** then **Connect**. If a hard helper crash left networking
   broken and launchd recovery did not fix it, reboot rather than editing
   routes by hand.
9. **Restart persistence**
   Quit and reopen the app: profiles still appear under **Profiles** and the
   last selected profile and split mode are restored from `prefs.json`.
   Because the app is ad-hoc signed, rebuilding it changes its signature and
   macOS may show a one-time Keychain "Allow" prompt when it next reads a
   saved profile.

## 4. Honest blockers and open items

- **Owner live test still required:** the GUI admin install, launchd helper
  service, live GUI connect/disconnect/quit, custom split, and Keychain prompt
  were not exercised by an agent because they require administrator approval.
  The pieces underneath (helper tunnel, IPC, journal) are unit/integration
  tested, and the helper tunnel was live-tested in prototype mode.
- **No sleep/wake or network-change recovery guarantee.** The tunnel may need
  a manual Disconnect/Connect after wake or Wi-Fi change.
- **Helper crash drops the active VPN session.** launchd restarts the helper
  and the startup journal reconciles stale utun/routes/DNS, but you must
  reconnect from the app. Journal recovery is covered by unit tests with an
  injected runner; it has not been crash-tested as root on a live system, and
  DNS restoration by `/usr/sbin/networksetup` is best effort.
- **IPv6 Endpoint unsupported; no IPv6 leak protection.** IPv4 endpoints work;
  IPv6 interface addresses/AllowedIPs routes are configured, but IPv6
  endpoints are rejected.
- **App still has a compile-time engine dependency.** `app/Cargo.toml` depends
  on the `utun-proto` library for config validation and string wiping, and
  that library also contains `engine.rs` / `nblib_awg`. The app source never
  calls the engine, and release dead-stripping leaves no wireguard/noise/socks
  strings in the app binary, but the engine crate is still compiled as a
  transitive dependency. If a strictly engine-free app build is required,
  split config validation/wipe helpers into a lightweight crate or feature-gate
  the engine.
- **Ad-hoc signed, not notarized, not for distribution.** No Developer ID,
  no notarization, no `SMAppService` packaging; rebuild on another Mac and
  expect Gatekeeper right-click/Open or Privacy & Security → Open Anyway.
- **Single tunnel only**, and split tunneling is address/subnet-only (no
  domains, no per-app routing).
- **App admin install is tied to this repo layout.** It needs
  `scripts/install-helper.sh` and
  `utun-proto/target/release/utun-helper` relative to the app bundle at the
  repo root, and the script requires a normal (non-root) user session with a
  nonzero uid.
- **Minor leftovers (non-functional):** stale comments in `app/make-app.sh`
  mention the deleted `tunnel/` directory, and `scripts/verify_tunnel.sh`
  still probes the legacy `dev.amneziars.tunnel` label. Neither breaks the
  new app.
- **Secret hygiene:** the app/helper never print keys or `.conf` text, and the
  no-secrets scanner passes. Do not commit real `.conf` files or paste them
  into issues/logs.

## 5. Self-critique — what is unverified or weak

- **Fully unverified live:** the app's **Install Helper (admin)...** button
  and the `osascript` administrator prompt; launchd install/bootstrap and
  `KeepAlive` restart of the real daemon; live GUI Connect/Disconnect/Quit;
  live custom split-tunneling routing and its skip-DNS behavior; real Keychain
  access prompt after a rebuild; sleep/wake behavior; crash recovery on a real
  root helper crash.
- **Only partially verified:** the helper's journal replay was verified with
  unit tests and an injected command runner, not by killing the root helper
  mid-session. `Make-app`/codesign and script syntax were verified, but the
  installed LaunchDaemon plist rendering happens only during the admin
  install, which agents did not run. The non-root refusal path of
  `--as-root` was verified; the successful root path was not.
- **Known architectural caveat:** the "no embedded engine" goal holds for app
  source and runtime calls, not for compile-time dependencies, because
  `utun-proto` re-exports the engine in the same library crate. This is
  dead-stripped today but could be tightened later.
- **Live tunnel evidence:** the successful live test (`utun4`, routes, DNS, IP
  change, ping/DNS, Ctrl-C restore) was done through the helper prototype
  (`scripts/run-utun-proto.sh` path), not through the finished menubar app. It
  proves the helper/utun/netcfg/engine path; it does not prove the app GUI
  wiring end-to-end, which is why the owner steps above are still required.

## Addendum — IPv6 and sleep/wake documentation update (pending implementation)

This note updates the earlier limits above to match the IPv6 and sleep/wake
work. The implementation was not yet present in this checkout at the time of
writing (`utun-proto/src/power.rs` was absent and IPv6 endpoint exclusion was
still rejected in `utun-proto/src/netcfg.rs`), so treat the behavior below as
expected and pending until the helper changes are merged and verified.

- **IPv6 (pending):** IPv6 `Endpoint` addresses and IPv6 interface addresses /
  `AllowedIPs` routes are supported, including IPv6 endpoint exclusion, IPv6
  default-route lookup and IPv6 DNS. IPv6-only networks still depend on the
  network having working IPv6 routing and DNS and a reachable IPv6 endpoint;
  verify connectivity on IPv6-only networks.
- **Sleep/wake (pending):** the helper listens for macOS sleep/wake
  notifications via IOKit and, after wake, stops and restarts the active tunnel
  with the same config automatically, retrying up to 3 times. Recovery depends
  on the network being back after wake; if it is not ready, use
  Disconnect/Connect. Changing Wi-Fi/Ethernet while awake is not covered by
  automatic recovery yet.
