# Update: IPv6 support and sleep/wake recovery

This report covers what was changed for IPv6 and macOS sleep/wake recovery in
the root helper (`utun-proto`), what was actually verified without root, and
what still needs an owner-run check on a live helper with a real tunnel.

Scope note: no files under `app/` were changed for this work. No agent ran
`sudo`, changed system network settings, installed anything, or read/printed
real `.conf` files. Tests used synthetic configs only.

## 1. What IPv6 support now covers

### Config validation (`utun-proto/src/config.rs`)

- **Bracketed IPv6 endpoints are accepted**: `Endpoint = [2001:db8::10]:51820`.
- **Unbracketed IPv6, bad brackets, missing/zero/out-of-range ports, and
  whitespace/control characters are rejected** with value-free errors (the
  rejected value is not echoed).
- Hostname and IPv4 `host:port` endpoints keep working as before.
- IPv6 interface `Address`, `DNS`, and `AllowedIPs` values are validated as
  before (unchanged, covered by tests).

### Routing and interface setup (`utun-proto/src/netcfg.rs`)

- **Family-aware default route lookup**:
  - IPv4: `/sbin/route -n get default` (unchanged).
  - IPv6: `/sbin/route -n get -inet6 default` (new). A missing IPv6 default
    route returns a clear error when an IPv6 endpoint needs it.
- **IPv6 default-route parsing** handles global gateways, scoped link-local
  gateways like `fe80::1%en0`, and `link#N` interface routes; malformed
  gateways/scopes/interfaces are rejected.
- **IPv6 endpoint exclusion route** (so VPN traffic to the server does not
  loop into the tunnel):
  - Global IPv6 gateway: `route -n add -inet6 -host <ip> -gateway <gw>`.
  - Scoped link-local gateway gets `%scope` (or falls back to the route
    interface), and `link#N` uses `-interface <ifname>`.
  - The delete command mirrors the add command exactly and is recorded in the
    crash-recovery journal for cleanup.
  - IPv4 endpoint route argv is preserved byte-for-byte.
- **Default route family follows the endpoint**: an IPv6 endpoint requires an
  IPv6 default route; an IPv4 endpoint uses IPv4. The interface used for DNS
  prefers the IPv4 default route interface and falls back to the IPv6 one.
- **IPv6 interface addresses** (`SIOCAIFADDR_IN6`) were already applied and
  remain in place.
- **IPv6 AllowedIPs routes** already used `-inet6` on add and delete; this was
  confirmed and wrapped in pure route builders with tests. Full-tunnel IPv6
  (`::/0`) is split into `::/1` and `8000::/1`; this works for IPv6 CIDR
  overrides as well as the config's own AllowedIPs.
- **Split-tunnel override with IPv6 CIDRs** (from the app's split-tunnel
  setting) is passed through the same permitted-path logic and generates
  `-inet6` add/delete routes.
- All route commands still use fixed argv with no shell, and interfaces/IPs
  are validated before building commands.

### Engine / DNS

- The vendored engine (`vendor/amneziawg-rs`) already parses bracketed IPv6
  endpoints via `SocketAddr` and already has separate IPv4/IPv6 UDP socket
  groups, selecting the send socket by destination family. **No vendor file
  was changed.**
- IPv6 DNS application/restoration goes through the existing fixed-argv
  `/usr/sbin/networksetup` path; the format and validation are unchanged and
  IPv6 DNS servers are accepted by config validation.

### Known IPv6 limits / gaps

- **Vendored engine residual risk (unpatched):** in
  `vendor/amneziawg-rs/src/core/node.rs`, `create_reuseport_socket_groups`
  ignores IPv6 socket creation failure when IPv4 succeeds. If the host has no
  usable IPv6 socket, the IPv6 socket list can be empty and IPv6 sends are
  silently dropped instead of failing the connect. This only matters on hosts
  where IPv6 socket creation fails while IPv4 works; it was left unpatched to
  avoid unnecessary vendor edits.
- **Unscoped link-local endpoint literals:** a bracketed link-local endpoint
  such as `[fe80::1]:51820` (no `%scope`) passes config validation, but a
  link-local IPv6 endpoint needs a scope/interface to be routable. Scoped
  literals (`%`) are rejected. Such an endpoint will likely fail at connect or
  route time; use a global IPv6 address or a hostname.
- **IPv6-only networks** depend on the network providing an IPv6 default
  route, gateway, and DNS; there is no IPv6-specific fallback if those are
  missing.

## 2. What sleep/wake recovery now does

### Power observer (`utun-proto/src/power.rs`)

- Registers for macOS system power notifications with raw IOKit/CoreFoundation
  FFI (`IORegisterForSystemPower`) on a dedicated thread running a
  `CFRunLoop`.
- On `kIOMessageCanSystemSleep` and `kIOMessageSystemWillSleep`, it immediately
  acknowledges with `IOAllowPowerChange(root_port, arg)` so macOS does not wait
  on the helper, and forwards a Sleep event.
- On `kIOMessageSystemHasPoweredOn` (wake), it forwards a Wake event.
- On drop, it deregisters (`IODeregisterForSystemPower`), stops the run loop,
  and joins the thread.
- If IOKit registration fails, the helper logs a generic message and continues
  running without power recovery (normal connect/disconnect still works).

### Automatic reconnect (`utun-proto/src/power.rs`, `utun-proto/src/bin/utun-helper.rs`)

- Both helper modes (`serve` for the menubar app and `run` for CLI use) start
  the power observer.
- While connected, the helper keeps the raw config and connect options in a
  `SecretConfig` / `ActiveSession` wrapper: redacted `Debug`, not serializable
  or cloneable, and wiped on drop/stop.
- On **Wake**, if a tunnel was active:
  1. The old tunnel is stopped: engine shutdown, netcfg cleanup (routes and
     DNS restore), utun close.
  2. The helper waits a short settle delay (1.5 s) for the network to come
     back.
  3. The saved config is revalidated (no network calls, no secret logging) and
     the same AllowedIPs / DNS / route options are reapplied.
  4. The tunnel is restarted with up to 3 retries, using 1 s, 3 s, and 5 s
     backoff delays.
- While reconnecting, the reported status is `connecting` (wire-compatible
  with the app); new connect requests are rejected during this window.
- On success, state and interface name are updated (the utun interface number
  may change after sleep). On final failure, state returns to disconnected and
  the saved secret is wiped.
- **Cancellation:** SIGTERM/SIGINT and an IPC-driven disconnect abort the
  reconnect wait promptly; a generation counter prevents a stale reconnect loop
  from overwriting a newer state.
- Logs are generic and never include keys, config text, or endpoint values.

### Known sleep/wake limits / gaps

- If the network is not actually ready after wake (slow Wi-Fi, captive portal,
  VPN server unreachable), all 3 retries may fail and the helper ends
  disconnected; the user must click Disconnect/Connect (or Connect) once the
  network is up. There is no connectivity probe before retrying beyond the
  fixed delays.
- Changing Wi-Fi/Ethernet while the Mac is awake is still not auto-recovered.
- **Wake cleanup error detail:** route/DNS cleanup failures during the wake
  stop are not surfaced in detail (only generic logging/state); inspect the
  helper log if a post-wake route or DNS leftover is suspected.
- **Post-wake journal/DNS state:** a wake reconnect stops the old tunnel and
  restarts it. If cleanup fails partway (e.g. DNS restore fails because the
  network is down at that moment), the restarted tunnel's own DNS/route state
  may not match the pre-sleep state, and the journal may hold entries from the
  failed cleanup. This is best-effort, like the existing crash-recovery path.
- **Invalid-UTF-8 config bytes on IPC error:** if a config payload over IPC is
  not valid UTF-8, the error path does not zeroize the received byte buffer.
- Real sleep/wake timing and post-wake network readiness cannot be tested
  without root and an actual OS sleep; the retry policy and state machine were
  unit-tested with pure helpers.

## 3. Verification status

Verified by the implementation and verification phases, on macOS 26.7.3 arm64,
rustc 1.98, non-root uid 501 (no sudo, no system network changes, synthetic
fixtures only, cleaned up):

- `cargo test --manifest-path utun-proto/Cargo.toml` — PASS (56 tests:
  config 25, ipc 8, journal 9, netcfg 3, power 11; 0 failed).
- `cargo build --manifest-path utun-proto/Cargo.toml` — PASS (pre-existing
  vendor dead-code warnings only).
- `cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib
  --no-default-features --features amnezia` — PASS (15 tests).
- `cargo build --manifest-path app/Cargo.toml` — PASS.
- `./app/make-app.sh` — PASS (release app + helper built and app bundle
  regenerated/verified).
- `bash -n scripts/*.sh` — PASS.
- `scripts/check_no_secrets.sh` — PASS (no suspicious secret-logging patterns
  in 19 files).
- `plutil -lint helper/launchd/dev.amneziars.helper.plist` — PASS.
- Helper binary links IOKit and CoreFoundation and resolves
  `_IORegisterForSystemPower`, `_IODeregisterForSystemPower`,
  `_IOAllowPowerChange`, `_CFRunLoopRunInMode`, `_CFRunLoopStop`, and
  `_kCFRunLoopDefaultMode`.
- Synthetic config checks with fake keys (deleted afterward):
  - IPv4 endpoint config: validation OK, sanitized summary.
  - IPv6 endpoint `[2001:db8::10]:51820` with IPv6 Address/AllowedIPs/DNS:
    validation OK, sanitized summary shows the IPv6 endpoint and counts.
  - Unbracketed IPv6 endpoint and out-of-range port: rejected with a
    value-free error.
  - No synthetic secret values appeared in any output.
  - Running the release helper with a synthetic IPv6 config as non-root fails
    cleanly at utun creation with a clear root-privileges message.

Not verified without root / real infrastructure (owner-run):

- Real OS sleep/wake notification delivery and post-wake network readiness.
- Real root-launched helper reconnect: status `connected` -> `connecting` ->
  `connected`, new utun interface assignment, routes/DNS restored.
- SIGTERM/SIGINT during a real reconnect: clean exit, route/DNS cleanup, no
  lingering utun or journal entries, no secret logged.
- Actual macOS acceptance of the IPv6 route commands, especially:
  - `route -n add/delete -inet6 -host <ip> -gateway fe80::...%en0` (scoped
    link-local gateway with `%scope`).
  - `route -n add/delete -inet6 -net <cidr> -interface utunN` (CIDR with
    `-net`).
- Live IPv6 interface address assignment (`SIOCAIFADDR_IN6`), IPv6 endpoint
  UDP handshake/data, and IPv6 DNS application/restoration via `networksetup`.
- Journal replay cleanup of IPv6 routes on a live system.
- A real IPv6 server endpoint.

A static review also found the open items listed in section 1 and 2 above
(vendor IPv6 socket silent failure, stale "pending in this checkout" wording
in `docs/UTUN_PROTO.md` and `docs/MENUBAR.md`, wake-path cleanup error detail,
unscoped link-local endpoint validation, invalid-UTF-8 IPC error buffer wipe).
No code fixes for those were included in this report phase.

## 4. Owner steps (manual check)

The installed LaunchDaemon helper is a separate binary from the app, so the
new helper must be rebuilt and reinstalled for these changes to take effect.

1. Build everything and regenerate the app:
   `./app/make-app.sh`
2. If the helper is already installed, **reinstall it** so the new binary is
   used: open the menubar app and use the menu item **Install Helper
   (admin)...** (approve the macOS admin prompt). This is required — the old
   helper binary does not have the IPv6 or sleep/wake changes.
3. Import your `.conf` profile in the app and click **Connect**. Confirm the
   status icon shows connected.
4. Verify normal connectivity:
   `curl --noproxy '*' https://ifconfig.me`
   should show the Amnezia server IP.
5. If your server/profile has IPv6, verify IPv6:
   - `curl -6 --noproxy '*' https://ifconfig.co` — should succeed and show the
     server's IPv6 address (or your expected IPv6 exit).
   - `scutil --dns` — check the DNS resolvers look as expected (the VPN DNS
     should be applied while connected).
   - Optionally check routes with `netstat -rn -f inet6` to confirm the
     endpoint exclusion route and IPv6 AllowedIPs routes are present.
6. Test sleep/wake:
   - With the tunnel connected, close the lid (or put the Mac to sleep) for
     1–2 minutes.
   - Wake the Mac, wait a few seconds (the helper waits ~1.5 s after wake, then
     retries up to 3 times with 1 s / 3 s / 5 s delays).
   - Check that the status icon returns to **connected** and
     `curl --noproxy '*' https://ifconfig.me` again shows the server IP.
   - If it does not return to connected, click **Disconnect** then **Connect**
     once the network is up.
7. Optional extra checks (owner-run, may require looking at
   `/var/log/amneziars-helper.log`):
   - Disconnect before sleeping, then wake: it should stay disconnected.
   - Start a connection, then during reconnect (or right at sleep) send
     SIGTERM to the helper / stop the LaunchDaemon with
     `sudo launchctl bootout system/dev.amneziars.helper` (owner-run only):
     verify clean exit and no leftover routes/DNS.
   - If IPv6 route commands fail, note the exact failing argv from the helper
     log (no secrets are logged) so the scoped-gateway or `-net <cidr>` mode
     can be adjusted.

## 5. Self-critique: unverified assumptions and honest status

- **IOKit timing is untested on real hardware.** Unit tests cover constants,
  the retry policy, cancellation, zeroization, and redaction, not real macOS
  power notification ordering. If `WillSleep`/`HasPoweredOn` arrive in a
  different order or multiple times, the state machine is designed to be
  idempotent but this has not been observed live.
- **Scoped link-local gateway syntax is assumed.** The builder emits
  `-gateway fe80::...%en0` for IPv6 link-local gateways. macOS usually
  accepts `%scope` on route gateways, but this was not confirmed with a root
  `route` run. If rejected, the fallback is to use the route interface or a
  different argv form; that is the first thing to check if IPv6 fails live.
- **`-net <cidr> -interface utunN` is assumed accepted for IPv6.** Existing
  IPv4 behavior uses this shape; whether macOS's IPv6 route path accepts a
  `/prefix` with `-net` (versus needing a netmask or host form) is unverified.
  The generated delete argv mirrors add, so any add syntax fix must be
  reflected in delete too.
- **Wake reconnect success depends on network readiness.** The fixed 1.5 s
  settle plus 1/3/5 s retries are a heuristic, not a readiness probe. Real Macs
  with slow Wi-Fi after wake may still end disconnected and require a manual
  Connect.
- **DNS restore is best-effort.** `networksetup` calls can fail if the network
  service is unavailable right after wake; the journal records cleanup, but no
  live test confirmed restoration in that failure mode.
- **Vendor IPv6 socket behavior remains a risk.** Because no vendor patch was
  made, an IPv6 endpoint on a host where IPv6 UDP socket creation fails will
  not fail fast; it may silently drop IPv6 packets. This is unlikely on a
  normal IPv6-capable Mac but is not fixed.
- **Docs wording is stale in two files.** `docs/UTUN_PROTO.md` and
  `docs/MENUBAR.md` still say the IPv6 and sleep/wake features are "pending in
  this checkout" even though the code now exists. Those docs were written in
  an earlier phase and were not updated in this report phase. Treat the
  behavior described here as current, and update those two "pending" notes as
  a small follow-up.
- **No live end-to-end tunnel test was possible under the constraints.** All
  routing, DNS, IPv6 endpoint UDP, and sleep/wake behavior beyond unit tests
  and build/link checks remains owner-verified only.
