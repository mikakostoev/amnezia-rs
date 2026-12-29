# utun prototype — run and install the root helper

Status: **built, validated, and live-tested successfully by the owner** with a
real Premium `.conf`: `utun4` created, `0/1` + `128/1` routes via `utun4`,
the endpoint bypassed via `en0`, DNS applied, IP changed, ping/DNS worked, and
Ctrl-C restored the network. The production menubar app (`AmneziaRust.app`,
see `docs/MENUBAR.md`) is a thin client that talks only to the helper over the
Unix socket IPC (no Network Extension, no proxy, no embedded engine); it
installs the helper via `scripts/install-helper.sh --as-root --allowed-uid UID`.

History: the Network Extension route was abandoned because a free Apple
Personal Team cannot get the `packet-tunnel-provider-systemextension`
entitlement (a paid Apple Developer Program is required; see
`docs/SYSTEM_TUNNEL_NOTES.md`). The new architecture is:

- a user-session Rust menubar/client (`AmneziaRust.app`, which talks to the
  helper only over the Unix socket; see `docs/MENUBAR.md`),
- a root Rust LaunchDaemon helper,
- a macOS `utun` interface created through the `PF_SYSTEM` control socket,
- the vendored engine `vendor/amneziawg-rs` (`nblib_awg`, feature `amnezia`).

## 1. What the prototype does

Expected paths (owned by the `utun-proto` crate task):

- binary: `utun-proto/target/release/utun-helper`
- fixed control socket: `/var/run/amneziars-helper.sock`

The helper has two modes:

- **One-shot test:** `utun-helper run <config-path>` reads the config itself
  (as root), creates a `utun` interface, runs the AmneziaWG engine, applies
  routes/DNS, and cleans up on Ctrl-C/SIGTERM.
- **Daemon mode:** `utun-helper serve --socket /var/run/amneziars-helper.sock
  --allowed-uid <your-uid>` listens on the Unix socket and serves only the
  fixed IPC operations (`PING`, `STATUS`, `CONNECT`, `DISCONNECT`, `STATS`).

If `utun-proto/` is missing from the repo, that crate has not been merged/built
yet; the scripts below will stop with a clear error and change nothing.

## 2. Prerequisites

- macOS arm64 (tested target: macOS 26.7.3 arm64; the plist installer itself
  works on macOS 12+).
- Rust toolchain (`cargo`, `rustc`) to build `utun-proto`.
- Xcode Command Line Tools (CLT) are not needed to install or run the helper,
  and no Xcode project is required; only Rust/cargo is needed to build
  `utun-proto` (the build uses the working linker Rust already uses on this
  machine).
- One AmneziaWG `.conf` file on your disk. Do not paste its contents into
  chat, logs, issues or commits.

## 3. One-command live prototype test

From the repo root, as your normal user (the script calls `sudo` itself and
will prompt for your password in the terminal):

```bash
scripts/run-utun-proto.sh ~/path/to/premium.conf
```

What the script does:

1. Builds `utun-proto` in release mode (`cargo build --release`).
2. Checks that the config path exists, is a regular readable non-empty file,
   and converts it to an absolute path.
3. Prints what will happen, then runs exactly:

   ```bash
   sudo ./utun-proto/target/release/utun-helper run <config-path>
   ```

The script never reads, copies, stores or prints the config contents; only
the path is passed to the helper. It is not run as root itself (refuses if
started via `sudo`), creates no background service and creates no sudoers
entry.

## 4. Verify while it is running (second terminal)

Expected behavior: all Mac traffic goes through the VPN tunnel until the
helper exits.

```bash
# Must show the Amnezia server's IP, not your home IP:
curl --noproxy '*' https://ifconfig.me

# Basic connectivity through the tunnel:
ping -c 3 1.1.1.1

# DNS should list the tunnel's resolver(s) from the config near the top:
scutil --dns | head -n 20
```

Notes:

- `--noproxy '*'` keeps any ambient `http_proxy`/`socks_proxy` environment
  variables out of the curl test; it does not bypass the system tunnel.
- If `curl` still shows your home IP, the tunnel is not carrying traffic yet:
  record the helper's terminal output/error and stop it with Ctrl-C.
- If `curl` works but DNS looks wrong, record `scutil --dns | head -n 20`
  before stopping; DNS may not be applied yet in this prototype.

## 5. Stop and verify the network is restored

Press **Ctrl-C** in the terminal running the helper. The helper should remove
its routes, DNS settings and `utun` interface before exiting.

Then verify:

```bash
curl --noproxy '*' https://ifconfig.me      # your normal home IP again
route -n get default                        # normal default interface/gateway
ifconfig -l | tr ' ' '\n' | grep '^utun'    # no leftover utun from this run
scutil --dns | head -n 20                   # normal DNS resolvers
```

If the helper was hard-killed (`kill -9`, crash) and networking is still
broken, do not improvise route commands: restart the Mac to clear kernel
routes/DNS state, then rerun the one-shot test to see whether the helper
recovers. This full recovery path has **not** been tested live yet.

## 6. Daemon + ctl mode

### Install the root LaunchDaemon helper

**From the production app (recommended):** click **Install Helper (admin)...**
in `AmneziaRust.app`. The app runs the explicit root mode through the macOS
administrator prompt:

```text
scripts/install-helper.sh --as-root --allowed-uid <your-uid>
```

In `--as-root` mode the script requires euid 0 and a valid nonzero
`--allowed-uid`; it performs the same fixed-path install without calling
`sudo`, reads the helper binary only from
`utun-proto/target/release/utun-helper`, and exits with a clear error without
changing anything if run as a non-root user. It stops any existing service,
installs the binary/plist/log, bootstraps the LaunchDaemon (falling back to
`load -w`), and kickstarts the service.

**From a terminal (normal user mode):** run as your normal user (not with
`sudo`; the script calls `sudo` for each privileged step):

```bash
scripts/install-helper.sh
```

The script validates the environment first, then installs fixed root-owned
paths:

| Path | Owner / mode |
|---|---|
| `/usr/local/libexec/amneziars-helper` | `root:wheel` `0755` |
| `/Library/LaunchDaemons/dev.amneziars.helper.plist` | `root:wheel` `0644` |
| `/var/log/amneziars-helper.log` | `root:wheel` `0640` |
| `/var/run/amneziars-helper.sock` | created by helper, mode `0600`, chowned to the allowed uid (so that user's client can connect; `/var/run` itself stays root-owned) |

The plist is template `helper/launchd/dev.amneziars.helper.plist`; the
`<ALLOWED_UID>` placeholder is replaced with your numeric uid. `ProgramArguments`
is fixed:

```text
/usr/local/libexec/amneziars-helper serve --socket /var/run/amneziars-helper.sock --allowed-uid <your-uid>
```

`RunAtLoad` and `KeepAlive` are both true, so launchd restarts the helper
after a crash; on startup the helper's journal reconciles stale
interface/routes/DNS state. The script stops any existing service, copies the
binary from `utun-proto/target/release/utun-helper` (normal user mode also
accepts `HELPER_BIN=...` or `helper/target/release/amneziars-helper`), installs
the plist, then runs:

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.amneziars.helper.plist
```

If `bootstrap` fails it falls back to `sudo launchctl load -w <plist>`, then
runs `launchctl kickstart -k system/dev.amneziars.helper`.

In the production app the helper is reached only through the fixed Unix socket
IPC (`/var/run/amneziars-helper.sock`); the app has no embedded engine and no
SOCKS/system-proxy fallback. `utun-ctl` below remains available for terminal
diagnostics.

### macOS 13+ SMAppService note

The script uses the plist-based LaunchDaemon fallback. `SMAppService` for a
LaunchDaemon (macOS 13+) needs the plist/executable inside a code-signed app
bundle; Apple requires apps containing LaunchDaemons to be signed with a
Developer ID and notarized. Ad-hoc or free Personal Team signing is not
sufficient (and the free team already refused Network Extensions). Do not
assume `SMAppService` works until a signed/notarized bundle exists and is
tested by the owner.

### Use ctl (built with the prototype)

CLI path: `utun-proto/target/release/utun-ctl`.

```bash
utun-proto/target/release/utun-ctl ping
utun-proto/target/release/utun-ctl status
utun-proto/target/release/utun-ctl stats
utun-proto/target/release/utun-ctl connect ~/path/to/premium.conf
utun-proto/target/release/utun-ctl disconnect
```

If the client crate is not built yet, you can still check the daemon and
socket with read-only commands:

```bash
launchctl print system/dev.amneziars.helper
ls -l /var/run/amneziars-helper.sock
sudo tail -n 50 /var/log/amneziars-helper.log
```

For a foreground daemon without installing anything (owner terminal):

```bash
sudo ./utun-proto/target/release/utun-helper serve \
  --socket /var/run/amneziars-helper.sock --allowed-uid "$(id -u)"
```

Stop a foreground daemon with Ctrl-C and verify cleanup as in section 5.

### Uninstall

```bash
scripts/install-helper.sh --uninstall
```

This runs `sudo launchctl bootout system/dev.amneziars.helper` (with legacy
`unload -w` fallback) and removes only the fixed paths listed above. It does
not use wildcards and does not remove `/usr/local/libexec`.

## 7. Security properties

- **Fixed IPC surface:** newline-delimited JSON over the Unix socket with
  only `ping`, `status`, `connect`, `disconnect`, `stats` operations
  (`connect` carries the `.conf` text as base64; max 4 MiB line, max 64 KiB
  config). There is no generic command, file path, route, `exec` or
  environment operation in the protocol; unknown JSON fields/ops are rejected.
- **UID check:** the helper creates the socket with mode `0600`, chowns it to
  `--allowed-uid`, refuses a symlinked or group/world-writable parent
  directory, and checks peer credentials (`getpeereid`) against
  `--allowed-uid`; root uid is rejected as a client. It also requires root
  and sets `umask 077` + `RLIMIT_CORE=0`. Additional code-signature pinning is
  planned before distribution beyond this Mac.
- **No shell interpolation:** the helper does not pass config values, keys or
  paths through a shell. Scripts use fixed paths and quoted variables; no
  `eval`, no `sudoers`/`NOPASSWD`, no world-writable paths or socket dirs.
- **Secrets:** config/keys are held only in helper memory while running, are
  not written to disk, and must never be logged. The helper zeroizes buffers
  and disables core dumps (`RLIMIT_CORE=0` implemented in `harden_process`). `scripts/run-utun-proto.sh`
  never reads or prints config contents; the config path itself appears in the
  process arguments and is visible to your user's process list.
- **Logs:** `/var/log/amneziars-helper.log` is root-only (`0640`) and is for
  state/counters/error kinds only — never keys, config contents or endpoint
  credentials. `scripts/check_no_secrets.sh` statically scans new source and
  scripts for suspicious secret-logging patterns.
- **Honest residual risks:** secrets in memory could still reach swap; the
  helper still has no client code-signature (cdhash) pinning before broader
  distribution; crash/rollback behavior has not been exhaustively live-tested.

## 8. Limits and not implemented yet

### IPv6 and sleep/wake

- **IPv6 support:** IPv6 `Endpoint` addresses and IPv6 interface addresses /
  `AllowedIPs` routes are supported, including the IPv6 endpoint exclusion
  route and IPv6 DNS configuration. The IPv6 endpoint must be reachable through
  the network's IPv6 default route/gateway, and IPv6-only networks depend on
  the network providing working IPv6 routing and DNS; verify connectivity on
  IPv6-only networks before relying on them.
- **Sleep/wake recovery:** the helper listens for macOS sleep/wake
  notifications via IOKit and, after wake, stops and restarts the active tunnel
  with the same config automatically: one attempt ~1.5 s after wake plus up to 3 retries (1 s / 3 s / 5 s backoff, 4 attempts total). If route/DNS cleanup before reconnecting is incomplete, the helper aborts the reconnect and keeps the recovery journal instead of overwriting it. This depends on the
  network being back after wake: if the network is not ready, use
  Disconnect/Connect once it is. Changing Wi-Fi/Ethernet while the Mac is awake
  is not covered by automatic recovery yet.

### Still not implemented yet

- Multiple simultaneous tunnels.
- `SMAppService` packaging (needs signed + notarized app bundle).
- Raw `PF_ROUTE` / `SCDynamicStore` APIs: the prototype uses fixed-argv
  `/sbin/route` and `/usr/sbin/networksetup` calls (no shell) for routes/DNS;
  replacing them with native APIs is next. The crash-recovery journal itself
  is implemented and reconciled on helper startup.
- Engine gaps P3/P4/P5 (KeepaliveTimeout, per-use range sampling, AWG-only
  admit gate): P1 (CPS tags) and P2 (padding clamp) are applied; P3/P4/P5
  remain open and `KeepaliveTimeout` is surfaced as a warning when present.
- Automatic recovery after Wi-Fi/Ethernet changes while the Mac is awake.
- Full client code-signature pinning and production distribution packaging.
- Live verification of rollback/cleanup on crash or hard kill.

## 9. Quick troubleshooting

- `ERROR: missing .../utun-proto/Cargo.toml`: the prototype crate is not
  merged/built yet; nothing was changed.
- `helper binary not found` during install: build `utun-proto` release first,
  or pass `HELPER_BIN=/path/to/binary`.
- `bootstrap` fails: inspect `launchctl print system/dev.amneziars.helper` and
  `/var/log/amneziars-helper.log`; run `scripts/install-helper.sh --uninstall`
  to remove installed files cleanly.
- Config rejected: only line/key/kind errors should be shown, never values.
