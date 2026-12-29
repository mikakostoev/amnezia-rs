# Architecture plan — Rust client + root Rust LaunchDaemon helper + macOS `utun`

Status: **PLAN ONLY** (no code written in this step).
Date: 2026-12-29.
Repo: `<repo>`.

Inputs read for this plan:

- `docs/TECHNICAL_AUDIT.md` — engine/fork/parser history, macOS floor 12.0 provisional.
- `docs/SYSTEM_TUNNEL_PLAN.md`, `docs/SYSTEM_TUNNEL_NOTES.md` — Network Extension
  route abandoned: Personal Team cannot obtain a profile with the Network Extensions
  capability (`packet-tunnel-provider-systemextension`); paid Developer Program would be
  required. Existing `app/`, `tunnel/`, `tunnel-core/` remain as-is.
- `docs/AUDIT_UTUN_ROOT.md` — SDK/header facts for `utun` (`PF_SYSTEM`), launchd,
  `SMAppService`, `AF_UNIX` peer validation, ioctl/PF_ROUTE/SCDynamicStore, IOKit power,
  macOS 12 fallback.
- `docs/AUDIT_ENGINES.md` — vendored `nblib_awg` gaps, strict parser rules, exact fork
  patch specs; 16 synthetic tests.
- `docs/AUDIT_AWGTUN.md` — awgtun verdict: reference/oracle only, BSD-3-Clause.
- `docs/AUDIT_AMNEZIA_CLOAK.md` — amnezia-cloak / amneziawg-go verdicts: reference
  facts only; no helper/launchd/routing/DNS/kill-switch architecture to copy.

## 0. Hard constraints (apply to every step below)

- **Never run `sudo`/interactive commands** from agents. Owner-only actions are marked
  **[OWNER]**; agents must not attempt them.
- Never change system network settings (routes, DNS, proxy, interfaces, launchd,
  System Settings) from agent-run commands. Any live privileged verification is
  **[OWNER]**, performed deliberately after the owner approves.
- Never read or print a real `.conf` from disk. All fixtures in the repo are synthetic
  (repeated-byte keys, loopback endpoints). Owner-run end-to-end tests may use the
  owner's real profile via the GUI/CLI without the agent reading or echoing it.
- **No shell interpolation.** No `sh -c`, no `eval`, no client-controlled paths or
  commands. The only permitted subprocess fallback is a feature-gated fixed-argv exec of
  absolute `/sbin/route`/`/sbin/ifconfig` built from typed values (see §5.6), never a
  shell.
- Never log `PrivateKey`, `PresharedKey`, `HeaderProtectionKey`, or raw `.conf` bytes.
  Error strings are line + key name + error kind only.
- Do not delete/rewrite `app/`, `tunnel/`, `tunnel-core/`; new work goes only into new
  dirs (`utun-proto/`, `core/`, `helper/`, `client/`, `gui/`, `packaging/`) plus minimal,
  tested patches to the existing vendored engine `vendor/amneziawg-rs/` (marked modified
  files per Apache-2.0 §4b). Existing `AmneziaRust.app/` build artifact is not touched.

## 1. Final component layout

New workspace root `Cargo.toml` (new file; existing crates stay independent):

```toml
[workspace]
resolver = "2"
members = ["utun-proto", "core", "helper", "client", "gui"]
exclude = ["app", "tunnel-core", "spike", "vendor/amneziawg-rs"]
```

`vendor/amneziawg-rs` stays a path dependency of `core` only
(`nblib_awg = { path = "../vendor/amneziawg-rs", package = "Wireguard-W-RS",
default-features = false, features = ["amnezia"] }`). `client` and `gui` do **not**
depend on the engine (the engine and secrets live only in the helper at runtime).
Before adding root `Cargo.toml`, verify with `cargo metadata --no-deps` that excluded
existing crates still build with their own lockfiles and that the existing
`app/tunnel-core/spike` are unaffected.

```text
utun-proto/                     # shared, engine-free crate (client + helper)
  Cargo.toml
  src/lib.rs                    # protocol version, shared enums, constants
  src/secret.rs                 # SecretBytes/SecretString: zeroize, redacted Debug, no Serialize
  src/frame.rs                  # length-prefixed IPC framing + strict codec primitives
  src/ipc.rs                    # Request/Response/Opcode/ErrorCode types
  src/config/mod.rs             # strict clean-room .conf parser entry point
  src/config/model.rs           # ValidatedInterface/ValidatedPeer/EndpointSpec (typed)
  src/config/parse.rs           # line parser + all reject rules
  src/config/error.rs           # ConfigError { line, key, kind } — never values
  tests/fixtures/*.conf         # SYNTHETIC only (generated repeated-byte keys, 127.0.0.1)
  tests/parse_reject.rs
  tests/frame_codec.rs

core/                           # engine adapter + network configuration primitives
  Cargo.toml
  src/lib.rs
  src/utun.rs                   # MacUtunDevice: nblib_awg::TunDevice impl (AF-header framing)
  src/engine.rs                 # Node<MacUtunDevice> lifecycle, stats summary, shutdown
  src/netconfig/mod.rs
  src/netconfig/iface.rs        # ioctl: SIOCSIFMTU, SIOCAIFADDR(_IN6), SIOCSIFFLAGS, SIOCDIFADDR
  src/netconfig/routes.rs       # PF_ROUTE RTM_ADD/RTM_DELETE/RTM_GET + route diff/ownership
  src/netconfig/dns.rs          # SCDynamicStore snapshot/set/notify/restore
  src/netconfig/journal.rs      # write-ahead non-secret state journal + reconcile
  src/netconfig/fallback_exec.rs# #[cfg(feature = "prototype-exec")] fixed-argv /sbin/route,/sbin/ifconfig
  src/bin/utun-spike.rs         # dev-only spike binary (never installed as the daemon)
  tests/frame_header.rs         # AF header strip/prefix tests without privilege
  tests/netconfig_codec.rs

helper/                         # root LaunchDaemon binary: dev.amneziars.helper
  Cargo.toml                    # [[bin]] name = "amneziars-helper"
  src/main.rs                   # root check, umask 077, RLIMIT_CORE=0, signals, startup reconcile
  src/ipc_server.rs             # bind /var/run/amneziars-helper.sock, 0600, accept loop (smol)
  src/peer_auth.rs              # getpeereid uid allowlist + audit token/code-signature check
  src/controller.rs             # actor serializing PING/STATUS/CONNECT/DISCONNECT/STATS
  src/engine_thread.rs          # dedicated OS thread running Node<MacUtunDevice> via smol::block_on
  src/power.rs                  # IOKit IORegisterForSystemPower sleep/wake
  src/network_observer.rs       # SCDynamicStore notification keys + debounce/reapply
  src/reconcile.rs              # startup cleanup from journal (stale routes/DNS)
  src/logging.rs                # non-secret structured log (state/counters/uid/pid/error kind)

client/                         # user-session library + prototype CLI
  Cargo.toml
  src/lib.rs
  src/ipc.rs                    # connect to /var/run/amneziars-helper.sock, framed requests
  src/profile.rs                # strict parse via utun-proto, redacted errors
  src/keychain.rs               # Security.framework generic-password item (raw .conf bytes)
  src/controller.rs             # connect(profile)/disconnect/status/stats; zeroizes buffers
  src/install_state.rs          # helper presence/version check, legacy vs SMAppService guidance
  src/bin/amneziars-ctl.rs      # dev CLI: ping/status/stats/disconnect/connect --config <path>
  tests/ipc_mock.rs             # unprivileged mock-socket tests; no real .conf

gui/                            # new menubar app (later; separate from existing app/)
  Cargo.toml
  src/main.rs                   # NSStatusItem via objc2-app-kit (new code, not app/src/main.rs)
  src/status.rs                 # polls helper STATUS (1s), renders state/rx/tx/handshake age
  src/import.rs                 # rfd file picker -> strict parse -> Keychain
  src/helper_setup.rs           # shows owner install instructions; optional SMAppService branch
  build.rs / Info.plist         # bundle id dev.amneziars.utun.client, LSMinimumSystemVersion 12.0
  make-app.sh                   # new script; writes gui/dist/AmneziaRust.app (does not touch app/)

packaging/
  launchd/dev.amneziars.helper.plist   # template, fixed paths, Label dev.amneziars.helper
  install-helper.sh                    # [OWNER] fixed commands, root:wheel modes, allowed uid/cdhash
  uninstall-helper.sh                  # [OWNER] bootout + remove fixed paths only
  pkg/                                 # later optional Installer component (postinstall fixed paths)
  smappservice/                        # later optional bundle plist for notarized SMAppService path

docs/ARCHITECTURE_UTUN_PLAN.md         # this file
```

### Fixed runtime paths (root-owned, no user-controlled path from IPC)

| Purpose | Path | Owner/mode |
|---|---|---|
| Helper binary (legacy) | `/Library/PrivilegedHelperTools/dev.amneziars.helper` | `root:wheel` `0755` (or `0700`) |
| LaunchDaemon plist (legacy) | `/Library/LaunchDaemons/dev.amneziars.helper.plist` | `root:wheel` `0644`, no group/world write |
| Control socket | `/var/run/amneziars-helper.sock` | `root:<allowed_gid>` or `<allowed_uid>:<gid>` `0600` |
| State journal (non-secret) | `/var/run/amneziars-helper/state.json` | dir `root:wheel 0700`, file `0600` |
| Allowed uid / client pin | `/Library/Application Support/dev.amneziars.helper/{allowed_uid,client_cdhash}` | dir `root:wheel 0700`, file `0600` |
| Helper log (no secrets) | `/var/log/amneziars-helper.log` | `root:wheel 0600` (via launchd stderr) |
| Socket path is fixed | `/var/run/amneziars-helper.sock` | client cannot choose path; `/var` is the system symlink to `/private/var`, helper verifies canonical target |

## 2. Engine decision and required fork patches

### 2.1 Decision: keep vendored `nblib_awg` (`vendor/amneziawg-rs`)

Use `nblib_awg` (`Wireguard-W-RS` v1.0.1, pin `05b5d99` + existing local patches)
with `--no-default-features --features amnezia`. **Do not adopt `awgtun`.**

Evidence:

| Criterion | `nblib_awg` (vendored) | `awgtun` (`AUDIT_AWGTUN.md`) |
|---|---|---|
| Already integrated | Yes (`app/`, `tunnel-core/`, `spike/`); `RandomTrailers` decode fixed in vendor | No; separate engine/UAPI architecture |
| API fit for root helper | `TunDevice` trait + `Node<D>::try_new/start/shutdown`; direct `Node<MacUtunDevice>` with smol | `Tunn`/`Device`; device layer is UAPI-socket oriented (`/var/run/wireguard/<iface>.sock`), no direct public peer API; live peer update panics |
| AWG 2.0/3.0/3.1 coverage | All fields parsed; 3.1 gaps listed in §2.3 (must patch/test) | Complete in wire path per audit (CPS tags incl. d/ds/dz, CPA, timing ranges), but its device layer lacks routes/DNS/reconnect; would still need our helper/netconfig |
| License | Apache-2.0; retain `LICENSE`, mark modified files (§4b) | BSD-3-Clause (avorable with notice), but swapping engine adds re-validation work with no missing protocol feature justified |
| Build on this host | Builds arm64 with `--no-default-features --features amnezia` (audit PASS) | `ring` C build requires `SDKROOT=$(xcrun --show-sdk-path)`; `awgtun-cli` pulls `daemonize` (RUSTSEC-2025-0069 unmerged report) |
| Verdict | **Use and harden** | **Reference/test oracle only** (protocol comparison, Darwin utun syscall reference) |

No code is copied from `awgtun`, `amnezia-cloak`, or `amneziawg-go`. The Go daemon
(`amneziawg-go` v3.1.20261221) is only a loopback test server/oracle for synthetic
interop tests (no Go runtime dependency in the product).

### 2.2 Strict parser: new crate `utun-proto::config` (clean-room, required)

The engine's `nblib_awg::core::config::parse_text` is lax (silently ignores unknown
keys/sections/lines, first-wins duplicates, accepts broad booleans, ignores
`KeepaliveTimeout`, accepts `PostUp/PostDown`). Therefore:

- **Helper and client both call `utun_proto::config::parse(&str)` only.** The helper
  never calls `parse_text`; it converts `ValidatedInterface`/`ValidatedPeer` into
  `nblib_awg::core::config::{InterfaceConfig, PeerConfig}` in `core/src/engine.rs`.
- **Defense in depth:** patch `vendor/amneziawg-rs/src/core/config.rs` so its own
  parser/validate rejects unknown keys/sections, duplicates (per final policy), broad
  booleans (only `on`/`off`), out-of-u32 ranges, and `PostUp/PostDown` on macOS builds;
  and so no future direct caller can bypass strictness. `Node::try_new`/`validate`
  also rejects `PostUp/PostDown` and `ListenPort` (helper always forces ephemeral).
- Rules (from `TECHNICAL_AUDIT.md` §3.3 + `AUDIT_ENGINES.md` §6; provisional where
  marked):
  - UTF-8, ≤64 KiB, BOM/CRLF tolerated; blank lines; full-line `#` only; inline `#`
    rejected except documented `I1–I5` handling; reject NUL/control chars.
  - Exactly one `[Interface]` and exactly one `[Peer]` (MVP single peer); unknown
    section/key, key in wrong section, key outside section, line without `=` ⇒ error.
  - Reject unknown keys with **key name + line number**, never the value.
  - Duplicates: reject any duplicate scalar key; `Address`/`DNS`/`AllowedIPs` duplicate
    lines → provisional reject for MVP (stricter than NE concat; revisit with sample).
  - Keys `PrivateKey`/`PublicKey`/`PresharedKey`/`HeaderProtectionKey`: exact 32-byte
    base64, non-all-zero; never echoed in errors.
  - Numbers: ASCII decimal only (no `+`/`-`/hex), fixed u16/u32 bounds; range
    `N` or `MIN-MAX` with `MIN <= MAX` parsed as u32 (reject overflow like `2^32`).
  - Booleans (`RandomTrailers`, `DisableCookies`): only `on`/`off`.
  - `H1–H4`: decimal u32 or range, pairwise distinct (UI invariant); `148+S1`, `92+S2`,
    `64+S3`, `32+S4` pairwise distinct when header protection is enabled; S1–S4 ≥12
    enforced with `HeaderProtectionKey` (as engine/go).
  - `I1–I5`: validate syntax at load (tags `<b HEX>`, `<t>`, `<r N>`, `<rc N>`,
    `<rd N>`, `<d…>`, no odd-length hex, no unknown tags; `<c>` non-go tag documented
    expected-fail or rejected in strict layer).
  - Reject `PostUp`, `PostDown`, ML-KEM/`MLKEM*`, `ListenPort` (or ignore with explicit
    status; choose reject for unknown-key strictness), unresolved
    `$WIREGUARD_CLIENT_PRIVATE_KEY`.
  - `Address` ≥1 valid CIDR; `AllowedIPs` ≥1 valid CIDR; `DNS` only IP literals
    (search domains rejected, documented divergence from NE).
  - `Endpoint`: required `host:port`, port 1..65535 specified (no default 51820);
    IPv6 bracketed; hostname allowed provisionally as `EndpointSpec::Name` and resolved
    by the helper at CONNECT (not in parser, to keep parser pure/sync and avoid
    resolution leaks in the client). Literal IP preferred; if a redacted real sample
    shows only literal IPs, tighten to literal-only later.
  - `MTU` optional; if absent default provisional 1420 (engine default) unless final
    sample/owner-run test freezes another value; 576..=65535.
  - Reject IPv6 `Address`/`AllowedIPs`/`DNS` in the **first prototype** with explicit
    `UnsupportedAddressFamily` (IPv4-first; avoids silent IPv6 leak while v6 netconfig
    is unverified). Revisit after owner-run v6 testing.
  - Error type `ConfigError { line: u32, key: Option<String>, kind: ErrorKind }`; no
    values, no raw config in `Display`/`Debug`.

### 2.3 Engine (`vendor/amneziawg-rs`) gaps and exact patch specs

Patch set **P1** (must land before the real-config/end-to-end step 7; safety-critical
parts may land earlier):

1. **CPS `I1–I5` parsing** (`src/core/peer.rs`, `parse_cps_string`):
   match exact tags (`b `, `t`, `r `, `rc `, `rd `, `c` plus go `d`/`ds`/`dz` variants
   per `AUDIT_AMNEZIA_CLOAK.md` §3.5) before generic `r`; return `Result` on unknown
   tag instead of silent drop; bounds-check hex slices (no panic on odd/malformed
   `<b>`); validate at config load. Tests for every tag + malformed input.
2. **ContentPaddingAddition clamp** (`src/core/amnezia.rs`, `clamp_padding_to_mtu`):
   subtract `S4 + 32` (S4 prefix + WG transport header/tag) and respect effective
   UDP window/MTU without modulo; assert wire size ≤ agreed limit; interop-verify
   against `amneziawg-go` before freezing formula.
3. **Timers / KeepaliveTimeout** (`src/core/peer.rs`): implement AWG 3.1
   `KeepaliveTimeout` semantics (currently parsed but dead) or, if interop proves
   otherwise, reject it in strict parser (must not silently ignore); store timing
   ranges (`RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`,
   `PersistentKeepalive`) and sample per use/attempt instead of once in `Peer::new`;
   make `MaxHandshakeAttempts` checked in `on_cookie_reply`; use checked u32 sampling
   (no silent `0-0`/default on overflow).
4. **AWG-only client mode** (`src/core/node.rs`, `dispatch_packet`): config-gate the
   plain-WireGuard dual-accept path so a client-mode helper does not accept plain WG
   when AWG is configured (flag on `Node`/config or build gate).
5. **Endpoint/DNS policy**: stop resolving hostnames inside parser for the helper path
   (helper resolves typed `EndpointSpec` once at CONNECT; record resolved IP for route
   bypass); document no TTL/re-resolve except STOP+START on wake/network change.
6. **Socket policy**: helper passes `listen_port = None` (ephemeral) and
   `user_packet_workers = 1` to `Node::try_new`; patch/assert that `ListenPort` cannot
   force a fixed port or REUSEPORT group from config in helper mode.
7. **Secrets hygiene** (`src/core/cryptography.rs`, `config.rs`, `library.rs`,
   `stats_dumper`): remove/redact `Debug` and avoid `Clone` exposure on key/config
   types where practical; best-effort `zeroize` on drop/after parse; disable
   `stats_dumper` file writes in helper (`print_stats=false`, `log_ips=false`); ensure
   no path emits private/preshared/header-protection keys or full config. (FFI paths
   are not used by the helper.)
8. **TunDevice seam checks**: confirm `Node::try_new` never calls `device.up()`; helper
   calls `device.up(&peers)` explicitly before `Node::start()`, and `Node::shutdown()`
   calls `device.down()` (verified in vendor source: `node.rs` only calls `down()` in
   `shutdown`). `run_command()` always returns `Unsupported`.

Every patch gets a unit test in the vendor crate or `core/tests`; no floating HEAD.
License notices: keep `vendor/amneziawg-rs/LICENSE` (Apache-2.0), add a short
`MODIFICATIONS.md` or per-file header marking changed files.

## 3. `utun` adapter design (`core/src/utun.rs`)

`MacUtunDevice` implements `nblib_awg::core::device::TunDevice`:

```rust
pub struct MacUtunDevice {
    io: smol::Async<std::fs::File>, // nonblocking utun fd, FD_CLOEXEC, SO_NOSIGPIPE
    name: String,                   // "utunN" from UTUN_OPT_IFNAME
    mtu: u32,                       // configured/reported MTU (SIOCGIFMTU readback)
    plan: Arc<InterfacePlan>,       // addresses, dns, policy from validated config
    routes: Mutex<RouteState>,      // journal-backed added routes/DNS snapshot
    counters: DeviceCounters,       // AtomicU64 rx/tx/dropped/errors
    closed: AtomicBool,
}
```

### 3.1 Creation (helper only; never called by unprivileged client)

1. `socket(PF_SYSTEM /*AF_SYSTEM=32*/, SOCK_DGRAM, SYSPROTO_CONTROL /*2*/)`.
2. `ctl_info { ctl_name: "com.apple.net.utun_control" }` +
   `ioctl(fd, CTLIOCGINFO, &ci)` → `ctl_id`.
3. `sockaddr_ctl { sc_len: sizeof, sc_family: AF_SYSTEM, ss_sysaddr: AF_SYS_CONTROL,
   sc_id: ctl_id, sc_unit: 0 /* kernel picks next free utunN */ }` +
   `connect(fd, &sc, sizeof)`.
4. `getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, buf, &len)` → `"utunN"`.
5. `fcntl` `O_NONBLOCK` + `FD_CLOEXEC`; `setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE)`;
   wrap `std::fs::File::from_raw_fd` in `smol::Async::new`.

`AF_UTUN` is not used. Connect requires root (XNU `utun_ctl_connect`); the helper is
the only process holding the fd. Unprivileged `CTLIOCGINFO` was verified in the audit;
actual creation/framing is asserted only in the owner-run spike (step 4).

### 3.2 AF-header framing (established ABI; assert in spike)

- **read:** one datagram per `read`; buffer has capacity `4 + max(mtu, 2048)`.
  `n < 4` ⇒ drop++ + `Ok(0)`; family word = `u32::from_be_bytes([b0..b4])`, must be
  `AF_INET=2` or `AF_INET6=30` and match the first IP nibble (4/6); payload is
  `b[4..n]`. If payload exceeds caller `buf.len()` (should not happen; engine buffer
  is `mtu+256`), increment drop counter and return `Ok(0)` rather than truncating.
  Copy payload into `buf`, return `n-4`.
- **write:** require non-empty `buf`; first nibble 4/6 selects `AF_INET`/`AF_INET6`;
  prepend 4-byte big-endian family word; issue **one** `write` syscall per packet
  (utun is packet-oriented; never split/loop partial writes). `WouldBlock` ⇒ await
  writable then retry; `ENOBUFS`/`EMSGSIZE` ⇒ tx_dropped++ and `Ok(())`; other errors
  are fatal and surface via `Err`.
- **fatal-error loop protection:** engine `tun_reader` swallows repeated `Err` in a
  loop; on fatal device error the adapter sets `closed`, awaits `smol::Timer` 250 ms
  and returns `Ok(0)` so the engine does not busy-spin.

### 3.3 `TunDevice` method mapping

| Method | Implementation |
|---|---|
| `name()` | `"utunN"` from `UTUN_OPT_IFNAME` |
| `mtu()` | config/verified MTU (default 1420 provisional; `SIOCSIFMTU` set and `SIOCGIFMTU` read back) |
| `read(&self, buf)` | async via `smol::Async<File>` readable + one fd read; strip 4-byte BE AF header; counters |
| `write(&self, buf)` | prepend 4-byte BE AF; single write; counters |
| `up(&self, peers)` | **helper calls explicitly before `Node::start()`**; applies MTU, addresses, flags, endpoint bypass route, AllowedIPs routes, DNS, journal write-ahead; rollback on partial failure (see §5) |
| `down(&self)` | idempotent: remove only our journal routes, restore DNS, clear addresses, down interface, close fd, delete journal; `Node::shutdown()` triggers it |
| `run_command(&self, _)` | `Err(io::Error::new(ErrorKind::Unsupported, "shell commands disabled"))`; never executes anything |
| `protect_endpoint(&self, _)` | `Ok(())` no-op; endpoint exclusion is a routing-table bypass route installed in `up()` |
| `reload_routes(old, new)` | v1 no hot-reload: return `Err(Unsupported)`; helper never calls `Node::reload_peers`. Later: diff via `RouteState` if needed |

Async runtime is **smol only** in helper/core (no tokio). `smol::Async<File>` uses
kqueue under the hood. Engine lifecycle runs on a dedicated named OS thread:
`smol::block_on` creates `Node<MacUtunDevice>` via async `Node::try_new(...)`, calls
`device.up(&peers)?`, `node.clone().start().await`, then waits on a stop channel; on
stop `node.shutdown()` and waits ≤500 ms for detached loops (stopped flag + device
closed) before joining the thread. `print_stats=false`, `log_ips=false`,
`user_packet_workers=1`, `user_buffer_bytes=0` (or fixed 8 MiB) — fixed constants in
helper, not client-controlled.

Stats for IPC `STATS`: read `node.peers_by_public_key` values
(`rx_bytes`/`tx_bytes: AtomicU64`, `last_handshake_time: AtomicI64` ms), aggregate as
single-peer MVP, compute `handshake_age_ms = now_ms - last_handshake` (`-1` if none),
add device counters. No public keys, no secrets, no endpoint hostnames in the response
or logs.

## 4. Privileged helper (`helper/` + `packaging/`)

### 4.1 LaunchDaemon (legacy path, default)

`packaging/launchd/dev.amneziars.helper.plist` → `/Library/LaunchDaemons/dev.amneziars.helper.plist`:

- `Label = dev.amneziars.helper`
- `Program = /Library/PrivilegedHelperTools/dev.amneziars.helper` (absolute; or
  `ProgramArguments = [absolute path]`, never a shell)
- `UserName = root`, `GroupName = wheel`
- `RunAtLoad = true`, `KeepAlive = true`, `ProcessType = Background`,
  `ThrottleInterval = 5`, `ExitTimeOut = 10`
- `StandardOutPath`/`StandardErrorPath = /var/log/amneziars-helper.log` (root-only;
  helper logs no secrets) or `/dev/null` in prototype
- No `EnvironmentVariables` containing config/secrets; no `Sockets` initially (helper
  binds its own socket with `umask(077)`; launchd socket activation can replace this
  later via `launch_activate_socket` if desired).

Helper startup in `helper/src/main.rs`:

1. `geteuid() == 0` else exit non-zero with clear stderr error (refuse partial
   operation).
2. `umask(0o077)`, `setrlimit(RLIMIT_CORE, 0)`, clear/or sanitize environment, close
   unneeded inherited fds; no secrets ever passed in argv/env.
3. Install SIGTERM/SIGINT handlers → controller STOP/cleanup + exit (and on SIGTERM from
   `launchctl bootout`, full cleanup). Ignore SIGPIPE (`SO_NOSIGPIPE` on sockets).
4. Load root-owned `/Library/Application Support/dev.amneziars.helper/allowed_uid`
   (parse numeric uid/gid; fail closed if missing/invalid; prototype single installing
   user, not root). Optional `client_cdhash` pin file.
5. **Startup reconciliation** (see §6): load journal, remove stale routes/DNS we own,
   delete journal; before serving CONNECT.
6. Bind socket and begin accept loop (`smol::block_on`), or exit on failure.
7. `launchctl print system/dev.amneziars.helper` (owner-run read-only) verifies state.

### 4.2 Control socket

- Fixed path `/var/run/amneziars-helper.sock`. Helper validates `/var`/canonical
  `/private/var/run` ownership (root) and creates a root-owned directory/file with no
  symlink following (`lstat`; refuse if path exists as non-socket unless it is a
  stale socket owned by root; unlink stale socket only after `lstat` confirms
  `S_IFSOCK` + `uid==0`).
- `bind` with `umask(077)` → mode `0600`; `chown` to allowed uid:gid (or root:allowed
  gid + `0600`), `chmod(0600)`; `listen(16)`.
- Accepted connections: `FD_CLOEXEC`, `SO_NOSIGPIPE`, `SO_RCVTIMEO`/`SO_SNDTIMEO`
  (e.g. 5 s/10 s); bounded concurrent connections (prototype: up to 4; sequential
  request handling per connection); close on framing error/EOF.
- On unlink/close at shutdown, remove socket only if it is still ours.

### 4.3 Peer authentication (before reading any payload)

`helper/src/peer_auth.rs`, on the accepted fd, order:

1. `getpeereid(cfd, &uid, &gid)` (`SOCK_STREAM`); reject unless `uid == allowed_uid`
   and `uid != 0`; log only uid/pid on failure.
2. `getsockopt(SOL_LOCAL, LOCAL_PEERPID)` for logging only.
3. `getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN)` → `audit_token_t`; build CFData and call
   `SecCodeCopyGuestWithAttributes(NULL, {kSecGuestAttributeAudit: token}, ...)`,
   then `SecCodeCopySigningInformation` for identifier/team/cdhash.
4. Requirement: production → `SecRequirementCreateWithString` with pinned identifier
   `dev.amneziars.utun.client` and team/designated requirement +
   `SecCodeCheckValidity`. Free/ad-hoc dev builds have no Team ID (audit verified):
   use mode pinned cdhash (`kSecCodeInfoUnique`) recorded by installer in
   `/Library/Application Support/dev.amneziars.helper/client_cdhash`; a mismatch
   rejects. Prototype minimum is uid check + logged code info; the pinned cdhash
   check is implemented before any distribution beyond the owner's Mac. On failure
   close before reading payload.

### 4.4 Framing and fixed command set (protocol v1, `utun-proto`)

Frame: `u32 BE length` (bytes following the prefix) + `u8 version (=1)` +
`u8 opcode` + `u32 BE request_id` + payload. Reject length 0 or `> 65536 + 64`
before allocation; reject unknown version/opcode/trailing bytes; payload fields use
bounded length-prefixed codec helpers (no serde for IPC, avoids accidental debug
dumps). One request/response per connection (client may reconnect); request timeout
on both sides.

| Opcode | Name | Request | Response |
|---|---|---|---|
| `0x01` | `PING` | 8-byte nonce | nonce echo, protocol version, helper version, state |
| `0x02` | `STATUS` | empty | state (`stopped/starting/running/stopping/error`), ifname, mtu, rx/tx bytes, handshake_age_ms, last error code; no secrets/keys |
| `0x03` | `CONNECT` | raw config UTF-8 bytes ≤64 KiB (schema version) | `ok` + ifname/mtu/state, or `ErrorResponse { code, stage, config_error: Option<{line,key,kind}> }` |
| `0x04` | `DISCONNECT` | empty | state + cleanup result (`ok` or cleanup error kinds list) |
| `0x05` | `STATS` | empty | rx/tx bytes, handshake_age_ms, packet/drop counters |

Unknown opcode/version ⇒ `Error Unsupported`; close on malformed framing. **No
generic command, path, route, filename, exec, or environment operation exists in the
protocol.** All values in responses are fixed enums/numbers/short strings (ifname
`utun[0-9]+`), never config content.

### 4.5 Controller state machine and secret handling

`helper/src/controller.rs` is an actor task serializing commands from IPC connections
(mpsc command + oneshot reply):

`Stopped → Starting → Running → Stopping → Stopped` (and `Error` on failure/rollback).
Only one tunnel; `CONNECT` while running/staring ⇒ `AlreadyRunning`; `DISCONNECT`
while stopped ⇒ `NotRunning` (or idempotent ok, pick idempotent `ok` for client
convenience but document).

`CONNECT` sequence (all inside `core/src/engine.rs` + `netconfig`):

1. Re-parse config bytes with `utun_proto::config::parse` **in helper** (client parse
   is convenience only). On error, reply `ConfigInvalid` + line/key/kind; zeroize
   buffer immediately; never log content.
2. Resolve `EndpointSpec` (literal IP fast path; hostname via `ToSocketAddrs` in helper
   thread) → resolved `SocketAddr`; refuse IPv6 endpoint if v6 path disabled; keep
   resolved IP for bypass route.
3. Create utun (§3.1) → ifname.
4. Convert typed config to engine `InterfaceConfig`/`PeerConfig` (force
   `listen_port=None`, reject `post_up/post_down`, set `endpoint=Some(resolved)`).
5. Apply `up()` network plan (interface ioctls → bypass route → AllowedIPs routes →
   DNS; journal write-ahead; on failure rollback in reverse and return stage error).
6. Start engine thread (`Node::try_new` + `Node::start`); wait for thread ready signal
   (or immediate error); if engine fails after routes/DNS applied, call `down()` and
   rollback.
7. Reply `ok` with ifname/mtu; retain typed config in memory only for possible
   wake/network restart; zeroize raw config bytes.

`DISCONNECT`: signal engine thread stop → `node.shutdown()` (calls `device.down()`:
remove routes/DNS restore/close utun) → join → zeroize typed config/secret buffers →
delete journal → state Stopped. `SIGTERM`/`SIGINT`/helper shutdown does the same
synchronously before exit (bounded timeout).

Secret handling: helper never writes config/keys to disk, never logs them, never puts
them in argv/env/plist. Raw buffer is zeroized after parse; typed config/secret fields
are zeroized on stop/drop (best effort; engine structs also patched per §2.3.7).
`RLIMIT_CORE=0` prevents core dumps. Helper has no Keychain access (§7). Logging policy
(`helper/src/logging.rs`): state transitions, ifname, uid/pid, error kind/code, packet
counters, handshake age; no config, no keys, no public keys, no payload, no IP
addresses except optional endpoint literal? Prefer omitting remote endpoint IP from logs
too; keep counts only.

Connection EOF policy: prototype `CONNECT` tunnel stays running if the client
disconnects **or** stops on EOF? Choose safe default: keep tunnel running while client
is alive; if the client connection that issued CONNECT closes, keep the tunnel running
for a grace period of 30 s and stop only if no client reconnects/STATUS? Simpler and
less orphan-prone for prototype: **stop on client disconnect/EOF** only if the client
that issued CONNECT drops and no `PING`/`STATUS` within 10 s. Document this; menubar
app keeps a lightweight status connection or sends periodic PING; owner quit →
DISCONNECT. (Implementation may start with stop-on-EOF for prototype correctness;
mark as decision to revisit.)

## 5. Network setup (all root helper only, no shell)

`core/src/netconfig/*`. Ordering invariant: journal write-ahead before each mutation;
rollback on any failure; cleanup on stop/crash.

### 5.1 Interface addresses, MTU, flags (`iface.rs`)

- `socket(AF_INET, SOCK_DGRAM, 0)` (and `AF_INET6` for v6 when enabled):
  - MTU: `ifreq { ifr_name, ifr_mtu = config_mtu }` + `ioctl(SIOCSIFMTU)`, verify via
    `SIOCGIFMTU`.
  - IPv4 address: for each `Address` (IPv4-first; prototype rejects IPv6 config in
    parser): build `ifaliasreq { ifra_name, ifra_addr = sockaddr_in(local), ifra_mask =
    prefix mask, ifra_broadaddr = sockaddr_in(peer/new addr as appropriate) }` +
    `ioctl(SIOCAIFADDR)`. For `/32` mask = `255.255.255.255`. Set `sa_len`/`sa_family`.
  - IPv6 (later, if enabled after v6 verification): `in6_aliasreq` with `ifra_addr`,
    `ifra_prefixmask`, lifetime infinite, `SIOCAIFADDR_IN6`; disabled in prototype
    (config with IPv6 rejected, preventing leak).
  - Flags: read via `SIOCGIFFLAGS`, then `SIOCSIFFLAGS` with `IFF_UP | IFF_RUNNING`
    (preserve existing flags; utun is point-to-point, no `IFF_NOARP` assumption until
    spike verifies; check `IFF_POINTOPOINT` semantics empirically).
- Record original state: for a newly created utun there is no prior address/MTU to
  restore (kernel destroys interface when fd closes); capture the ifname/index and
  whether interface survived for reconcile. Rollback: `SIOCDIFADDR`/`SIOCDIFADDR_IN6`
  for addresses we added, clear `IFF_UP`, close fd.

### 5.2 Routes via `PF_ROUTE` (`routes.rs`)

- `socket(AF_ROUTE, SOCK_RAW, AF_UNSPEC)` (open verified unprivileged; writes root).
- Message builder: `rt_msghdr { rtm_msglen exact, rtm_version = RTM_VERSION(5),
  rtm_type = RTM_ADD/RTM_DELETE/RTM_GET, rtm_index = if_nametoindex(our ifname),
  rtm_flags, rtm_addrs = RTA_DST|RTA_NETMASK|RTA_GATEWAY[, RTA_IFP], rtm_seq unique,
  rtm_pid = getpid() }` followed by ordered sockaddrs with correct `sa_len` and 4-byte
  alignment. Write message, read ack/reply, check `rtm_errno`/`rtm_type`
  (`EEXIST`, `ESRCH`, `ENETUNREACH`, `EPERM` handled).
- **Route ownership:** every route we add is recorded in the journal with
  `(dst, prefix, gateway kind/value, ifindex, flags)`. Deletion only matches our
  recorded entry + current table entry (RTM_GET compare); never delete routes we did
  not add; never delete a default route we replaced unless we added it.
- **Endpoint bypass (must precede AllowedIPs):** before touching routes, capture
  current default route (`RTM_GET` for `0.0.0.0/0`, or routing-table dump) →
  `(original_gateway, original_ifindex, original_flags)`. For resolved endpoint
  `E` (v4 `/32`, v6 `/128` later) add host route `E/32` via `original_gateway` with
  `rtm_index = original_ifindex`, flags `RTF_UP | RTF_STATIC | RTF_GATEWAY |
  RTF_HOST` (or interface-scoped `sockaddr_dl`; exact kernel-accepted form verified in
  step 5 spike against `netstat -rn`). This keeps tunnel UDP traffic on the physical
  path and prevents tunnel loop.
- **AllowedIPs routes to utun:** do **not** overwrite the default route by default;
  expand `0.0.0.0/0` into `0.0.0.0/1` + `128.0.0.0/1` (same technique as engine's
  `system_route_set`) via utun (gateway = interface link-layer/`sockaddr_dl` with
  `rtm_index = utun index`, flags `RTF_UP | RTF_STATIC | RTF_GATEWAY` or
  interface-route equivalent; verify exact flags/dst form in step 5). Other CIDRs are
  added as given to utun; dedupe/overlap checks return `RouteConflict` rather than
  silently overriding. If a narrower existing route exists (other VPN/own routes),
  detect via RTM_GET and fail with explicit error instead of clobbering.
- **IPv6:** same routing socket with `AF_INET6` sockaddrs (`::/1` + `8000::/1` for
  `::/0`), but disabled in prototype (parser rejects IPv6); never leave v6 routes
  half-configured.
- Ordering on stop: delete AllowedIPs routes first, then endpoint bypass route; the
  original default route was never replaced, so no default restore needed; if a
  future policy replaces it, snapshot/restore explicitly.
- **Pitfall to verify in spike:** existing active utun/NE VPNs on this host
  (Proton/IPVanish/v2RayTun per `SYSTEM_TUNNEL_NOTES.md`) can make routes ambiguous;
  ownership matching must use destination+prefix+ifindex+flags so we never remove
  their routes. `netstat -rn` is read-only diagnostic (owner-run).

### 5.3 DNS via `SCDynamicStore` (`dns.rs`)

- FFI to SystemConfiguration (`SCDynamicStoreCreate`, `CopyValue`, `SetValue`,
  `SetMultiple`, `RemoveValue`, `NotifyValue`, `SetNotificationKeys`) via a thin Rust
  `extern "C"` module (or pinned `system-configuration` crate if audited; prefer thin
  FFI to fixed framework APIs). Create store name `"dev.amneziars.helper"`.
- Snapshot: `SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS")`; serialize
  the CFPropertyList to binary plist bytes and store in journal (non-secret: DNS
  servers/domains; still root-only file). Record whether key existed originally.
- Apply when config has DNS servers (IPv4-first):
  dictionary with `ServerAddresses` = config DNS IP strings,
  `SearchDomains` only if supported (strict parser rejects search domains for now),
  `SupplementalMatchDomains = [""]` for full-tunnel catch-all (verify behavior in
  step 5 with `scutil --dns`; if per-service key `State:/Network/Service/<id>/DNS` is
  needed instead of Global, test both and freeze the working pattern).
  `SCDynamicStoreSetMultiple(keysToSet, NULL, keysToNotify)`; verify via `CopyValue`.
- If config has no `DNS`: do not touch system DNS; report a `dns_not_configured`
  warning in STATUS (possible DNS leak; documented until parser/real sample settles).
- Restore on stop: if current Global/DNS still equals what we wrote (compare value /
  marker hash stored in journal), restore original snapshot exactly (set snapshot or
  `RemoveValue` if key did not exist); if another agent overwrote it, do not clobber,
  log conflict and leave journal warning. Re-apply after network-change notifications
  (§6), guarding against our own writes.
- Fallback comparison: `networksetup`/`scutil` subprocesses are **not** used in
  production (persistent service mutations, localized CLI output, shell dependency).
  Emergency prototype-only fallback is documented but not implemented; if SCDynamicStore
  proves ineffective on macOS 26 in step 5, stop and re-audit before considering a
  fixed-argv `scutil` wrapper with an explicit snapshot/restore (owner decision).

### 5.4 State capture / journal / restore (`journal.rs`)

- Root-owned dir `/var/run/amneziars-helper` (`0700`), file `state.json` (`0600`,
  written atomically via temp + fsync + rename, or write+fsync in place). Non-secret
  fields only:
  `schema`, `boot_id` (sysctl `kern.boottime`), `pid`, `phase`, `ifname`, `mtu`,
  `addresses`, `routes_added[]`, `dns_snapshot_plist_b64`, `dns_key`, `dns_applied_hash`,
  `endpoint_ip`, `original_default`, `created_at`.
- Write-ahead before each mutation (route add/delete, DNS write); update phase after
  success. On clean `DOWN`: remove routes/DNS, then delete journal.
- On helper crash/kill: see §6. Journal intentionally contains no config/keys/raw
  DNS search domains? DNS snapshot is system state (not secret); root-only.
- `/var/run` is not persistent across reboot; boot-id check discards stale journals.

### 5.5 IPv6 / leak policy (prototype)

- Strict parser rejects IPv6 `Address`, `AllowedIPs`, `DNS` with
  `UnsupportedAddressFamily` until the v6 route/DNS path is implemented and
  owner-verified. This is explicit fail-closed rather than a partial tunnel that leaves
  IPv6 leaking. `Endpoint` IPv6 literal also rejected for now. Revisit after steps
  5–8 succeed; never accept v6 configs silently while v6 netconfig is unverified.

### 5.6 Prototype fallback: fixed-argv exec (feature-gated only)

If building raw `PF_ROUTE` messages stalls prototype steps 4–5, add
`#[cfg(feature = "prototype-exec")]` in `core/src/netconfig/fallback_exec.rs`:

- Uses `std::process::Command` with absolute program paths `/sbin/ifconfig` or
  `/sbin/route` and fixed `argv` arrays only; **never** `/bin/sh -c`, never `eval`,
  never a client-supplied path/string.
- Values formatted from typed structs after validation: ifname must match
  `^utun[0-9]+$`, addresses/prefixes from parsed `IpAddr`/`u8`, no free-form config
  strings.
- Fixed command shapes (`ifconfig <utunN> inet <addr> <addr> netmask <mask> up`,
  `ifconfig <utunN> mtu <n>`, `route -n add -net <dst>/<prefix> -interface <utunN>`,
  `route -n delete ...`); delete only journal-recorded routes.
- The helper binary installed as LaunchDaemon is **not** built with this feature by
  default; it is a temporary spike aid. Production requires raw ioctl/PF_ROUTE. DNS
  has no exec fallback in the helper.

## 6. Sleep/wake recovery and crash cleanup

### 6.1 Sleep/wake (`helper/src/power.rs`)

- Root helper owns `IORegisterForSystemPower(&refcon, &portRef, callback, &notifier)`
  on a dedicated thread with `IONotificationPortSetDispatchQueue` or a CFRunLoop
  source; keep `io_connect_t`; teardown order `IODeregisterForSystemPower` →
  `IOServiceClose` → `IONotificationPortDestroy` (per header).
- Callbacks: `kIOMessageCanSystemSleep` → acknowledge `IOAllowPowerChange` (do not
  veto); `kIOMessageSystemWillSleep` → mark sleeping, optionally keep engine/utun,
  acknowledge `IOAllowPowerChange` immediately (within 30 s); `kIOMessageSystemWillPowerOn`
  / `kIOMessageSystemHasPoweredOn` → do **not** acknowledge; after `HasPoweredOn`
  enqueue recovery on controller (debounced ~1–3 s to let interfaces settle).
- Recovery algorithm: if no active tunnel → nothing. Else inspect: utun exists
  (`if_nametoindex`), addresses/MTU present, our routes present (`RTM_GET`), DNS still
  ours (`CopyValue`), endpoint hostname re-resolve if applicable. Reapply idempotent
  routes/DNS via journal-backed netconfig; if utun missing/closed or endpoint IP
  changed → full internal STOP+START from in-memory typed config (no Keychain, no
  disk); if that fails → cleanup + state Error, status reports error code.
- `NSWorkspace` notifications belong only to the GUI app (UI state refresh); root
  helper never depends on AppKit.

### 6.2 Network-change observer (`helper/src/network_observer.rs`)

- Same `SCDynamicStore` store: `SCDynamicStoreSetNotificationKeys` on
  `State:/Network/Global/IPv4`, `State:/Network/Global/IPv6`,
  `State:/Network/Global/PrimaryService` (and primary service DNS if needed);
  callback on dispatch queue → debounce (1 s) → controller task.
- Filter out notifications generated by our own DNS writes (compare current value with
  our `dns_applied_hash` / suppress while applying); debounce coalesces bursts.
- On change while Running: re-read default route (RTM_GET/dump); if
  gateway/ifindex changed, replace endpoint bypass route (delete our old recorded
  route, add new via new physical default); reapply AllowedIPs routes/DNS if missing
  or overwritten; re-resolve hostname endpoint if any and if resolved IP changed do
  internal STOP+START; verify traffic path recovers. All operations journal-backed so
  crash mid-change is reconciled on restart.

### 6.3 Crash cleanup / stale-state reconcile (`helper/src/reconcile.rs`)

- Cases: helper crash/kill -9 (launchd restarts, kernel closes utun fd → interface
  disappears; our routes may persist; DNS may persist); host reboot (`/var/run` and
  dynamic routes/DNS are ephemeral, journal cleared); helper SIGTERM/bootout (clean
  down path); app crash (does not affect helper unless stop-on-EOF policy).
- Startup reconcile before accepting CONNECT:
  1. Read journal; if absent → clean.
  2. If `boot_id` differs from current boot → delete journal, no replay (kernel state
     reset).
  3. For each recorded route: `RTM_GET`/delete only if destination/prefix/ifindex/flags
     match our recorded entry; ignore `ESRCH`/`ENOENT`; never delete unrelated routes
     (existing VPNs).
  4. DNS: if journal recorded a write, read current Global/DNS; if it matches our
     applied hash/value → restore snapshot (set previous dict or remove key if none
     existed); else log conflict and do not overwrite; record conflict in status.
  5. Delete journal only after cleanup succeeds (or keep with `cleanup_pending` flag so
     it is retried on next start; CONNECT refused while pending unreconciled conflict).
  6. Log summary (route count removed, DNS restored yes/no, error kinds) without
     secrets/addresses? Address counts only if desired.
- Also handle SIGTERM/SIGINT clean shutdown in `main.rs` and remove socket on exit.
- `KeepAlive=true` + `ThrottleInterval=5` prevents crash-loop spin; helper logs state
  transitions only.

## 7. Keychain problem: user-session client holds secrets; root helper gets them only over authenticated IPC

Problem: the LaunchDaemon runs as `root` in the system context and has no access to
the logged-in user's login Keychain (different security session; keychain may be
locked before login; ACL prompts cannot be answered by a daemon). The helper must
never read the user's Keychain and must not persist config/secrets to disk.

Design:

```text
User session (uid 501): gui/ or client/
  .conf (owner picks file via rfd; never by agent in tests)
      │ strict parse in memory (utun-proto::config) for immediate UI errors
      ▼
  Keychain item: generic password, service "dev.amneziars.app.profiles",
    account = profile UUID/name, value = raw .conf bytes,
    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, Synchronizable=false
      │  (user session reads on demand at Connect; item stays in login Keychain)
      ▼
  client::controller::connect(): read item -> SecretBytes -> send CONNECT frame
      │  over AF_UNIX SOCK_STREAM /var/run/amneziars-helper.sock (0600, allowed uid),
      │  after helper validated peer uid + code identity (§4.3)
      ▼
  helper: parse strictly again -> typed config in memory -> start engine
  zeroize raw frame buffer after parse; typed secrets stay only in helper memory
  until DISCONNECT/exit/drop; never written to disk/journal/log/plist/argv/env
```

- Client zeroizes the raw config buffer after sending/parsing; Keychain is the only
  persistent secret store (OS-encrypted), no plaintext sidecar files, no
  `providerConfiguration`-style copies, no env/argv passing.
- Helper retains typed config **in memory only** while Running so sleep/wake or
  network-change recovery (and internal STOP+START) needs no Keychain access and no
  disk read. On DISCONNECT, SIGTERM, crash, or reboot the helper forgets it; on helper
  restart the state is Stopped and the client must resend from Keychain on next
  Connect. For users wanting auto-reconnect after helper restart: the running GUI
  detects `STATE_STOPPED`/socket reconnect and re-reads Keychain + reconnects
  automatically (optional toggle; helper itself never persists secrets).
- Helper exposes no command to read config/keys back; only aggregate stats/status.
- Multi-user/fast-user-switch: prototype supports a single installing uid (recorded
  by installer in root-owned `allowed_uid`); other users cannot connect; no per-user
  state isolation yet. Documented limitation.
- Security notes: same-uid processes could connect to the uid-validated socket;
  production adds code-signature/cdhash pin (§4.3). Keychain access control uses the
  user's login Keychain (default ACL); optional stronger ACL later. Root helper core
  dumps disabled (`RLIMIT_CORE=0`); memory swap is an honest residual risk until
  engine zeroize/Debug patches are complete.

## 8. macOS 13+ `SMAppService` vs macOS 12 legacy installer fallback

| Aspect | Legacy LaunchDaemon (default) | `SMAppService` (macOS 13+) |
|---|---|---|
| Minimum macOS | 12.0+ (also works on 13+) | 13.0+ (`API_AVAILABLE(macos(13.0))`); guard with availability, weak-link ServiceManagement |
| Signing/notarization | Owner-installed root:wheel files; no Developer ID/notarization needed for own Mac | Header: apps using `SMAppService` must be code-signed; apps containing LaunchDaemons must be **notarized**; current free/ad-hoc app likely fails `kSMErrorInvalidSignature`/notarization; unverified on host |
| Helper location | `/Library/PrivilegedHelperTools/dev.amneziars.helper` | Inside app bundle via `BundleProgram` (e.g. `Contents/Library/LaunchServices`/helper path referenced by plist) |
| Plist location | `/Library/LaunchDaemons/dev.amneziars.helper.plist` (root:wheel 0644) | `AmneziaRust.app/Contents/Library/LaunchDaemons/dev.amneziars.helper.plist` (registered from signed app) |
| Install flow | [OWNER] `packaging/install-helper.sh` (or pkg postinstall run by Installer as root): copy helper/plist, write allowed_uid/cdhash, `launchctl bootstrap system <plist>`, `enable`, `kickstart` | [OWNER] signed/notarized app calls `SMAppService.daemon(plistName:)` (ObjC-only API via small Swift/ObjC shim or objc2 bindings in `gui/`), admin approves in System Settings → Login Items & Extensions / Background Items |
| Approval | Filesystem root auth once; no per-item System Settings approval per header | Admin approval in System Settings; status `RequiresApproval`/`Enabled`; `openSystemSettingsLoginItems()` |
| Update | Reinstall helper + `kickstart`; owner-run | Must unregister/re-register if plist/executable changes; bump versions |
| Detection | `PING`/socket presence; `launchctl print` read-only; optional `SMAppService.statusForLegacyURL` | `SMAppService.status` (ObjC) |
| Current recommendation | **Use for prototype and own-Mac/self-build MVP**; works on 12 and 13+ without paid account | Implement behind availability guard in `gui/` only when a signed/notarized app exists; test by owner; do not assume ad-hoc works |

- Keep deployment target 12.0 provisional per `TECHNICAL_AUDIT.md`; all `SMAppService`
  symbols compiled only behind `#[cfg]`/availability checks and never referenced on 12.
- No `SMJobBless` in prototype (deprecated 13.0, signature prerequisites complex);
  no `AuthorizationExecuteWithPrivileges`; never setuid helper.
- Installer `packaging/install-helper.sh` must run only as root (owner executes;
  checks `id -u = 0`), uses fixed paths and `install -o root -g wheel -m ...` /
  `plutil -lint`, writes allowed uid from `SUDO_UID` or explicit `--allow-uid` with
  numeric validation, rejects symlink targets under `/Library` and `/var/run`, and
  prints next launchctl commands. Uninstaller uses `launchctl bootout system/...` +
  removes fixed files/socket. Agents never run these scripts.

## 9. Step-by-step prototype plan (10 steps)

Each step states what minimal code proves which assumption, how it is verified, and
which parts are **[OWNER]** (privileged/system-changing). Steps 1–2 and 9 are
unprivileged; steps 3–8 involve installing/running the root helper and must be done
by the owner with admin authorization, never by agents.

1. **Protocol + strict parser (`utun-proto/`).** Implement frame codec + strict
   `.conf` parser/validated model/secret wrapper; synthetic fixtures only (repeated-byte
   keys, loopback endpoints). Tests: accept all AWG 3.1 fields, reject every unknown
   key/section/duplicate/line-without-`=`/bad bool/overflow/H invariant/PostUp/ML-KEM,
   errors have line+key+kind and never value; secret `Debug` redacted and zeroize test.
   *Proves:* client and helper share one strict, secret-safe config model independent
   of the lax engine parser. *Verification:* `cargo test -p utun-proto` unprivileged;
   no system changes.
2. **`core` utun adapter + netconfig codecs without privilege (`core/`).** Implement
   `MacUtunDevice` read/write AF-header framing over a socketpair/pipe test double
   (no real utun), ioctl/rtmsg struct builders with pure encoding tests, `TunDevice`
   method mapping (`run_command` returns Unsupported), and a mock `ChannelTunDevice`
   loop test through `Node` if useful. *Proves:* packet framing, MTU buffer bounds,
   async smol path, and that engine `Node<MacUtunDevice>` seam is correct without
   touching the system. *Verification:* `cargo test -p core` unprivileged.
3. **Helper skeleton + legacy LaunchDaemon + authenticated IPC (`helper/`, `packaging/`).**
   Implement root check, socket bind/ownership `0600` chowned to allowed uid,
   `getpeereid` uid + audit-token code-info check, framed PING/STATUS only, state
   journal skeleton, launchd plist + installer scripts. **[OWNER]** runs install
   (`launchctl bootstrap system ...` once with admin password); verify
   `launchctl print system/dev.amneziars.helper`, `ls -l /var/run/amneziars-helper.sock`
   (mode 0600 owner allowed uid), `client/src/bin/amneziars-ctl ping/status` from owner
   session, and rejection from another uid if available. *Proves:* LaunchDaemon
   installs/starts as root, socket permission model, peer credential validation,
   protocol framing end-to-end.
4. **Real utun creation + AF framing + address/MTU/up (owner-run spike).** Build
   `core/src/bin/utun-spike.rs` (dev-only) / helper internal test path: create utun via
   `PF_SYSTEM` connect, `UTUN_OPT_IFNAME`, set MTU/address/up via ioctl, read/write a
   synthetic IP packet through the interface, verify 4-byte BE AF header behavior
   (`AF_INET`/`AF_INET6`, short/malformed handling). **[OWNER]** runs spike (needs
   admin/root; transiently creates `utunN`); read-only `ifconfig utunN` confirms
   address/MTU; teardown closes fd and leaves no interface. *Proves:* root requirement
   + actual ABI on macOS 26.3; no route/DNS changes in this step.
5. **Routes + DNS + journal/restore primitives (owner-run).** Implement `iface.rs`
   full, `routes.rs` `PF_ROUTE` endpoint bypass `/32` + AllowedIPs `/1` split routes,
   `dns.rs` SCDynamicStore snapshot/apply/notify/restore, journal write-ahead. **[OWNER]**
   runs a helper test mode (or `utun-spike --with-netconfig`) with synthetic config:
   verify via read-only `netstat -rn` that endpoint bypass route exists via original
   gateway, split routes point at utun, DNS reflects config via `scutil --dns`, then
   disconnect restores routes/DNS exactly (compare before/after snapshots). If raw
   `PF_ROUTE` message flags need iteration, use feature-gated fixed-argv
   `/sbin/route`/`/sbin/ifconfig` fallback only for this spike; freeze exact raw
   message form. *Proves:* no-shell network setup and reversible cleanup on host with
   other VPNs present (avoid running other VPNs during test).
6. **Engine in helper over real utun with synthetic config + local test server.** Before
   this step, land engine patch set P1 (CPS tags, CPA clamp, timers/KeepaliveTimeout,
   AWG-only gate, endpoint policy, secrets hygiene) with unit tests. Implement
   `core/src/engine.rs` + helper CONNECT/DISCONNECT/STATS and dedicated engine thread;
   run a local synthetic AWG server (e.g. `amneziawg-go` on loopback as oracle, or a
   second helper/dev engine) with synthetic config (loopback/Lab CIDR only).
   **[OWNER]** runs helper CONNECT with synthetic config: verify handshake completes,
   stats show rx/tx > 0 and handshake age, packet echo through `utunN` works, DISCONNECT
   cleans up. *Proves:* full data path `utun ↔ MacUtunDevice ↔ Node<MacUtunDevice> ↔
   UDP` inside root helper; stats source; no real config involved.
7. **Real Premium config end-to-end via client + Keychain (owner-run acceptance).**
   Implement `client/` profile parse/Keychain store/IPC/CLI and helper CONNECT path
   with real endpoint/DNS. **[OWNER]** imports their real `.conf` through
   `amneziars-ctl connect --config <path>` or a small GUI path; never given to the
   agent. Acceptance mirrors `docs/SYSTEM_TUNNEL_PLAN.md`: in a clean terminal (no
   proxy/env) `curl ifconfig.me` shows server IP; browser also shows server IP;
   `opencode` no longer gets `403 country`/timeouts; DISCONNECT restores home IP,
   routes and DNS exactly; `scutil --dns` matches baseline after disconnect. Also verify
   no secrets in helper log/journal/stats outputs (grep log paths; journal has non-secret
   fields only). *Proves:* real handshake/interop on host, Keychain-to-helper secret
   flow, full acceptance criterion. (Requires owner's real profile; parser
   provisional rules may need adjustment from redacted sample — no values logged.)
8. **Lifecycle: crash cleanup, sleep/wake, Wi-Fi/network change (owner-run).** Implement
   `reconcile.rs` startup cleanup, IOKit power handling, SCDynamicStore observer,
   auto-reconnect client path (Keychain resend after helper restart). Tests (owner):
   `kill -9` helper while connected → launchd restarts → journal reconciliation removes
   stale routes/restores DNS before serving; app/GUI resends config from Keychain and
   reconnects; sleep/wake and Wi-Fi switch → routes/DNS reasserted, endpoint bypass
   updated if gateway changed, traffic resumes; `launchctl bootout`/SIGTERM clean
   teardown. *Proves:* recovery and no orphan routes/DNS, honest state reporting.
9. **New `gui/` menubar client + legacy packaging (`gui/`, `packaging/`).** Build new
   menubar (separate from existing `app/`, which remains untouched): status polling from
   helper, import `.conf` via `rfd` → strict parse → Keychain, Connect/Disconnect,
   redacted errors, helper install/status guidance, no proxy fallback. Build
   `gui/dist/AmneziaRust.app` with new `gui/make-app.sh` (legacy path); optional
   `packaging/pkg` Installer component; uninstaller. **[OWNER]** installs app/helper via
   Installer/script and runs the same acceptance as step 7 from the menubar. *Proves:*
   end-user flow without terminal, install/update/uninstall fixed paths, no changes to
   legacy `app/`/`tunnel/`/`tunnel-core/`.
10. **Hardening, interop verification, optional SMAppService branch.** Run synthetic
    AWG 3.1 interop suite against `amneziawg-go` loopback (S1–S4, H1–H4 ranges,
    Jc/Jmin/Jmax, I1–I5 all tags incl. d/ds/dz, HeaderProtectionKey on/off, CPA,
    RandomTrailers on/off, DisableCookies, PSK, timing ranges/KeepaliveTimeout,
    PersistentKeepalive range, rekey ranges); fix/waive failures. Complete vendor
    patches (Debug/zeroize, stats dumper disable, strict engine parser, `run_command`
    unreachable), add secrets grep/log audit, performance measurement (throughput/latency
    through helper), uninstall test, macOS 12 compile/availability check or explicit
    floor raise. Optional: add `gui/` `SMAppService` registration for signed/notarized
    app + System Settings approval flow (requires paid Developer ID/notarization; owner
    decides). *Proves:* wire fidelity, secret hygiene, distribution readiness; no
    claims beyond tested evidence.

## 10. Risks and honest unknowns

1. **No live privileged verification yet.** utun creation, AF-header byte order,
   route messages, DNS writes, and IPC install have not been run live (audit was
   read-only; hard constraints forbid agent-run sudo/system changes). Step 4 asserts
   the header ABI; headers do not document the 4-byte framing byte order.
2. **`PF_ROUTE` exact macOS 26 semantics** (sockaddr_dl gateway vs gateway IP,
   `RTF_IFSCOPE`/scoped defaults, split `/1` routes, route flags) are unverified;
   existing active VPN utuns on host (Proton/IPVanish/v2RayTun) may conflict. Tests must
   match ownership and may require those VPNs to be off.
3. **SCDynamicStore DNS behavior** (`State:/Network/Global/DNS` vs per-service UUID key,
   `SupplementalMatchDomains=[""]`, configd overwrite timing, own-notification loop,
   IPv6 DNS leak) is unverified; if it fails step 5, stop and re-audit before any
   subprocess fallback.
4. **Engine AWG 3.1 fidelity gaps** (CPS `<rc>/<rd>` unreachable, `<d…>` missing,
   unknown tags dropped, CPA can exceed MTU, KeepaliveTimeout dead, once-sampled timers,
   cookie-retry attempt cap, plain-WG dual-accept, endpoint one-shot resolution) are
   known from synthetic code audit; fixes are planned but interop against
   `amneziawg-go`/real server is not yet proven. `RandomTrailers` first handshake uses
   blind UDP window; no 16-byte alignment when CPA unset differs from go.
5. **Real Premium `.conf` shape unknown** (no real file read by agents). Strict parser
   may false-reject real configs (missing MTU, duplicate lines, hostname endpoint,
   unknown-but-tolerated keys, IPv6 fields). Rules are provisional until a redacted
   sample diff; errors must never echo values. IPv6 rejection is fail-closed for
   prototype but may block real profiles containing v6.
6. **Secrets in memory:** vendor key/config types still have Clone/Debug and incomplete
   zeroize; helper memory (including swap) is an honest residual risk until patches
   land. Root helper must never log keys; `RLIMIT_CORE=0`, `print_stats=false`,
   `log_ips=false`. Keychain ACL/availability for future signed app is unverified.
7. **Peer authentication for ad-hoc builds:** no Team ID means designated-requirement
   checks reject; cdhash pin breaks on every rebuild/update and requires installer/UDP
   config update; uid-only prototype is weaker (same-uid processes can connect). Proper
   distribution needs paid signing/notarization, which is a user decision.
8. **SMAppService vs legacy:** header says apps containing LaunchDaemons must be
   notarized; ad-hoc/Personal Team behavior unverified on host and likely fails;
   legacy installer works on 12+ but requires owner admin authorization once. macOS 12
   runtime is unavailable here; compile-only availability guards must be verified.
9. **Sleep/wake and network churn:** IOKit callback timing, configd recomputation of
   DNS after wake, stale routes after `kill -9`, and helper restart races are designed
   but unverified until owner-run step 8. Auto-reconnect after helper crash requires
   running GUI; helper cannot recover secrets from disk by design.
10. **Installer/socket race and permissions:** `/var/run` is a symlink to
    `/private/var/run`; stale socket unlink must verify `S_IFSOCK`+owner+dir ownership;
    launchd plist ownership/modes must be exact; all install commands are owner-run and
    must never be automated by agents. `launchctl`/SMAppService state changes need
    owner approval.
11. **Performance/MTU:** engine does per-packet syscalls, `tun_reader` buffering and
    250 ms loops; per-packet Vec allocations in `MacUtunDevice` prototype may be slower;
    default MTU 1420 vs 1280/other Windows/NE defaults not frozen until real config +
    packet-size testing. No benchmarks yet.
12. **No kill switch, no IPv6 routing in prototype, no hot reload/rekey-on-change UI,
    single active tunnel, single allowed uid**; these are explicit scope limits, not
    silent omissions. Existing `app/` proxy/NE code remains untouched as historical
    fallback and may confuse users until `gui/` replaces it.

## 11. Exact user actions / decisions requested

1. **Review/approve this plan** and the provisional strict-parser decisions
   (duplicate policy, KeepaliveTimeout: implement vs reject, IPv4-first rejection of
   IPv6 configs, MTU default 1420, hostname endpoint policy).
2. **Owner-run privileged steps** (after implementation): run
   `packaging/install-helper.sh` with admin authorization; run steps 4–8 verification
   (`utun-spike`, route/DNS checks via read-only `ifconfig`/`netstat -rn`/`scutil --dns`,
   real-profile acceptance, crash/sleep/Wi-Fi tests). Agents do not run `sudo` or
   system-changing commands.
3. **If available, provide a redacted real Premium `.conf`** (replace only values of
   `PrivateKey`, `PublicKey`, `PresharedKey`, `HeaderProtectionKey`; leave structure)
   to freeze strict parser rules and MTU/endpoint/duplicate decisions.
4. **Decide signing/distribution model:** legacy owner-installed LaunchDaemon for
   own-Mac/free build (default) vs paid Apple Developer Program + notarization if
   `SMAppService`/public distribution is wanted later. Also decide whether macOS 12
   support must be validated on a 12 machine or floor raised to 13+.
5. **During owner-run network tests:** ensure other VPN/NE software (e.g. active
   Proton/IPVanish/v2RayTun extensions noted on this host) is not conflicting; keep
   baseline snapshots of routes/DNS so restore can be verified.
