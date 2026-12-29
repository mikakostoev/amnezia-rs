# Audit: AYastrebov/awgtun

Date: 2026-12-29. Machine: macOS 26.7.3 arm64, Rust 1.98, Xcode installed.

Source reviewed: clone of `https://github.com/AYastrebov/awgtun` at commit
`6992ff75c6d7e8af0296705812ba1ec50adf1c23` (2026-11-02), version 0.12.0.
Clone was kept in `/tmp/audit-awgtun`, not in this repo. No code was copied
into this repo. No sudo, no system network changes, no real `.conf` read.

Method: source reading plus a local build/check on macOS arm64. Tests were not
run (the device test suite needs TUN/root or could touch networking).

## Verdict

**Only reference — do not use as the root helper engine, and do not replace
the vendored `nblib_awg` with it.**

Reasons:

- It is a real, complete, BSD-3-Clause engine with good AWG 2.0/3.0/3.1
  coverage and a working macOS utun implementation. It is a useful reference
  and an independent comparison implementation.
- `nblib_awg` is already integrated and working in our helper, including the
  patched RandomTrailers path. awgtun adds no missing protocol feature that
  would justify replacing it.
- awgtun's `device` layer is driven through a UAPI text socket at a fixed
  `/var/run/wireguard/<iface>.sock` and does not expose a direct Rust API to
  attach a pre-opened utun or configure peers. Using it would mean rewriting
  the helper around `Tunn`/our own event loop, or running `awgtun-cli` as a
  managed process, and then redoing route/DNS/reconnect work it does not do.
- awgtun lacks route management, DNS management/resolution, and explicit
  sleep/network-change reconnect handling. Those remain our helper's job
  either way; using its device layer would add constraints without removing
  work.

If we ever need a second implementation for differential testing, or a
reference for Darwin PF_SYSTEM utun code, awgtun is a good candidate to
borrow from (with BSD notice) or to run as a test oracle. It is not the engine
for the LaunchDaemon helper.

## 1. License and vendoring

- License: **BSD-3-Clause** (`LICENSE.md`, inherited from Cloudflare
  boringtun; copyright notice retained). Cargo metadata says BSD-3-Clause.
- Vendorable in principle: yes, with the BSD copyright notice, license text
  and disclaimer retained in source redistribution and binary documentation.
- No GPL code in the repo. README says AmneziaWG support was written from
  amneziawg-go (MIT) and by observing amneziawg-tools / kernel module (GPL-2.0)
  for wire behavior only. `deny.toml` allows only permissive licenses for the
  dependency tree (Apache/MIT/BSD/ISC/Zlib etc.).
- Caveat: vendoring the whole workspace also brings `awgtun-cli`'s
  `daemonize` dependency, which upstream's `deny.toml` notes has an unmerged
  UB report (`RUSTSEC-2025-0069`). The library does not use it; vendoring only
  the `awgtun` crate avoids it.

## 2. Real API surface (reading + compile check)

Workspace members: `awgtun` (library, rlib), `awgtun-cli` (userspace tunnel),
`awgtun-ffi` (C ABI staticlib/cdylib, optional JNI).

Main library modules (`awgtun/src/lib.rs`):

- `awgtun::amnezia`: configuration model and parsing.
  - `Amnezia2Config`, `Amnezia3Config`; nested `HeaderConfig`,
    `HeaderRange`, `PaddingConfig`, `JunkConfig`, `InitPacketConfig`,
    `CpsChain`, `TimingRanges`, `U32Range`, `HeaderProtection`.
  - `Amnezia3Config::parse(&str)` parses a **UAPI-style** newline-separated
    `key=value` block (snake_case, hex `header_protection_key`). It is not a
    full `.conf` parser: no `[Interface]`/`[Peer]` sections, no `PrivateKey`
    handling, no CamelCase-to-snake translation (`HeaderProtectionKey`,
    `ContentPaddingAddition`), and `HeaderProtectionKey` is hex, not base64.
    A caller must translate a `.conf` as `awg setconf` does.
  - `to_uapi_block()` round-trips the 3.x fields.
- `awgtun::noise`: protocol state machine, no network stack.
  - `Tunn` constructed with `Tunn::new`, `Tunn::new_with_amnezia`,
    `Tunn::new_with_amnezia3`.
  - Driving loop: `encapsulate`, `decapsulate`,
    `handle_verified_packet` (used by device), `update_timers`,
    `format_handshake_initiation`, `poll_outgoing_packet` /
    `has_outgoing_packets` (drain pre-handshake I-packets/junk),
    `set_mtu`, `reset_udp_window`, `stats`, `time_since_last_handshake`.
  - Public helpers: `PacketClassifier`, `parse_incoming_packet_config`,
    `TunnResult`, `handshake`/`rate_limiter`/`session` submodules. Many
    handshake internals are `pub(crate)`.
- `awgtun::serialization`: `KeyBytes` parses 32-byte keys from hex or
  base64 (43/44 chars).
- `awgtun::phobos`: optional client-side UDP obfuscation codec (not relevant
  to AWG; no I/O).
- `awgtun::x25519`: re-export of `x25519-dalek` types.
- Optional `device` feature (`awgtun::device`): `Device`, `DeviceHandle`,
  `DeviceConfig`, `tun`, `poll`, `peer`, `allowed_ips`, `api`,
  `drop_privileges`, `integration_tests` (cfg test).
  - `DeviceHandle::new(name, DeviceConfig)` creates a utun device, binds UDP
    sockets and starts worker threads; `wait()`/`clean()` control it.
  - Configuration is **not** a public Rust method on `DeviceHandle`.
    `Device::register_api_handler()`/exposed UAPI socket accepts `get=1` and
    `set=1` text commands, including the AmneziaWG keys. `api_set` is
    private. `Device::new` and `set_amnezia_config` are public on `Device`,
    but peer mutation is only via UAPI; direct existing-peer update panics
    ("Remove and add again instead").
- `awgtun-ffi`: C API `new_tunnel_amnezia`, `new_tunnel_amnezia3`,
  `wireguard_write/read/tick/poll_outgoing_packet`, plus JNI exports.
  Not needed for the helper.

So parsing config and driving handshakes directly is possible with
`Amnezia3Config::parse` + `Tunn::new_with_amnezia3` + the `Tunn` methods above.
The higher-level `device` layer is UAPI-socket oriented.

## 3. AWG support: parsed vs implemented

All listed features are **implemented in the wire path**, not merely parsed.
Verified by reading `noise/mod.rs`, `noise/timers.rs`,
`noise/rate_limiter.rs`, `device/mod.rs`, `device/api.rs`, and the unit tests
in `amnezia.rs` / `noise/mod.rs`.

| Feature | Status | Notes |
|---|---|---|
| Jc / Jmin / Jmax (2.0) | Implemented | `JunkConfig`; queued before handshake, drained by caller/device; half-open `[Jmin, Jmax)`; 16-bit fields. |
| S1-S4 padding (2.0) | Implemented | 16-bit fields; applied to init/response/cookie/transport incl. keepalive; `S1-S4 >= 12` enforced when header protection is on. |
| H1-H4 headers (2.0) | Implemented | Ranges with overlap validation; replaces message type; little-endian u32. |
| I1-I5 CPS packets (2.0) | Implemented | Tags `b`, `t`, `r`, `rc`, `rd`, `d`, `ds`, `dz`; any subset allowed; queued before junk/init and drained. |
| HeaderProtectionKey (3.0) | Implemented | 32-byte key; raw ChaCha20 over protected header span, nonce from padding prefix; all-zero means off; config is UAPI hex, `.conf` base64 must be converted. |
| ContentPaddingAddition (3.0) | Implemented | Inside AEAD on transport; bounded by UDP window, MTU and caller buffer; 0 range disabled. |
| Timing ranges (3.0): RekeyAfterTime, RekeyTimeout, RejectAfterTime, KeepaliveTimeout, MaxHandshakeAttempts, PersistentKeepalive interval | Implemented | Used by `Timers` in handshake retries/rekey/keepalive; all-zero falls back to WireGuard defaults; retry jitter 0-334 ms. |
| RandomTrailers (3.1) | Implemented | Send/receive trim, device classifier/trim path, sliding UDP window reset on endpoint change; needs both peers. |
| DisableCookies (3.1) | Implemented | Passed to rate limiter; suppresses under-load cookie path. |
| Legacy 1.x (`j1`, `j2`, `j3`, `itime`) | Explicitly rejected | `UnsupportedLegacyField`. |
| `mtu` | Fork-specific UAPI key | Accepted for FFI/JNI; device prefers live interface MTU. |

Not "missing" but worth knowing (documented in upstream's AMNEZIA.md and
confirmed in source):

- No 16-byte content alignment when ContentPaddingAddition is unset
  (amneziawg-go does align; observable size difference, not interop failure).
- Timing randomization is per-`Tunn`/per-peer, not device-wide.
- Persistent keepalive timer re-arms on fire, not on every authenticated
  packet (differs from amneziawg-go).
- No lower bound check on decapsulated IPv4 total-length field.
- Live config change rebuilds peer `Tunn`s and resets sessions.
- Interop (go, kernel module, live 3.1 server) is documented as manual, not
  automated; our audit did not rerun live tests.

## 4. Networking / tunnel stack: what exists and what is missing

Exists with `device` feature:

- **TUN adapter**: Darwin `tun_darwin.rs` uses `PF_SYSTEM` /
  `SYSPROTO_CONTROL` / `com.apple.net.utun_control` (`utun[0-9]+`), reads/writes
  with 4-byte address-family header, gets MTU via `SIOCGIFMTU`. Linux
  `tun_linux.rs` also present. No NetworkExtension, no Apple entitlement, no
  System Extension; plain utun through root.
- **UDP transport**: IPv4/IPv6 listening sockets; optional connected UDP
  socket per peer; endpoint roaming updates peer endpoint from received
  packets; `fwmark` only on Linux-family.
- **Packet processing**: WG/AWG encaps/decaps, IPv4/IPv6 tunnel writes,
  allowed-IP destination checks, replay window, cookie/rate limiting,
  pre-handshake I/junk queue draining, multi-thread event loop (4 threads by
  default on macOS, kqueue; epoll on Linux).
- **Handshake lifecycle/timers**: handshake initiation/response, retries,
  rekey/reject/keepalive timers, session ring, encrypted cookie handling;
  periodic 250 ms timer event drives peer timers; 1 s event polls MTU and
  resets rate limiter.
- **Control plane**: WireGuard UAPI socket (`get=1`/`set=1`) at
  `/var/run/wireguard/<iface>.sock`, UAPI fd variant on Linux, privilege drop,
  cleanup.

Missing / not provided:

- **Routing**: no route installation/removal at all. `AllowedIps` only
  filters packets; `awg-quick`/`ifconfig`/`route` must configure addresses,
  routes and endpoint exclusion. (Integration tests shell out to `ifconfig`/
  `route` themselves.)
- **DNS**: no DNS server configuration, no resolv.conf/DNS leak handling, and
  no endpoint hostname resolution. UAPI `endpoint` must be a literal
  `ip:port`; README notes this explicitly.
- **Reconnect / lifecycle policy**: no handling of sleep/wake, Wi-Fi changes,
  route loss, or interface re-creation. On `ConnectionExpired` it closes the
  per-peer UDP socket; WireGuard timers can start a new handshake when traffic
  or keepalive needs it, and inbound packets can roam the endpoint, but there
  is no supervisor or network-change trigger. A daemon manager must own this.
- **Peer reconfiguration**: direct update of an existing peer panics; remove
  and add again (or rebuild). No public Rust `DeviceHandle` peer API; use UAPI
  text socket.
- **Performance features**: no batched I/O or GSO; one `recv_from` per
  datagram; multi-thread event loop can reorder datagrams between threads
  (WireGuard replay window tolerates it).
- **No batched atomic send**: I-packets/junk/handshake are separate queued
  datagrams requiring the caller to drain in order before the initiation.

## 5. macOS ARM64 buildability (actually run)

Environment note: on this machine plain `cargo check` first failed inside
`ring 0.17.14`'s C build with `fatal error: 'TargetConditionals.h' file not
found` — Xcode's toolchain `cc` does not find the SDK unless `SDKROOT` is set.
This is a host environment issue, not an awgtun source issue.

Commands run in `/tmp/audit-awgtun`:

- `SDKROOT="$(xcrun --show-sdk-path)" cargo check -p awgtun --features device`
  — **PASS** (debug check, arm64-apple-darwin).
- `SDKROOT="$(xcrun --show-sdk-path)" cargo check -p awgtun-cli` — **PASS**.
- `SDKROOT="$(xcrun --show-sdk-path)" cargo build -p awgtun-cli` — **PASS**,
  produced an arm64 Mach-O `target/debug/awgtun-cli` (8.5 MB).
- `cargo check` without `SDKROOT` — fails in `ring`'s C compile as above.
- Tests and `awgtun-ffi` were not built/run (FFI not needed here).

Dependency/platform profile:

- Mostly Rust, but **not pure Rust**: `ring 0.17` builds C/assembly via `cc`
  (requires Xcode SDK/`SDKROOT`). Other native-ish deps: `libc`, `nix`
  (Unix time/user), `socket2`; crypto: `chacha20`, `chacha20poly1305`,
  `x25519-dalek`, `blake2`, `hmac`, `subtle`, `getrandom`. `portable-atomic`.
- No Swift, Objective-C, Apple frameworks, or signing/NetworkExtension
  dependencies in the library or CLI. macOS-specific code is Rust + `libc`/
  `kqueue`/Darwin ioctl/utun syscalls.
- MSRV 1.97 (host 1.98 satisfies). Workspace edition 2018/2021. Upstream CI
  lists `aarch64-apple-darwin` native builds/releases.
- `awgtun-cli` uses `daemonize` (see license caveat above).

## 6. Architecture / performance notes

- Fork of Cloudflare boringtun. Per-peer `Tunn` holds handshake, 8-session
  ring, timers, AWG config, pre-handshake queue; `Device` holds peers, allowed
  IPs, UDP sockets, utun, rate limiter, `Amnezia3Config`.
- Device worker model: N event-loop threads (default 4) with a shared device
  lock; per-peer connected UDP socket on demand; anonymous UDP handler and
  connected handler both process packets; 250 ms periodic timer for all peers;
  1 s periodic job for rate limiter and MTU.
- Upstream documented benchmark figures (1280-byte payload, relative values,
  not independently measured by us): encapsulate ~500 ns WG / ~514 ns AWG 2.0 /
  ~616 ns AWG 3.0; decapsulate ~635 / ~635 / ~732 ns; handshake init ~39 µs;
  AWG 3.0 config randomness optimized with buffered CSPRNG (~18× cheaper than
  per-draw `getrandom`). No batched I/O; single `recv_from` per datagram is the
  known throughput limiter, so the device layer is likely slower than
  amneziawg-go under high packet rates.
- Upstream reports manual interop with amneziawg-go (2.0), kernel module (3.0,
  rekey/sustained traffic), and a live 3.1 server (random trailers), but no
  automated cross-implementation test. Our `nblib_awg` integration has the
  patched trailer path and is already part of the helper; moving to awgtun
  would require re-validating all of that, plus adopting its
  `Tunn`/`Device`/UAPI model and adding the missing route/DNS/reconnect layer.

## Summary for the tunnel project

awgtun is high-quality and legitimately vendorable (BSD-3-Clause), and its
AWG feature coverage is complete for 2.0/3.0/3.1. But it is a separate engine
with its own device/UAPI architecture and no route/DNS/reconnect management.
There is no protocol gap in our already-working `nblib_awg` that it fills.
**Use awgtun only as a reference/test oracle; keep `nblib_awg` in the root
helper.**
