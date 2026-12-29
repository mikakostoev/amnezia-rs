# Architecture report — Rust `utun` client + root LaunchDaemon helper + vendored engine

Status: final workflow report (no code edits in this step).
Date: 2026-12-29.
Host: macOS 26.7.3 arm64, rustc 1.98, cargo, Go 1.26.2, Xcode 27.3, Swift 6.4.

This document reports what exists on disk **now**, what was compiled and tested in
this report step, and what is still unverified. It is written in simple English.
The detailed research lives in `docs/TECHNICAL_AUDIT.md`,
`docs/SYSTEM_TUNNEL_PLAN.md`, `docs/SYSTEM_TUNNEL_NOTES.md`,
`docs/ARCHITECTURE_UTUN_PLAN.md` (plan only), `docs/AUDIT_UTUN_ROOT.md`,
`docs/AUDIT_ENGINES.md`, `docs/AUDIT_AWGTUN.md`,
`docs/AUDIT_AMNEZIA_CLOAK.md`, `docs/AUDIT_ENGINE_FIXES.md`,
`docs/ENGINE_PATCHES.md` (recommendations only, **not applied**), and
`docs/UTUN_PROTO.md` (prototype run notes).

How to read the status labels in this report:

- **RUN-PASS** — a command was actually executed in this report step and passed.
- **STATIC** — checked by reading source/docs; no live execution.
- **UNVERIFIED** — could not be tested here because it needs `sudo`/password, a
  real Premium `.conf`, or a system network change (all forbidden for agents).

---

## 1. Verdict

**Yes — a full Rust AmneziaWG 3.1 client can be built on this architecture
without Network Extension and without a paid Apple Developer Program.** The
proof is partial (it is not yet a live-tested tunnel), but the key gates that
blocked the Network Extension route are all absent here:

| Gate | Evidence | Status |
|---|---|---|
| No Network Extension / no paid entitlement needed | The design uses a plain root LaunchDaemon + `utun` control socket (`PF_SYSTEM`, `com.apple.net.utun_control`), the same mechanism used by `amneziawg-go` (MIT, reviewed in `/tmp`). Neither uses NE or `packet-tunnel-provider-systemextension`. | STATIC |
| `utun` API exists and is reachable | SDK headers `net/if_utun.h`, `sys/kern_control.h` verified. Read-only probe: `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` + `CTLIOCGINFO` for `com.apple.net.utun_control` succeeds unprivileged (`ctl_id=5`). Only `connect()` (interface creation) needs root; it was deliberately not run. | STATIC (probe in `AUDIT_UTUN_ROOT.md`) |
| Root helper installs without Apple notarization | Legacy `/Library/LaunchDaemons/<label>.plist` + root-owned helper binary (`launchctl bootstrap system ...`, admin password once) works on macOS 12+ and needs no Developer ID. `SMAppService` is the macOS 13+ alternative but Apple requires a signed, notarized app for LaunchDaemons, so it is **not** required for this path. | STATIC (header facts) + UNVERIFIED (install not run) |
| Unprivileged client ↔ root helper IPC can be authenticated | Probe verified `getpeereid()`, `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`, and `SecCodeCopyGuestWithAttributes` on an `AF_UNIX` stream pair. Prototype uses uid check only; code-signature pinning is not in the prototype. | STATIC (probe) / uid check RUN-PASS in unit test |
| Network setup without a shell | Interface/MTU/address via `ioctl` is implemented; routes and DNS currently use fixed-argv `/sbin/route` and `/usr/sbin/networksetup` subprocesses (no shell), **not** the planned `PF_ROUTE` + `SCDynamicStore` zero-subprocess design. Fixture tests for parsing pass; live calls not run. | STATIC / UNVERIFIED live |
| Rust client + root helper + vendored engine actually compiles on this Mac | `utun-proto` builds in release for arm64: `utun-helper` (2.49 MB) and `utun-ctl` (560 KB), linked against `vendor/amneziawg-rs` (`nblib_awg`, feature `amnezia`). | RUN-PASS |
| Engine speaks AmneziaWG 3.1 | Vendored `nblib_awg` has Jc/Jmin/Jmax, S1–S4, H1–H4, I1–I5, HeaderProtectionKey, ContentPaddingAddition, RandomTrailers, DisableCookies, timing ranges (verified by 16 synthetic tests earlier in `/tmp`). Known gaps remain (below). | STATIC + earlier synthetic tests |

**Honest limits of the "yes":**

1. **No live tunnel has run yet.** `utun` creation, the 4-byte address-family
   frame, routes, DNS, LaunchDaemon install, and IPC end-to-end were all
   blocked by the hard constraints (`sudo` needs a password, no system network
   changes allowed for agents). The owner live test (section 4) is the missing
   proof.
2. **AWG 3.1 protocol fidelity is not complete.** The earlier engine audit
   found real bugs in `vendor/amneziawg-rs`; only the RandomTrailers decode bug
   was patched earlier. The rest (`P1`–`P6` in `docs/ENGINE_PATCHES.md`) are
   still **unapplied** — verified in this step: `parse_cps_string` in
   `vendor/amneziawg-rs/src/core/peer.rs` still checks `starts_with("r ") ||
   starts_with('r')` before `rc`/`rd`, so `<rc N>`/`<rd N>` remain unreachable,
   odd-length `<b HEX>` can still panic, `ContentPaddingAddition` clamp still
   ignores S4+32 B, and `KeepaliveTimeout` is still parsed but unused. "Full
   AWG 3.1" is therefore **not yet true at the wire level** for those fields.
3. **The prototype's network layer diverges from the plan.** The plan said
   `PF_ROUTE` for routes and `SCDynamicStore` for DNS (no subprocesses). The
   code uses fixed-argv `/sbin/route` and `/usr/sbin/networksetup`. That is
   shell-free but has known downsides (persistent per-service DNS changes,
   localized CLI output, no configd notification/reconcile).
4. **IPv6 is incomplete.** IPv6 interface addresses are set via ioctl, but an
   IPv6 endpoint exclusion route and IPv6 `AllowedIPs` routes return an error
   (`netcfg.rs:447`, `:484`). A real profile containing IPv6 peer endpoints or
   routes will fail at `configure()`; there is no kill switch.

**Bottom line:** the architecture is sound and the blocking gates for a free
self-built client are cleared on paper and at compile/test level. Whether it
carries traffic on this Mac is still **UNVERIFIED** until the owner runs the
one command in section 4.

---

## 2. Engine decision: keep vendored `nblib_awg`, not awgtun

**Decision: keep `vendor/amneziawg-rs` (`Wireguard-W-RS`, lib `nblib_awg`,
feature `amnezia`) as the engine. `awgtun` is reference/oracle only.**

Why (from `docs/AUDIT_AWGTUN.md`; the clone was compiled in `/tmp` at commit
`6992ff7`, v0.12.0):

- **Already integrated and working.** `utun-proto` links `nblib_awg` today,
  including the previously patched RandomTrailers decode path, and the release
  build passes.
- **awgtun adds no missing protocol feature.** It covers the same AWG 2.0/3.0/3.1
  fields (Jc/Jmin/Jmax, S1–S4, H1–H4, I1–I5 with CPS tags, HeaderProtectionKey,
  ContentPaddingAddition, RandomTrailers, DisableCookies, timing ranges) and has
  the same class of documented gaps (no 16-byte content alignment when CPA is
  unset, per-tunnel timing randomization differs, persistent-keepalive re-arm
  differs, no IPv4 total-length lower bound, live config change resets
  sessions, manual-only interop).
- **Its device layer does not fit our helper.** awgtun drives its device via a
  UAPI text socket at fixed `/var/run/wireguard/<iface>.sock` and has no public
  direct API to attach a pre-opened `utun` and configure peers; using it would
  mean rewriting the helper around its `Tunn` type or running `awgtun-cli` as a
  child process — and then still building route/DNS/reconnect ourselves.
- **It lacks exactly what the helper must own anyway:** route setup/removal,
  DNS configuration, endpoint hostname resolution (literal `ip:port` only),
  sleep/Wi-Fi/network-change reconnect policy. Its device feature creates a
  Darwin `PF_SYSTEM` utun (useful reference) but does not manage routes/DNS.
- **Best use:** keep it as an independent test oracle / differential
  implementation and as a Darwin `utun` reference. It is BSD-3-Clause, so
  copying small pieces with notice is legally possible, but no code was copied.
- **Build check (earlier audit):** with `SDKROOT="$(xcrun --show-sdk-path)"`,
  `cargo check -p awgtun --features device` and `cargo build -p awgtun-cli`
  passed on arm64 (8.5 MB Mach-O CLI). Without `SDKROOT`, `ring`'s C build
  failed to find `TargetConditionals.h` — an environment issue, not a source
  issue. No code from it was copied into the repo.

Also rejected: **`amnezia-cloak`** (Swift/bash wrapper that installs a
NOPASSWD sudoers helper, runs root `awg-quick` and `amneziawg-go`, has no kill
switch, exposes secrets in UI/stderr, and allows root execution through
`PostUp`/`PostDown` from imported configs) — reference only for the MIT
`vpn://` decoder and a few UX ideas. **`amneziawg-go`** (Go, MIT) is a good
protocol oracle and `tun/tun_darwin.go` syscall reference, but is not the
architecture we want.

---

## 3. What was built, and what was actually verified

The workflow produced **one prototype crate** (`utun-proto/`) plus a LaunchDaemon
plist template and four scripts. The planned `core/`, `client/`, `gui/`,
`packaging/` crates do **not** exist yet; `app/`, `tunnel/`, `tunnel-core/` were
left as-is (no files modified after 08:55; the repo is not a git repository, so
no `git diff` is available to prove this independently).

### 3.1 Files on disk

| Path | Purpose | Lines |
|---|---|---|
| `utun-proto/Cargo.toml` | Crate with lib + two bins; depends on `nblib_awg` path, `smol`, `libc`, `serde`, `serde_json`, `base64` | 24 |
| `utun-proto/src/lib.rs` | Module exports + best-effort `wipe_bytes`/`wipe_string` | 36 |
| `utun-proto/src/config.rs` | Strict Premium `.conf` validator (unknown key/section, duplicate, `PostUp`/`PostDown` rejected; errors carry line + key name only, never values); calls engine `parse_text` after validation | 434 |
| `utun-proto/src/utun.rs` | `PF_SYSTEM` control socket → `CTLIOCGINFO` → `connect(sockaddr_ctl)` → `getsockopt(UTUN_OPT_IFNAME)`; 4-byte big-endian AF framing encode/decode + unit tests | 360 |
| `utun-proto/src/netcfg.rs` | Interface MTU/address/flags via `ioctl`; routes via fixed-argv `/sbin/route`; DNS via fixed-argv `/usr/sbin/networksetup` with original-DNS guard; `NetCleanup` deletes routes in reverse and restores DNS | 885 |
| `utun-proto/src/engine.rs` | `UtunDevice` implements `nblib_awg::TunDevice` over a raw non-blocking utun fd (no 4-byte header visible to engine); starts `Node::try_new(..., print_stats=false, log_ips=false, 2 workers)`; `EngineHandle::stats()` reads peer `rx_bytes`/`tx_bytes`/`last_handshake_time` | 342 |
| `utun-proto/src/ipc.rs` | Newline-delimited JSON over `AF_UNIX`; 4 MiB line cap, 64 KiB config cap; `get_peereid()` uid check; fixed ops only | 228 |
| `utun-proto/src/bin/utun-helper.rs` | Root helper. `run <conf>` one-shot mode; `serve --socket ... --allowed-uid N` daemon mode with `ping`/`status`/`stats`/`connect`/`disconnect`; SIGINT/SIGTERM cleanup; 0600 Unix socket chowned to allowed uid; rejects uid 0 clients | 567 |
| `utun-proto/src/bin/utun-ctl.rs` | Unprivileged control CLI (`--socket`, `connect <conf>`, `status`, `stats`, `disconnect`, `ping`); base64-encodes config in memory for IPC | 110 |
| `utun-proto/tests/config_tests.rs` | 9 synthetic config tests (all AWG 3.1 keys accepted, secret-free summary/errors, unknown key, `PostUp`/`PostDown`, two peers, missing endpoint, duplicate/section, oversize) | 173 |
| `utun-proto/tests/ipc_tests.rs` | 4 IPC tests (JSON roundtrip, peer uid, line limit, base64 size limit) | 78 |
| `helper/launchd/dev.amneziars.helper.plist` | Legacy LaunchDaemon template, label `dev.amneziars.helper`, `RunAtLoad`, `KeepAlive=false`, log to `/var/log/amneziars-helper.log`, `<ALLOWED_UID>` placeholder | 50 |
| `scripts/run-utun-proto.sh` | Owner-only one-command live test: builds release, validates config path (metadata only), runs `sudo ./utun-proto/target/release/utun-helper run <abs-path>`, prints verification steps | 144 |
| `scripts/install-helper.sh` | Owner-only install/uninstall of daemon to `/usr/local/libexec/amneziars-helper`, `/Library/LaunchDaemons/dev.amneziars.helper.plist`, log; `bootstrap` with `load -w` fallback; no sudoers; fixed paths, no wildcards | 380 |
| `scripts/verify_tunnel.sh` | Read-only baseline/`--expect-vpn` snapshot (external IP, default route, utuns, SOCKS proxy, port 10808, extension status) | 183 |
| `scripts/check_no_secrets.sh` | Static scan of new sources/scripts/plists for secret-logging patterns; prints file:line + rule name only | 91 |

### 3.2 Verified by running in this report step

| Check | Result |
|---|---|
| `cargo test --manifest-path utun-proto/Cargo.toml` | **RUN-PASS**: 23 tests pass, 0 fail — 10 lib unit tests (ioctl masks, route/service/hardwareport/DNS parsers, ifname validation, AF header encode/decode, malformed frames, IPC line limit), 9 config tests, 4 IPC tests. |
| `cargo build --release --manifest-path utun-proto/Cargo.toml` | **RUN-PASS**: optimized build finished in ~26 s; `utun-proto/target/release/utun-helper` = 2,485,568 bytes, `utun-ctl` = 560,704 bytes; both Mach-O arm64 executables. Only warnings from the vendored engine (unused methods). |
| `bash scripts/check_no_secrets.sh` | **RUN-FAIL (false positive)**: exits 1 with 3 hits at `utun-proto/tests/config_tests.rs:14,35,48` — these are the synthetic fixture `format!` lines containing the literal text `PrivateKey = {}`, `HeaderProtectionKey = {}`, `PresharedKey = {}`, not real secrets. `core/` and `client/` are reported `SKIP: not present`. Fix needed: allowlist test fixture literals or build keys from non-literal names. |
| `bash scripts/verify_tunnel.sh` | **RUN-PASS (read-only)**: exit 0. Baseline shows external IP `<home-ip>`, default route via `en0` gateway `<gateway>`, and **existing third-party utun interfaces** (`utun0`, `utun1`, `utun2`, `utun3`, `utun22`, the last with `<other-vpn-ip>`) plus a configured-but-disabled SOCKS proxy. Confirms other VPN software is active on this Mac and must not conflict during the live test. |
| `bash -n` / shell sanity of scripts | Not re-run in this step; scripts were read and use `set -euo pipefail`, fixed paths, quoted variables, no `eval`. |

### 3.3 Could NOT be tested (hard constraints)

All of the following are **UNVERIFIED**:

- Creating a `utun` interface via `connect()` and the 4-byte AF framing against
  the real kernel (endianness/width are an established ABI, not in the header).
- Setting MTU/addresses, adding endpoint-bypass + `AllowedIPs` routes, and
  cleaning them up.
- DNS apply/restore through `networksetup` (and whether `scutil --dns` reflects
  it), plus DNS behavior on network change.
- Installing the LaunchDaemon (`launchctl bootstrap`), socket ownership/mode,
  daemon `serve` lifecycle, and `utun-ctl` end-to-end IPC.
- Running with any real Premium `.conf` (no real config was read by any agent;
  the strict parser rules are provisional and may reject a real profile).
- The engine handshaking with a real AmneziaWG server, traffic flow, stats,
  handshake age, and kill/cleanup on Ctrl-C, crash, `kill -9`, sleep/wake, or
  Wi-Fi change.
- macOS 12 runtime compatibility (only the host 26.7.3 was available).

### 3.4 Doc/code mismatches found while checking the disk

1. `docs/UTUN_PROTO.md` §6 shows ctl at `client/target/release/amneziars-ctl`;
   the real binary is `utun-proto/target/release/utun-ctl` (there is no
   `client/` crate).
2. `docs/UTUN_PROTO.md` says the socket is "root-owned, 0600" in one place, but
   the code (`bind_unix_listener`) chowns it to `--allowed-uid` when the helper
   euid differs; the `install-helper.sh` table says "created by helper,
   root-owned". Pick one and fix the doc/code.
3. `docs/UTUN_PROTO.md` §7 says the helper is "expected to ... disable core
   dumps (`RLIMIT_CORE=0`)". The helper does **not** call `setrlimit`; there is
   no `RLIMIT_CORE=0` in `utun-proto/src`. Treat that as not implemented.
4. `docs/UTUN_PROTO.md` says the helper is installed to
   `/usr/local/libexec/amneziars-helper`; `AUDIT_UTUN_ROOT.md` recommended
   `/Library/PrivilegedHelperTools/`. Both are root-owned; keep one convention.
5. `docs/ARCHITECTURE_UTUN_PLAN.md` (plan only) specifies `PF_ROUTE` + journal +
   `SCDynamicStore`; the prototype uses `/sbin/route` + `networksetup` and has
   no journal/reconcile. This is a real gap versus the plan, not a doc typo.

---

## 4. The owner live test: exact command and what to expect

Run this **as your normal macOS user** from the repo root (the script calls
`sudo` itself and will ask for your password in the terminal; do **not** run it
with `sudo`):

```bash
scripts/run-utun-proto.sh ~/path/to/premium.conf
```

Before you start, note the current direct IP (the read-only baseline observed
in this report was `<home-ip>`); if your Mac currently has another VPN
active, disconnect it first so its routes/DNS cannot be confused with ours.
The script never reads, prints or stores the config contents; only the absolute
path is passed to the helper.

What should happen, in order:

1. `cargo build --release` for `utun-proto` (already built in this step, so it
   should be quick).
2. `sudo` prompt, then the helper runs as root:
   - `config ok: ...` — a sanitized one-line summary (profile name may appear;
     **never** key material). If it prints `config error: ...`, it gives a line
     number and key name (e.g. unknown key, duplicate key, two peers, missing
     endpoint). If the config was rejected, that is a parser finding: save the
     error line and stop — do not paste the config.
   - `status state=connecting|connected iface=utunN rx_bytes=... tx_bytes=...
     handshake_age_s=...` every ~2 s. `connected` appears once a handshake has
     completed (`handshake_age_s >= 0`).
3. In a **second terminal**, while it runs:

   ```bash
   curl --noproxy '*' https://ifconfig.me
   ping -c 3 1.1.1.1
   scutil --dns | head -n 20
   ```

   Expect `curl` to print the Amnezia server's IP (different from the baseline
   `<home-ip>`), ping to work, and `scutil --dns` to list the resolver(s)
   from the config near the top. If `curl` still prints your home IP, the tunnel
   is not carrying traffic: capture the helper's terminal output and press
   Ctrl-C.
4. Press **Ctrl-C** in the helper terminal. Expect `stopped iface=utunN` and
   cleanup of routes/DNS/utun. Then verify restoration:

   ```bash
   curl --noproxy '*' https://ifconfig.me      # should show your normal IP again
   route -n get default                        # should use en0/gateway again
   ifconfig -l | tr ' ' '\n' | grep '^utun'    # no new leftover utun from this run
   scutil --dns | head -n 20                   # normal resolvers
   ```

   Note: this Mac already has other `utun*` interfaces from third-party VPN
   software, so compare the list before and after rather than expecting zero
   `utun` entries.
5. If the helper was hard-killed (`kill -9`/crash) and networking is still
   broken, do **not** improvise route commands — restart the Mac to clear
   kernel routes/DNS state, then re-run to see whether the helper recovers.
   This recovery path is **UNVERIFIED**.

Optional read-only check after the test: `scripts/verify_tunnel.sh --expect-vpn
--baseline <home-ip>` (or `--baseline <your-direct-IP>`). It exits 0 only
if the current external IP differs from the baseline.

Daemon mode (optional, after live test passes): `scripts/install-helper.sh`
(owner-run, admin password once), then `utun-ctl ping|status|stats|connect
<conf>|disconnect` from `utun-proto/target/release/utun-ctl`, and
`scripts/install-helper.sh --uninstall` to remove the daemon. This install path
is **UNVERIFIED**.

---

## 5. Open risks and next steps after a successful prototype

### 5.1 Open risks (all currently unverified unless noted)

1. **No live privileged proof yet** — utun creation, AF framing, route/DNS,
   launchd install and IPC have not run as root on this host. This is the
   single largest risk.
2. **Engine AWG 3.1 gaps are unfixed in `vendor/`** (STATIC, confirmed on disk):
   CPS `<rc>`/`<rd>` unreachable and odd `<b HEX>` can panic (P1);
   `ContentPaddingAddition` clamp can exceed MTU because S4+32 B is ignored
   (P2); `KeepaliveTimeout` parsed but dead (P3); rekey/reject/keepalive ranges
   sampled once and cookie retry bypasses `MaxHandshakeAttempts` (P4); plain
   WireGuard datagrams are still accepted in dual mode (P5); detached engine
   tasks/60 s cleanup loop may linger (P6). A real server may reject or drop
   traffic because of any of these.
3. **Strict parser is provisional** and has never seen a real Premium config.
   Real configs may contain keys, duplicate lines, hostname endpoints (resolved
   once at parse), or IPv6 fields that the validator rejects or mishandles.
4. **Network layer is subprocess-based, not `PF_ROUTE`/`SCDynamicStore`.** DNS
   is set per physical service via `networksetup`, which writes persistent
   service config; if the default interface changes (Wi-Fi → Ethernet) or the
   process crashes, DNS/routes can be left stale. There is no configd
   notification, no state journal, no crash reconcile.
5. **No sleep/wake, no network-change recovery, no kill switch.** These were in
   the plan (`IORegisterForSystemPower`, `SCDynamicStore` notifications) but are
   not implemented.
6. **IPv6 is fail-closed only by accident**: IPv6 endpoint host routes and IPv6
   `AllowedIPs` routes return errors, so such profiles fail to start; there is
   no IPv6 leak policy or kill switch. DNS may accept IPv6 resolvers.
7. **Peer auth is uid-only.** Any process running as your uid can connect to
   the socket; there is no code-signature/cdhash pinning. Fine for a single-user
   self-test, not for distribution.
8. **Secret hygiene is partial.** `wipe_bytes`/`wipe_string` are best-effort
   volatile writes; `nblib_awg` config/key types still derive `Clone`/`Debug`
   and lack complete zeroize; no `RLIMIT_CORE=0`; no Keychain. In-memory secrets
   can reach swap/core dumps. Logs are designed to be secret-free, but that is
   only statically checked.
9. **`check_no_secrets.sh` currently fails** on synthetic test fixture literals
   (false positive); a real secret-logging regression would be hidden behind a
   noisy red result until this is fixed.
10. **Host coexistence**: third-party VPN `utun` interfaces are already active
    on this Mac. Overlapping `AllowedIPs`/default routes or DNS changes may
    conflict with them; test with other VPNs off and compare baselines.
11. **No performance data** for this path: per-packet syscalls, a 5 ms retry
    timer on `EAGAIN`, per-packet `Vec` allocation in `UtunDevice`, and the
    engine's 250 ms timer loop are unbenchmarked.
12. **No client GUI/menubar, no Keychain profile store, no multi-profile, no
    packaged app, and macOS 12 is compile-only/unverified.** Also the daemon
    install path uses `/usr/local/libexec`, while the architecture audit
    suggested `/Library/PrivilegedHelperTools`.

### 5.2 Next steps after the live test passes

1. **Apply and test the engine patches** in this order: P1 (CPS dispatch + safe
   `<b>` + reject unknown tags), P2 (CPA clamp with S4+32 B), P3
   (`KeepaliveTimeout` implement or reject), then P4 (per-event sampling,
   cookie-retry cap, H1–H4 range validation) and P5 (AWG-only mode). Mark
   modified vendor files per Apache-2.0 §4b and add unit tests. Validate
   interop against `amneziawg-go` as an oracle.
2. **Replace the subprocess network layer** with `PF_ROUTE` route messages and
   `SCDynamicStore` DNS (or at minimum add a state journal + crash reconcile),
   and test DNS restore and interface-change behavior on the host.
3. **Add sleep/wake and network-change recovery** (`IORegisterForSystemPower` in
   the helper, `SCDynamicStore` notifications), plus stale route/DNS reconcile
   at helper start.
4. **Fix `check_no_secrets.sh`** false positive, add `RLIMIT_CORE=0`, and audit
   logs/process arguments for secret exposure.
5. **Decide distribution/signing.** For own-Mac/free use, keep the legacy
   LaunchDaemon and choose a peer-auth policy (uid-only vs identifier/cdhash
   pin). For public distribution, a paid Developer ID + notarization is still
   needed for `SMAppService`/Gatekeeper; that decision is the owner's.
6. **Build the menubar client + Keychain profile store** in new dirs (`gui/`,
   `client/`, `core/`), keeping secrets in the helper only, and add IPv6/kill
   switch policy, multi-profile support, and benchmarks.
7. **If macOS 12 support is promised**, build with
   `MACOSX_DEPLOYMENT_TARGET=12.0` and test the legacy flow on a 12 machine;
   otherwise raise the floor to macOS 13+ and document it.
8. **Fix documentation mismatches** listed in §3.4 (ctl path, socket owner,
   helper install path, core-dump claim).

---

## 6. Self-critique: what is theoretical or unverified

- **Everything privileged is theoretical on this host.** No agent ran `sudo`,
  installed the LaunchDaemon, created a `utun`, changed routes/DNS, or read a
  real `.conf`. Statements like "the helper applies routes/DNS and cleans up on
  Ctrl-C" describe **code as written**, not observed behavior.
- **The 4-byte AF header endianness/width is an established ABI, not a header
  guarantee.** It is encoded as big-endian `AF_INET`/`AF_INET6` in `utun.rs`
  and covered by unit tests, but has not been seen on a live kernel fd. The
  audit explicitly flagged this as needing a helper spike.
- **"Root is required for utun creation"** comes from XNU behavior/kernel
  strings and the audit, not from a live non-root `connect()` test (which would
  have created an interface and was forbidden).
- **SMAppService/Legacy launchd behavior on this host** is from SDK headers and
  docs; no `launchctl` command was run. The claim that the legacy path needs no
  paid account is architectural reasoning + header statements, not a completed
  install.
- **Engine capability claims** (AWG 3.1 fields "supported", audit gaps) come
  from source reading plus synthetic tests in `/tmp`, not from a server
  handshake. Interop is unproven for this repository.
- **The RandomTrailers patch** is reported as already applied by earlier steps
  and the engine builds with trailer code present, but this is not a git repo,
  so no patch diff could be re-verified; the P1 bug in the same file was
  confirmed still present.
- **Doc statements about what was "validated statically"** (`UTUN_PROTO.md`)
  should be read as "compiled and unit-tested", not "run on the system". The
  test count and build result in §3.2 were re-run and confirmed here; the
  runtime claims were not.
- **`verify_tunnel.sh` baseline output** (external IP, existing `utun`s) is a
  point-in-time snapshot of this host and may change; it is used only as a
  reminder that other VPN software is active and as a baseline example, not as
  a guarantee of network state during the owner's test.
- **This report made no code changes.** The only file written in this step is
  `docs/ARCHITECTURE_UTUN_REPORT.md`.

## Addendum after cross-check fixes (2026-12-29, post-workflow)

After the workflow's cross-check found gaps, the following were fixed by hand
and re-verified (no sudo, no system network changes, no real `.conf` read):

- **Engine patches P1 + P2 applied** in `vendor/amneziawg-rs`:
  - `src/core/peer.rs` `parse_cps_string`: `<rc>`/`<rd>` are now matched
    before generic `<r>`, odd-length `<b HEX>` no longer panics (dropped).
  - `src/core/amnezia.rs` `clamp_padding_to_mtu`: subtracts `S4 + 32` bytes
    of transport framing, so padding stays within the interface MTU.
  - Vendor lib tests: 15/15 pass after the patch.
- **Strict validator now checks values too** (`utun-proto/src/config.rs`):
  u32-exact numeric/range checks for H1–H4 and timing keys, on/off-only
  booleans, pairwise-disjoint H1–H4 ranges, IP/CIDR list syntax for
  Address/DNS/AllowedIPs, CPS tag syntax for I1–I5 (`b/c/t/r/rc/rd` only;
  unknown tags and odd hex rejected with key name only), required Address
  and AllowedIPs. `KeepaliveTimeout` is accepted but surfaced as a static
  warning (`P3` still open). Error messages never echo values.
- **Helper hardening** (`utun-proto/src/bin/utun-helper.rs`):
  `serve` requires root; `umask 077` and `RLIMIT_CORE=0` set at startup;
  socket parent directory must be a real directory owned by root/allowed uid
  and not group/world writable; socket chowned to allowed uid mode 0600;
  `getpeereid` uid check unchanged; engine workers = 1.
- **Route handling** (`utun-proto/src/netcfg.rs`): a `/0` AllowedIPs route
  is installed as two `/1` routes (`0.0.0.0/1` + `128.0.0.0/1`,
  `::/1` + `8000::/1`) so the existing default route is never overwritten or
  removed; cleanup deletes only the routes we added. Routes/DNS still go
  through fixed-argv `/sbin/route` and `/usr/sbin/networksetup` (no shell) in
  the prototype; native `PF_ROUTE`/`SCDynamicStore` + crash journal remain
  next steps.
- **Docs/scripts corrected**: socket ownership (0600, owner = allowed uid),
  IPC framing (newline-delimited JSON, fixed ops), `utun-ctl` path and usage
  (`utun-proto/target/release/utun-ctl connect <conf>`),
  `scripts/check_no_secrets.sh` passes (tests pruned, placeholder values
  ignored).
- **Re-verified after fixes**: `cargo test --manifest-path utun-proto` =
  29 passed (10 lib + 15 config + 4 ipc); vendor lib tests 15 passed;
  release build OK; `check_no_secrets.sh` OK; synthetic-config helper run as
  non-root correctly stops at "utun creation requires root" with no network
  change; `serve` correctly refuses non-root. Live privileged test on a real
  Premium `.conf` is still pending the owner (command below).
