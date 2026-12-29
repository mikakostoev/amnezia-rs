# Engine integration audit & prototype recipe — `vendor/amneziawg-rs` (Wireguard-W-RS / `nblib_awg`)

Status: research + patch recommendations only. **No vendor/app/tunnel/tunnel-core
file was edited.** New files: this document and `docs/ENGINE_PATCHES.md`.
Host: macOS 26.7.3 arm64, rustc 1.98.1. Feature set for the prototype:
`--no-default-features --features amnezia` (no `pqc`, `cli`, `tui`).

Sources read: `docs/TECHNICAL_AUDIT.md`, `docs/SYSTEM_TUNNEL_PLAN.md`,
`docs/SYSTEM_TUNNEL_NOTES.md`, `docs/AUDIT_ENGINES.md`, and the vendored engine:
`src/core/node.rs`, `src/core/peer.rs`, `src/core/config.rs`, `src/core/device/mod.rs`,
`src/core/amnezia.rs`, `src/core/utils.rs`, `src/core/cryptography.rs`, `src/library.rs`.

## TL;DR for the prototype builder

1. **Use `Node<MacUtunDevice>` directly, not `AwgLibrary`.** `AwgLibrary` adds a
   smoltcp userspace netstack thread, TCP/SOCKS code, and a second pair of bounded
   channels (`library.rs:399-460`, netstack thread spawned at `library.rs:427-447`).
   None of that is needed for a real `utun`, and `LibraryStats` exposes only
   `raw_rx_dropped` (`library.rs:58-60`, `library.rs:551-555`), not peer rx/tx/handshake.
   `AwgLibrary::node()` (`library.rs:604`) is the only sane way out of it, at which
   point calling `Node::try_new` directly is simpler and avoids extra copies/threads.
2. **`TunDevice::read`/`write` speak raw IP packets — no 4-byte address-family header.**
   Your `MacUtunDevice` strips/prepends the macOS utun 4-byte header. `Node` parses
   IP version from `packet[0] >> 4` (`utils.rs:49-75`, `node.rs:697-704`) and writes
   decrypted raw IP (`peer.rs:1432`).
3. **`Node::start` performs the initial handshake automatically** for every peer that
   has `endpoint: Some(...)` (`node.rs:412-414`, `peer.rs:456-461`, `peer.rs:765-768`).
   No outbound packet is required to trigger it (outbound packets can also trigger it
   at `peer.rs:844-855`).
4. **`Node::shutdown(&self)` is synchronous** (`node.rs:450-471`) and calls
   `device.down()` (`node.rs:467`). It does **not** join tasks: all tasks are
   `smol::spawn(...).detach()` (`node.rs:407-448`) and two loops can outlive it
   (60 s session cleanup, up to 10 s stats dumper if enabled). `Node::start` uses
   smol only; run it on a dedicated OS thread and use smol channels.
5. **`Node` never calls `device.up()`.** Only Linux/Windows bin/ffi/tui callers do
   (`src/bin/main.rs:399`, `src/ffi/native.rs:116`, `src/bin/tui/tunnel.rs:169`).
   The prototype must apply address/MTU/routes/DNS and endpoint-route protection
   itself (or call `device.up(&peers)` manually before `Node::start`).
6. **Endpoint `protect_endpoint` is only invoked on authenticated roaming**
   (`peer.rs:609-624`), never for the initial endpoint. Configure the endpoint
   exclusion route in the helper/netconfig before starting the engine, and use
   `protect_endpoint` to track roaming IPs.
7. **Patch AWG 3.1 gaps in the fork before claiming Premium interop** — CPS
   `<rc>/<rd>` ordering and unknown tags, ContentPaddingAddition MTU clamp,
   dead `KeepaliveTimeout`, once-sampled rekey/keepalive ranges, plain-WG dual
   accept. See §(g) and `docs/ENGINE_PATCHES.md`.

---

## (a) Constructing/running `Node<D>` and the device I/O contract

### Construction

```rust
// config.rs:9-49 (InterfaceConfig), config.rs:51-61 (PeerConfig)
// node.rs:159-290
pub async fn try_new(
    iface_config: InterfaceConfig,
    peer_configs: Vec<PeerConfig>,
    device: Arc<D>,
    print_stats: bool,          // false on macOS (no stats.<ifname>.txt file writes)
    log_ips: bool,              // false (do not log endpoint IPs)
    user_packet_workers: usize, // pass 1 for prototype (see below)
    user_buffer_bytes: u64,     // e.g. 32 * 1024 * 1024
) -> io::Result<Arc<Self>>
```

- `Node::new` (`node.rs:137-157`) is the panicking wrapper over `try_new`; use
  `try_new`.
- `try_new` validates config (`node.rs:168`), binds UDP sockets immediately
  (`node.rs:229-232` via `create_reuseport_socket_groups`, `node.rs:957-980`),
  creates all `Peer`s (`node.rs:275-284`; `Peer::new` spawns three detached smol
  tasks at `peer.rs:445-454`), and returns `Arc<Node<D>>`.
- **Workers/listen port:** `user_packet_workers > 0` overrides auto worker count
  (`node.rs:203-212`). `try_new` creates `num_workers` REUSEPORT sockets per
  family (`node.rs:229`, `node.rs:998-1003`). Pass `1` and set
  `iface_config.listen_port = None` (or `Some(0)`) so it binds an ephemeral port
  (`node.rs:230`, `node.rs:1008`). Do not let a Premium config force a fixed
  client `ListenPort`.
- `PeerConfig.endpoint` is an `Option<SocketAddr>` (`config.rs:57`); `Node` does
  **not** resolve hostnames. Resolve before constructing (see §(f)).
- `print_stats=false` avoids the `stats.<device.name()>.txt` file writer
  (`node.rs:445-447`, `node.rs:744-813`) — required so secrets/stats never hit disk.

### Starting

`pub async fn start(self: Arc<Self>)` (`node.rs:407`). It has no `.await` inside:
it flips `started`, starts initial handshakes (`node.rs:412-414`), spawns handshake
workers, UDP receivers, `tun_reader`, cleanup loop, optional stats (`node.rs:416-447`).

Run everything inside smol on a dedicated OS thread, e.g.:

```rust
let thread = std::thread::Builder::new()
    .name("awg-engine".into())
    .spawn(move || {
        smol::block_on(async move {
            let node = Node::try_new(iface, peers, device.clone(), false, false, 1, 32 << 20)?;
            node.clone().start().await;
            // block this dedicated thread until the controller signals stop
            let _ = stop_rx.recv().await;
            node.shutdown();
            Ok::<(), std::io::Error>(())
        })
    })?;
```

`smol::block_on` is enough for construction/start; all engine tasks use
`smol::spawn`/`smol::Timer`/`smol::channel` (`node.rs:407-448`, `peer.rs:445-454`).

### `TunDevice` trait (`device/mod.rs:10-30`)

```rust
fn name(&self) -> &str;
fn mtu(&self) -> u32;
async fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
async fn write(&self, buf: &[u8]) -> io::Result<()>;
fn up(&self, peers: &[PeerConfig]) -> io::Result<()>;
fn down(&self) -> io::Result<()>;
fn run_command(&self, command: &str) -> io::Result<()>;
fn protect_endpoint(&self, endpoint: IpAddr) -> io::Result<()> { Ok(()) }
fn reload_routes(&self, old: &[PeerConfig], new: &[PeerConfig]) -> io::Result<()> { Ok(()) }
```

`Arc<D>` also implements it (`device/mod.rs:32-58`).

### Exact read/write contract

**No AF/family prefix. Both directions are raw IP packets.**

- **Outbound (OS → engine):** `tun_reader` calls `device.read(&mut buf)`
  (`node.rs:676-708`). It reads up to `device.mtu() + 256` (floor 2048)
  (`node.rs:677`). The returned slice is parsed by
  `IPPacketUtils::get_destination_address(&packet)` (`node.rs:697`), which reads
  the IP version from `packet[0] >> 4` and expects IPv4 (≥20 B) or IPv6 (≥40 B)
  (`utils.rs:47-75`). It then routes by destination through `routing_table`
  built from `PeerConfig.allowed_ips` (`node.rs:283`, `node.rs:699-706`); packets
  whose destination does not match an AllowedIPs entry are silently dropped.
  **Consequences for macOS utun:** on `read`, strip the leading 4-byte utun
  protocol-family header before copying the raw IP packet into `buf`. Return 0
  for empty/header-only/malformed packets rather than passing the header to the
  engine.
- **Inbound (engine → OS):** after decrypting and validating source IP against
  `peer.allowed_ips` (`peer.rs:1400-1432`), the engine calls
  `self.node.device.write(&decrypted).await` (`peer.rs:1432`). For AWG it first
  trims ContentPaddingAddition/trailers using
  `AmneziaConfig::transport_content_length` which reads the IP version nibble
  (`peer.rs:1412-1418`, `amnezia.rs:308-324`). The buffer passed to `write` is
  exactly the raw IP packet (IPv4 or IPv6), with **no** family prefix.
  **Consequences for macOS utun:** on `write`, derive family from `buf[0] >> 4`,
  prepend the 4-byte utun header (`AF_INET`/`AF_INET6` as used by your utun
  implementation/audit), then write to the utun fd.
- **Cancel-safety of `read`:** `tun_reader` races `device.read(&mut buf)` against
  a 250 ms timer with `smol::future::or` every loop iteration (`node.rs:678-683`).
  The `read` future is therefore cancelled every 250 ms when idle. Implement
  `read` as `smol::channel::Receiver<Vec<u8>>::recv()` (cancel-safe) or make the
  utun read cancellation-safe; do **not** put a non-cancel-safe stateful read
  future there. `LibraryTunDevice::read` is the channel precedent
  (`library.rs:278-293`).
- **`write` is awaited inline** in the peer actor's decrypt path (`peer.rs:1432`).
  Do not block indefinitely on utun write: use a bounded egress channel with
  `try_send` and a drop counter, or a short timeout, so a stalled/misbehaving
  utun fd cannot deadlock the peer actor.

---

## (b) Where `up()` / `down()` are called, and what `MacUtunDevice` should do

- **`up()` is never called by `Node`.** Verified by grep across the vendor tree:
  only `src/bin/main.rs:399`, `src/ffi/native.rs:116`,
  `src/bin/tui/tunnel.rs:169` call `device.up(&peers)` explicitly.
  `Node::try_new` and `Node::start` do not (`node.rs:159-290`, `node.rs:407-448`).
- **`down()` is called exactly once from the engine:**
  `Node::shutdown` calls `self.device.down()` (`node.rs:450-471`, line 467),
  logging an error but not propagating it. It is not called on `Drop` elsewhere
  in `Node`; the caller must call `shutdown()`.
- `TunDevice::up` receives only `&[PeerConfig]` (`device/mod.rs:16`), **not**
  `InterfaceConfig`; it cannot see Address/DNS/MTU from the config. Address, MTU,
  DNS and routes therefore belong to the helper's netconfig layer (or the
  embedder must hand them to the device at construction).
- `run_command` exists only for legacy Linux/Windows PostUp/PostDown execution;
  on macOS it should be `Ok(())` and the strict parser should reject
  `PostUp`/`PostDown` at import.

**Prototype `MacUtunDevice` behavior:**

- `name()`: return the real `utunN` from `UTUN_OPT_IFNAME` (used only for
  `stats.<name>.txt`, which is disabled via `print_stats=false`).
- `mtu()`: return the validated interface MTU (see §(h)).
- `read()`/`write()`: raw IP contract above.
- `up(peers)`: either (1) no-op, if the helper applies address/routes/DNS before
  starting the engine, or (2) call a typed netconfig function that applies
  `peer.allowed_ips` routes, endpoint `/32` or `/128` exclusion, and interface
  flags; call it manually **before** `Node::start` with the validated peers.
  The engine will not call it.
- `down()`: idempotent teardown of interface/routes/DNS if this device owns them
  (safe to call from `Node::shutdown`; may be called when not up).
- `run_command(_)`: `Ok(())` (never shell out).
- `protect_endpoint(ip)`: record the IP so the helper can keep the endpoint
  route excluded; on macOS this is a no-op/record if endpoint exclusion is
  route-based and pre-applied. Engine only calls it on roaming (§(f)).
- `reload_routes(old,new)`: re-diff/add/delete AllowedIPs routes if hot reload is
  enabled. Only called from `Node::reload_peers` (`node.rs:328-329`); no-op for
  MVP (no hot reload).

---

## (c) Does `Node::start` initiate a handshake automatically?

**Yes, without needing an outbound packet — provided the peer has an endpoint.**

- `Node::start` iterates `peers_by_public_key` and calls
  `peer.start_initial_handshake()` (`node.rs:412-414`).
- `Peer::start_initial_handshake` only acts if
  `peer_config.endpoint.is_some()` and not stopped; it enqueues
  `HandshakeEvent::InitHandshake` and wakes the timer (`peer.rs:456-461`).
- The peer actor handles `InitHandshake` by calling `initiate_handshake()`
  (`peer.rs:765-768`), which sends CPS packets, junk (if `Jc>0`), then the
  obfuscated initiation (`peer.rs:1472-1595`, wire sequence at `peer.rs:1586-1593`).
- Additionally, when the first outbound packet arrives and no key pair exists,
  `outbound_loop` checks `should_initiate_handshake()` (once per second,
  `peer.rs:844-855`) and queues the packet until a session exists
  (`peer.rs:856-861`, flushed on handshake response at `peer.rs:1721`).
- Timers also retry/rotate: `next_timer_delay` (`peer.rs:659-688`) and
  `handle_tick_internal` (`peer.rs:1662-1693`) call `should_initiate_handshake`
  (`peer.rs:1608-1637`) / `initiate_handshake`.
- If `PeerConfig.endpoint` is `None`, nothing is sent until the endpoint is set
  (there is no runtime API to set it except authenticated roaming/parsing a new
  config).

So the prototype can start Node and expect handshake packets to go out immediately;
an outbound IP packet is optional (useful only to queue data and trigger retries).

---

## (d) Clean shutdown and task joining

- Public API: `pub fn shutdown(&self)` (`node.rs:450-471`). Synchronous, takes
  `&self`, idempotent via `stopped.swap(true)` (`node.rs:451`).
  It: closes `handshake_tx` (`node.rs:454`), calls `peer.shutdown()` for every
  peer (`node.rs:455-464`; closes peer channels and clears keys/queues at
  `peer.rs:463-476`), clears sessions/route cache/routing table/peer map
  (`node.rs:465-466`), and calls `device.down()` (`node.rs:467-469`).
- **There is no async stop/join API and no stored `Task` handles.** Every
  engine task is `smol::spawn(...).detach()`: handshake workers, UDP receivers,
  `tun_reader`, `session_cleanup_loop`, optional `stats_dumper`
  (`node.rs:416-447`); peer actor/outbound/timer loops are also detached
  (`peer.rs:445-454`).
- Shutdown behavior per task:
  - handshake workers exit when `handshake_rx` closes (`node.rs:423-429`);
  - UDP receiver loops wake every 250 ms and check `stopped` (`node.rs:478-500`);
  - `tun_reader` wakes every 250 ms and exits (`node.rs:676-708`);
  - peer loops exit when channels close/stopped (`peer.rs:690-716`, `717-751`,
    `786-905`);
  - `session_cleanup_loop` sleeps **60 s** before checking `stopped`
    (`node.rs:707-739`) and holds `Arc<Node>` (hence `Arc<D>`) until then;
  - `stats_dumper` sleeps 10 s (`node.rs:744-813`) and is not spawned when
    `print_stats=false`.
- **Practical recipe for the prototype:** call `node.shutdown()`, then close the
  device channels / utun fd and join the dedicated OS thread that ran
  `smol::block_on`. Do not assume `Arc<D>` drops immediately (cleanup loop may
  retain it up to 60 s). If deterministic teardown is required for daemon
  stop/start, add a shutdown notification/task handles or reduce/select the
  cleanup sleep with a stop notify (`docs/ENGINE_PATCHES.md` optional patch).
- Do not call `shutdown()` twice concurrently from multiple threads expecting a
  join; it is only a flag/channel close.

---

## (e) Stats exposure and units

- `Node` exposes `pub peers_by_public_key: Arc<DashMap<Key, Arc<Peer<D>>>>`
  (`node.rs:98`). Key is `Key(pub Bytes)` with `try_from_base64`
  (`cryptography.rs:20-46`); match by `Key::try_from_base64(peer_config.public_key)`
  or iterate and use `peer.public_key.to_base64()`.
- Public per-peer fields (`peer.rs:284-286`):
  - `rx_bytes: AtomicU64` — bytes of **decrypted raw IP payload** written to the
    device, after AWG content-padding is trimmed (`peer.rs:1412-1431`). Does not
    count WireGuard/AWG/UDP overhead.
  - `tx_bytes: AtomicU64` — bytes of **original raw IP payload** accepted from
    the TUN device, before ContentPaddingAddition/padding/encryption
    (`peer.rs:866`, `peer.rs:805-807`). Does not count keepalive empty payloads
    (`send_keepalive` at `peer.rs:1652-1660` bypasses `tx_bytes`).
  - `last_handshake_time: AtomicI64` — Unix epoch **milliseconds**, set on
    completed handshake (`peer.rs:1468-1470`, called at `peer.rs:1719`); `0`
    means never. Convert to age with current epoch ms; `stats_dumper` prints
    `now_ms - last_handshake_time` (`node.rs:798-804`).
- `Node` itself also has private `handshakes_total` (`node.rs:128`, no public
  getter); no public global stats method. `print_stats` only writes
  `stats.<ifname>.txt` every 10 s (`node.rs:744-813`) — keep `false`.
- `AwgLibrary::stats()` returns only `LibraryStats { raw_rx_dropped }`
  (`library.rs:58-60`, `551-555`); it does not aggregate peer stats. Another
  reason to call `Node` directly.
- `current_endpoint` is `pub RwLock<Option<SocketAddr>>` (`peer.rs:249`).

---

## (f) Endpoint resolution and protection

- **Resolution happens once, synchronously, at parse time** in
  `config::parse_endpoint` (`config.rs:159-164`): first `SocketAddr::from_str`,
  else `s.to_socket_addrs().ok().and_then(|mut iter| iter.next())` — blocking
  system resolver, **first address only**, no family preference, no TTL, no
  re-resolve. The resulting `PeerConfig.endpoint` is `Option<SocketAddr>`
  (`config.rs:57`, assigned `config.rs:459-465`); the original hostname is not
  retained.
- `Peer::new` initializes `current_endpoint` from `peer_config.endpoint`
  (`peer.rs:400`) and never re-resolves. Stale DNS / network change / IPv6-only
  resolver result will not heal automatically. On failure the config parse
  errors (with endpoint text in the error string — strict parser must not echo
  values).
- **`protect_endpoint` is called only by `Peer::update_endpoint` on roaming**
  (`peer.rs:609-624`, call at line 613). `update_endpoint` is called after
  authenticated inbound traffic (verified initiation / handshake response /
  decrypted data: `peer.rs:1229`, `peer.rs:1407`, `peer.rs:1706`). If the
  protected endpoint changes, the old endpoint is not unprotected (no
  `unprotect_endpoint` in the trait).
- **Initial endpoint is never protected by `Node`/`Peer`.** Linux/Windows
  `up()` implementations call `protect_endpoint` for all configured endpoints
  (`device/linux/mod.rs:216`, `device/windows/mod.rs:333`), but `Node` never
  calls `up()` (§(b)). The trait default is a no-op (`device/mod.rs:19-21`).
  On macOS the helper must exclude the endpoint IP from the tunnel routes
  itself (e.g. `/32` or `/128` more-specific route via physical gateway) before
  traffic flows; `MacUtunDevice::protect_endpoint` can record roaming IPs for
  route maintenance. There is no Linux/Windows-only cfg around the call itself:
  `peer.rs:613` is unconditional; the impl is just absent for macOS until we
  write `MacUtunDevice`.

---

## (g) AWG 3.1 gaps affecting real Premium interop

All code-inspected; no real Premium traffic was run (constraints: no real `.conf`,
no sudo, no network changes). Exact patches are in `docs/ENGINE_PATCHES.md`.

1. **CPS `I1–I5` tag parse ordering (`<rc>/<rd>` unreachable), unknown tags,
   malformed `<b>`:**
   - `Peer::send_cps_packets` loops I1–I5, skips empty payloads
     (`peer.rs:908-921`).
   - `Peer::parse_cps_string` (`peer.rs:923-989`) tests
     `tag.starts_with("r ") || tag.starts_with('r')` at `peer.rs:955` **before**
     `rc` (`peer.rs:961`) and `rd` (`peer.rs:974`). Since `"rc"`/`"rd"` start
     with `'r'`, they enter the `<r N>` branch; `tag[1..].trim().parse::<usize>()`
     fails on `"c"`/`"d"` → empty output → no datagram sent. `<rc N>` and
     `<rd N>` are effectively dead.
   - `<c>` is an extra non-`amneziawg-go` tag emitting the 4-byte counter
     (`peer.rs:946-948`); `go` compatibility needs it documented/rejected if not
     wanted.
   - Unknown tags silently fall through with no `else` (no error/log,
     `peer.rs:937-988`); `go` errors on unknown tags. Strict parser should also
     reject unknown tags at import.
   - No tags for `<d>` variants (`<d>`, `<ds>`, `<dz>` per prior audit) exist.
   - Odd-length `<b HEX>` slices `&hex[i..i+2]` without checking length
     (`peer.rs:938-945`) → panic risk; invalid hex silently produces no bytes.
   - Tags are parsed at send time, not at config load; I1–I5 are stored raw with
     no syntax validation (`config.rs:348-362`).
   - **Fix (compile-verified in `/tmp`):** check exact `rc`/`rd` before `r`;
     validate even hex; make unknown tags an explicit error; add parser-level
     validation. See `docs/ENGINE_PATCHES.md` patch P1.

2. **ContentPaddingAddition MTU clamp ignores S4 + 32 B transport overhead (and
   modulo):**
   - `AmneziaConfig::clamp_padding_to_mtu` (`amnezia.rs:326-336`) clamps against
     `self.mtu` using only `packet_len`, with `packet_len % mtu` when larger.
   - Actual wire size for transport is `S4 + 32 (16 B header + 16 B tag) +
     padded_plaintext` (`amnezia.rs:164-201`, `peer.rs:866-899`). Synthetic test
     from audit: MTU 1420, S4 32, CPA 100, 1300 B IP → 1464 B wire > MTU.
   - Fix: compute explicit room
     `max_wire = min(mtu, effective_udp_window?) - s4 - 32 - packet_len`
     (verify against `amneziawg-go` whether the cap is MTU or observed outer UDP
     window; note `udp_window` starts at `DEFAULT_UDP_WINDOW = 500`
     (`amnezia.rs:15`, `peer.rs:441`) and only grows on received packets), remove
     modulo, saturate at 0. Add unit + interop test. Patch P2.

3. **`KeepaliveTimeout` is dead; `PersistentKeepalive` overrides keepalive:**
   - `keepalive_timeout` is parsed/validated (`config.rs:42`, `config.rs:268-281`,
     copied through `master`/JSON at `library.rs:124,196`) but never read in
     `core`.
   - `Peer::new` sets `keepalive_timeout_ms` from `PersistentKeepalive`
     (`peer.rs:391`, helper `sample_persistent_keepalive_ms` `peer.rs:325-329`),
     and uses that field for `next_timer_delay` (`peer.rs:676-683`) and
     `should_send_keepalive` (`peer.rs:1639-1650`). AWG 3.1 `KeepaliveTimeout`
     has zero wire effect.
   - Range is sampled once at peer creation (`sample_seconds_ms`
     `peer.rs:307-322`, called `peer.rs:391`, `392-394`), never re-rolled per
     keepalive/handshake/rekey/session.
   - Decide semantics against `amneziawg-go` and either implement or reject
     `KeepaliveTimeout` in the strict parser; silent ignore is misleading.
     Patch P3.

4. **Rekey range sampling once + `MaxHandshakeAttempts` gaps:**
   - `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime` are sampled once in
     `Peer::new` (`peer.rs:392-394`) into `rekey_after_time_ms`,
     `rekey_timeout_ms`, `reject_after_time_ms`; all uses (`next_timer_delay`
     `peer.rs:659-688`, `should_initiate_handshake` `peer.rs:1608-1637`,
     `handle_tick_internal` `peer.rs:1662-1693`, `initiate_handshake`
     `peer.rs:1493-1498`) reuse the single sample. Store parsed `Range` on `Peer`
     and sample per event/attempt with checked `u32` parsing.
   - `configured_max_handshake_attempts` / `sample_seconds_ms` parse as `u32`
     with `unwrap_or(0/default)` (`peer.rs:297-322`), while config validation
     accepts `u64` (`config.rs:102-119`, `491-512`); values > `u32::MAX` pass
     validation then silently become 0/default. `H1–H4` have the same
     `u64`/`u32` mismatch: validation accepts 2^32 (`config.rs:491-504`),
     `parse_range` (`amnezia.rs:41-52`) yields `0-0`. Make validation u32-exact.
   - `on_cookie_reply` (`peer.rs:1727-1768`) resends the initiation without
     checking or incrementing `handshake_attempts` (cap check only in
     `initiate_handshake` `peer.rs:1476-1485`), so cookie retries bypass the
     limit. Also `InfiniteHandshakes` defaults `true` (`config.rs:274`,
     `peer.rs:412`), so `MaxHandshakeAttempts` is inactive unless the file
     explicitly sets `InfiniteHandshakes = false` — verify Premium semantics.
     Patch P4.

5. **Other gaps already documented in `docs/AUDIT_ENGINES.md` that still apply:**
   - Plain-WireGuard dual-mode accept: `dispatch_packet` tries standard
     `Message::from_bytes` first, then obfuscated (`node.rs:507-524`); for
     AWG-only Premium client mode this should be config-gated off (patch P5).
   - `RandomTrailers` encode/decode behavior (first handshake uses blind
     `DEFAULT_UDP_WINDOW=500`, `.max(500)` ignores smaller observed windows,
     `amnezia.rs:164-201`, `203-273`); RandomTrailers decode fix is already
     applied in the current vendor copy (initiation slice to fixed size at
     `amnezia.rs:243`).
   - `HeaderProtectionKey` requires S1–S4 ≥ 12 (`config.rs:241-250`),
     implemented structurally; no wire test.
   - `DisableCookies` uses `parse_bool` (accepts on/off/yes/no/true/false/1/0)
     (`config.rs:87-99`, `config.rs:371-376`); strict parser should accept
     only `on/off`.
   - Engine `parse_text` is lax: ignores unknown keys/sections/lines without
     `=`; first-wins scalars; duplicates concatenate (`config.rs:175-209`).
     **Do not use it as the config gate**; parse with our clean-room strict
     parser and construct `InterfaceConfig`/`PeerConfig` typed values.

---

## (h) Does config MTU apply to our `TunDevice`? Who calls `mtu()`?

- `InterfaceConfig.mtu` is parsed (default **1420**, `config.rs:328`) and
  validated to `576..=65535` (`config.rs:485-487`). It is stored into
  `AmneziaConfig.mtu` for padding clamp (`amnezia.rs:139`, `amnezia.rs:109`).
- **`Node` does not propagate `iface_config.mtu` into the device.** The only
  engine call to `device.mtu()` is `tun_reader` sizing its read buffer:
  `device.mtu() + 256`, min 2048 (`node.rs:677`). No other `.mtu()` call exists
  in the vendor tree (grep verified).
- Therefore the embedder's `MacUtunDevice::mtu()` is the source of truth for
  `tun_reader`'s buffer; it should return the same validated MTU the helper
  applies to the utun interface via `SIOCSIFMTU` and the routes/PMTU policy.
  If your strict parser chooses a different default (e.g. 1280) than the engine
  default 1420, set `InterfaceConfig.mtu` explicitly to the agreed value before
  constructing `Node` and return the same value from `mtu()`. Keep them identical.
- `Node` does not set the OS interface MTU; that is helper netconfig's job.

---

## (i) Changes needed in `Node` for utun (routes reload, etc.)

Not strictly required for a single-peer prototype, but worth patching/awareness:

1. **No `up()` call on start** (see §(b)). Either call `device.up(&peers)`
   manually in the controller before `Node::start`, or netconfig outside `Node`.
   `reload_peers` calls `device.reload_routes` (`node.rs:328-329`), but there is
   no initial `reload_routes(None→peers)`/`up` call in `start`; routes must be
   applied by the helper. `reload_routes` is also called while not started if
   hot reload happens before start.
2. **Detached task shutdown** (see §(d)): no join/completion. For a helper that
   stops/restarts tunnels, add a stop `Notify`/task tracking and make
   `session_cleanup_loop` (`node.rs:707-739`) and `stats_dumper`
   (`node.rs:744-813`) select on stop instead of fixed sleep; then `shutdown`
   can be awaited/joined. Prototype can work around with dedicated thread +
   closing device channels, accepting the 60 s lingering `Arc`.
3. **`tun_reader` cancel-safety/buffer**: `read` future cancelled every 250 ms
   (`node.rs:678-683`) and buffer fixed to `mtu()+256` (`node.rs:677`). Ensure
   `MacUtunDevice` handles both; if utun returns packets larger than the buffer,
   return a clear error/drop rather than truncating.
4. **No endpoint route protection on start** (see §(f)); helper must exclude
   endpoint route before starting. Consider adding `device.protect_endpoint`
   for initial endpoints in `Node::start`/`try_new` if the trait is to own it.
5. **Dual-mode plain-WG accept** (`node.rs:507-524`): config-gate under
   `amnezia` so a Premium client does not accept plain WireGuard datagrams (P5).
6. **REUSEPORT worker groups**: `try_new` always creates `num_workers` sockets
   with `SO_REUSEPORT` (`node.rs:229`, `node.rs:957-1029`); pass
   `user_packet_workers=1` for the prototype (and ensure `listen_port=None`).
   Later `UdpTransport` extraction is only needed if BSD sockets fail inside the
   helper; not required for the initial prototype.
7. **Keep `[lib] crate-type`**: currently `["cdylib","rlib"]`
   (`vendor/amneziawg-rs/Cargo.toml`); add `staticlib` only when linking the
   helper as a static library (not needed if helper is a Rust binary with path
   dependency).

---

## Ready-to-apply prototype recipe (checklist)

1. Create new dirs (e.g. `utun-proto/`, `core/`, `helper/`) per
   `docs/ARCHITECTURE_UTUN_PLAN.md`; do not touch `app/`, `tunnel/`,
   `tunnel-core/`.
2. Implement strict `.conf` parser in `utun-proto`; never call engine
   `parse_text` as validation. Build `nblib_awg::core::config::InterfaceConfig`
   and `Vec<PeerConfig>` directly (all fields public, `config.rs:9-61`):
   - `listen_port = None` (ephemeral);
   - `post_up/post_down` empty; reject them at import;
   - `mtu` agreed explicit value;
   - resolve `Endpoint` hostname once at import/start to `SocketAddr` (or
     resolve just before engine start and refresh on network change); ensure
     `PeerConfig.endpoint = Some(...)`;
   - keep `private_key`/`preshared_key`/`header_protection_key` in memory only,
     never log Debug or error values; drop/zeroize after constructing `Node`
     (engine keeps its own copies; impossible to fully zeroize engine Strings
     until fork patch).
3. Implement `MacUtunDevice` in new `core/src/utun.rs`:
   - fields: name, mtu, inbound `smol::channel::Receiver<Vec<u8>>` /
     outbound `Sender<Vec<u8>>` (bounded 1024; drop counter), netconfig handle,
     protected endpoint set;
   - `read`: `recv().await` into `buf` (error if oversized);
   - `write`: derive family from `buf[0] >> 4`, prepend 4-byte utun header,
     write to utun fd; never block peer actor forever (bounded `try_send` or
     dedicated writer task with drop counter);
   - `up`: apply/refresh routes from peers (or no-op if netconfig already did);
   - `down`: idempotent route/DNS/interface teardown;
   - `run_command`: `Ok(())`;
   - `protect_endpoint`: record/maintain endpoint exclusion for roaming IP;
   - `reload_routes`: route diff (MVP no-op).
4. In helper controller: create utun (PF_SYSTEM), configure iface address/MTU/
   DNS/routes and endpoint exclusion **before** starting engine; expose stats via
   `node.peers_by_public_key` (rx/tx bytes, handshake age ms) with redacted
   logging only.
5. Engine thread: `smol::block_on`:
   `Node::try_new(iface, peers, device, false, false, 1, 32<<20)` →
   `node.clone().start().await` → wait stop signal → `node.shutdown()`, close
   utun/device channels, join thread. Use `print_stats=false`, `log_ips=false`.
6. On stop: `shutdown()` (calls `device.down()`), close utun fd and channels;
   accept that `session_cleanup_loop` may hold `Arc<Node>`/`Arc<D>` up to 60 s
   unless patch P6 is applied.
7. Do not claim interop until wire tests against `amneziawg-go`/Premium pass;
   apply patches P1–P5 first (at minimum P1/P2/P3/P4 for AWG 3.1 fidelity).

## Verification performed in this step

- Read-only inspection of vendor source; no vendor edits.
- `/tmp/awg-cps-check`: copied `vendor/amneziawg-rs` (excluding `target/`),
  applied the CPS ordering/safe-hex patch P1 (only to `/tmp` copy), ran:
  `cargo check --lib --no-default-features --features amnezia --offline`
  → **PASS** (5 pre-existing dead-code warnings, 0 errors, ~19 s). `/tmp` copy
  is not committed. Original `vendor/` untouched.
- Not run: any handshake interop, any real `.conf`, any privileged utun/route
  operation (constraints: no sudo, no system network changes, no real `.conf`).
