# Recommended engine patches (vendor/amneziawg-rs)

Status: this document started as patch recommendations. Current state in
`vendor/amneziawg-rs` (feature set `--no-default-features --features amnezia`;
modified files carry an Apache-2.0 §4b notice, see `THIRD_PARTY_NOTICES.md`):

- **P1 — APPLIED** in `src/core/peer.rs` (`parse_cps_string`: `rc`/`rd` checked
  before generic `r`; odd-length `<b HEX>` handled safely without panic).
- **P2 — APPLIED** in `src/core/amnezia.rs` (`clamp_padding_to_mtu` accounts for
  `S4 + 32` framing).
- **RandomTrailers decode fix — APPLIED** in `src/core/amnezia.rs` (handshake
  decode path, see `docs/SPIKE.md`).
- **P7 (IPv6 socket fail-fast) — APPLIED** in `src/core/node.rs` (see below).
- **P3, P4, P5 — OPEN** (KeepaliveTimeout keepalive behavior, per-use range
  re-sampling, AWG-only admit gate).
- **P6 — OPEN / optional** (joinable shutdown).

The detailed P1–P6 sections below are kept as the historical rationale and
implementation notes; only P1, P2, the RandomTrailers fix and P7 are in the
vendored tree today.

---

## P1 (required, compile-verified): CPS tag dispatch order + safe `<b>` + no panic

File: `vendor/amneziawg-rs/src/core/peer.rs`, `parse_cps_string` (current lines
923-989). Current order checks `tag.starts_with("r ") || tag.starts_with('r')`
at line 955 before `rc` (961) and `rd` (974), so `<rc N>`/`<rd N>` fall into
`<r N>` and yield empty payload (never sent). Odd-length `<b HEX>` can panic at
`&hex[i..i + 2]` (lines 938-945). Unknown tags are silently dropped.

Minimal replacement for the function body (same semantics for `b/c/t/r`, fixes
`rc`/`rd` exact-first, guards odd hex; keep unknown-tag behavior explicit):

```rust
    fn parse_cps_string(&self, sig: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chars = sig.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '<' {
                let mut tag = String::new();
                while let Some(&next) = chars.peek() {
                    if next == '>' {
                        chars.next();
                        break;
                    }
                    tag.push(chars.next().unwrap());
                }
                let tag = tag.trim();
                if tag.starts_with("b ") || tag.starts_with('b') {
                    let hex = tag[1..].trim().trim_start_matches("0x");
                    if hex.len() % 2 == 0 {
                        if let Ok(bytes) = (0..hex.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                            .collect::<Result<Vec<u8>, _>>()
                        {
                            out.extend(bytes);
                        }
                    }
                } else if tag == "c" {
                    let c_val = self.node.cps_counter.fetch_add(1, Ordering::Relaxed);
                    out.extend_from_slice(&c_val.to_be_bytes());
                } else if tag == "t" {
                    let t_val = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as u32;
                    out.extend_from_slice(&t_val.to_be_bytes());
                } else if tag == "rc" || tag.starts_with("rc ") {
                    let len = tag
                        .trim_start_matches("rc")
                        .trim()
                        .parse::<usize>()
                        .unwrap_or(10)
                        .min(1000);
                    let alphanum =
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                    for _ in 0..len {
                        let idx = OsRng.gen_range(0..alphanum.len());
                        out.push(alphanum[idx]);
                    }
                } else if tag == "rd" || tag.starts_with("rd ") {
                    let len = tag
                        .trim_start_matches("rd")
                        .trim()
                        .parse::<usize>()
                        .unwrap_or(10)
                        .min(1000);
                    for _ in 0..len {
                        let digit = OsRng.gen_range(b'0'..=b'9');
                        out.push(digit);
                    }
                } else if tag == "r" || tag.starts_with("r ") {
                    if let Ok(len) = tag[1..].trim().parse::<usize>() {
                        let mut rnd = vec![0u8; len.min(1000)];
                        OsRng.fill_bytes(&mut rnd);
                        out.extend(rnd);
                    }
                }
                // TODO(interop): unknown tags must be rejected (go errors); do
                // tag validation at config load in the strict parser as well.
            }
        }
        out
    }
```

Follow-up (same patch series, once semantics frozen): validate I1–I5 syntax at
config load, return `Result` from tag parsing, reject unknown tags, and decide
whether non-go `<c>` is accepted (document expected-fail if kept).

---

## P2 (required): ContentPaddingAddition MTU clamp

File: `vendor/amneziawg-rs/src/core/amnezia.rs`, `clamp_padding_to_mtu`
(current lines 326-336). Current code ignores S4 + 32 B transport framing and
uses `packet_len % mtu`.

```rust
fn clamp_padding_to_mtu(&self, packet_len: usize, requested: usize) -> usize {
    if self.mtu == 0 {
        return requested;
    }
    // Wire = S4 prefix + 16 B transport header + ciphertext + 16 B tag.
    // TODO(interop): confirm against amneziawg-go whether the cap is MTU or the
    // observed outer UDP window; current conservative cap is interface MTU.
    let overhead = self.s4.saturating_add(32);
    let room = self.mtu.saturating_sub(overhead.saturating_add(packet_len));
    requested.min(room)
}
```

If `udp_window` is also authoritative, pass it into the clamp and use
`max_wire = min(self.mtu, udp_window_observed)` (not the blind
`DEFAULT_UDP_WINDOW=500` fallback for the first packets unless go does that).
Add unit tests: MTU 1420, S4 32, CPA 100, packet 1300 → padding ≤ 88, wire ≤ 1420;
packet ≥ MTU → padding 0.

---

## P3 (required decision + fix): `KeepaliveTimeout` and keepalive range

Files: `vendor/amneziawg-rs/src/core/peer.rs` (`Peer::new` lines 391-394,
`next_timer_delay` 659-688, `should_send_keepalive` 1639-1650,
`sample_seconds_ms` 307-322), `config.rs` (42, 268-281). `KeepaliveTimeout` is
parsed but never read; `keepalive_timeout_ms` comes from `PersistentKeepalive`
sampled once.

Fix path:
- Parse `KeepaliveTimeout` into a `Range` (u32-exact validation; reject >u32 at
  config validate).
- Store ranges on `Peer` and sample at each keepalive timer expiration (not just
  `Peer::new`); confirm AWG 3.1 semantics vs `PersistentKeepalive` against
  `amneziawg-go` before freezing which field controls keepalive. If not
  implemented, the strict parser must reject `KeepaliveTimeout` rather than
  silently ignore it.

---

## P4 (required): re-sample rekey ranges per event + handshake cap

File: `vendor/amneziawg-rs/src/core/peer.rs`.

```rust
// current Peer::new (lines 392-394) samples once:
// let rekey_after_time_ms = sample_seconds_ms(&node.iface_config.rekey_after_time, 120);
// let rekey_timeout_ms = sample_seconds_ms(&node.iface_config.rekey_timeout, 5);
// let reject_after_time_ms = sample_seconds_ms(&node.iface_config.reject_after_time, 180);
```

- Store `Range` (parsed with checked `u32`, reject >u32 in `config::validate`;
  fixes `H1–H4`/range u64→u32 silent `0` at `amnezia.rs:41-52` and
  `peer.rs:297-322`) and sample at initiation/rekey/session creation and timer
  expiry (`initiate_handshake` 1472, `handle_tick_internal` 1662,
  `should_initiate_handshake` 1608, `next_timer_delay` 659).
- `on_cookie_reply` (`peer.rs:1727-1768`): before resending, apply the same
  `MaxHandshakeAttempts` guard/increment as `initiate_handshake` (1476-1485).
- Verify `InfiniteHandshakes` default `true` (`config.rs:274`,
  `peer.rs:412`) against Premium AWG 3.1; if Premium always enforces
  `MaxHandshakeAttempts`, make the cap unconditional or set default false.

---

## P5 (hardening): gate plain-WireGuard dual-mode accept

File: `vendor/amneziawg-rs/src/core/node.rs`, `dispatch_packet` (lines 507-524).
Currently `try_parse_standard(&raw)` runs first, then obfuscated. For an
AWG-only Premium client, add a config/flag (`amnezia_only` or use existing
`amnezia` feature + iface marker) so standard WireGuard datagrams are not
accepted; keep dual-mode only if explicitly configured. Also consider the
handshake admission cookie path (`node.rs:584`) unchanged.

---

## P6 (optional, for deterministic daemon stop): joinable shutdown

File: `vendor/amneziawg-rs/src/core/node.rs` (`start` 407-448, `shutdown`
450-471, `session_cleanup_loop` 707-739, `stats_dumper` 744-813).
All tasks are `.detach()`; `session_cleanup_loop` sleeps 60 s before checking
`stopped`, and `stats_dumper` 10 s (only if `print_stats`). For helper
stop/restart:
- add `stop_notify: Arc<smol::future::...>`/`smol::channel` or
  `async_lock`/`event_listener` and use `smol::future::or` in both loops;
- optionally keep `Vec<Task<()>>` (or join handles) and add
  `async fn shutdown_and_join(self: &Arc<Self>)` closing channels, waking loops,
  waiting for tasks (ensuring `Arc<Node>`/`Arc<D>` drops deterministically).
Not needed for first single-tunnel prototype if controller joins its own
dedicated thread and accepts the 60 s lingering Arc.

---

## P7 (APPLIED): IPv6 UDP socket fail-fast

File: `vendor/amneziawg-rs/src/core/node.rs` (`Node::try_new`).
`create_reuseport_socket_groups` can succeed for IPv4 while IPv6 socket
creation fails, leaving `udp_sockets_v6` empty; `send_udp_packet` then silently
drops every packet for an IPv6 endpoint, so the helper would appear connected
but never handshake. `Node::try_new` now inspects peer endpoints and returns
`AddrNotAvailable` if a needed address family has no bound UDP sockets.
