# Engine audit — vendored AmneziaWG-RS vs Premium AWG 3.1 `.conf`

Date: 2026-12-29. Scope: `<repo>/vendor/amneziawg-rs`
(pin `05b5d99` / v1.0.1 + existing local patches: stale `src/core/device.rs`
deleted, `amnezia.rs` RandomTrailers decode fix). Read-only audit of vendor,
except building/test artifacts; **no vendor or app source was edited**.

Files inspected: `src/core/config.rs`, `src/core/amnezia.rs`, `src/core/peer.rs`,
`src/core/node.rs`, `src/core/device/mod.rs`, `src/library.rs`, plus
`src/core/cryptography.rs`, `src/core/message.rs` for key/header usage.
All conclusions below are **code-inspected + synthetic tests**; no traffic
against a real Premium server or `amneziawg-go` was run (no wire/interop proof).

## 1. Verification performed

### Build (macOS arm64, rustc 1.98.1)

```text
cargo build --lib --target aarch64-apple-darwin --no-default-features --features amnezia
Finished `dev` profile [unoptimized + debuginfo] target(s) in 18.85s
Wireguard-W-RS (lib) generated 5 warnings (dead code only)
```

Result: **PASS**. Library name `nblib_awg`, feature `amnezia` only (no `pqc`,
no `cli`, no `tui`). Note `Cargo.toml` `[lib] crate-type = ["cdylib","rlib"]`
— no `staticlib` yet (needed only if the new LaunchDaemon/FFI links statically).

### Synthetic test project (`/tmp/awg-engine-audit`, path dependency on vendor)

`cargo test` → **16 passed, 0 failed** (13 parser tests + 3 runtime CPS capture
tests). Synthetic keys are repeated-byte base64 (`AA…=` style, 32 bytes non-zero),
synthetic configs only; no real `.conf` read. Runtime tests use a null
`TunDevice` and a loopback UDP socket to capture pre-handshake datagrams from
`Node::start`/peer timer.

Key observed results:

| Test | Observed |
|---|---|
| all-params AWG 3.1 synthetic `parse_text` | PASS; every field stored |
| unknown Interface/Peer keys + unknown section + line without `=` | **PASS (silently ignored, no error)** |
| duplicate keys | no error; scalar keys first-wins, Address/DNS/AllowedIPs concatenate |
| booleans (`RandomTrailers`/`DisableCookies`) | accepts `on/off/yes/no/true/false/1/0` (case-insensitive), not only `on/off` |
| `I1=<b 4142>, I2=<t>, I3=<r 4>, I4=<rc 6>, I5=<rd 5>` capture | datagram sizes `[2, 4, 4, 148]` → `<rc>/<rd>` produce **empty payload** (skipped); only I1–I3 sent + initiation |
| `I4=<rc 8>, I5=<rd 8>` only | `[148]` (only initiation; `<rc>/<rd>` never emitted) |
| unknown/unsupported tags `<zz>`, `<d>`, `<ds>`, `<dz>` | `[148]` → silently dropped, no error/log |
| `H1=100-200, H2=100-200` (duplicate ranges) | accepted (UI uniqueness invariant not enforced) |
| `H1=4294967296` (2^32) | passes validation (u64), then `parse_range` silently yields `Range{0,0}` |
| `MTU=1420,S4=32,CPA=100-100`, 1300B packet | padded plaintext 1400B → wire 1464B (`+S4 32 +transport 32`) **> MTU** |
| `HeaderProtectionKey` + any `S1-S4 < 12` | rejected (`S1-S4 >= 12`) |
| inline `# comment` | not stripped: breaks numeric values; stays in `I1` string |

## 2. Capability matrix

Legend: **Parse** = read from `.conf` into struct; **Validate** = structural
checks; **Protocol** = actually used in handshake/data path. Status verdicts
are for concealment/wire fidelity, pending interop.

| Parameter | Parse (field / code) | Validate | Protocol use (exact functions) | Verdict / gaps |
|---|---|---|---|---|
| `PrivateKey` | required `InterfaceConfig.private_key: String` (`config.rs:11`, `:211`) | base64 exact 32B, non-all-zero (`validate_base64_len`) | `Node::try_new` → `Key::try_from_base64` → `private_to_public_key`, `Noise` (`node.rs:169`) | Supported. Stored as `String`, `Clone+Debug`, not zeroized. |
| `PublicKey` | required `PeerConfig.public_key` (`config.rs:53`, `:403`) | base64 32B non-zero; duplicate reject (`seen_peer_keys`, `validate`) | `Peer::new` → `Key::from_base64` → `remote_public`, `Noise`, `CookieGenerator`, routing key | Supported. |
| `PresharedKey` | optional `PeerConfig.preshared_key: Option<String>` (`config.rs:54`) | base64 32B non-zero if present | `Peer::new` → `Noise::new(..., psk)`; used in `send_handshake_response_from_state` kdf3 (`peer.rs:1261`) | Supported. String Clone/Debug. |
| `Address` | `InterfaceConfig.addresses: Vec<Cidr>` (`config.rs:12`, `parse_cidrs` `:142`) | each item `ipnet::IpNet` CIDR (bare IP without `/prefix` fails); no ≥1 requirement; comma splitting; duplicate lines concatenate | Not used by `Node`/`Peer`. Used only by `library::run_netstack` (`library.rs:654`, first v4/v6 only) / platform `up()` callers; adapter must apply it | Parsed. macOS `TunDevice` adapter must consume `iface_config.addresses` itself (`TunDevice::up` only receives peers). |
| `DNS` | `InterfaceConfig.dns_servers: Vec<IpAddr>` (`config.rs:13`, `:216`) | only `IpAddr` (no hostnames/search domains); comma split; concat on duplicate | Not used by `Node`. `device/dns.rs` validation only called from Linux/Windows `up()`; not `Library` | Partial. New macOS adapter must configure DNS from iface; IPv6/multiple ok. |
| `MTU` | `InterfaceConfig.mtu: u32`, default **1420** (`config.rs:16`, `:330`) | `576..=65535` (`validate`, `:485`) | `Node` tun_reader buffer (`mtu+256`), `AmneziaConfig.mtu` for CPA clamp, `TunDevice::mtu()` supplied by adapter | Parsed/validated. Note triple-default risk vs NE/Qt; strict layer should freeze its own default before engine. |
| `Endpoint` | `PeerConfig.endpoint: Option<SocketAddr>` (`config.rs:56`, `:459`) | `SocketAddr` first, else `to_socket_addrs().first()` at **parse time**; no port default; IPv6 must be bracketed; optional (no error if missing) | `Peer::new` `current_endpoint`; handshake target; roaming updates after authenticated packets; `protect_endpoint` on change | Partial: blocking one-shot DNS resolution, first result only, no re-resolve/TTL; parse leaks hostname into resolver; error string includes raw endpoint. |
| `AllowedIPs` | `PeerConfig.allowed_ips: Vec<Cidr>` (`config.rs:55`) | CIDR parse; no ≥1 requirement; duplicate lines concatenate; duplicate CIDRs allowed | `Node` routing table + `validate_packet_source`; platform `up()` routes; `Library` no-op `up()` | Supported. `validate_packet_source` matches all allowed_ips. |
| `PersistentKeepalive` | `PeerConfig.persistent_keepalive: Option<u32>` + `persistent_keepalive_range: Option<String>` (`config.rs:57-58`, `:432-445`) | `validate_range` N or MIN-MAX (u64, no upper bound); if `-` present single value = `None`; single >u32 silently `None` | `Peer::new` `sample_persistent_keepalive_ms` **once** → `keepalive_timeout_ms`; `should_send_keepalive` / `send_keepalive` / `next_timer_delay` | Partial: range sampled once at peer creation, never re-rolled; used as the actual keepalive timer (see KeepaliveTimeout). |
| `Jc` | `InterfaceConfig.awg_jc: u32`, default 0 (`config.rs:18`, `:331`) | `parse_u32` decimal u32 only (leading `+` accepted by Rust `parse`, `-` rejected); **no upper bound** | `Peer::initiate_handshake` → `send_junk_packets` when >0 (also cookie retry path); loops `0..jc`, random len `[jmin,jmax]` | Supported structurally; unbounded `jc`/`jmax` = memory/CPU DoS risk on untrusted config. |
| `Jmin`/`Jmax` | `awg_jmin/jmax: u32`, default 0 (`config.rs:19-20`) | decimal; `Jmin <= Jmax`; no upper bound | `send_junk_packets` (`peer.rs:990-1004`) `OsRng.gen_range(jmin..=jmax)`, allocates `vec![0; len]` | Partial: works, unbounded max can allocate huge UDP junk; no wire test. |
| `S1`–`S4` | `awg_s1..s4: u32`, default 0 (`config.rs:21-24`, `:236-239`) | decimal u32; no upper bound; `HeaderProtectionKey` requires all ≥12 | `AmneziaConfig::shape` (`amnezia.rs:155`) → `encode` random prefix `/ decode` strips prefix; kinds Initiation 148 / Response 92 / Cookie 64 / Transport 32 | Supported structurally. UI invariants `148+S1,92+S2,64+S3,32+S4` pairwise distinct **not enforced**. |
| `H1`–`H4` | `awg_h1..h4: String`, default `"1-1".."4-4"` (`config.rs:25-28`, `:338-347`) | `validate_range` u64, `lo<=hi`; no uniqueness check; **u64/u32 mismatch** (2^32 passes, `parse_range` → 0-0) | `random_header(&h1..h4)` used per kind: initiation H1, response H2, cookie H3, transport H4 (`peer.rs:929-934, 1298-1302, 1419-1424, 1570-1574`); `decode` range check (`amnezia.rs:225`) | Partial: works for normal u32 values; silent 0-0 fallback on >u32; duplicate H1–H4 accepted; no wire test. |
| `I1`–`I5` | `awg_i1..i5: String`, default empty (`config.rs:29-33`, `:348-357`) | **no content validation at parse**; raw string stored | `Peer::send_cps_packets` loops all 5 in order before junk/initiation and on cookie retry (`peer.rs:908-921`); `parse_cps_string` (`peer.rs:923-982`) | **Broken/partial**: `<b>`, `<t>`, `<r N>` work; `<rc>/<rd>` unreachable; extra `<c>`; `<d>/<d…>` absent; unknown tags silently dropped; odd-length `<b hex>` can panic slice; tags parsed at send time. See §3. |
| `HeaderProtectionKey` | `InterfaceConfig.header_protection_key: Option<String>` (`config.rs:35`, `:241`) | base64 32B non-zero; requires S1–S4 ≥ 12 | `AmneziaConfig::from_interface` → `[u8;32]`; `encode`/`decode` ChaCha20 keystream XOR of protected header bytes, nonce = first 12B datagram (= S-padding) (`amnezia.rs:164-273, 342-381`) | Supported structurally; not wire-tested. |
| `ContentPaddingAddition` | `String` default `"0"` (`config.rs:36`, `:253`) | `validate_range` u64; `parse_range` u32 silent fallback | `prepare_transport_plaintext` (`amnezia.rs:275-324`): if nonzero sample `Range.random()`, else random-trailers or 16-byte alignment; then `clamp_padding_to_mtu(packet_len, requested)` (`amnezia.rs:326-338`) | **Partial/bug**: clamp ignores `S4` + 32B transport header/tag → wire can exceed MTU (test: 1300B → 1464B at MTU 1420). No `udp_window` cap for CPA path. |
| `RandomTrailers` | `InterfaceConfig.random_trailers: bool` default false (`config.rs:45`, `:369`) | `parse_bool` accepts `on/off/yes/no/true/false/1/0` (strict spec wants only `on/off`) | `AmneziaConfig.encode` (`amnezia.rs:164`): for non-Transport kinds adds random trailer `0..(max(udp_window,500) - s - payload)`; `decode` size rules for Response/Cookie and Initiation fixed-size patch; `prepare_transport_plaintext` uses random trailer-like padding when CPA=0 | Partial: first handshake uses blind `udp_window = 500`; floor `.max(500)` ignores smaller observed window; `Transport` encode itself adds no trailer (only via CPA fallback); patched Initiation decode prevents extension corruption. No interop test. |
| `DisableCookies` | `InterfaceConfig.disable_cookies: bool` default false (`config.rs:46`, `:372`) | lax `parse_bool` | `Node::handle_handshake_admission` (`node.rs:584`): `if !disable_cookies && is_under_load()` → require MAC2 / send cookie challenge (`send_cookie_challenge` uses H3/S3); client `on_cookie_reply` not gated | Supported for responder/pure-client near-no-op. Cookie retry bypasses MaxHandshakeAttempts (see below). |
| `RekeyAfterTime` | `String` default `"120"` (`config.rs:37`, `:259`) | `validate_range` u64 (no u32 overflow check) | `Peer::new` `sample_seconds_ms` **once** → `rekey_after_time_ms`; `should_initiate_handshake`, `next_timer_delay` | Partial: sampled once, never re-rolled per session. |
| `RekeyTimeout` | `String` default `"5"` (`config.rs:38`, `:262`) | `validate_range` | sampled **once** at `Peer::new`; handshake retry deadline, `initiate_handshake` guard, `should_initiate_handshake`, `next_timer_delay` | Partial: sampled once; range not re-rolled per attempt. |
| `RejectAfterTime` | `String` default `"180"` (`config.rs:39`, `:265`) | `validate_range` | sampled **once**; `handle_tick_internal` session expiry, `next_timer_delay` | Partial: sampled once. |
| `KeepaliveTimeout` | `String` default `"10"` (`config.rs:40`, `:268`) | `validate_range` | **NEVER READ**; only stored and copied in `library.rs` JSON mapping (`:124,196`). Peer keepalive uses `PersistentKeepalive` (`peer.rs:391`, `:1639-1650`); const `KEEPALIVE_TIMEOUT_MS` (`peer.rs:31`) dead | **Dead parameter.** Must either implement per AWG 3.1 semantics or reject in strict parser. |
| `MaxHandshakeAttempts` | `String` default `"0"` (`config.rs:41`, `:271`) | `validate_range`; u64→u32 parse `unwrap_or(0)`; if `InfiniteHandshakes=false` requires max > 0 | `configured_max_handshake_attempts` → `Peer::new`; `initiate_handshake` (`peer.rs:1476-1488`) only checks/increments when `!infinite_handshakes`; reset on handshake response; `on_cookie_reply` resends initiation without checking/incrementing | Partial: cookie retry bypasses cap; overflow silently 0. |
| `InfiniteHandshakes` (extra) | `bool` default true (`config.rs:42`, `:273`) | `parse_bool` | gates attempt cap/increment | Extra/non-Premium key; default true means MaxHandshakeAttempts has no effect unless explicitly `false`. |
| `ListenPort` (extra) | `Option<u16>` (`config.rs:14`) | u16 parse | `Node::try_new` binds `create_reuseport_socket_groups(port.unwrap_or(0))` | Not in Premium required list; client should force ephemeral per architecture notes. |
| `PostUp`/`PostDown` (extra/danger) | `Vec<String>` (`config.rs:15`) | none | Not in `Node`; Linux/Windows device `up()` executes shell commands; `LibraryTunDevice::run_command` is no-op | Accepted by engine parser; **strict parser must reject** on macOS/import. |
| ML-KEM keys (extra) | `Option<String>` iface/peer | build w/o `pqc` rejects if present (`config.rs:300-309`) | not compiled in `--no-default-features --features amnezia` | Correctly rejected on non-pqc build. |

### Also verified in supporting code

- `Key` (`cryptography.rs:19`) is `#[derive(Clone, Debug, PartialEq, Hash)]` over `pub Bytes`; `InterfaceConfig`/`PeerConfig` also derive `Clone, Debug` with secret strings. No zeroize except ML-KEM feature. Debug/Clone leaks remain (prior audit finding still true).
- `Node::dispatch_packet` (`node.rs:482-...)` still tries plain `Message::from_bytes` **before** obfuscated decode (dual-mode accept); must be config-gated for AWG-only client mode.
- `TunDevice::up` receives only `&[PeerConfig]`; it does **not** receive `InterfaceConfig` (Address/DNS/MTU must be applied by the embedder, or trait extension needed for macOS adapter).
- No macOS `TunDevice` impl exists in `device/mod.rs` (only Linux/Windows cfg modules + `LibraryTunDevice`); expected for new architecture.

## 3. I1–I5 / CPS exact behavior and bugs

Source: `peer.rs:908-982` (`send_cps_packets`, `parse_cps_string`).

- All five `awg_i1..awg_i5` fields are parsed and stored, and all five are
  iterated in order. That part works (test capture `[2,4,4,148]` for I1–I5).
- Tag dispatch order is the bug:
  ```rust
  } else if tag.starts_with("b ") || tag.starts_with('b') { ... }
  } else if tag == "c" { 4-byte BE counter }
  } else if tag == "t" { 4-byte BE unix seconds }
  } else if tag.starts_with("r ") || tag.starts_with('r') { ... <r N> ... }
  } else if tag.starts_with("rc ") || tag == "rc" { ... }   // UNREACHABLE
  } else if tag.starts_with("rd ") || tag == "rd" { ... }   // UNREACHABLE
  ```
  `"rc".starts_with('r')` is true, so `<rc N>` and `<rd N>` enter the `<r N>`
  branch; `tag[1..].trim().parse::<usize>()` fails on `"c"`/`"d"` → empty
  payload. `send_cps_packets` skips empty payloads, so no datagram is sent.
  Synthetic runtime capture confirmed: `[2,4,4,148]` for all-five, `[148]`
  for rc/rd-only.
- Supported tags in practice: `<b HEX>` (even-length hex bytes), `<t>`
  (4B unix time BE), `<r N>` (N random bytes, capped 1000). Extra non-go tag
  `<c>` emits 4B BE `cps_counter`.
- Missing tags vs amneziawg-go: `<d>`/`<d...>` (`<d>/<dn?>/<dz>` per prior
  note; audit only verifies code has no branch for `d`, `ds`, `dz`), and
  `<b>`/`<r>` malformed handling is silent.
- Unknown tags are **silently dropped** (`out` unchanged, no log/error).
  Runtime: `<zz 4>`, `<d 4142>`, `<ds 4142>`, `<dz 4142>` each produce only
  the initiation packet `[148]`.
- Odd-length `<b HEX>` (e.g. `<b 4>`) panics in `&hex[i..i + 2]` (slice OOB)
  because the hex length is never checked; invalid hex digits silently yield no
  bytes via `collect::<Result<..>>()` failing. No parse-time validation of I1–I5
  strings at all.
- Ordering on the wire: `send_cps_packets` → `send_junk_packets` (if Jc>0) →
  obfuscated initiation, and the same sequence on cookie retry.
- Exact fix required for fork:
  1. Handle exact tags / whitespace prefix before generic `'r'`:
     `tag == "rc" || tag.starts_with("rc ")` and `rd` checked before `r `.
  2. Match tags explicitly (`b `, `t`, `r `, `rc `, `rd `, `c`, plus go's
     `d` variants as required) and return `Result<Vec<u8>, Error>`; unknown
     tag ⇒ error (or at least reject at config load, per go).
  3. Validate I1–I5 syntax at config load (strict parser layer and/or fork),
     reject odd-length/invalid hex, reject unknown tags without panicking.
  4. Decide whether non-go `<c>` is accepted (task note: expected-fail
     documented for `<c>`).

## 4. ContentPaddingAddition MTU clamp bug

`amnezia.rs:326-338`:
```rust
fn clamp_padding_to_mtu(&self, packet_len: usize, requested: usize) -> usize {
    if self.mtu == 0 { return requested; }
    let normalized = if packet_len > self.mtu { packet_len % self.mtu } else { packet_len };
    requested.min(self.mtu.saturating_sub(normalized))
}
```
The budget uses only inner `packet_len` vs `self.mtu`; it ignores
`S4 + 32` (S4 padding prefix + WireGuard transport header 16B + Poly1305 tag
16B) and ignores `udp_window` (observed outer UDP budget). Synthetic test:
MTU 1420, S4 32, CPA 100-100, 1300B IP packet → plaintext 1400B → wire
`32 + 32 + 1400 = 1464B > MTU`. At 1420B packet, padding clamps to 0 but wire
is still `1484B`. Also for `packet_len > mtu` the `% mtu` branch can under-clamp
or over-clamp unrelated to actual wire size.

Fix in fork: compute wire budget explicitly, e.g.
`max_wire = min(udp_window_effective, mtu)` (or the agreed outer limit from
interop), `overhead = s4 + 32`, `room = max_wire.saturating_sub(overhead + packet_len)`,
`padding = requested.min(room)`; do not use modulo. Must be verified against
`amneziawg-go` semantics (whether limit is MTU or observed UDP window) before
freezing formula; add unit test + interop test.

## 5. Dead KeepaliveTimeout and once-sampled timers

- `KeepaliveTimeout` parses and validates, then is never read anywhere in
  `src/core` (`grep` hits only `config.rs`, JSON conversion in `library.rs`,
  and test strings). `Peer.keepalive_timeout_ms` is set from
  `PersistentKeepalive` (`sample_persistent_keepalive_ms`), so
  `KeepaliveTimeout=5-15` has zero wire effect. Decide: implement AWG 3.1
  semantics or reject in strict parser; silently ignoring is dangerous.
- `Peer::new` (`peer.rs:391-395, 427-430`) calls `sample_seconds_ms` once for
  `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime` and
  `sample_persistent_keepalive_ms` once for `PersistentKeepalive`. Ranges are
  never re-rolled per handshake attempt/rekey/keepalive/session. Fix: store
  `Range` (parsed with checked u32) on `Peer` and sample at each use site
  (`initiate_handshake`, `should_initiate_handshake`, `handle_tick_internal`,
  `next_timer_delay`, `should_send_keepalive`).
- `MaxHandshakeAttempts` bypass: `on_cookie_reply` (`peer.rs:1727-1768`)
  resends last initiation immediately without checking the cap or incrementing
  attempts; only `initiate_handshake` guards. Fix guard in cookie-retry path.
- `configured_max_handshake_attempts` / `sample_seconds_ms` use `split_once('-')`
  and `parse::<u32>().unwrap_or(0/default)`; config validation parses as u64,
  so values > u32::MAX pass validation then silently become 0/default. Make
  validation u32-exact and reject overflow.

## 6. Critical: unknown-key and parser strictness behavior

`parse_text` → `parse_reader` (`config.rs:175-...`) reads lines into
`HashMap<String, Vec<String>>` per section. **Unknown keys are never checked**:
any `Key = value` line in `[Interface]`/`[Peer]` is accepted and stored, and
if not queried later it is silently ignored. Specifically:

| Input | Current behavior | Required strict Premium behavior |
|---|---|---|
| Unknown key in `[Interface]` / `[Peer]` | silently ignored (test PASS) | **error** (key name + line, no value) |
| Unknown section e.g. `[Foo]` | line has no `=` → **silently ignored**; following keys stay in previous section | **error** |
| Line without `=` | silently ignored (`config.rs:195-197`) | **error** |
| Duplicate scalar key (`MTU`, `PrivateKey`, etc.) | no error; `first()` used (first wins); all values stored | **error** |
| Duplicate `Address`/`DNS`/`AllowedIPs` line | concatenated (no error) | concat allowed only per spec (Address/DNS/AllowedIPs) or reject per our stricter §3.3 decision; currently concatenates all three incl. scalar peers? peers only AllowedIPs |
| Duplicate `[Interface]`/`[Peer]` sections | merged / multiple peers allowed; no section count check | strict: exactly one Interface, one Peer (MVP) |
| Key before any section | error "before [Interface]" (only if line has `=`) | error |
| Missing required keys | PrivateKey/PublicKey missing → error; Address/AllowedIPs/DNS optional | reject per spec (Address/AllowedIPs ≥1, etc.) |
| Boolean values | `true/yes/1/on/false/no/0/off` case-insensitive | only `on`/`off` |
| Numbers | Rust `parse::<u32>` accepts leading `+`, rejects `-`/hex; no `u16` bounds on AWG fields | decimal digits only, reject `+`/`-`/hex, fixed bounds |
| Inline `#` / `;` | full-line `#` and `;` skipped; inline `#` kept in value (breaks numeric, kept in I1) | spec: full-line `#` only; inline reject except I1–I5 documented |
| H1–H4 uniqueness/UI invariants | not checked | pairwise distinct + `148+S1…` distinct |
| H1–H4 / ranges u32 overflow | u64 validation only, runtime silently 0/default | strict u32 validation |
| `Endpoint` hostname | resolved at parse time, first addr, blocking; port required | freeze provisional policy (host:port / IPv6 bracket / port not Qt-default) |
| `DNS` | only IP addresses, no search domains | aligns with strict spec (document divergence from NE) |
| `PostUp`/`PostDown` | accepted/stored; shell on Linux/Windows | **reject** on import/engine config |
| `MLKEM*` on non-pqc build | rejected with message (`pqc` feature off) | reject |
| Error content | key names only for key errors; CIDR/Endpoint errors include raw value | never echo values; errors must be line+key+kind |

**Conclusion:** `nblib_awg::core::config::parse_text` is **lax**, not a strict
Premium parser. A clean-room strict parser (planned `amnezia-config` crate,
per `TECHNICAL_AUDIT.md` §3.3) must parse and reject unknown keys/duplicates/
sections, then construct `InterfaceConfig`/`PeerConfig` (or ideally fork
`config.rs` to reject unknown keys too, so any future direct `parse_text`
caller in the engine cannot bypass strictness). Vendor parser must not be
assumed safe on its own.

## 7. What must be fixed / implemented (exact patch specs for fork; not applied)

1. **Strict parser layer (new crate, required):** clean-room line parser per
   `TECHNICAL_AUDIT.md` §3.3; unknown section/key ⇒ error; line without `=` ⇒
   error; duplicate any key ⇒ error (or explicitly documented concat for
   Address/DNS/AllowedIPs); numeric strict decimal u16/u32; `on/off` booleans;
   H1–H4 + S-offset uniqueness; I1–I5 syntax validated; reject `PostUp/PostDown`
   and ML-KEM; errors line+key no values. Feed only validated typed config into
   engine.
2. **Fork `core/config.rs`:**
   - Reject unknown keys per section (allowlist), unknown sections, lines
     without `=`, duplicate scalar keys; require `Address`/`AllowedIPs`/`DNS`
     policy; strict `parse_bool` only `on/off`; `parse_u32` reject leading `+`
     and enforce bounds; validate ranges in u32 not u64; validate I-tag syntax
     at load (or in `parse_cps_string` returning error).
   - Track section presence; reject missing/duplicate sections as specified.
   - Reject `PostUp/PostDown` for macOS/client builds (cfg gate).
   - Avoid resolving Endpoint hostname in parser; resolve at start/with
     re-resolve policy (or return host + port typed config).
3. **Fork `core/peer.rs` CPS:** reorder `rc`/`rd` before generic `r ` (exact
   prefix matching), support all required `<d…>` tags per go, reject unknown
   tags instead of silently dropping, bounds-check hex slices to avoid panic,
   validate tags at load. Add unit + interop tests for each tag.
4. **Fork `core/amnezia.rs` CPA clamp:** subtract `s4 + 32` and respect
   `udp_window`/MTU budget (no modulo); unit test wire size ≤ agreed limit;
   interop verify.
5. **Fork timers/keepalive:** wire `KeepaliveTimeout` into peer timer (or
   reject it in strict layer if intentionally unsupported); store ranges and
   sample per attempt/rekey/keepalive/session; fix cookie-retry to honor
   `MaxHandshakeAttempts`; enforce u32 bounds in sampling helpers.
6. **Fork `core/node.rs`:** config-gate plain-WG `try_parse_standard` (AWG-only
   client mode); ensure `ListenPort=0`/one socket per family policy if Stage A;
   `Node::try_new` does not call `device.up()` (caller does; new adapter must
   apply Address/DNS/MTU and routes itself or trait extended).
7. **Secrets hygiene (deferred but required before distribution):** remove
   `Debug`/`Clone` exposure for key strings/`Key`, best-effort zeroize, ensure
   FFI/stats/log paths don't print keys; stats-file writing in `stats_dumper`
   must be disabled/redacted in daemon.
8. **Interop tests:** synthetic AWG 3.1 suite vs `amneziawg-go` loopback
   covering S1–S4, H1–H4 ranges, Jc/Jmin/Jmax, I1–I5 tags, HPK on/off, CPA,
   RandomTrailers on/off, DisableCookies, PSK, keepalive/rekey ranges; none of
   the above has been wire-proven in this audit.

## 8. Explicitly unchanged / constraints

- No `sudo`, no network settings changes, no real `.conf` read/printed, no
  secrets logged (synthetic fixtures use repeated-byte keys).
- `vendor/` and `app/` source untouched (pre-existing vendor git status remains
  `M src/core/amnezia.rs`, `D src/core/device.rs`, `?? Cargo.lock`; our build
  wrote only `target/` artifacts). Existing `tunnel/`, `tunnel-core/`, `app/`
  left as-is. Temporary test crate lives at `/tmp/awg-engine-audit`.
