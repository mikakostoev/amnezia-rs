# IPv6 Recon (`utun-proto` netcfg + config + vendored engine)

Scope: read-only reconnaissance for IPv6 endpoint support, IPv6 routing, IPv6
addresses/DNS, and IPv6 leak behavior. No code was changed. No root/sudo
commands, route changes, package installs, or real `.conf` files were used.
Line numbers refer to the current working tree at recon time.

## 1. Executive summary

The stack is already mostly IPv6-capable below `netcfg`:

- `config.rs` accepts IPv6 `Address`, `DNS`, and `AllowedIPs` values.
- Bracketed IPv6 endpoints (`[2001:db8::1]:51820`) pass the helper's syntactic
  endpoint check and are accepted by the vendored engine via
  `SocketAddr::from_str`.
- `netcfg::set_interface` already applies IPv6 addresses with
  `SIOCAIFADDR_IN6`.
- `netcfg::add_cidr_route` already adds `-inet6` for IPv6 AllowedIPs and splits
  `::/0` into `::/1` + `8000::/1`.
- The vendored engine creates separate IPv4 and IPv6 UDP socket groups and
  selects the socket family by destination address.
- Utun packet framing already encodes/decodes IPv6 (`AF_INET6 = 30`).

The concrete blockers are:

1. `netcfg::get_default_route` only runs `/sbin/route -n get default` (IPv4)
   and `parse_default_route_output` rejects a scoped link-local IPv6 gateway
   such as `fe80::c2b3:c8ff:fed7:836a%en0` (line 387).
2. `netcfg::add_endpoint_host_route` explicitly returns `Unsupported` for
   IPv6 endpoints (lines 444-449).
3. `netcfg::configure` looks up only one IPv4 default route and uses it for
   both endpoint exclusion and DNS service discovery (lines 791-860). An
   IPv6 endpoint needs the IPv6 default route.
4. There is no IPv6 leak policy when AllowedIPs is IPv4-only.
5. A vendored-engine risk: if IPv4 socket creation succeeds but IPv6 socket
   creation fails, `udp_sockets_v6` is silently empty and IPv6 sends are
   dropped without error (`vendor/amneziawg-rs/src/core/node.rs:972-979`,
   `839-850`).

## 2. Current implementation facts

### 2.1 `utun-proto/src/netcfg.rs`

- Module assumptions: routes are fixed-argv `/sbin/route`, DNS is fixed-argv
  `/usr/sbin/networksetup`; default route currently documented as IPv4-only
  `/sbin/route -n get default` (`netcfg.rs:1-14`, specifically line 11).
- `validate_ifname` (`netcfg.rs:133-150`) requires `utun[0-9]+`.
- `validate_system_ifname` (`netcfg.rs:152-168`) allows ASCII alphanumeric
  only and length `< IFNAMSIZ`. This is sufficient for observed `en0`; scoped
  gateway scope strings should be validated with this same function.
- `prefix_mask_v6` (`netcfg.rs:187-204`) handles 0..=128 and is already tested
  (`netcfg.rs:885-898`).
- `add_address_v6` (`netcfg.rs:289-317`) uses an `AF_INET6` socket and
  `SIOCAIFADDR_IN6` with `in6_aliasreq` (128 bytes verified). Lifetime is
  preferred/valid `0xffff_ffff`. It is called from `set_interface`
  (`netcfg.rs:320-330`) for every `IpAddr::V6` in `iface.addresses`.
- `DefaultRoute` (`netcfg.rs:373-377`): only `gateway: Option<IpAddr>` and
  `interface: String`; no scope field.
- `parse_default_route_output` (`netcfg.rs:380-409`): strips `gateway:` and
  attempts `value.parse::<IpAddr>()`. On failure (including
  `fe80::...%en0` and `link#6`) it sets `gateway = None`. It validates the
  `interface:` value and requires it.
- `get_default_route` (`netcfg.rs:411-421`): runs fixed argv
  `["/sbin/route", "-n", "get", "default"]` only.
- `add_endpoint_host_route` (`netcfg.rs:439-477`):
  - returns `Unsupported` for `endpoint.is_ipv6()` (lines 444-449);
  - IPv4 add argv: `-n add -host <ip> -gateway <gw>` when gateway exists,
    otherwise `-n add -host <ip> -interface <ifname>`;
  - delete argv mirrors add (`-n delete -host <ip> -gateway/-interface ...`);
  - registers delete argv in `NetCleanup` via `add_route_entry`
    (`netcfg.rs:428-437`).
- `add_cidr_route` (`netcfg.rs:479-518`):
  - `prefix == 0`: IPv4 -> `0.0.0.0/1` + `128.0.0.0/1`; IPv6 -> `::/1` +
    `8000::/1` (lines 484-500). `Ipv6Addr::from(0x8000u128 << 112)` is
    `8000::`.
  - Non-zero: formats `<addr>/<prefix>`, pushes `-inet6` to both add and
    delete when address is IPv6 (lines 505-508), then
    `-net <cidr> -interface <utunN>` for add and
    `-net <cidr> -interface <utunN>` for delete.
- DNS:
  - `parse_dns_servers_output` (`netcfg.rs:616-636`) parses `IpAddr`, already
    accepting IPv6. Existing test includes `2001:db8::53`
    (`netcfg.rs:930-937`).
  - `set_dns_servers` (`netcfg.rs:647-658`) passes `ip.to_string()` as fixed
    argv to networksetup.
  - `DnsGuard` captures `Vec<IpAddr>` and restores it (`netcfg.rs:660-691`).
  - Service lookup masks IPv4 vs IPv6: `default_service_for_interface`
    (`netcfg.rs:595-614`) uses the interface name from the default route and
    `networksetup -listnetworkserviceorder` / `-listallhardwareports`.
- `configure` (`netcfg.rs:775-865`):
  - calls `set_interface` (line 783);
  - `needs_default_route = !skip_routes || dns_needed` (line 792);
  - calls `get_default_route()` once (line 794);
  - gets `peers[0].endpoint` (lines 826-835), calls
    `add_endpoint_host_route(endpoint.ip(), default, ...)` (line 837);
  - adds AllowedIPs routes (lines 841-846);
  - applies DNS using `default.interface` (line 860).
  - On any error `cleanup.cleanup()` rolls back routes/DNS (lines 796-865).
- `NetCleanup` journals route delete argv (`netcfg.rs:720-760`). IPv6 endpoint
  route delete argv will therefore automatically be journaled, as long as it
  is stored in the existing `RouteEntry.del_args`.

### 2.2 `utun-proto/src/config.rs`

- `valid_ip_list` (`config.rs:302-312`) handles both IPv4 and IPv6 for `DNS`.
- `valid_ip_or_cidr_list` (`config.rs:315-344`) handles IPv6 `Address` and
  IPv6 CIDR prefixes (max 128).
- `valid_cidr_list` (`config.rs:347-367`) handles IPv6 `AllowedIPs` with max
  prefix 128.
- Endpoint check (`config.rs:439-446`) currently:
  - requires `:`;
  - rejects whitespace;
  - requires the substring after the last `:` to be non-empty digits.
  - This accepts `[2001:db8::1]:51820`. It also lets malformed values such as
    `2001:db8::1` pass the cheap gate because `rsplit_once(':')` ends in `1`;
    the engine parse then rejects it and the helper maps the error to a
    sanitized `EngineRejected` (`config.rs:644-667`).
- App-level endpoint gate requires `peers[0].endpoint.is_some()`
  (`config.rs:684-696`) and `summary.endpoint = endpoint.to_string()`
  (`config.rs:702-705`), which prints bracketed IPv6 correctly.
- `apply_allowed_ips_override` (`config.rs:216-249`) uses `Cidr::try_from_string`
  and is family-agnostic; it can accept IPv6 CIDRs and rejects empty/invalid
  entries with index-only errors. `ValidatedConfig` wrapper syncs
  `summary.allowed_ip_count` (`config.rs:264-272`).

### 2.3 Vendored engine (`vendor/amneziawg-rs`)

- `parse_endpoint` (`src/core/config.rs:159-164`):
  ```rust
  fn parse_endpoint(s: &str) -> Option<SocketAddr> {
      if let Ok(addr) = SocketAddr::from_str(s) { return Some(addr); }
      s.to_socket_addrs().ok().and_then(|mut iter| iter.next())
  }
  ```
  `std::net::SocketAddr::from_str("[2001:db8::1]:51820")` succeeds on IPv6.
  No engine change is needed for bracketed IPv6 endpoints. Note:
  `to_socket_addrs` is the DNS fallback for hostname endpoints; on macOS this
  is not Windows-gated (`src/core/config.rs:449-458` is Windows-only).
  Scoped IPv6 socket addresses (`fe80::1%en0`) are not representable in
  `SocketAddr`; link-local *endpoints* should be rejected or resolved without
  scope (not part of the normal remote-VPN-endpoint case).
- UDP socket groups (`src/core/node.rs:957-1024`):
  - creates IPv4 reuseport sockets first; if IPv4 succeeds, creates IPv6
    sockets on the same actual port; if IPv4 fails it falls back to IPv6 only;
  - IPv6 sockets set `IPV6_V6ONLY` (`node.rs:999-1001`) and bind `[::]:port`
    (`node.rs:1002-1007`);
  - `create_reuseport_socket_groups` swallows IPv6 creation error when IPv4
    succeeded (`node.rs:972-979`), leaving `udp_sockets_v6` empty.
- `Node::start` spawns receive loops for both v4 and v6 sockets
  (`node.rs:432-441`).
- `send_udp_packet` chooses `udp_sockets_v4` or `udp_sockets_v6` by
  `destination.is_ipv4()` (`node.rs:839-850`). If the selected vector is
  empty it silently returns (drops).
- `endpoint_cookie_bytes` supports IPv6 (18 bytes: 16 address + 2 port,
  `node.rs:947-955`).
- `Peer.current_endpoint` is `RwLock<Option<SocketAddr>>`
  (`src/core/peer.rs:249`), initialized from `peer_config.endpoint`
  (`peer.rs:400`); update/roaming and keepalive paths work with `SocketAddr`.
- `utun-proto/src/engine.rs`:
  - `UtunDevice::write` maps first-nibble 4/6 to `AF_INET`/`AF_INET6`
    (`engine.rs:160-181`);
  - `UtunDevice::read` decodes via `utun::decode_packet`
    (`engine.rs:105-157`);
  - `utun.rs:241-296` implements IPv6 framing (`AF_INET6 = 30`,
    `utun.rs:30`) and rejects family/nibble mismatch;
  - `protect_endpoint` is a no-op (`engine.rs:240-243`): endpoint bypass is
    entirely the host route installed by `netcfg`;
  - `engine::start` forces an ephemeral UDP port (`iface.listen_port = None`,
    `engine.rs:322-323`).
- `utun-proto/src/bin/utun-helper.rs:110-138`: creates utun, calls
  `netcfg::configure`, writes journal, then starts engine. Any new IPv6
  cleanup route is automatically persisted because journal snapshots
  `NetCleanup::snapshot()` (`netcfg.rs:720-745`).

## 3. macOS IPv6 route facts (observed read-only)

Live observation on this host:

```
$ route -n get default
    gateway: <gateway>
  interface: en0

$ route -n get -inet6 default
   route to: ::
destination: ::
       mask: default
    gateway: fe80::c2b3:c8ff:fed7:836a%en0
  interface: en0
      flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>
```

Key implications:

- IPv6 default route lookup command is:
  `/sbin/route -n get -inet6 default` -> argv
  `["/sbin/route", "-n", "get", "-inet6", "default"]`.
- The gateway is link-local with a `%scope` suffix (`%en0`). It cannot be
  parsed by `IpAddr`, so the address and scope must be parsed separately.
- `man route` (`BSD 4.4, June 8, 2001`) syntax:
  `route [-n] command [-net | -host] [-ifscope boundif] destination gateway [netmask]`.
  `gateway` is a positional next-hop; `-interface` is a modifier. The existing
  IPv4 code uses a `-gateway <gw>` modifier form and is stated to work live;
  preserve that shape for IPv6.
- `man route` says `-ifscope` is required only to manipulate route entries
  flagged `RTF_IFSCOPE`; it is **not** the mechanism for giving a link-local
  gateway its interface scope. Scope belongs on the link-local gateway
  address (`fe80::...%en0`), which is also how `route get` prints it.
- Examples in `man route`:
  - `route add -inet6 2001:db8::/32 2001:db8::1`
  - `route add -inet6 2001:db8:1234::/64 -interface en0`
  - `route delete -inet6 2001:db8:1234::/64`
- A route with `-interface en0` marks the destination directly reachable
  (on-link) on `en0`. That is correct for a point-to-point/interface route or
  a link-local-only next hop, but **wrong** for a normal remote IPv6 endpoint
  when `en0` has a default IPv6 gateway: it would make the kernel do neighbor
  discovery for the remote endpoint on the local link instead of forwarding
  via the default gateway. Therefore:
  - when the IPv6 default route has an IP gateway (global or link-local with
    scope), use `-gateway <addr>%<scope>`;
  - when it reports `link#N` (no IP gateway), use `-interface <iface>`;
  - do not blanket-use `-interface <iface>` for IPv6 endpoints.

## 4. Exact implementation plan

### 4.1 Family-aware default route (`utun-proto/src/netcfg.rs`)

Add a small family enum and preserve existing public API/tests:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily { V4, V6 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub gateway: Option<IpAddr>,       // existing field, keep for test/API compatibility
    pub gateway_scope: Option<String>, // Some("en0") for fe80::...%en0
    pub interface: String,
}

pub fn parse_default_route_output(output: &str) -> io::Result<DefaultRoute>;
pub fn get_default_route() -> io::Result<DefaultRoute>; // IPv4 wrapper, unchanged behavior
pub fn get_default_route_for(family: IpFamily) -> io::Result<DefaultRoute>;
```

- Keep `parse_default_route_output` backward-compatible for existing IPv4 and
  `link#6` tests (`netcfg.rs:900-912`):
  - `gateway: 192.0.2.1` -> `gateway = Some(Ipv4 192.0.2.1)`,
    `gateway_scope = None`.
  - `gateway: link#6` -> `gateway = None`, `gateway_scope = None` (optionally
    validate `link#[0-9]+`).
  - `gateway: fe80::c2b3:c8ff:fed7:836a%en0`: split at `%`; parse left side as
    `Ipv6Addr`, validate right side with `validate_system_ifname`; set
    `gateway = Some(IpAddr::V6(...))`, `gateway_scope = Some("en0")`.
  - Unscoped IPv6 gateway (`2001:db8::1`) -> `gateway = Some(v6)`,
    `gateway_scope = None`.
  - Malformed scope/interface -> `InvalidData` error (never echo config data).
- Helper for route argv formatting:
  ```rust
  fn gateway_argument(route: &DefaultRoute) -> Option<String>
  ```
  returns `"fe80::...%en0"` when `gateway_scope` is `Some(scope)`, otherwise
  `gateway.to_string()`. If gateway is link-local (`fe80::/10`) and
  `gateway_scope` is `None`, fall back to `route.interface` as scope to avoid
  emitting an unusable scoped gateway.
- `get_default_route()` remains `get_default_route_for(IpFamily::V4)`.
- `get_default_route_for(IpFamily::V4)` runs:
  `/sbin/route -n get default` (argv unchanged).
- `get_default_route_for(IpFamily::V6)` runs:
  `/sbin/route -n get -inet6 default` -> argv
  `["-n", "get", "-inet6", "default"]`.
- Update module doc comment (`netcfg.rs:9-14`) to mention both default route
  lookups.

### 4.2 IPv6 endpoint host route (`utun-proto/src/netcfg.rs`)

Remove the `Unsupported` branch in `add_endpoint_host_route`
(`netcfg.rs:444-449`) and build family-aware argv.

Exact commands/argv for IPv6 endpoint (`<endpoint>` is the bare IP from
`SocketAddr.ip()`, never bracketed):

- Default route has gateway `2001:db8::1`:
  - add:
    `/sbin/route -n add -inet6 -host 2001:db8::2 -gateway 2001:db8::1`
  - delete:
    `/sbin/route -n delete -inet6 -host 2001:db8::2 -gateway 2001:db8::1`
- Default route has link-local gateway (`route get` reports
  `fe80::c2b3:c8ff:fed7:836a%en0`; en0 also in `interface:`):
  - add:
    `/sbin/route -n add -inet6 -host 2001:db8::2 -gateway fe80::c2b3:c8ff:fed7:836a%en0`
  - delete:
    `/sbin/route -n delete -inet6 -host 2001:db8::2 -gateway fe80::c2b3:c8ff:fed7:836a%en0`
  - The `%en0` scope is mandatory for the link-local next hop. Do not add
    `-ifscope en0` to this normal host route.
- Default route has no IP gateway (`gateway: link#N`, or no gateway line):
  - add:
    `/sbin/route -n add -inet6 -host 2001:db8::2 -interface en0`
  - delete:
    `/sbin/route -n delete -inet6 -host 2001:db8::2 -interface en0`
  - Use this only for interface/link routes, not when a gateway exists.
- IPv4 argv stays byte-for-byte as today (`netcfg.rs:450-476`): no `-inet6`,
  same `-host` + `-gateway`/`-interface`.
- Delete argv mirrors add argv and is stored in `NetCleanup` before any
  AllowedIPs routes, preserving “endpoint bypass first” ordering
  (`netcfg.rs:836-846`). If an integration test shows `route delete` with a
  scoped gateway string fails, fallback delete can be the shorter documented
  form `-n delete -inet6 -host <endpoint>`; prefer mirroring add first.
- All arguments remain fixed, typed/validated (`IpAddr`, interface names
  validated by `validate_ifname`/`validate_system_ifname`, no shell).

For unit testing without root, factor argv construction into a pure helper:

```rust
fn endpoint_host_route_argv(
    endpoint: IpAddr,
    default: &DefaultRoute,
    add: bool,
) -> (Vec<String>, Vec<String>) // (add_args, del_args)
```

or `fn build_endpoint_host_route_args(...) -> (Vec<String>, Vec<String>)` and
have `add_endpoint_host_route` call `run_fixed` with the result. Tests can then
assert exact argv for IPv4, IPv6 global gateway, IPv6 link-local scoped
gateway, and `link#N`.

### 4.3 `configure` default-route selection (`utun-proto/src/netcfg.rs`)

Current `configure` acquires one default route (line 794) and uses it for both
endpoint bypass and DNS service discovery. Change:

1. Determine endpoint family when `!skip_routes` from
   `peers.first().endpoint` (already parsed at lines 826-835):
   - endpoint `V4` -> `IpFamily::V4`;
   - endpoint `V6` -> `IpFamily::V6`.
2. Fetch the endpoint-family default route:
   `get_default_route_for(endpoint_family)`.
   - Missing IPv6 default route (`route -n get -inet6 default` exits non-zero)
     should fail connect with a sanitized error such as
     `"no IPv6 default route found for IPv6 endpoint"` (unless `skip_routes`);
     do not silently install `-interface` because that is semantically wrong
     for a remote next hop.
3. DNS service discovery needs an interface, not a next-hop:
   - prefer the IPv4 default route interface if available;
   - if no IPv4 default route exists, use the IPv6 default route interface
     (same `DefaultRoute.interface`, resolved via `networksetup` service
     mapping);
   - if `skip_routes` is true but DNS is required, still perform this lookup
     for the service interface.
4. Keep endpoint-family default cached for `add_endpoint_host_route`; keep DNS
   interface default separate. If both defaults exist (normal dual-stack),
   avoid running `route get` more than necessary (e.g. fetch IPv4 once, fetch
   IPv6 only when endpoint is IPv6 or fallback needed; or fetch both once).
5. Preserve cleanup/journal behavior: any failure calls `cleanup.cleanup()`;
   IPv6 delete argv is included in `NetCleanupSnapshot.route_del_args` because
   `snapshot()` filters only `program == "/sbin/route"` (`netcfg.rs:720-745`).

### 4.4 IPv6 addresses and AllowedIPs routes

- `set_interface`/`add_address_v6` already support IPv6 (`netcfg.rs:289-330`);
  no implementation change required. Only live verification is outstanding.
- `add_cidr_route` already adds `-inet6` for IPv6 and splits `::/0` into
  `::/1` + `8000::/1` (`netcfg.rs:484-518`). Exact fixed argv for IPv6:
  - `route -n add -inet6 -net 2001:db8::/32 -interface utunN`
  - `route -n delete -inet6 -net 2001:db8::/32 -interface utunN`
  - `::/0` halves:
    `route -n add -inet6 -net ::/1 -interface utunN` and
    `route -n add -inet6 -net 8000::/1 -interface utunN`.
- Note to verify under root later: current `add_cidr_route` passes both `-net`
  and a slash-CIDR destination (`2001:db8::/32`). macOS `route(8)` documents
  `net/bits` and shows `route add -inet6 2001:db8::/32 ...` (without `-net`);
  keep existing argv unless integration shows `-net` + slash rejected, in which
  case drop `-inet6` OR `-net` carefully (both add/delete must match).
- Factor the `/0` half expansion into a pure helper (e.g.
  `fn default_route_halves(cidr: &Cidr) -> Option<[Cidr; 2]>` or
  `fn expanded_cidrs(cidr: &Cidr) -> Vec<Cidr>`) so the v6 split can be tested
  without executing route.

### 4.5 IPv6 endpoint config validation

- `config.rs` already accepts bracketed IPv6 endpoints at
  `config.rs:439-446`; engine `parse_endpoint`
  (`vendor/amneziawg-rs/src/core/config.rs:159-164`) accepts them via
  `SocketAddr::from_str`. No vendored code change is required.
- Tighten `validate_value("endpoint", ...)` only if desired, using a pure
  helper:
  ```rust
  fn valid_endpoint(s: &str) -> bool;
  ```
  Accept:
  - bracketed IPv6 `[<Ipv6Addr>]:<port>` with port 1..=65535; validate with
    `SocketAddr::from_str`;
  - IPv4 `a.b.c.d:port` with valid port;
  - preserve existing hostname:port behavior if hostnames must remain allowed
    (engine resolves via `to_socket_addrs`), while rejecting whitespace,
    control chars, empty/missing port, and malformed brackets.
  Reject unbracketed IPv6 (`2001:db8::1`) and link-local scoped endpoints
  (not representable in `SocketAddr`).
  Error text remains key-name/line-only (no value echo), preserving the
  sanitized-error requirement in `config.rs:1-14` and `config.rs:644-667`.
- `Address`, `DNS`, and `AllowedIPs` validators (`config.rs:302-367`) already
  accept IPv6; no changes needed except adding regression tests.

### 4.6 DNS with IPv6 servers

- Already supported in parsing/formatting:
  - `valid_ip_list` accepts `2001:db8::53` (`config.rs:302-312`);
  - `parse_dns_servers_output` accepts both families (`netcfg.rs` DNS parser
    and existing test `netcfg.rs:930-937`);
  - `set_dns_servers` passes `ip.to_string()` fixed argv;
  - `DnsGuard` stores/restores `Vec<IpAddr>`.
- Only change needed is `configure` choosing the service interface when the
  IPv4 default route is absent (see 4.3).
- No route/DNS changes should be performed by this recon; verify later with
  synthetic fixture that `networksetup -setdnsservers` accepts IPv6 literals
  and cleanup restores the original list.

### 4.7 IPv6 leak policy when AllowedIPs is IPv4-only

Recommended behavior (privacy-oriented, fail-closed for full-tunnel IPv4):

- If AllowedIPs contains `0.0.0.0/0` (full IPv4 tunnel) and does **not**
  contain `::/0` or any IPv6 CIDR, the helper should prevent IPv6 bypassing
  the tunnel by installing blackhole routes for IPv6 default coverage:
  - `/sbin/route -n add -inet6 -blackhole ::/1`
  - `/sbin/route -n add -inet6 -blackhole 8000::/1`
  - delete counterparts with `-n delete -inet6 -blackhole ...`.
  These are more specific than nothing and cover all IPv6; endpoint `/128`
  host routes (if any) are more specific and still win. Store delete argv in
  the same `NetCleanup` for journal/crash recovery.
- Only apply this when there is no IPv6 AllowedIPs/DNS that needs to bypass
  (e.g. skip if `::/0` present, if config has explicit IPv6 AllowedIPs, or if
  config has IPv6 DNS servers that must remain reachable; optionally add
  endpoint `/128` bypass first). At minimum, add a static warning
  `"ipv4-only AllowedIPs leaves IPv6 routed outside tunnel"` if product
  decides not to block.
- Alternative (lower-risk initial behavior): leave system IPv6 route untouched
  and surface a config summary warning; do not silently claim leak protection.
  Do not block IPv6 for split-tunnel configs that do not request full IPv4
  default. Either way, document the choice in `docs/` and tests; current code
  has neither block nor warning.
- Blackhole command syntax should be verified in a root integration test
  (route(8) documents `-blackhole`; `-inet6` family selection is documented).

## 5. Tests possible without root

Run with `cargo test -p utun-proto` (no sudo, no system changes). All existing
tests in `utun.rs`, `ipc.rs`, and `netcfg.rs` must continue to pass.

1. `netcfg.rs` default-route parser tests:
   - IPv4 existing fixture still parses `192.0.2.1` / `en0`.
   - IPv6 fixture with
     `gateway: fe80::c2b3:c8ff:fed7:836a%en0\n interface: en0\n` parses
     gateway `fe80::...`, scope `Some("en0")`, interface `en0`.
   - IPv6 unscoped gateway `2001:db8::1` -> scope `None`.
   - `gateway: link#6` -> gateway `None`.
   - Missing `interface:` still errors; malformed scope (`%.*` or bad name)
     errors.
2. `netcfg.rs` route-argv tests via extracted pure helper:
   - IPv4 host route argv unchanged (no `-inet6`).
   - IPv6 global gateway argv has
     `["-n","add","-inet6","-host", endpoint, "-gateway", gw]`.
   - IPv6 link-local gateway argv has gateway `fe80::...%en0`.
   - IPv6 `link#` argv has `-interface en0`.
   - Delete argv mirrors add.
3. `netcfg.rs` `/0` split logic via extracted pure helper:
   - `Cidr { address: ::, prefix: 0 }` -> `[::/1, 8000::/1]`, both v6.
   - `Cidr { address: 0.0.0.0, prefix: 0 }` -> `[0.0.0.0/1, 128.0.0.0/1]`.
   - Route argv builder for `::/1` includes `-inet6` for add and delete.
4. `config.rs` validation tests (use synthetic strings, never real `.conf`
   files/keys):
   - endpoint `[2001:db8::1]:51820`, `Address = fd00::2/64`,
     `AllowedIPs = ::/0`, `DNS = 2001:db8::53` validates (`validate_conf`
     with dummy base64 keys).
   - endpoint malformed (`[2001:db8::1]`, `2001:db8::1`, missing port,
     bracket mismatch) rejected with sanitized error (no value echoed).
   - `valid_ip_or_cidr_list`, `valid_cidr_list`, `valid_ip_list` accept v6
     and reject prefix > 128; existing IPv4 behavior unchanged.
5. `config.rs` AllowedIPs override test:
   - validate synthetic IPv4 config, then
     `valid.apply_allowed_ips_override(&["192.0.2.0/24".into(), "2001:db8::/32".into()])`;
     assert `peers[0].allowed_ips` contains both families and
     `summary.allowed_ip_count == 2`; empty/invalid entries still return
     index-only errors.
6. Optional engine/config check (no root, no network):
   - `"[2001:db8::1]:51820".parse::<SocketAddr>()` succeeds; ensure no change
     to vendored `parse_endpoint` needed.
   - Do not add tests that bind privileged ports or modify routes in unit
     tests; socket creation tests for `Node` are not needed for recon.

## 6. Verification checklist for implementer (later; root integration by human)

These are **not** to be run by recon agents; list for the implementation phase
using synthetic fixtures only and human-approved root helper:

- Read-only host checks: `route -n get -inet6 default`, `ifconfig en0`,
  `networksetup -getdnsservers <service>` (no changes).
- With synthetic IPv6-endpoint config under a test helper: verify
  `route -n get -inet6 <endpoint>` resolves via the physical default gateway
  (not utun) before adding tunnel routes; verify after connect endpoint route
  is `/128` via the original gateway/scope and `netstat -rn -f inet6` shows
  tunnel AllowedIPs routes; verify handshake/data over IPv6 UDP; verify latest
  engine `udp_sockets_v6` creation does not silently fail (log/check or test
  with IPv6 endpoint); verify IPv6 DNS resolution, and verify disconnect /
  cleanup restores routes and original DNS and leaves no journal entry.
- Verify `route add -inet6 -host ... -gateway fe80::...%en0` works on the
  target macOS; if route rejects `%` in `-gateway`, test alternative
  `-ifscope en0` only for link-local gateway or an `-interface` route with
  explicit host gateway semantics, and record exact working argv in the doc.
- Verify engine IPv6 socket failure path: if IPv6 is disabled, connect with an
  IPv6 endpoint should fail cleanly rather than silently drop packets.

## 7. Risks / open issues

- Scoped link-local gateway syntax (`fe80::...%en0`) in `route add` is inferred
  from `route get` output and route(8); not executed here because route
  changes require root. Must be validated in integration.
- `add_cidr_route` passes `-net` with `addr/prefix` for IPv6; verify macOS
  route accepts this exact combination for IPv6 (man example omits `-net`).
- Engine `create_reuseport_socket_groups` silently ignores IPv6 socket creation
  failure when IPv4 succeeds (`node.rs:972-979`), and `send_udp_packet`
  silently drops if the family vector is empty (`node.rs:839-850`). This is a
  pre-existing risk for IPv6 endpoints; consider failing `EngineHandle::start`
  when endpoint family has no bound socket (would require adapter/engine API
  consideration, or a preflight IPv6 UDP bind check in helper).
- Link-local IPv6 *endpoints* cannot be represented as `SocketAddr` with scope
  and are not meaningful for a remote VPN server; keep rejecting them.
- IPv6 leak policy is currently undefined; implement decision in 4.7 with
  tests and journal support, or explicitly document warning-only behavior.
- Journal route delete argv will contain IPv6 endpoint/gateway literals (same
  non-secret metadata class as existing IPv4 endpoint/gateway), never keys or
  config text.
