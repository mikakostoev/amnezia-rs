//! Prototype network configuration for the utun interface.
//!
//! * Interface MTU/addresses/flags are applied directly with `ioctl`
//!   (`SIOCSIFMTU`, `SIOCAIFADDR`, `SIOCAIFADDR_IN6`, `SIOCGIFFLAGS` /
//!   `SIOCSIFFLAGS`) on one reused socket — no shell.
//! * Routes are applied natively over a PF_ROUTE socket
//!   ([`crate::routesock`], H7) with fixed-argv `/sbin/route` calls as a
//!   per-route fallback only. Never a shell, never `/bin/sh -c`, never a
//!   config-supplied command; all inputs are typed/validated.
//! * DNS is applied natively via SCDynamicStore ([`crate::dnsnative`])
//!   with read-back verification and the fixed-argv
//!   `/usr/sbin/networksetup` path as fallback. The default network
//!   service is discovered from the active default route (native RTM_GET
//!   first, `/sbin/route -n get` parsing as fallback). The original DNS
//!   servers are captured before changing and restored on cleanup.
//!
//! The layout constants for the ioctl structs below were verified against the
//! macOS 26.7.3 SDK headers with a small C probe (`sizeof(ifreq)=32`,
//! `sizeof(ifaliasreq)=64`, `sizeof(in6_aliasreq)=128`).

use crate::config::ConfigSummary;
use nblib_awg::core::config::{InterfaceConfig, PeerConfig};
use nblib_awg::core::routing::Cidr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::process::Command;

// Verified against active SDK headers (see module comment).
const SIOCAIFADDR: c_ulong = 0x8040_691a;
#[allow(dead_code)]
const SIOCDIFADDR: c_ulong = 0x8020_6919;
const SIOCSIFMTU: c_ulong = 0x8020_6934;
const SIOCGIFFLAGS: c_ulong = 0xc020_6911;
const SIOCSIFFLAGS: c_ulong = 0x8020_6910;
const SIOCAIFADDR_IN6: c_ulong = 0x8080_691a;

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    ifr_name: [c_char; libc::IFNAMSIZ],
    // union ifr_ifru is 16 bytes on Darwin; accessed as mtu (i32) or flags (i16)
    ifr_data: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAliasReqIn {
    ifra_name: [c_char; libc::IFNAMSIZ],
    ifra_addr: SockAddrIn,
    ifra_broadaddr: SockAddrIn,
    ifra_mask: SockAddrIn,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrIn6 {
    sin6_len: u8,
    sin6_family: u8,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct In6AddrLifetime {
    ia6t_expire: i64,
    ia6t_preferred: i64,
    ia6t_vltime: u32,
    ia6t_pltime: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct In6AliasReq {
    ifra_name: [c_char; libc::IFNAMSIZ],
    ifra_addr: SockAddrIn6,
    ifra_dstaddr: SockAddrIn6,
    ifra_prefixmask: SockAddrIn6,
    ifra_flags: c_int,
    ifra_lifetime: In6AddrLifetime,
}

const _: () = {
    assert!(std::mem::size_of::<IfReq>() == 32);
    assert!(std::mem::size_of::<SockAddrIn>() == 16);
    assert!(std::mem::size_of::<IfAliasReqIn>() == 64);
    assert!(std::mem::size_of::<SockAddrIn6>() == 28);
    assert!(std::mem::size_of::<In6AliasReq>() == 128);
};

fn c_name(name: &str) -> io::Result<[c_char; libc::IFNAMSIZ]> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid interface name length",
        ));
    }
    let mut out = [0 as c_char; libc::IFNAMSIZ];
    for (i, b) in bytes.iter().enumerate() {
        out[i] = *b as c_char;
    }
    Ok(out)
}

/// Validate our utun interface name (`^utun[0-9]+$`).
pub fn validate_ifname(name: &str) -> io::Result<()> {
    let Some(rest) = name.strip_prefix("utun") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a utun interface name",
        ));
    };
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) || name.len() >= libc::IFNAMSIZ
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid utun interface name",
        ));
    }
    Ok(())
}

/// Validate an existing system interface name from `route get default`
/// (e.g. `en0`, `en1`, `ppp0`). Conservative: ASCII alnum only.
pub fn validate_system_ifname(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || !name.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected system interface name",
        ));
    }
    Ok(())
}

fn v4_sockaddr(addr: Ipv4Addr) -> SockAddrIn {
    SockAddrIn {
        sin_len: 16,
        sin_family: libc::AF_INET as u8,
        sin_port: 0,
        sin_addr: addr.octets(),
        sin_zero: [0; 8],
    }
}

fn v6_sockaddr(addr: Ipv6Addr) -> SockAddrIn6 {
    SockAddrIn6 {
        sin6_len: 28,
        sin6_family: libc::AF_INET6 as u8,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: addr.octets(),
        sin6_scope_id: 0,
    }
}

pub fn prefix_mask_v4(prefix: u8) -> io::Result<Ipv4Addr> {
    if prefix > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv4 prefix out of range",
        ));
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    };
    Ok(Ipv4Addr::from(mask))
}

pub fn prefix_mask_v6(prefix: u8) -> io::Result<[u8; 16]> {
    if prefix > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPv6 prefix out of range",
        ));
    }
    let mut out = [0u8; 16];
    let full = (prefix / 8) as usize;
    let rem = prefix % 8;
    for b in out.iter_mut().take(full) {
        *b = 0xff;
    }
    if full < 16 && rem > 0 {
        out[full] = 0xffu8 << (8 - rem);
    }
    Ok(out)
}

fn open_inet_socket() -> io::Result<c_int> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

struct FdGuard(c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

fn ioctl_ifreq(fd: c_int, request: c_ulong, req: &mut IfReq) -> io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, request, req as *mut IfReq as *mut c_void) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_mtu_fd(fd: c_int, ifname: &str, mtu: u32) -> io::Result<()> {
    if !(576..=65_535).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MTU out of range",
        ));
    }
    let mut req = IfReq {
        ifr_name: c_name(ifname)?,
        ifr_data: [0; 16],
    };
    let mtu_i32 = mtu as i32;
    req.ifr_data[..4].copy_from_slice(&mtu_i32.to_ne_bytes());
    ioctl_ifreq(fd, SIOCSIFMTU, &mut req)
}

pub fn set_mtu(ifname: &str, mtu: u32) -> io::Result<()> {
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
    set_mtu_fd(fd, ifname, mtu)
}

fn set_up_fd(fd: c_int, ifname: &str) -> io::Result<()> {
    let mut req = IfReq {
        ifr_name: c_name(ifname)?,
        ifr_data: [0; 16],
    };
    ioctl_ifreq(fd, SIOCGIFFLAGS, &mut req)?;
    let mut flags = i16::from_ne_bytes([req.ifr_data[0], req.ifr_data[1]]);
    flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    let bytes = flags.to_ne_bytes();
    req.ifr_data[0] = bytes[0];
    req.ifr_data[1] = bytes[1];
    ioctl_ifreq(fd, SIOCSIFFLAGS, &mut req)
}

pub fn set_up(ifname: &str) -> io::Result<()> {
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
    set_up_fd(fd, ifname)
}

fn add_address_v4_fd(fd: c_int, ifname: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let mask = prefix_mask_v4(prefix)?;
    let sa = v4_sockaddr(addr);
    let mut req = IfAliasReqIn {
        ifra_name: c_name(ifname)?,
        ifra_addr: sa,
        // utun is point-to-point; using the local address as destination when
        // the config has no explicit peer address (prototype convention).
        ifra_broadaddr: sa,
        ifra_mask: v4_sockaddr(mask),
    };
    let rc = unsafe {
        libc::ioctl(
            fd,
            SIOCAIFADDR,
            &mut req as *mut IfAliasReqIn as *mut c_void,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn add_address_v4(ifname: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
    add_address_v4_fd(fd, ifname, addr, prefix)
}

fn add_address_v6_fd(fd: c_int, ifname: &str, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
    let mask_bytes = prefix_mask_v6(prefix)?;
    let mask_addr = Ipv6Addr::from(mask_bytes);
    let mut req = In6AliasReq {
        ifra_name: c_name(ifname)?,
        ifra_addr: v6_sockaddr(addr),
        ifra_dstaddr: SockAddrIn6::default(),
        ifra_prefixmask: v6_sockaddr(mask_addr),
        ifra_flags: 0,
        ifra_lifetime: In6AddrLifetime {
            ia6t_expire: 0,
            ia6t_preferred: 0,
            ia6t_vltime: 0xffff_ffff,
            ia6t_pltime: 0xffff_ffff,
        },
    };
    let rc = unsafe {
        libc::ioctl(
            fd,
            SIOCAIFADDR_IN6,
            &mut req as *mut In6AliasReq as *mut c_void,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_inet6_socket() -> io::Result<c_int> {
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn add_address_v6(ifname: &str, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
    let fd = open_inet6_socket()?;
    let _guard = FdGuard(fd);
    add_address_v6_fd(fd, ifname, addr, prefix)
}

/// Apply MTU, all configured interface addresses, and bring the link up.
/// H7: one AF_INET socket (and lazily one AF_INET6 socket) is reused for
/// every ioctl instead of socket-per-call.
pub fn set_interface(ifname: &str, iface: &InterfaceConfig) -> io::Result<()> {
    validate_ifname(ifname)?;
    let fd4 = open_inet_socket()?;
    let _guard4 = FdGuard(fd4);
    set_mtu_fd(fd4, ifname, iface.mtu)?;
    let mut fd6_guard: Option<FdGuard> = None;
    for cidr in &iface.addresses {
        match cidr.address {
            IpAddr::V4(v4) => add_address_v4_fd(fd4, ifname, v4, cidr.prefix)?,
            IpAddr::V6(v6) => {
                if fd6_guard.is_none() {
                    fd6_guard = Some(FdGuard(open_inet6_socket()?));
                }
                let fd6 = fd6_guard.as_ref().expect("fd6 opened").0;
                add_address_v6_fd(fd6, ifname, v6, cidr.prefix)?;
            }
        }
    }
    set_up_fd(fd4, ifname)
}

// ---------------------------------------------------------------------------
// Fixed-argv exec fallback (no shell)
// ---------------------------------------------------------------------------

fn sanitize_output_for_error(text: &str) -> String {
    let filtered: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(200)
        .collect();
    filtered.trim().to_string()
}

pub(crate) fn run_fixed(program: &str, args: &[String]) -> io::Result<String> {
    if !program.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exec fallback requires an absolute program path",
        ));
    }
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("{program} exec failed: {e}")))?;
    if !output.status.success() {
        let code = output
            .status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        let stderr = sanitize_output_for_error(&String::from_utf8_lossy(&output.stderr));
        let detail = if stderr.is_empty() {
            format!("{program} exited with status {code}")
        } else {
            format!("{program} exited with status {code}: {stderr}")
        };
        return Err(io::Error::other(detail));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Address family selector for default-route lookup and endpoint routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRoute {
    pub gateway: Option<IpAddr>,
    /// Scope interface for a link-local IPv6 gateway (e.g. `Some("en0")` from
    /// `fe80::...%en0`). `None` for IPv4, global IPv6 gateways, or `link#N`.
    pub gateway_scope: Option<String>,
    pub interface: String,
}

fn is_link_local_v6(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

fn parse_gateway_value(value: &str) -> io::Result<(Option<IpAddr>, Option<String>)> {
    if let Some((addr_part, scope_part)) = value.split_once('%') {
        let addr: Ipv6Addr = addr_part.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid scoped default route gateway",
            )
        })?;
        validate_system_ifname(scope_part)?;
        return Ok((Some(IpAddr::V6(addr)), Some(scope_part.to_string())));
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok((Some(ip), None));
    }
    if let Some(n) = value.strip_prefix("link#") {
        if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
            // e.g. "link#6" — no IP gateway; interface route still usable.
            return Ok((None, None));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid default route link reference",
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid default route gateway",
    ))
}

/// Parse `/sbin/route -n get [-inet6] default` output (pure, unit-testable).
pub fn parse_default_route_output(output: &str) -> io::Result<DefaultRoute> {
    let mut gateway: Option<IpAddr> = None;
    let mut gateway_scope: Option<String> = None;
    let mut interface: Option<String> = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("gateway:") {
            let value = rest.trim();
            let (gw, scope) = parse_gateway_value(value)?;
            gateway = gw;
            gateway_scope = scope;
        } else if let Some(rest) = line.strip_prefix("interface:") {
            let value = rest.trim();
            validate_system_ifname(value)?;
            interface = Some(value.to_string());
        }
    }
    let interface = interface.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "default route interface not found")
    })?;
    Ok(DefaultRoute {
        gateway,
        gateway_scope,
        interface,
    })
}

fn default_route_lookup_args(family: IpFamily) -> Vec<String> {
    match family {
        IpFamily::V4 => vec!["-n".to_string(), "get".to_string(), "default".to_string()],
        IpFamily::V6 => vec![
            "-n".to_string(),
            "get".to_string(),
            "-inet6".to_string(),
            "default".to_string(),
        ],
    }
}

pub fn get_default_route() -> io::Result<DefaultRoute> {
    get_default_route_for(IpFamily::V4)
}

/// Look up the default route for the requested address family with a fixed
/// argv invocation of `/sbin/route`.
///
/// IPv6 uses `/sbin/route -n get -inet6 default`. A missing IPv6 default route
/// (non-zero exit) returns a clear "no IPv6 default route found" error so the
/// caller can fail connect instead of installing an incorrect interface route.
pub fn get_default_route_for(family: IpFamily) -> io::Result<DefaultRoute> {
    // H7: native RTM_GET first; fixed-argv `/sbin/route -n get` parsing
    // below remains as the fallback for any native failure.
    if let Ok(mut sock) = crate::routesock::RouteSocket::open() {
        if let Ok(route) = sock.get_default_route(family) {
            return Ok(route);
        }
    }
    let out = match run_fixed("/sbin/route", &default_route_lookup_args(family)) {
        Ok(out) => out,
        Err(e) => {
            return Err(match family {
                IpFamily::V4 => e,
                IpFamily::V6 => io::Error::new(e.kind(), "no IPv6 default route found"),
            });
        }
    };
    parse_default_route_output(&out).map_err(|e| match family {
        IpFamily::V4 => e,
        IpFamily::V6 => io::Error::new(e.kind(), format!("invalid IPv6 default route: {e}")),
    })
}

/// Build the structured endpoint bypass route. Endpoint IPs are typed
/// `IpAddr` values and interface/scope names are validated. A link-local
/// IPv6 gateway always carries its interface as scope; `gateway=None`
/// encodes the `link#N` case (route via `interface` directly).
fn build_endpoint_host_route(endpoint: IpAddr, default: &DefaultRoute) -> io::Result<PlannedRoute> {
    if endpoint.is_ipv6() {
        if let IpAddr::V6(v6) = endpoint {
            if is_link_local_v6(v6) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "link-local IPv6 endpoint is not supported",
                ));
            }
        }
    }
    let (gateway, gateway_scope) = default_gateway(default, endpoint)?;
    Ok(PlannedRoute {
        destination: endpoint,
        prefix: if endpoint.is_ipv4() { 32 } else { 128 },
        gateway,
        gateway_scope,
        interface: default.interface.clone(),
        host: true,
    })
}

/// Resolve `(gateway, gateway_scope)` for a route via the original
/// default route. A link-local IPv6 gateway always carries its interface
/// as scope; `gateway=None` encodes the `link#N` case (route via
/// `interface` directly).
fn default_gateway(
    default: &DefaultRoute,
    destination: IpAddr,
) -> io::Result<(Option<IpAddr>, Option<String>)> {
    validate_system_ifname(&default.interface)?;
    if let Some(scope) = &default.gateway_scope {
        validate_system_ifname(scope)?;
    }
    if let Some(gw) = default.gateway {
        if gw.is_ipv6() != destination.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "default route gateway family mismatch",
            ));
        }
    }
    Ok(match default.gateway {
        Some(gw) => {
            let scope = if let Some(scope) = &default.gateway_scope {
                Some(scope.clone())
            } else if matches!(gw, IpAddr::V6(v6) if is_link_local_v6(v6)) {
                Some(default.interface.clone())
            } else {
                None
            };
            (Some(gw), scope)
        }
        None => (None, None),
    })
}

/// Build a split-exclusion route: the CIDR bypasses the tunnel via the
/// original default route. Host prefixes render as `-host` routes so the
/// argv fallback matches the endpoint-bypass shape.
fn build_exclude_route(cidr: &Cidr, default: &DefaultRoute) -> io::Result<PlannedRoute> {
    let (gateway, gateway_scope) = default_gateway(default, cidr.address)?;
    let max_prefix = if cidr.address.is_ipv4() { 32 } else { 128 };
    Ok(PlannedRoute {
        destination: cidr.address,
        prefix: cidr.prefix,
        gateway,
        gateway_scope,
        interface: default.interface.clone(),
        host: cidr.prefix == max_prefix,
    })
}

/// Expand a `/0` default route into two `/1` routes so the existing system
/// default route stays untouched (same trick as wg-quick):
/// 0.0.0.0/0 -> 0.0.0.0/1 + 128.0.0.0/1, ::/0 -> ::/1 + 8000::/1.
fn expanded_cidrs(cidr: &Cidr) -> Vec<Cidr> {
    if cidr.prefix != 0 {
        return vec![cidr.clone()];
    }
    let halves: [(IpAddr, u8); 2] = if cidr.address.is_ipv4() {
        [
            (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1),
            (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
        ]
    } else {
        [
            (IpAddr::V6(Ipv6Addr::from(0u128)), 1),
            (IpAddr::V6(Ipv6Addr::from(0x8000u128 << 112)), 1),
        ]
    };
    halves
        .into_iter()
        .map(|(address, prefix)| Cidr { address, prefix })
        .collect()
}

/// Build a structured CIDR route via the tunnel interface.
fn build_cidr_route(cidr: &Cidr, ifname: &str) -> io::Result<PlannedRoute> {
    validate_ifname(ifname)?;
    Ok(PlannedRoute {
        destination: cidr.address,
        prefix: cidr.prefix,
        gateway: None,
        gateway_scope: None,
        interface: ifname.to_string(),
        host: false,
    })
}

/// Fixed-argv `/sbin/route` add args derived from a planned route
/// (exec fallback for the native PF_ROUTE socket, H7; also used by
/// journal-replay tests). IPv6 carries `-inet6`; scoped link-local
/// gateways render as `<gw>%<scope>`.
pub fn route_add_argv(route: &PlannedRoute) -> Vec<String> {
    route_argv(route, true)
}

/// Fixed-argv `/sbin/route` delete args derived from a planned route.
pub fn route_delete_argv(route: &PlannedRoute) -> Vec<String> {
    route_argv(route, false)
}

/// A delete failure for a route that was never installed is benign during
/// crash recovery (the journal covers routes that might not have landed).
fn is_benign_route_delete_error(err: &io::Error) -> bool {
    let msg = err.to_string();
    msg.contains("not in table") || msg.contains("No such process") || msg.contains("not found")
}

/// Delete routes in reverse order: native PF_ROUTE first, fixed-argv
/// `/sbin/route` fallback per route. Returns one
/// `route cleanup failed: ...` message per route both paths failed on.
pub fn delete_routes_or_fallback(routes: &[PlannedRoute]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut sock = crate::routesock::RouteSocket::open().ok();
    for route in routes.iter().rev() {
        let native_ok = match sock.as_mut() {
            Some(s) => match s.delete_route(route) {
                Ok(()) => true,
                Err(e) if is_benign_route_delete_error(&e) => continue,
                Err(_) => false,
            },
            None => false,
        };
        if native_ok {
            continue;
        }
        let args = route_delete_argv(route);
        if let Err(e) = run_fixed("/sbin/route", &args) {
            if is_benign_route_delete_error(&e) {
                continue;
            }
            errors.push(format!("route cleanup failed: {e}"));
        }
    }
    errors
}

fn add_route_native_or_fallback(
    sock: &mut Option<crate::routesock::RouteSocket>,
    route: &PlannedRoute,
) -> io::Result<()> {
    if let Some(s) = sock.as_mut() {
        if s.add_route(route).is_ok() {
            return Ok(());
        }
    }
    run_fixed("/sbin/route", &route_add_argv(route)).map(|_| ())
}

fn route_argv(route: &PlannedRoute, add: bool) -> Vec<String> {
    let mut v = vec![
        "-n".to_string(),
        if add {
            "add".to_string()
        } else {
            "delete".to_string()
        },
    ];
    if route.destination.is_ipv6() {
        v.push("-inet6".to_string());
    }
    if route.host {
        v.push("-host".to_string());
        v.push(route.destination.to_string());
        match &route.gateway {
            Some(gw) => {
                v.push("-gateway".to_string());
                v.push(match &route.gateway_scope {
                    Some(scope) => format!("{gw}%{scope}"),
                    None => gw.to_string(),
                });
            }
            None => {
                v.push("-interface".to_string());
                v.push(route.interface.clone());
            }
        }
    } else {
        v.push("-net".to_string());
        v.push(format!("{}/{}", route.destination, route.prefix));
        match &route.gateway {
            Some(gw) => {
                v.push("-gateway".to_string());
                v.push(match &route.gateway_scope {
                    Some(scope) => format!("{gw}%{scope}"),
                    None => gw.to_string(),
                });
            }
            None => {
                v.push("-interface".to_string());
                v.push(route.interface.clone());
            }
        }
    }
    v
}

// ---------------------------------------------------------------------------
// DNS fallback (networksetup, fixed argv)
// ---------------------------------------------------------------------------

pub(crate) fn validate_service_name(service: &str) -> io::Result<()> {
    if service.is_empty()
        || service.len() > 128
        || service.starts_with('-')
        || service.chars().any(|c| c.is_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected network service name",
        ));
    }
    Ok(())
}

/// Parse `/usr/sbin/networksetup -listnetworkserviceorder` and return the
/// service name whose `Device:` matches `device` (pure, unit-testable).
pub fn parse_service_order_output(output: &str, device: &str) -> io::Result<String> {
    let mut current: Option<String> = None;
    for line in output.lines() {
        let t = line.trim();
        if t.starts_with('(') && !t.contains("Hardware Port") {
            if let Some(pos) = t.find(')') {
                let svc = t[pos + 1..].trim();
                let svc = svc.strip_prefix('*').unwrap_or(svc).trim();
                if !svc.is_empty() {
                    current = Some(svc.to_string());
                }
            }
        } else if let Some(pos) = t.find("Device:") {
            let rest = &t[pos + "Device:".len()..];
            let dev = rest.split([',', ')']).next().unwrap_or("").trim();
            if dev == device {
                if let Some(svc) = &current {
                    validate_service_name(svc)?;
                    return Ok(svc.clone());
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no network service found for default interface",
    ))
}

/// Parse `/usr/sbin/networksetup -listallhardwareports` as a fallback map
/// from device (e.g. `en0`) to Hardware Port name (used as the service name).
pub fn parse_hardwareports_output(output: &str, device: &str) -> io::Result<String> {
    let mut current_port: Option<String> = None;
    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Hardware Port:") {
            let val = rest.trim();
            if !val.is_empty() {
                current_port = Some(val.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("Device:") {
            if rest.trim() == device {
                if let Some(port) = &current_port {
                    validate_service_name(port)?;
                    return Ok(port.clone());
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no hardware port found for default interface",
    ))
}

fn default_service_for_interface(device: &str) -> io::Result<String> {
    validate_system_ifname(device)?;
    // H7: native service discovery by BSD device name first.
    if let Ok(name) = crate::dnsnative::service_name_for_device(device) {
        validate_service_name(&name)?;
        return Ok(name);
    }
    // Preferred: -listnetworkserviceorder maps each configured service name to
    // its Device (and Hardware Port). Fall back to -listallhardwareports if
    // service order output is unavailable/unparseable.
    let order_out = run_fixed(
        "/usr/sbin/networksetup",
        &["-listnetworkserviceorder".to_string()],
    );
    if let Ok(out) = &order_out {
        if let Ok(service) = parse_service_order_output(out, device) {
            return Ok(service);
        }
    }
    let ports_out = run_fixed(
        "/usr/sbin/networksetup",
        &["-listallhardwareports".to_string()],
    )?;
    parse_hardwareports_output(&ports_out, device)
}

pub fn parse_dns_servers_output(output: &str) -> io::Result<Vec<IpAddr>> {
    let mut servers = Vec::new();
    for line in output.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        if lower.contains("aren't any dns servers") || lower.contains("there aren't any") {
            continue;
        }
        let ip = t.parse::<IpAddr>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected networksetup DNS output",
            )
        })?;
        servers.push(ip);
    }
    Ok(servers)
}

fn get_dns_servers_networksetup(service: &str) -> io::Result<Vec<IpAddr>> {
    validate_service_name(service)?;
    let out = run_fixed(
        "/usr/sbin/networksetup",
        &["-getdnsservers".to_string(), service.to_string()],
    )?;
    parse_dns_servers_output(&out)
}

/// DNS read: native DynamicStore first (by known UUID when available, so no
/// service re-enumeration), networksetup fallback (H7).
fn get_dns_servers(service: &str, service_uuid: Option<&str>) -> io::Result<Vec<IpAddr>> {
    validate_service_name(service)?;
    let native = match service_uuid {
        Some(uuid) => crate::dnsnative::get_dns_servers_native_uuid(uuid),
        None => crate::dnsnative::get_dns_servers_native(service),
    };
    match native {
        Ok(servers) => Ok(servers),
        Err(_) => get_dns_servers_networksetup(service),
    }
}

fn set_dns_servers_networksetup(service: &str, servers: &[IpAddr]) -> io::Result<()> {
    validate_service_name(service)?;
    let mut args = vec!["-setdnsservers".to_string(), service.to_string()];
    if servers.is_empty() {
        args.push("Empty".to_string());
    } else {
        for ip in servers {
            args.push(ip.to_string());
        }
    }
    run_fixed("/usr/sbin/networksetup", &args).map(|_| ())
}

/// DNS write: native DynamicStore with read-back verification first,
/// networksetup fallback on any native error (H7). Empty lists always
/// take the networksetup `Empty` path (native module rejects them).
fn set_dns_servers(
    service: &str,
    service_uuid: Option<&str>,
    servers: &[IpAddr],
) -> io::Result<()> {
    validate_service_name(service)?;
    if !servers.is_empty() {
        let native = match service_uuid {
            Some(uuid) => crate::dnsnative::set_dns_servers_native_uuid(uuid, servers),
            None => crate::dnsnative::set_dns_servers_native(service, servers),
        };
        if native.is_ok() {
            return Ok(());
        }
    }
    set_dns_servers_networksetup(service, servers)
}

/// Restore DNS for a service (journal replay + cleanup): native-first
/// dispatch above; empty originals clear explicit servers via
/// networksetup.
pub fn restore_dns_servers(service: &str, servers: &[IpAddr]) -> io::Result<()> {
    set_dns_servers(service, None, servers)
}

pub struct DnsGuard {
    service: String,
    service_uuid: Option<String>,
    original: Vec<IpAddr>,
    applied: bool,
}

impl DnsGuard {
    /// Read-only DNS plan for journal-before-apply (H1): discover the
    /// service and snapshot its current servers WITHOUT changing anything.
    /// `servers` is the desired set (empty means no DNS change).
    fn plan_for_interface(device: &str, servers: &[IpAddr]) -> io::Result<Option<DnsCleanupPlan>> {
        if servers.is_empty() {
            return Ok(None);
        }
        let (service, service_uuid) = match crate::dnsnative::service_for_device(device) {
            Ok(info) => {
                validate_service_name(&info.name)?;
                (info.name, Some(info.uuid))
            }
            Err(_) => (default_service_for_interface(device)?, None),
        };
        let original = get_dns_servers(&service, service_uuid.as_deref())?;
        Ok(Some(DnsCleanupPlan {
            service,
            service_uuid,
            original_servers: original,
            desired_servers: servers.to_vec(),
        }))
    }

    pub fn restore(&mut self) -> Vec<String> {
        if !self.applied {
            return Vec::new();
        }
        self.applied = false;
        match set_dns_servers(&self.service, self.service_uuid.as_deref(), &self.original) {
            Ok(()) => Vec::new(),
            Err(e) => vec![format!("DNS restore failed: {e}")],
        }
    }
}

// ---------------------------------------------------------------------------
// NetCleanup: routes + DNS ownership guard
// ---------------------------------------------------------------------------

/// Non-secret DNS cleanup snapshot for crash recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSnapshot {
    pub service: String,
    pub original_servers: Vec<IpAddr>,
}

/// Non-secret network cleanup snapshot for crash recovery. Contains only the
/// utun name, structured planned routes, and original DNS state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCleanupSnapshot {
    pub ifname: String,
    pub routes: Vec<PlannedRoute>,
    pub dns: Option<DnsSnapshot>,
}

/// One planned route (H7: structured data for the native PF_ROUTE socket;
/// fixed `/sbin/route` argv is derived from it only as an exec fallback).
/// `host=true` is an endpoint bypass route (prefix is the host max);
/// otherwise `gateway` is `None` and the route points via `interface`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRoute {
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub gateway_scope: Option<String>,
    pub interface: String,
    pub host: bool,
}

/// Planned DNS change: service, servers to restore on cleanup, servers to apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCleanupPlan {
    pub service: String,
    pub service_uuid: Option<String>,
    pub original_servers: Vec<IpAddr>,
    pub desired_servers: Vec<IpAddr>,
}

/// Full cleanup plan built BEFORE any mutation (H1 journal-before-apply).
/// Building a plan is pure with respect to system state: callers pass in
/// already-resolved default routes / DNS snapshots, so no `route add` or
/// `networksetup -setdnsservers` has run yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCleanupPlan {
    pub ifname: String,
    pub routes: Vec<PlannedRoute>,
    pub dns: Option<DnsCleanupPlan>,
}

impl NetCleanupPlan {
    /// Secret-free snapshot persisted in the crash-recovery journal.
    pub fn snapshot(&self) -> NetCleanupSnapshot {
        NetCleanupSnapshot {
            ifname: self.ifname.clone(),
            routes: self.routes.clone(),
            dns: self.dns.as_ref().map(|d| DnsSnapshot {
                service: d.service.clone(),
                original_servers: d.original_servers.clone(),
            }),
        }
    }
}

/// Split-exclusion inputs for [`build_cleanup_plan`]: CIDRs that bypass
/// the tunnel via the original default gateway, plus the per-family
/// default routes to send them through (`None` skips that family).
#[derive(Debug, Clone, Copy)]
pub struct ExcludeRoutes<'a> {
    pub ips: &'a [Cidr],
    pub default_v4: Option<&'a DefaultRoute>,
    pub default_v6: Option<&'a DefaultRoute>,
}

impl ExcludeRoutes<'_> {
    /// No exclusions.
    pub fn none() -> Self {
        Self {
            ips: &[],
            default_v4: None,
            default_v6: None,
        }
    }
}

/// Build the full route+DNS cleanup plan from pre-resolved inputs.
///
/// Pure: performs no exec, no ioctl, no mutation. `endpoint` and
/// `allowed_ips` are ignored when `endpoint` is `None` (skip-routes mode).
/// Route order matches apply order: endpoint bypass first, then CIDR
/// routes (with `/0` expanded to `/1` halves) in config order, then
/// split-exclusion routes via the original default gateways (a `None`
/// per-family default skips that family's exclusions). An exclusion is
/// skipped when an equally specific route is already planned (endpoint
/// bypass, tunnel `/1` halves, or an earlier exclusion), so applying
/// the plan never hits a duplicate-destination error.
pub fn build_cleanup_plan(
    ifname: &str,
    endpoint: Option<IpAddr>,
    endpoint_default: Option<&DefaultRoute>,
    allowed_ips: &[Cidr],
    exclude: &ExcludeRoutes<'_>,
    dns: Option<DnsCleanupPlan>,
) -> io::Result<NetCleanupPlan> {
    validate_ifname(ifname)?;
    if let Some(d) = &dns {
        validate_service_name(&d.service)?;
    }
    let mut routes = Vec::new();
    if let Some(endpoint) = endpoint {
        let default =
            endpoint_default.ok_or_else(|| io::Error::other("missing original default route"))?;
        routes.push(build_endpoint_host_route(endpoint, default)?);
        for cidr in allowed_ips {
            for route_cidr in expanded_cidrs(cidr) {
                routes.push(build_cidr_route(&route_cidr, ifname)?);
            }
        }
        let mut planned: Vec<(IpAddr, u8)> =
            routes.iter().map(|r| (r.destination, r.prefix)).collect();
        for cidr in exclude.ips {
            for route_cidr in expanded_cidrs(cidr) {
                if planned.contains(&(route_cidr.address, route_cidr.prefix)) {
                    continue;
                }
                let default = if route_cidr.address.is_ipv6() {
                    exclude.default_v6
                } else {
                    exclude.default_v4
                };
                let Some(default) = default else {
                    continue;
                };
                let route = build_exclude_route(&route_cidr, default)?;
                planned.push((route.destination, route.prefix));
                routes.push(route);
            }
        }
    }
    Ok(NetCleanupPlan {
        ifname: ifname.to_string(),
        routes,
        dns,
    })
}

pub struct NetCleanup {
    routes: Vec<PlannedRoute>,
    dns: Option<DnsGuard>,
    ifname: String,
    /// H11: cumulative wall time of `route add` exec calls during apply.
    route_exec_ms: u64,
}

impl NetCleanup {
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    /// H11 counter: milliseconds spent in route-add exec calls.
    pub fn route_exec_ms(&self) -> u64 {
        self.route_exec_ms
    }

    /// Cleanup data for the crash-recovery journal. Never includes config
    /// or key material: only structured routes and applied DNS state.
    pub fn snapshot(&self) -> NetCleanupSnapshot {
        let routes = self.routes.clone();
        let dns = self.dns.as_ref().and_then(|guard| {
            if guard.applied {
                Some(DnsSnapshot {
                    service: guard.service.clone(),
                    original_servers: guard.original.clone(),
                })
            } else {
                None
            }
        });
        NetCleanupSnapshot {
            ifname: self.ifname.clone(),
            routes,
            dns,
        }
    }

    /// Remove added routes in reverse order, restore DNS, and return any
    /// non-fatal cleanup error messages (no secrets).
    pub fn cleanup(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        let drained: Vec<PlannedRoute> = std::mem::take(&mut self.routes);
        errors.extend(delete_routes_or_fallback(&drained));
        if let Some(mut dns) = self.dns.take() {
            errors.extend(dns.restore());
        }
        errors
    }
}

impl Drop for NetCleanup {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// Failure from `configure_with_journal` including whether the automatic
/// rollback completed cleanly. Callers may remove the recovery journal only
/// when `rollback_errors` is empty.
#[derive(Debug)]
pub struct ConfigureError {
    pub error: io::Error,
    pub rollback_errors: Vec<String>,
}

impl From<io::Error> for ConfigureError {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            rollback_errors: Vec::new(),
        }
    }
}

/// Apply interface config, routes, and DNS. On error, rolls back routes/DNS
/// already applied; the caller still owns the utun fd and should close it.
pub fn configure(
    ifname: &str,
    iface: &InterfaceConfig,
    peers: &[PeerConfig],
    skip_routes: bool,
    skip_dns: bool,
) -> io::Result<NetCleanup> {
    configure_with_journal(ifname, iface, peers, &[], skip_routes, skip_dns, |_| Ok(()))
        .map_err(|ce| ce.error)
}

/// Apply interface config, routes, and DNS with journal-before-apply (H1).
///
/// Phases:
/// 1. Read-only resolution: endpoint, default routes, DNS service +
///    original-servers snapshot. No system state is mutated yet, so any
///    error here leaves nothing to roll back.
/// 2. `before_apply(&plan.snapshot())` runs BEFORE the first mutation
///    (interface ioctl, `route add`, DNS set). The production callback
///    persists the crash-recovery journal; if it fails, nothing was applied.
///    A crash at any later point therefore always finds a journal that
///    already covers every route/DNS change this call may have made
///    (deleting a not-yet-added route on replay is a harmless no-op error).
/// 3. Apply: interface, planned routes in order, planned DNS. On error,
///    everything applied so far is rolled back; the caller owns removing
///    the journal written in phase 2 (only after rollback succeeded).
///
/// The caller still owns the utun fd and should close it on error.
pub fn configure_with_journal<F>(
    ifname: &str,
    iface: &InterfaceConfig,
    peers: &[PeerConfig],
    exclude_ips: &[Cidr],
    skip_routes: bool,
    skip_dns: bool,
    mut before_apply: F,
) -> Result<NetCleanup, ConfigureError>
where
    F: FnMut(&NetCleanupSnapshot) -> io::Result<()>,
{
    validate_ifname(ifname)?;

    let dns_needed = !skip_dns && !iface.dns_servers.is_empty();

    // Resolve the peer endpoint first when routes are needed, so default-route
    // lookup uses the endpoint's address family (IPv4 vs IPv6).
    let endpoint: Option<SocketAddr> = if !skip_routes {
        let Some(peer) = peers.first() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no peer configured").into());
        };
        let Some(ep) = peer.endpoint else {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "no peer endpoint configured").into(),
            );
        };
        Some(ep)
    } else {
        None
    };

    let endpoint_family = endpoint.map(|ep| {
        if ep.is_ipv6() {
            IpFamily::V6
        } else {
            IpFamily::V4
        }
    });

    // Default route for endpoint exclusion: must match the endpoint family.
    let endpoint_default = match endpoint_family {
        Some(family) => Some(get_default_route_for(family)?),
        None => None,
    };

    // Default route interface for DNS service discovery: prefer the IPv4
    // default interface, falling back to the IPv6 default route interface.
    let dns_default = if dns_needed {
        if endpoint_family == Some(IpFamily::V4) {
            endpoint_default.clone()
        } else {
            match get_default_route_for(IpFamily::V4) {
                Ok(route) => Some(route),
                Err(_) if endpoint_family == Some(IpFamily::V6) => endpoint_default.clone(),
                Err(_) => match get_default_route_for(IpFamily::V6) {
                    Ok(route) => Some(route),
                    Err(e) => {
                        return Err(io::Error::new(
                            e.kind(),
                            format!("no default route found for DNS: {e}"),
                        )
                        .into());
                    }
                },
            }
        }
    } else {
        None
    };

    // DNS plan: read-only discovery + snapshot of the original servers.
    // Nothing is changed yet (H1).
    let dns_plan = if dns_needed {
        let default = dns_default
            .as_ref()
            .ok_or_else(|| io::Error::other("missing original default route for DNS"))?;
        DnsGuard::plan_for_interface(&default.interface, &iface.dns_servers)?
    } else {
        None
    };

    let allowed_ips: &[Cidr] = if skip_routes {
        &[]
    } else {
        &peers[0].allowed_ips
    };
    // Split-exclusion defaults: resolved read-only per family present in
    // the list. Best-effort — a family without a default route simply
    // contributes no bypass routes (the tunnel remains usable), mirroring
    // machines with no IPv6 default rather than failing the connect.
    let (exclude_default_v4, exclude_default_v6) = if skip_routes || exclude_ips.is_empty() {
        (None, None)
    } else {
        let v4 = if exclude_ips.iter().any(|c| c.address.is_ipv4()) {
            if endpoint_family == Some(IpFamily::V4) {
                endpoint_default.clone()
            } else {
                get_default_route_for(IpFamily::V4).ok()
            }
        } else {
            None
        };
        let v6 = if exclude_ips.iter().any(|c| c.address.is_ipv6()) {
            if endpoint_family == Some(IpFamily::V6) {
                endpoint_default.clone()
            } else {
                get_default_route_for(IpFamily::V6).ok()
            }
        } else {
            None
        };
        (v4, v6)
    };
    let plan = build_cleanup_plan(
        ifname,
        endpoint.map(|ep| ep.ip()),
        endpoint_default.as_ref(),
        allowed_ips,
        &ExcludeRoutes {
            ips: if skip_routes { &[] } else { exclude_ips },
            default_v4: exclude_default_v4.as_ref(),
            default_v6: exclude_default_v6.as_ref(),
        },
        dns_plan,
    )?;

    // H1: persist the journal BEFORE the first mutation below. If the
    // callback fails, no route/DNS/interface state has been touched.
    before_apply(&plan.snapshot())?;

    // ---- Apply phase: first mutation happens here. ----
    set_interface(ifname, iface)?;

    let mut cleanup = NetCleanup {
        routes: Vec::new(),
        dns: None,
        ifname: ifname.to_string(),
        route_exec_ms: 0,
    };

    // Planned routes in apply order (endpoint bypass first), via one
    // reused PF_ROUTE socket with per-route exec fallback (H7).
    let mut route_sock = crate::routesock::RouteSocket::open().ok();
    for route in &plan.routes {
        let route_started = std::time::Instant::now();
        let route_result = add_route_native_or_fallback(&mut route_sock, route);
        cleanup.route_exec_ms += route_started.elapsed().as_millis() as u64;
        if let Err(e) = route_result {
            let rollback_errors = cleanup.cleanup();
            return Err(ConfigureError {
                error: e,
                rollback_errors,
            });
        }
        cleanup.routes.push(route.clone());
    }

    if let Some(dns) = &plan.dns {
        // Install the restore guard BEFORE mutating DNS so a partial native
        // write followed by read-back failure is still rolled back.
        cleanup.dns = Some(DnsGuard {
            service: dns.service.clone(),
            service_uuid: dns.service_uuid.clone(),
            original: dns.original_servers.clone(),
            applied: true,
        });
        if let Err(e) = set_dns_servers(
            &dns.service,
            dns.service_uuid.as_deref(),
            &dns.desired_servers,
        ) {
            let rollback_errors = cleanup.cleanup();
            return Err(ConfigureError {
                error: e,
                rollback_errors,
            });
        }
    }

    Ok(cleanup)
}

pub fn summary_routes_summary(summary: &ConfigSummary) -> String {
    format!(
        "endpoint={} routes={} dns={}",
        summary.endpoint, summary.allowed_ip_count, summary.dns_count
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_masks() {
        assert_eq!(prefix_mask_v4(0).unwrap(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(prefix_mask_v4(24).unwrap(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(
            prefix_mask_v4(32).unwrap(),
            Ipv4Addr::new(255, 255, 255, 255)
        );
        assert!(prefix_mask_v4(33).is_err());
        assert_eq!(prefix_mask_v6(64).unwrap()[..8], [0xff; 8]);
        assert_eq!(prefix_mask_v6(64).unwrap()[8..], [0; 8]);
        assert_eq!(prefix_mask_v6(0).unwrap(), [0; 16]);
        assert_eq!(prefix_mask_v6(128).unwrap(), [0xff; 16]);
        assert!(prefix_mask_v6(129).is_err());
    }

    #[test]
    fn parse_route_get_default() {
        let out = "   route to: default\ndestination: default\n    gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        let r = parse_default_route_output(out).unwrap();
        assert_eq!(r.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(r.interface, "en0");

        let out2 = "destination: default\n gateway: link#6\n interface: en1\n";
        let r2 = parse_default_route_output(out2).unwrap();
        assert_eq!(r2.gateway, None);
        assert_eq!(r2.interface, "en1");
        assert!(parse_default_route_output("destination: default\n").is_err());
    }

    fn default_route(
        gateway: Option<&str>,
        gateway_scope: Option<&str>,
        interface: &str,
    ) -> DefaultRoute {
        DefaultRoute {
            gateway: gateway.map(|g| g.parse().unwrap()),
            gateway_scope: gateway_scope.map(str::to_string),
            interface: interface.to_string(),
        }
    }

    fn strings(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_route_get_default_v6() {
        let link_local = "   route to: ::\ndestination: ::\n       mask: default\n    gateway: fe80::c2b3:c8ff:fed7:836a%en0\n  interface: en0\n      flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>\n";
        let r = parse_default_route_output(link_local).unwrap();
        assert_eq!(
            r.gateway,
            Some("fe80::c2b3:c8ff:fed7:836a".parse().unwrap())
        );
        assert_eq!(r.gateway_scope.as_deref(), Some("en0"));
        assert_eq!(r.interface, "en0");

        let global = "destination: ::\n gateway: 2001:db8::1\n interface: en1\n";
        let r = parse_default_route_output(global).unwrap();
        assert_eq!(r.gateway, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(r.gateway_scope, None);
        assert_eq!(r.interface, "en1");

        let link = "destination: ::\n gateway: link#6\n interface: en0\n";
        let r = parse_default_route_output(link).unwrap();
        assert_eq!(r.gateway, None);
        assert_eq!(r.gateway_scope, None);

        for bad in [
            "gateway: fe80::1%\ninterface: en0\n",
            "gateway: fe80::1%en0;rm\ninterface: en0\n",
            "gateway: fe80::zz%en0\ninterface: en0\n",
            "gateway: link#bad\ninterface: en0\n",
        ] {
            assert!(parse_default_route_output(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn default_route_lookup_argv_is_family_aware() {
        assert_eq!(
            default_route_lookup_args(IpFamily::V4),
            strings(&["-n", "get", "default"])
        );
        assert_eq!(
            default_route_lookup_args(IpFamily::V6),
            strings(&["-n", "get", "-inet6", "default"])
        );
    }

    #[test]
    fn endpoint_host_route_v4_structured_and_argv() {
        let def = default_route(Some("192.0.2.1"), None, "en0");
        let route = build_endpoint_host_route("198.51.100.7".parse().unwrap(), &def).unwrap();
        assert_eq!(route.destination, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(route.prefix, 32);
        assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(route.gateway_scope, None);
        assert_eq!(route.interface, "en0");
        assert!(route.host);
        assert_eq!(
            route_add_argv(&route),
            strings(&[
                "-n",
                "add",
                "-host",
                "198.51.100.7",
                "-gateway",
                "192.0.2.1"
            ])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&[
                "-n",
                "delete",
                "-host",
                "198.51.100.7",
                "-gateway",
                "192.0.2.1"
            ])
        );

        let link = default_route(None, None, "en1");
        let route = build_endpoint_host_route("198.51.100.7".parse().unwrap(), &link).unwrap();
        assert_eq!(route.gateway, None);
        assert_eq!(route.interface, "en1");
        assert_eq!(
            route_add_argv(&route),
            strings(&["-n", "add", "-host", "198.51.100.7", "-interface", "en1"])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&["-n", "delete", "-host", "198.51.100.7", "-interface", "en1"])
        );
    }

    #[test]
    fn endpoint_host_route_v6_structured_and_argv() {
        let endpoint: IpAddr = "2001:db8::2".parse().unwrap();
        let global = default_route(Some("2001:db8::1"), None, "en0");
        let route = build_endpoint_host_route(endpoint, &global).unwrap();
        assert_eq!(route.prefix, 128);
        assert_eq!(route.gateway, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(route.gateway_scope, None);
        assert_eq!(
            route_add_argv(&route),
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "2001:db8::1"
            ])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "2001:db8::1"
            ])
        );

        let scoped = default_route(Some("fe80::c2b3:c8ff:fed7:836a"), Some("en0"), "en0");
        let route = build_endpoint_host_route(endpoint, &scoped).unwrap();
        assert_eq!(route.gateway_scope.as_deref(), Some("en0"));
        assert_eq!(
            route_add_argv(&route),
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "fe80::c2b3:c8ff:fed7:836a%en0",
            ])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "fe80::c2b3:c8ff:fed7:836a%en0",
            ])
        );

        let unscoped = default_route(Some("fe80::c2b3:c8ff:fed7:836a"), None, "en2");
        let route = build_endpoint_host_route(endpoint, &unscoped).unwrap();
        assert_eq!(route.gateway_scope.as_deref(), Some("en2"));
        assert_eq!(route_add_argv(&route)[6], "fe80::c2b3:c8ff:fed7:836a%en2");

        let link = default_route(None, None, "en1");
        let route = build_endpoint_host_route(endpoint, &link).unwrap();
        assert_eq!(route.gateway, None);
        assert_eq!(
            route_add_argv(&route),
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-interface",
                "en1"
            ])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-interface",
                "en1"
            ])
        );
    }

    #[test]
    fn endpoint_host_route_rejects_bad_inputs() {
        let link = default_route(None, None, "en0;rm");
        assert!(build_endpoint_host_route("2001:db8::2".parse().unwrap(), &link).is_err());

        let link_ok = default_route(None, None, "en0");
        assert!(build_endpoint_host_route("fe80::1".parse().unwrap(), &link_ok).is_err());

        let v4_default_with_v6_endpoint = default_route(Some("192.0.2.1"), None, "en0");
        assert!(build_endpoint_host_route(
            "2001:db8::2".parse().unwrap(),
            &v4_default_with_v6_endpoint
        )
        .is_err());
    }

    #[test]
    fn cidr_routes_structured_and_argv() {
        let v6_default = Cidr {
            address: IpAddr::V6(Ipv6Addr::from(0u128)),
            prefix: 0,
        };
        let halves = expanded_cidrs(&v6_default);
        assert_eq!(halves.len(), 2);
        assert_eq!(halves[0].address.to_string(), "::");
        assert_eq!(halves[0].prefix, 1);
        assert_eq!(halves[1].address.to_string(), "8000::");
        assert_eq!(halves[1].prefix, 1);
        for half in halves {
            let route = build_cidr_route(&half, "utun4").unwrap();
            assert!(!route.host);
            assert_eq!(route.gateway, None);
            assert_eq!(route.interface, "utun4");
            assert_eq!(route.prefix, 1);
            let add = route_add_argv(&route);
            let del = route_delete_argv(&route);
            assert!(add.contains(&"-inet6".to_string()));
            assert!(del.contains(&"-inet6".to_string()));
            assert_eq!(add[2], "-inet6");
            assert_eq!(del[2], "-inet6");
        }

        let v6 = Cidr::try_from_string("2001:db8::/32").unwrap();
        let route = build_cidr_route(&v6, "utun4").unwrap();
        assert_eq!(route.destination, "2001:db8::".parse::<IpAddr>().unwrap());
        assert_eq!(route.prefix, 32);
        assert_eq!(
            route_add_argv(&route),
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-net",
                "2001:db8::/32",
                "-interface",
                "utun4"
            ])
        );
        assert_eq!(
            route_delete_argv(&route),
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-net",
                "2001:db8::/32",
                "-interface",
                "utun4"
            ])
        );

        let v4_default = Cidr::try_from_string("0.0.0.0/0").unwrap();
        let halves = expanded_cidrs(&v4_default);
        assert_eq!(halves[0].address.to_string(), "0.0.0.0");
        assert_eq!(halves[1].address.to_string(), "128.0.0.0");
        let v4 = Cidr::try_from_string("192.0.2.0/24").unwrap();
        let route = build_cidr_route(&v4, "utun4").unwrap();
        assert!(!route_add_argv(&route).contains(&"-inet6".to_string()));
        assert!(!route_delete_argv(&route).contains(&"-inet6".to_string()));
    }

    #[test]
    fn exclude_routes_bypass_via_default_gateway() {
        let default = default_route(Some("192.0.2.1"), None, "en0");
        let allowed = vec![Cidr::try_from_string("0.0.0.0/0").unwrap()];
        let exclude = vec![
            Cidr::try_from_string("198.51.100.99/32").unwrap(),
            Cidr::try_from_string("203.0.113.0/24").unwrap(),
            // Same host as the endpoint bypass: must be de-duplicated.
            Cidr::try_from_string("198.51.100.7/32").unwrap(),
            // /0 expands to /1 halves already planned for the tunnel.
            Cidr::try_from_string("0.0.0.0/0").unwrap(),
            // No IPv6 default supplied: skipped, not an error.
            Cidr::try_from_string("2001:db8::5/128").unwrap(),
        ];
        let plan = build_cleanup_plan(
            "utun4",
            Some("198.51.100.7".parse().unwrap()),
            Some(&default),
            &allowed,
            &ExcludeRoutes {
                ips: &exclude,
                default_v4: Some(&default),
                default_v6: None,
            },
            None,
        )
        .unwrap();
        // endpoint + two /1 halves + two exclusions.
        assert_eq!(plan.routes.len(), 5);
        let host_exclude = &plan.routes[3];
        assert_eq!(
            host_exclude.destination,
            "198.51.100.99".parse::<IpAddr>().unwrap()
        );
        assert!(host_exclude.host);
        assert_eq!(host_exclude.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(host_exclude.interface, "en0");
        assert_eq!(
            route_add_argv(host_exclude),
            strings(&[
                "-n",
                "add",
                "-host",
                "198.51.100.99",
                "-gateway",
                "192.0.2.1"
            ])
        );
        let net_exclude = &plan.routes[4];
        assert!(!net_exclude.host);
        assert_eq!(
            route_add_argv(net_exclude),
            strings(&[
                "-n",
                "add",
                "-net",
                "203.0.113.0/24",
                "-gateway",
                "192.0.2.1"
            ])
        );
        assert_eq!(
            route_delete_argv(net_exclude),
            strings(&[
                "-n",
                "delete",
                "-net",
                "203.0.113.0/24",
                "-gateway",
                "192.0.2.1"
            ])
        );
    }

    #[test]
    fn parse_service_order() {
        let out = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(2) USB LAN\n(Hardware Port: USB LAN, Device: en5)\n";
        assert_eq!(parse_service_order_output(out, "en0").unwrap(), "Wi-Fi");
        assert_eq!(parse_service_order_output(out, "en5").unwrap(), "USB LAN");
        assert!(parse_service_order_output(out, "en9").is_err());
    }

    #[test]
    fn parse_hardwareports() {
        let out = "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa:bb:cc:dd:ee:ff\n\nHardware Port: Ethernet\nDevice: en1\n";
        assert_eq!(parse_hardwareports_output(out, "en0").unwrap(), "Wi-Fi");
        assert_eq!(parse_hardwareports_output(out, "en1").unwrap(), "Ethernet");
        assert!(parse_hardwareports_output(out, "en9").is_err());
    }

    #[test]
    fn parse_dns_output() {
        let empty = "There aren't any DNS Servers set on Wi-Fi.\n";
        assert!(parse_dns_servers_output(empty).unwrap().is_empty());
        let some = "192.0.2.53\n2001:db8::53\n";
        assert_eq!(parse_dns_servers_output(some).unwrap().len(), 2);
        assert!(parse_dns_servers_output("bogus\n").is_err());
    }

    #[test]
    fn ifname_validation() {
        assert!(validate_ifname("utun0").is_ok());
        assert!(validate_ifname("utun12").is_ok());
        assert!(validate_ifname("utun").is_err());
        assert!(validate_ifname("en0").is_err());
        assert!(validate_ifname("utun0;rm").is_err());
        assert!(validate_system_ifname("en0").is_ok());
        assert!(validate_system_ifname("-bad").is_err());
    }
}
