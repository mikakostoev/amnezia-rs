//! Prototype network configuration for the utun interface.
//!
//! * Interface MTU/addresses/flags are applied directly with `ioctl`
//!   (`SIOCSIFMTU`, `SIOCAIFADDR`, `SIOCAIFADDR_IN6`, `SIOCGIFFLAGS` /
//!   `SIOCSIFFLAGS`) — no shell.
//! * Routes use a documented prototype fallback: fixed-argv `Command` calls
//!   to `/sbin/route` with typed/validated IP/CIDR/interface strings only.
//!   Never a shell, never `/bin/sh -c`, never a config-supplied command.
//! * DNS uses the documented prototype fallback: fixed-argv
//!   `/usr/sbin/networksetup -setdnsservers <service> ...`, with the current
//!   default network service discovered from the active default route
//!   (`/sbin/route -n get default` for IPv4,
//!   `/sbin/route -n get -inet6 default` for IPv6) and
//!   `/usr/sbin/networksetup -listnetworkserviceorder` (maps device → service).
//!   The original DNS servers are captured before changing and restored on
//!   cleanup.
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

pub fn set_mtu(ifname: &str, mtu: u32) -> io::Result<()> {
    if !(576..=65_535).contains(&mtu) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MTU out of range",
        ));
    }
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
    let mut req = IfReq {
        ifr_name: c_name(ifname)?,
        ifr_data: [0; 16],
    };
    let mtu_i32 = mtu as i32;
    req.ifr_data[..4].copy_from_slice(&mtu_i32.to_ne_bytes());
    ioctl_ifreq(fd, SIOCSIFMTU, &mut req)
}

pub fn set_up(ifname: &str) -> io::Result<()> {
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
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

pub fn add_address_v4(ifname: &str, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let fd = open_inet_socket()?;
    let _guard = FdGuard(fd);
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
    let rc = unsafe { libc::ioctl(fd, SIOCAIFADDR, &mut req as *mut IfAliasReqIn as *mut c_void) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn add_address_v6(ifname: &str, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = FdGuard(fd);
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
    let rc =
        unsafe { libc::ioctl(fd, SIOCAIFADDR_IN6, &mut req as *mut In6AliasReq as *mut c_void) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Apply MTU, all configured interface addresses, and bring the link up.
pub fn set_interface(ifname: &str, iface: &InterfaceConfig) -> io::Result<()> {
    validate_ifname(ifname)?;
    set_mtu(ifname, iface.mtu)?;
    for cidr in &iface.addresses {
        match cidr.address {
            IpAddr::V4(v4) => add_address_v4(ifname, v4, cidr.prefix)?,
            IpAddr::V6(v6) => add_address_v6(ifname, v6, cidr.prefix)?,
        }
    }
    set_up(ifname)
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
        return Err(io::Error::new(io::ErrorKind::Other, detail));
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
        io::Error::new(
            io::ErrorKind::NotFound,
            "default route interface not found",
        )
    })?;
    Ok(DefaultRoute {
        gateway,
        gateway_scope,
        interface,
    })
}

fn default_route_lookup_args(family: IpFamily) -> Vec<String> {
    match family {
        IpFamily::V4 => vec![
            "-n".to_string(),
            "get".to_string(),
            "default".to_string(),
        ],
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
    let out = match run_fixed("/sbin/route", &default_route_lookup_args(family)) {
        Ok(out) => out,
        Err(e) => {
            return Err(match family {
                IpFamily::V4 => e,
                IpFamily::V6 => {
                    io::Error::new(e.kind(), "no IPv6 default route found")
                }
            });
        }
    };
    parse_default_route_output(&out).map_err(|e| match family {
        IpFamily::V4 => e,
        IpFamily::V6 => io::Error::new(
            e.kind(),
            format!("invalid IPv6 default route: {e}"),
        ),
    })
}

/// Gateway string for fixed-argv `/sbin/route` calls. Link-local IPv6
/// gateways always carry an interface scope; fall back to the route interface
/// when the parsed output did not include a `%scope` suffix.
fn gateway_argument(default: &DefaultRoute) -> io::Result<Option<String>> {
    let Some(gw) = default.gateway else {
        return Ok(None);
    };
    match gw {
        IpAddr::V4(v4) => Ok(Some(v4.to_string())),
        IpAddr::V6(v6) => {
            let scope = if let Some(scope) = &default.gateway_scope {
                validate_system_ifname(scope)?;
                Some(scope.clone())
            } else if is_link_local_v6(v6) {
                validate_system_ifname(&default.interface)?;
                Some(default.interface.clone())
            } else {
                None
            };
            Ok(Some(match scope {
                Some(scope) => format!("{v6}%{scope}"),
                None => v6.to_string(),
            }))
        }
    }
}

struct RouteEntry {
    program: &'static str,
    del_args: Vec<String>,
}

fn add_route_entry(
    program: &'static str,
    add_args: Vec<String>,
    del_args: Vec<String>,
    cleanup: &mut NetCleanup,
) -> io::Result<()> {
    run_fixed(program, &add_args)?;
    cleanup.routes.push(RouteEntry { program, del_args });
    Ok(())
}

/// Build the exact fixed argv pairs for endpoint bypass. Delete argv mirrors
/// add argv byte-for-byte. Endpoint IPs are typed `IpAddr` values (never
/// bracketed text) and interface/scope names are validated.
///
/// IPv4 keeps the existing argv shape (`-n add -host <ip> -gateway <gw>` or
/// `-interface <ifname>`). IPv6 adds `-inet6` after `add`/`delete`, uses a
/// scoped link-local gateway (`fe80::...%en0`) when present, and falls back to
/// `-interface <ifname>` only when the default route has no IP gateway
/// (`link#N`).
fn build_endpoint_host_route_args(
    endpoint: IpAddr,
    default: &DefaultRoute,
) -> io::Result<(Vec<String>, Vec<String>)> {
    validate_system_ifname(&default.interface)?;
    if let Some(scope) = &default.gateway_scope {
        validate_system_ifname(scope)?;
    }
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
    if let Some(gw) = default.gateway {
        if gw.is_ipv6() != endpoint.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "default route gateway family mismatch",
            ));
        }
    }

    let mut add = vec!["-n".to_string(), "add".to_string()];
    let mut del = vec!["-n".to_string(), "delete".to_string()];
    if endpoint.is_ipv6() {
        add.push("-inet6".to_string());
        del.push("-inet6".to_string());
    }
    add.push("-host".to_string());
    add.push(endpoint.to_string());
    del.push("-host".to_string());
    del.push(endpoint.to_string());

    match gateway_argument(default)? {
        Some(gw) => {
            add.push("-gateway".to_string());
            add.push(gw.clone());
            del.push("-gateway".to_string());
            del.push(gw);
        }
        None => {
            add.push("-interface".to_string());
            add.push(default.interface.clone());
            del.push("-interface".to_string());
            del.push(default.interface.clone());
        }
    }
    Ok((add, del))
}

fn add_endpoint_host_route(
    endpoint: IpAddr,
    default: &DefaultRoute,
    cleanup: &mut NetCleanup,
) -> io::Result<()> {
    let (add, del) = build_endpoint_host_route_args(endpoint, default)?;
    add_route_entry("/sbin/route", add, del, cleanup)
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

/// Build add/delete argv for a single non-`/0` CIDR route. IPv6 routes carry
/// `-inet6` in both add and delete argv.
fn build_cidr_route_args(cidr: &Cidr, ifname: &str) -> io::Result<(Vec<String>, Vec<String>)> {
    validate_ifname(ifname)?;
    let cidr_text = format!("{}/{}", cidr.address, cidr.prefix);
    let mut add = vec!["-n".to_string(), "add".to_string()];
    let mut del = vec!["-n".to_string(), "delete".to_string()];
    if cidr.address.is_ipv6() {
        add.push("-inet6".to_string());
        del.push("-inet6".to_string());
    }
    add.push("-net".to_string());
    add.push(cidr_text.clone());
    add.push("-interface".to_string());
    add.push(ifname.to_string());
    del.push("-net".to_string());
    del.push(cidr_text);
    del.push("-interface".to_string());
    del.push(ifname.to_string());
    Ok((add, del))
}

fn add_cidr_route(cidr: &Cidr, ifname: &str, cleanup: &mut NetCleanup) -> io::Result<()> {
    validate_ifname(ifname)?;
    for route_cidr in expanded_cidrs(cidr) {
        let (add, del) = build_cidr_route_args(&route_cidr, ifname)?;
        add_route_entry("/sbin/route", add, del, cleanup)?;
    }
    Ok(())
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

fn get_dns_servers(service: &str) -> io::Result<Vec<IpAddr>> {
    validate_service_name(service)?;
    let out = run_fixed(
        "/usr/sbin/networksetup",
        &["-getdnsservers".to_string(), service.to_string()],
    )?;
    parse_dns_servers_output(&out)
}

fn set_dns_servers(service: &str, servers: &[IpAddr]) -> io::Result<()> {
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

pub struct DnsGuard {
    service: String,
    original: Vec<IpAddr>,
    applied: bool,
}

impl DnsGuard {
    fn apply_for_interface(device: &str, servers: &[IpAddr]) -> io::Result<Option<Self>> {
        if servers.is_empty() {
            return Ok(None);
        }
        let service = default_service_for_interface(device)?;
        let original = get_dns_servers(&service)?;
        set_dns_servers(&service, servers)?;
        Ok(Some(DnsGuard {
            service,
            original,
            applied: true,
        }))
    }

    pub fn restore(&mut self) -> Vec<String> {
        if !self.applied {
            return Vec::new();
        }
        self.applied = false;
        match set_dns_servers(&self.service, &self.original) {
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
/// utun name, route deletion argv arrays, and original DNS state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCleanupSnapshot {
    pub ifname: String,
    pub route_del_args: Vec<Vec<String>>,
    pub dns: Option<DnsSnapshot>,
}

pub struct NetCleanup {
    routes: Vec<RouteEntry>,
    dns: Option<DnsGuard>,
    ifname: String,
}

impl NetCleanup {
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    /// Cleanup data for the crash-recovery journal. Never includes config,
    /// keys, or peer data beyond endpoint/gateway IPs already present in route
    /// deletion argv. Only fixed `/sbin/route` entries and applied DNS are kept.
    pub fn snapshot(&self) -> NetCleanupSnapshot {
        let route_del_args = self
            .routes
            .iter()
            .filter(|entry| entry.program == "/sbin/route")
            .map(|entry| entry.del_args.clone())
            .collect();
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
            route_del_args,
            dns,
        }
    }

    /// Remove added routes in reverse order, restore DNS, and return any
    /// non-fatal cleanup error messages (no secrets).
    pub fn cleanup(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        for entry in self.routes.drain(..).rev() {
            if let Err(e) = run_fixed(entry.program, &entry.del_args) {
                errors.push(format!("route cleanup failed: {e}"));
            }
        }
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

/// Apply interface config, routes, and DNS. On error, rolls back routes/DNS
/// already applied; the caller still owns the utun fd and should close it.
pub fn configure(
    ifname: &str,
    iface: &InterfaceConfig,
    peers: &[PeerConfig],
    skip_routes: bool,
    skip_dns: bool,
) -> io::Result<NetCleanup> {
    validate_ifname(ifname)?;
    set_interface(ifname, iface)?;

    let mut cleanup = NetCleanup {
        routes: Vec::new(),
        dns: None,
        ifname: ifname.to_string(),
    };

    let dns_needed = !skip_dns && !iface.dns_servers.is_empty();

    // Resolve the peer endpoint first when routes are needed, so default-route
    // lookup uses the endpoint's address family (IPv4 vs IPv6).
    let endpoint: Option<SocketAddr> = if !skip_routes {
        let Some(peer) = peers.first() else {
            cleanup.cleanup();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no peer configured",
            ));
        };
        let Some(ep) = peer.endpoint else {
            cleanup.cleanup();
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no peer endpoint configured",
            ));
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
        Some(family) => match get_default_route_for(family) {
            Ok(route) => Some(route),
            Err(e) => {
                cleanup.cleanup();
                return Err(e);
            }
        },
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
                        cleanup.cleanup();
                        return Err(io::Error::new(
                            e.kind(),
                            format!("no default route found for DNS: {e}"),
                        ));
                    }
                },
            }
        }
    } else {
        None
    };

    if !skip_routes {
        let endpoint = endpoint.expect("endpoint resolved when routes are enabled");
        let default = match endpoint_default.as_ref() {
            Some(d) => d,
            None => {
                cleanup.cleanup();
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "missing original default route",
                ));
            }
        };
        let peer = &peers[0];
        // Endpoint bypass MUST be installed before the default route.
        if let Err(e) = add_endpoint_host_route(endpoint.ip(), default, &mut cleanup) {
            cleanup.cleanup();
            return Err(e);
        }
        for cidr in &peer.allowed_ips {
            if let Err(e) = add_cidr_route(cidr, ifname, &mut cleanup) {
                cleanup.cleanup();
                return Err(e);
            }
        }
    }

    if dns_needed {
        let default = match dns_default.as_ref() {
            Some(d) => d,
            None => {
                cleanup.cleanup();
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "missing original default route for DNS",
                ));
            }
        };
        match DnsGuard::apply_for_interface(&default.interface, &iface.dns_servers) {
            Ok(Some(guard)) => cleanup.dns = Some(guard),
            Ok(None) => {}
            Err(e) => {
                cleanup.cleanup();
                return Err(e);
            }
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
        assert_eq!(default_route_lookup_args(IpFamily::V4), strings(&["-n", "get", "default"]));
        assert_eq!(
            default_route_lookup_args(IpFamily::V6),
            strings(&["-n", "get", "-inet6", "default"])
        );
    }

    #[test]
    fn endpoint_host_route_argv_v4_unchanged() {
        let def = default_route(Some("192.0.2.1"), None, "en0");
        let (add, del) = build_endpoint_host_route_args("198.51.100.7".parse().unwrap(), &def).unwrap();
        let expected = strings(&[
            "-n",
            "add",
            "-host",
            "198.51.100.7",
            "-gateway",
            "192.0.2.1",
        ]);
        assert_eq!(add, expected);
        let expected_del = strings(&[
            "-n",
            "delete",
            "-host",
            "198.51.100.7",
            "-gateway",
            "192.0.2.1",
        ]);
        assert_eq!(del, expected_del);

        let link = default_route(None, None, "en1");
        let (add, del) = build_endpoint_host_route_args("198.51.100.7".parse().unwrap(), &link).unwrap();
        assert_eq!(
            add,
            strings(&["-n", "add", "-host", "198.51.100.7", "-interface", "en1"])
        );
        assert_eq!(
            del,
            strings(&["-n", "delete", "-host", "198.51.100.7", "-interface", "en1"])
        );
    }

    #[test]
    fn endpoint_host_route_argv_v6_variants() {
        let endpoint: IpAddr = "2001:db8::2".parse().unwrap();
        let global = default_route(Some("2001:db8::1"), None, "en0");
        let (add, del) = build_endpoint_host_route_args(endpoint, &global).unwrap();
        assert_eq!(
            add,
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "2001:db8::1",
            ])
        );
        assert_eq!(
            del,
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-gateway",
                "2001:db8::1",
            ])
        );

        let scoped = default_route(
            Some("fe80::c2b3:c8ff:fed7:836a"),
            Some("en0"),
            "en0",
        );
        let (add, del) = build_endpoint_host_route_args(endpoint, &scoped).unwrap();
        assert_eq!(
            add,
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
            del,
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

        // Link-local gateway without parsed scope falls back to interface scope.
        let unscoped = default_route(
            Some("fe80::c2b3:c8ff:fed7:836a"),
            None,
            "en2",
        );
        let (add, _) = build_endpoint_host_route_args(endpoint, &unscoped).unwrap();
        assert_eq!(add[6], "fe80::c2b3:c8ff:fed7:836a%en2");

        let link = default_route(None, None, "en1");
        let (add, del) = build_endpoint_host_route_args(endpoint, &link).unwrap();
        assert_eq!(
            add,
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-interface",
                "en1",
            ])
        );
        assert_eq!(
            del,
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-host",
                "2001:db8::2",
                "-interface",
                "en1",
            ])
        );
    }

    #[test]
    fn endpoint_host_route_rejects_bad_inputs() {
        let link = default_route(None, None, "en0;rm");
        assert!(build_endpoint_host_route_args("2001:db8::2".parse().unwrap(), &link).is_err());

        let link_ok = default_route(None, None, "en0");
        assert!(build_endpoint_host_route_args("fe80::1".parse().unwrap(), &link_ok).is_err());

        let v4_default_with_v6_endpoint = default_route(Some("192.0.2.1"), None, "en0");
        assert!(build_endpoint_host_route_args(
            "2001:db8::2".parse().unwrap(),
            &v4_default_with_v6_endpoint
        )
        .is_err());
    }

    #[test]
    fn ipv6_cidr_routes_include_inet6_on_add_and_delete() {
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
            let (add, del) = build_cidr_route_args(&half, "utun4").unwrap();
            assert!(add.contains(&"-inet6".to_string()));
            assert!(del.contains(&"-inet6".to_string()));
            assert_eq!(add[2], "-inet6");
            assert_eq!(del[2], "-inet6");
        }

        let v6 = Cidr::try_from_string("2001:db8::/32").unwrap();
        let (add, del) = build_cidr_route_args(&v6, "utun4").unwrap();
        assert_eq!(
            add,
            strings(&[
                "-n",
                "add",
                "-inet6",
                "-net",
                "2001:db8::/32",
                "-interface",
                "utun4",
            ])
        );
        assert_eq!(
            del,
            strings(&[
                "-n",
                "delete",
                "-inet6",
                "-net",
                "2001:db8::/32",
                "-interface",
                "utun4",
            ])
        );

        let v4_default = Cidr::try_from_string("0.0.0.0/0").unwrap();
        let halves = expanded_cidrs(&v4_default);
        assert_eq!(halves[0].address.to_string(), "0.0.0.0");
        assert_eq!(halves[1].address.to_string(), "128.0.0.0");
        let v4 = Cidr::try_from_string("192.0.2.0/24").unwrap();
        let (add, del) = build_cidr_route_args(&v4, "utun4").unwrap();
        assert!(!add.contains(&"-inet6".to_string()));
        assert!(!del.contains(&"-inet6".to_string()));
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
