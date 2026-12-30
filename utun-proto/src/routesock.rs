//! Native PF_ROUTE socket operations (H7).
//!
//! Replaces `/sbin/route` fork/exec for route add/delete and default-route
//! lookup with routing-socket messages on one reused socket.
//!
//! Wire layout verified against the macOS SDK headers and by live
//! read-only RTM_GET probes (see module tests for builder coverage):
//! `rt_msghdr` is 92 bytes on LP64 macOS (36 bytes of fields + 14 u32
//! metrics), followed by sockaddrs in ascending RTA bit order, each
//! padded to a 4-byte boundary. Default-route GET must include a zero
//! NETMASK segment: without it the kernel returns the longest-prefix
//! match for 0.0.0.0 (e.g. a tunnel /1 route) instead of the /0 default.

use crate::netcfg::{validate_system_ifname, DefaultRoute, IpFamily, PlannedRoute};
use std::ffi::{CStr, CString};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int, c_void};

pub const RTM_ADD: u8 = 1;
pub const RTM_DELETE: u8 = 2;
pub const RTM_GET: u8 = 4;
const RTM_VERSION: u8 = 5;

const RTA_DST: i32 = 0x01;
const RTA_GATEWAY: i32 = 0x02;
const RTA_NETMASK: i32 = 0x04;
const RTA_IFP: i32 = 0x10;
const RTA_IFA: i32 = 0x20;

const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_STATIC: i32 = 0x800;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RtMsgHdr {
    msglen: u16,
    version: u8,
    msg_type: u8,
    index: u16,
    flags: i32,
    addrs: i32,
    pid: i32,
    seq: i32,
    errno_: i32,
    use_: i32,
    inits: u32,
    rmx: [u32; 14],
}

const _: () = {
    assert!(std::mem::size_of::<RtMsgHdr>() == 92);
};

const HEADER_LEN: usize = std::mem::size_of::<RtMsgHdr>();

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn err_invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn err_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn sockaddr_in_bytes(addr: Ipv4Addr) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 16;
    out[1] = libc::AF_INET as u8;
    out[4..8].copy_from_slice(&addr.octets());
    out
}

pub(crate) fn sockaddr_in6_bytes(addr: Ipv6Addr, scope_id: u32) -> [u8; 28] {
    let mut out = [0u8; 28];
    out[0] = 28;
    out[1] = libc::AF_INET6 as u8;
    out[8..24].copy_from_slice(&addr.octets());
    out[24..28].copy_from_slice(&scope_id.to_ne_bytes());
    out
}

pub(crate) fn sockaddr_dl_bytes(name: &str, index: u32) -> io::Result<Vec<u8>> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 200 {
        return Err(err_invalid("invalid interface name for sockaddr_dl"));
    }
    let len = if name_bytes.len() <= 12 {
        20
    } else {
        8 + name_bytes.len()
    };
    if len > 255 {
        return Err(err_invalid("interface name too long for sockaddr_dl"));
    }
    let mut out = vec![0u8; len];
    out[0] = len as u8;
    out[1] = libc::AF_LINK as u8;
    out[2..4].copy_from_slice(&(index as u16).to_ne_bytes());
    out[5] = name_bytes.len() as u8;
    out[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
    Ok(out)
}

fn netmask_sockaddr_bytes(destination: IpAddr, prefix: u8) -> io::Result<Vec<u8>> {
    match destination {
        IpAddr::V4(_) => {
            let mask = crate::netcfg::prefix_mask_v4(prefix)?;
            Ok(sockaddr_in_bytes(mask).to_vec())
        }
        IpAddr::V6(_) => {
            let mask = crate::netcfg::prefix_mask_v6(prefix)?;
            Ok(sockaddr_in6_bytes(Ipv6Addr::from(mask), 0).to_vec())
        }
    }
}

fn if_index(name: &str) -> io::Result<u32> {
    let cname = CString::new(name).map_err(|_| err_invalid("interface name contains NUL"))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface not found by name",
        ));
    }
    Ok(idx)
}

fn if_name(index: u32) -> Option<String> {
    if index == 0 {
        return None;
    }
    // BSD/Darwin form: caller supplies the IFNAMSIZ buffer.
    let mut buf = [0 as c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn push_segment(msg: &mut Vec<u8>, segment: &[u8]) {
    msg.extend_from_slice(segment);
    while !msg.len().is_multiple_of(4) {
        msg.push(0);
    }
}

/// Build one routing message for `route` (RTM_ADD or RTM_DELETE).
///
/// Mirrors `route(8)` segment selection: host routes carry DST+gateway
/// (or DST+IFP for link routes) with no netmask; CIDR routes carry
/// DST+NETMASK+IFP. Segments are emitted in ascending RTA bit order and
/// padded to 4-byte boundaries after the 92-byte header.
pub fn build_route_message(
    msg_type: u8,
    route: &PlannedRoute,
    pid: i32,
    seq: i32,
) -> io::Result<Vec<u8>> {
    if msg_type != RTM_ADD && msg_type != RTM_DELETE {
        return Err(err_invalid("unsupported routing message type"));
    }
    let max_prefix: u8 = if route.destination.is_ipv4() { 32 } else { 128 };
    if route.prefix > max_prefix {
        return Err(err_invalid("route prefix out of range"));
    }

    let mut flags = RTF_UP | RTF_STATIC;
    if route.host {
        flags |= RTF_HOST;
    }
    if route.gateway.is_some() {
        flags |= RTF_GATEWAY;
    }

    let mut addrs: i32 = RTA_DST;
    let mut segments: Vec<Vec<u8>> = Vec::new();
    match route.destination {
        IpAddr::V4(v4) => segments.push(sockaddr_in_bytes(v4).to_vec()),
        IpAddr::V6(v6) => segments.push(sockaddr_in6_bytes(v6, 0).to_vec()),
    }

    let mut ifp_index: u16 = 0;
    if route.host {
        match route.gateway {
            Some(gw) => {
                addrs |= RTA_GATEWAY;
                let scope_id = match &route.gateway_scope {
                    Some(scope) => if_index(scope)?,
                    None => 0,
                };
                match gw {
                    IpAddr::V4(v4) => segments.push(sockaddr_in_bytes(v4).to_vec()),
                    IpAddr::V6(v6) => segments.push(sockaddr_in6_bytes(v6, scope_id).to_vec()),
                }
            }
            None => {
                // Link route: serve via the interface itself.
                addrs |= RTA_IFP;
                let idx = if_index(&route.interface)?;
                ifp_index = idx as u16;
                segments.push(sockaddr_dl_bytes(&route.interface, idx)?);
            }
        }
    } else {
        addrs |= RTA_NETMASK | RTA_IFP;
        segments.push(netmask_sockaddr_bytes(route.destination, route.prefix)?);
        let idx = if_index(&route.interface)?;
        ifp_index = idx as u16;
        segments.push(sockaddr_dl_bytes(&route.interface, idx)?);
    }

    let total_len = HEADER_LEN + segments.iter().map(|s| align4(s.len())).sum::<usize>();
    if total_len > u16::MAX as usize {
        return Err(err_invalid("routing message too large"));
    }

    let hdr = RtMsgHdr {
        msglen: total_len as u16,
        version: RTM_VERSION,
        msg_type,
        index: ifp_index,
        flags,
        addrs,
        pid,
        seq,
        errno_: 0,
        use_: 0,
        inits: 0,
        rmx: [0; 14],
    };
    let mut msg = Vec::with_capacity(total_len);
    let hdr_bytes =
        unsafe { std::slice::from_raw_parts(&hdr as *const RtMsgHdr as *const u8, HEADER_LEN) };
    msg.extend_from_slice(hdr_bytes);
    for segment in &segments {
        push_segment(&mut msg, segment);
    }
    debug_assert_eq!(msg.len(), total_len);
    Ok(msg)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedRouteMessage {
    pub msg_type: u8,
    pub flags: i32,
    pub addrs: i32,
    pub seq: i32,
    pub errno_: i32,
    pub index: u16,
    pub destination: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub gateway_scope_id: u32,
    pub gateway_is_link: bool,
    pub link_name: Option<String>,
    pub ifp_name: Option<String>,
}

fn parse_sockaddr_ip(segment: &[u8]) -> Option<IpAddr> {
    if segment.len() < 2 {
        return None;
    }
    match segment[1] as c_int {
        libc::AF_INET if segment.len() >= 8 => Some(IpAddr::V4(Ipv4Addr::new(
            segment[4], segment[5], segment[6], segment[7],
        ))),
        libc::AF_INET6 if segment.len() >= 24 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&segment[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn parse_sockaddr_dl_name(segment: &[u8]) -> Option<String> {
    if segment.len() < 8 || segment[1] as c_int != libc::AF_LINK {
        return None;
    }
    let nlen = segment[5] as usize;
    if nlen == 0 || 8 + nlen > segment.len() {
        return None;
    }
    let bytes = &segment[8..8 + nlen];
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return None;
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// Parse one routing message. Segment walk follows ascending RTA bits;
/// a zero-length netmask segment (the compact /0 encoding the kernel
/// sends in GET replies) terminates the walk, since nothing after a
/// netmask is needed by callers.
pub fn parse_route_message(buf: &[u8]) -> io::Result<ParsedRouteMessage> {
    if buf.len() < HEADER_LEN {
        return Err(err_data("routing message shorter than header"));
    }
    let u16_at = |off: usize| u16::from_ne_bytes([buf[off], buf[off + 1]]);
    let i32_at = |off: usize| i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
    let msglen = u16_at(0) as usize;
    if msglen < HEADER_LEN || msglen > buf.len() {
        return Err(err_data("routing message length out of bounds"));
    }
    let mut parsed = ParsedRouteMessage {
        msg_type: buf[3],
        flags: i32_at(8),
        addrs: i32_at(12),
        seq: i32_at(20),
        errno_: i32_at(24),
        index: u16_at(4),
        ..Default::default()
    };
    let mut off = HEADER_LEN;
    for bit in [RTA_DST, RTA_GATEWAY, RTA_NETMASK, RTA_IFP, RTA_IFA] {
        if parsed.addrs & bit == 0 {
            continue;
        }
        if off >= msglen {
            break;
        }
        let slen = buf[off] as usize;
        if slen == 0 {
            // Compact zero netmask (or padding): end of useful segments.
            break;
        }
        if off + slen > msglen {
            return Err(err_data("routing message segment out of bounds"));
        }
        let segment = &buf[off..off + slen];
        match bit {
            RTA_DST => parsed.destination = parse_sockaddr_ip(segment),
            RTA_GATEWAY => {
                if segment.len() >= 2 && segment[1] as c_int == libc::AF_LINK {
                    parsed.gateway_is_link = true;
                    parsed.link_name = parse_sockaddr_dl_name(segment);
                } else {
                    parsed.gateway = parse_sockaddr_ip(segment);
                    if segment.len() >= 2
                        && segment[1] as c_int == libc::AF_INET6
                        && segment.len() >= 28
                    {
                        parsed.gateway_scope_id =
                            u32::from_ne_bytes(segment[24..28].try_into().unwrap());
                    }
                }
            }
            RTA_IFP => parsed.ifp_name = parse_sockaddr_dl_name(segment),
            _ => {}
        }
        off += align4(slen);
    }
    Ok(parsed)
}

fn errno_to_io(errno_: i32) -> io::Error {
    io::Error::from_raw_os_error(errno_)
}

/// One reused PF_ROUTE socket for a batch of route operations.
pub struct RouteSocket {
    fd: c_int,
    seq: i32,
    /// Reusable reply buffer: avoids an 8 KiB allocation per route op.
    recv_buf: Vec<u8>,
}

impl RouteSocket {
    pub fn open() -> io::Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut sock = RouteSocket {
            fd,
            seq: 0,
            recv_buf: vec![0u8; 8192],
        };
        // Best-effort cloexec + 2s receive timeout (route replies are
        // local kernel responses; a timeout means the request was lost).
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
            let tv = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const c_void,
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        sock.seq = 0;
        Ok(sock)
    }

    /// Write the request and read until the reply matching `seq` arrives.
    /// Returns the length of the matched reply inside `self.recv_buf`.
    fn transact(&mut self, msg: &[u8], seq: i32) -> io::Result<usize> {
        let mut written = 0usize;
        while written < msg.len() {
            let n = unsafe {
                libc::write(
                    self.fd,
                    msg[written..].as_ptr() as *const c_void,
                    msg.len() - written,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            written += n as usize;
        }
        for _ in 0..64 {
            let n = unsafe {
                libc::read(
                    self.fd,
                    self.recv_buf.as_mut_ptr() as *mut c_void,
                    self.recv_buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "routing socket reply timed out",
                        ));
                    }
                    _ => return Err(err),
                }
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "routing socket closed",
                ));
            }
            let read_len = n as usize;
            let matched_len = {
                let slice = &self.recv_buf[..read_len];
                if slice.len() >= HEADER_LEN {
                    let resp_seq = i32::from_ne_bytes(slice[20..24].try_into().unwrap());
                    if resp_seq == seq {
                        let msglen = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
                        if msglen >= HEADER_LEN && msglen <= slice.len() {
                            Some(msglen)
                        } else {
                            Some(slice.len())
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(len) = matched_len {
                return Ok(len);
            }
            // Unmatched notification: skip and keep waiting for ours.
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "routing socket reply not matched by sequence",
        ))
    }

    fn next_seq(&mut self) -> i32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

    fn route_op(&mut self, msg_type: u8, route: &PlannedRoute) -> io::Result<()> {
        let seq = self.next_seq();
        let pid = unsafe { libc::getpid() };
        let msg = build_route_message(msg_type, route, pid, seq)?;
        let len = self.transact(&msg, seq)?;
        let parsed = {
            let reply = &self.recv_buf[..len];
            parse_route_message(reply)?
        };
        if parsed.errno_ != 0 {
            return Err(errno_to_io(parsed.errno_));
        }
        Ok(())
    }

    pub fn add_route(&mut self, route: &PlannedRoute) -> io::Result<()> {
        self.route_op(RTM_ADD, route)
    }

    pub fn delete_route(&mut self, route: &PlannedRoute) -> io::Result<()> {
        self.route_op(RTM_DELETE, route)
    }

    /// Add routes in order; stops at the first error (caller rolls back).
    pub fn add_routes(&mut self, routes: &[PlannedRoute]) -> io::Result<()> {
        for route in routes {
            self.add_route(route)?;
        }
        Ok(())
    }

    /// Delete routes in reverse order, collecting per-route errors.
    pub fn delete_routes_collect(&mut self, routes: &[PlannedRoute]) -> Vec<io::Error> {
        let mut errors = Vec::new();
        for route in routes.iter().rev() {
            if let Err(e) = self.delete_route(route) {
                errors.push(e);
            }
        }
        errors
    }

    /// Native default-route lookup (RTM_GET with a zero netmask so the
    /// kernel returns the /0 entry, not a longest-prefix tunnel /1).
    pub fn get_default_route(&mut self, family: IpFamily) -> io::Result<DefaultRoute> {
        let seq = self.next_seq();
        let pid = unsafe { libc::getpid() };
        let dst_segment: Vec<u8> = match family {
            IpFamily::V4 => sockaddr_in_bytes(Ipv4Addr::UNSPECIFIED).to_vec(),
            IpFamily::V6 => sockaddr_in6_bytes(Ipv6Addr::UNSPECIFIED, 0).to_vec(),
        };
        let mask_segment: Vec<u8> = match family {
            IpFamily::V4 => sockaddr_in_bytes(Ipv4Addr::UNSPECIFIED).to_vec(),
            IpFamily::V6 => sockaddr_in6_bytes(Ipv6Addr::UNSPECIFIED, 0).to_vec(),
        };
        let total_len = HEADER_LEN + align4(dst_segment.len()) + align4(mask_segment.len());
        let hdr = RtMsgHdr {
            msglen: total_len as u16,
            version: RTM_VERSION,
            msg_type: RTM_GET,
            index: 0,
            flags: RTF_UP | RTF_GATEWAY,
            addrs: RTA_DST | RTA_NETMASK,
            pid,
            seq,
            errno_: 0,
            use_: 0,
            inits: 0,
            rmx: [0; 14],
        };
        let mut msg = Vec::with_capacity(total_len);
        let hdr_bytes =
            unsafe { std::slice::from_raw_parts(&hdr as *const RtMsgHdr as *const u8, HEADER_LEN) };
        msg.extend_from_slice(hdr_bytes);
        push_segment(&mut msg, &dst_segment);
        push_segment(&mut msg, &mask_segment);

        let len = self.transact(&msg, seq)?;
        let parsed = {
            let reply = &self.recv_buf[..len];
            parse_route_message(reply)?
        };
        if parsed.errno_ != 0 {
            return Err(errno_to_io(parsed.errno_));
        }
        let interface = parsed
            .ifp_name
            .or_else(|| parsed.link_name.clone())
            .or_else(|| if_name(parsed.index as u32))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "default route interface not found")
            })?;
        validate_system_ifname(&interface)?;
        let gateway_scope = if parsed.gateway_scope_id != 0 {
            if_name(parsed.gateway_scope_id)
        } else {
            match parsed.gateway {
                Some(IpAddr::V6(v6)) if (v6.segments()[0] & 0xffc0) == 0xfe80 => {
                    Some(interface.clone())
                }
                _ => None,
            }
        };
        if let Some(scope) = &gateway_scope {
            validate_system_ifname(scope)?;
        }
        Ok(DefaultRoute {
            gateway: parsed.gateway,
            gateway_scope,
            interface,
        })
    }
}

impl Drop for RouteSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netcfg::PlannedRoute;

    fn v4_host_route() -> PlannedRoute {
        PlannedRoute {
            destination: "198.51.100.7".parse().unwrap(),
            prefix: 32,
            gateway: Some("192.0.2.1".parse().unwrap()),
            gateway_scope: None,
            interface: "en0".to_string(),
            host: true,
        }
    }

    #[test]
    fn build_add_host_v4_layout() {
        let msg = build_route_message(RTM_ADD, &v4_host_route(), 4242, 7).unwrap();
        let parsed = parse_route_message(&msg).unwrap();
        assert_eq!(parsed.msg_type, RTM_ADD);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.flags, RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_HOST);
        assert_eq!(parsed.addrs, RTA_DST | RTA_GATEWAY);
        assert_eq!(parsed.destination, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(parsed.gateway, Some("192.0.2.1".parse().unwrap()));
        // No netmask segment for host routes (route(8) parity).
        assert_eq!(msg.len(), 92 + 16 + 16);
        assert_eq!(msg[92], 16);
        assert_eq!(msg[93], libc::AF_INET as u8);
        assert_eq!(&msg[96..100], &[198, 51, 100, 7]);
        assert_eq!(msg[108], 16);
        assert_eq!(&msg[112..116], &[192, 0, 2, 1]);
    }

    #[test]
    fn build_cidr_route_has_netmask_and_ifp() {
        // "utun4" does not exist here only if ifindex lookup fails; in CI
        // it may not exist, so treat NotFound as acceptable for the dl
        // path and instead validate with a real interface name (lo0).
        let route = PlannedRoute {
            destination: "2001:db8::".parse().unwrap(),
            prefix: 32,
            gateway: None,
            gateway_scope: None,
            interface: "lo0".to_string(),
            host: false,
        };
        let msg = build_route_message(RTM_ADD, &route, 1, 3).unwrap();
        let parsed = parse_route_message(&msg).unwrap();
        assert_eq!(parsed.addrs, RTA_DST | RTA_NETMASK | RTA_IFP);
        assert_eq!(parsed.destination, Some("2001:db8::".parse().unwrap()));
        assert_eq!(parsed.ifp_name.as_deref(), Some("lo0"));
        assert_eq!(parsed.flags, RTF_UP | RTF_STATIC);
    }

    #[test]
    fn parse_get_reply_with_link_gateway_and_compact_netmask() {
        // Synthetic reply: DST + gateway-as-dl (utun4) + compact netmask.
        let mut buf = vec![0u8; 92];
        let mut dst = vec![0u8; 16];
        dst[0] = 16;
        dst[1] = libc::AF_INET as u8;
        buf.extend_from_slice(&dst);
        let dl = sockaddr_dl_bytes("utun4", 19).unwrap();
        buf.extend_from_slice(&dl);
        // Compact netmask segment: len 5 then mask bytes (kernel style).
        buf.extend_from_slice(&[5, 0xff, 0xff, 0xff, 0x80, 0, 0, 0]);
        let msglen = buf.len() as u16;
        buf[0..2].copy_from_slice(&msglen.to_ne_bytes());
        buf[2] = RTM_VERSION;
        buf[3] = RTM_GET;
        buf[4..6].copy_from_slice(&19u16.to_ne_bytes());
        buf[8..12].copy_from_slice(&(RTF_UP | RTF_GATEWAY).to_ne_bytes());
        buf[12..16].copy_from_slice(&(RTA_DST | RTA_GATEWAY | RTA_NETMASK).to_ne_bytes());
        buf[20..24].copy_from_slice(&42i32.to_ne_bytes());
        let parsed = parse_route_message(&buf).unwrap();
        assert_eq!(parsed.destination, Some("0.0.0.0".parse().unwrap()));
        assert_eq!(parsed.gateway, None);
        assert!(parsed.gateway_is_link);
        assert_eq!(parsed.link_name.as_deref(), Some("utun4"));
        assert_eq!(parsed.index, 19);
        assert_eq!(parsed.seq, 42);
    }

    #[test]
    fn parse_rejects_truncated_message() {
        assert!(parse_route_message(&[0u8; 40]).is_err());
        let mut buf = vec![0u8; 92];
        buf[0..2].copy_from_slice(&200u16.to_ne_bytes());
        assert!(parse_route_message(&buf).is_err());
    }

    #[test]
    #[ignore = "live system: queries the host routing table via RTM_GET"]
    fn live_get_default_route_v4() {
        let mut sock = RouteSocket::open().expect("route socket");
        let def = sock.get_default_route(IpFamily::V4).expect("default v4");
        assert!(!def.interface.is_empty());
        validate_system_ifname(&def.interface).expect("interface validates");
    }

    #[test]
    fn sockaddr_dl_layout() {
        let dl = sockaddr_dl_bytes("en0", 11).unwrap();
        assert_eq!(dl.len(), 20);
        assert_eq!(dl[0], 20);
        assert_eq!(dl[1], libc::AF_LINK as u8);
        assert_eq!(u16::from_ne_bytes([dl[2], dl[3]]), 11);
        assert_eq!(dl[5], 3);
        assert_eq!(&dl[8..11], b"en0");
        assert_eq!(parse_sockaddr_dl_name(&dl).as_deref(), Some("en0"));
    }
}
