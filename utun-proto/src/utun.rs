//! macOS `utun` kernel-control device.
//!
//! Creation uses the `PF_SYSTEM` control socket (not `AF_UTUN`):
//! `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` → `CTLIOCGINFO` for
//! `com.apple.net.utun_control` → `connect(sockaddr_ctl{sc_unit: 0})` →
//! `getsockopt(UTUN_OPT_IFNAME)`.
//!
//! Constants below were verified by compiling a tiny C probe against the
//! active SDK headers (`net/if_utun.h`, `sys/socket.h`, `sys/sys_domain.h`,
//! `sys/kern_control.h`) on macOS 26.7.3 / SDK 27.3:
//! `AF_SYSTEM=32`, `SYSPROTO_CONTROL=2`, `AF_SYS_CONTROL=2`,
//! `UTUN_OPT_IFNAME=2`, `CTLIOCGINFO=0xc0644e03` (`_IOWR('N', 3, ctl_info)`,
//! `sizeof(ctl_info)=100`).
//!
//! Packet framing ABI: every `read`/`write` has a 4-byte big-endian address
//! family word (`AF_INET=2` → `00 00 00 02`, `AF_INET6=30` → `00 00 00 1e`)
//! followed by the raw IP packet.

use std::ffi::CStr;
use std::io;
use std::os::raw::{c_char, c_int, c_void};

pub const AF_SYSTEM: c_int = 32;
pub const SYSPROTO_CONTROL: c_int = 2;
pub const AF_SYS_CONTROL: u16 = 2;
pub const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
pub const UTUN_OPT_IFNAME: c_int = 2;
pub const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 30;

fn permission_error(what: &str, err: &io::Error) -> io::Error {
    match err.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{what}: permission denied — creating a utun interface requires root privileges (EPERM/EACCES)"
            ),
        ),
        _ => io::Error::new(err.kind(), format!("{what}: {err}")),
    }
}

fn ctl_info_struct() -> libc::ctl_info {
    // libc::ctl_info is zero-initializable via Default? Use zeroed to avoid
    // relying on Default implementations across libc versions.
    unsafe { std::mem::zeroed() }
}

fn sockaddr_ctl_struct() -> libc::sockaddr_ctl {
    unsafe { std::mem::zeroed() }
}

/// A live utun file descriptor. Closing it removes the interface.
pub struct Utun {
    fd: c_int,
    name: String,
}

impl Utun {
    /// Create a new utun interface (`sc_unit = 0` lets the kernel pick the
    /// next free `utunN`). Requires root.
    pub fn create() -> io::Result<Self> {
        Self::create_with_unit(0)
    }

    pub fn create_with_unit(unit: u32) -> io::Result<Self> {
        // Clear, early feedback for the common non-root case. The kernel
        // check is still authoritative and is handled below too.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "creating a utun interface requires root privileges (run as root/LaunchDaemon helper)",
            ));
        }

        let fd = unsafe {
            libc::socket(
                libc::PF_SYSTEM,
                libc::SOCK_DGRAM,
                SYSPROTO_CONTROL,
            )
        };
        if fd < 0 {
            return Err(permission_error(
                "socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)",
                &io::Error::last_os_error(),
            ));
        }

        // FD_CLOEXEC (best effort).
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }

        let fd_guard = FdGuard(fd);
        let mut ci = ctl_info_struct();
        let name_bytes = UTUN_CONTROL_NAME.as_bytes();
        if name_bytes.len() >= ci.ctl_name.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "utun control name too long",
            ));
        }
        for (i, b) in name_bytes.iter().enumerate() {
            ci.ctl_name[i] = *b as c_char;
        }
        ci.ctl_name[name_bytes.len()] = 0;

        let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO as _, &mut ci) };
        if rc < 0 {
            return Err(permission_error(
                "ioctl(CTLIOCGINFO, com.apple.net.utun_control)",
                &io::Error::last_os_error(),
            ));
        }

        let mut sc = sockaddr_ctl_struct();
        sc.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
        sc.sc_family = AF_SYSTEM as u8;
        sc.ss_sysaddr = AF_SYS_CONTROL;
        sc.sc_id = ci.ctl_id;
        sc.sc_unit = unit;

        let rc = unsafe {
            libc::connect(
                fd,
                &sc as *const libc::sockaddr_ctl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(permission_error(
                "connect(com.apple.net.utun_control)",
                &io::Error::last_os_error(),
            ));
        }

        // Query the assigned interface name.
        let mut buf = [0u8; 64];
        let mut len = buf.len() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                buf.as_mut_ptr() as *mut c_void,
                &mut len,
            )
        };
        if rc < 0 {
            return Err(permission_error(
                "getsockopt(UTUN_OPT_IFNAME)",
                &io::Error::last_os_error(),
            ));
        }
        let name = {
            let cstr = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
            cstr.to_string_lossy().into_owned()
        };
        if name.is_empty() || !name.starts_with("utun") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "utun kernel returned an unexpected interface name",
            ));
        }

        // Non-blocking + no SIGPIPE on write.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(permission_error(
                "fcntl(F_GETFL)",
                &io::Error::last_os_error(),
            ));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(permission_error(
                "fcntl(F_SETFL, O_NONBLOCK)",
                &io::Error::last_os_error(),
            ));
        }
        let one: c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                &one as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc::socklen_t,
            );
        }

        // Disarm the guard: Utun now owns the fd.
        std::mem::forget(fd_guard);
        Ok(Utun { fd, name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn as_raw_fd(&self) -> c_int {
        self.fd
    }

    /// Transfer fd ownership to the caller (e.g. `UtunDevice`).
    pub fn into_raw_fd(mut self) -> c_int {
        let fd = self.fd;
        self.fd = -1;
        fd
    }
}

impl Drop for Utun {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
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

/// Encode an IP packet with its 4-byte big-endian AF header.
pub fn encode_packet(payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty IP packet",
        ));
    }
    let af = match payload[0] >> 4 {
        4 => AF_INET,
        6 => AF_INET6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported IP version",
            ));
        }
    };
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.extend_from_slice(&af.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Validate and strip the 4-byte AF header, returning the IP payload slice.
pub fn decode_packet(raw: &[u8]) -> io::Result<&[u8]> {
    if raw.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun packet shorter than 4-byte header",
        ));
    }
    let af = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if af != AF_INET && af != AF_INET6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown utun address family header",
        ));
    }
    let payload = &raw[4..];
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun packet has empty payload",
        ));
    }
    let nibble = payload[0] >> 4;
    let matches = (af == AF_INET && nibble == 4) || (af == AF_INET6 && nibble == 6);
    if !matches {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun header family does not match IP version",
        ));
    }
    Ok(payload)
}

/// Convert an interface name into a fixed C buffer (`IFNAMSIZ`).
pub fn ifname_to_cstr(name: &str) -> io::Result<[c_char; libc::IFNAMSIZ]> {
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

/// Helper to build a 4-byte big-endian AF word (used in tests).
pub fn af_header(af: u32) -> [u8; 4] {
    af.to_be_bytes()
}

// Ensure the libc constants we rely on still match our documented values.
const _: () = {
    assert!(AF_SYSTEM == 32);
    assert!(SYSPROTO_CONTROL == 2);
    assert!(UTUN_OPT_IFNAME == 2);
    assert!(AF_INET == libc::AF_INET as u32);
    assert!(AF_INET6 == libc::AF_INET6 as u32);
};


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_ipv4_header_is_big_endian() {
        let packet = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1];
        let framed = encode_packet(&packet).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 2]);
        assert_eq!(&framed[4..], &packet);
        assert_eq!(decode_packet(&framed).unwrap(), &packet);
    }

    #[test]
    fn encode_ipv6_header_is_big_endian() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        let framed = encode_packet(&packet).unwrap();
        assert_eq!(&framed[..4], &[0, 0, 0, 30]);
        assert_eq!(decode_packet(&framed).unwrap(), &packet[..]);
    }

    #[test]
    fn reject_malformed_frames() {
        assert!(decode_packet(&[0, 0, 0]).is_err());
        assert!(decode_packet(&[0, 0, 0, 99, 0x45]).is_err());
        assert!(decode_packet(&[0, 0, 0, 2, 0x60]).is_err());
        assert!(decode_packet(&[0, 0, 0, 2]).is_err());
        assert!(encode_packet(&[0x10]).is_err());
        assert!(encode_packet(&[]).is_err());
    }
}
