//! Prototype support crate for the root `utun` helper + control client.
//!
//! Modules:
//! - [`config`]  strict Premium `.conf` validation + sanitized summary
//! - [`utun`]    macOS `PF_SYSTEM` utun creation and AF-header framing
//! - [`netcfg`]  interface ioctl setup, fixed-argv route fallback, DNS fallback
//! - [`engine`]  `nblib_awg::TunDevice` implementation + engine lifecycle/stats
//! - [`ipc`]     newline-delimited JSON over AF_UNIX with uid peer checks
//! - [`journal`] crash-recovery cleanup journal for the root helper
//! - [`power`]   sleep/wake notifications, active session secret storage, reconnect policy

pub mod config;
pub mod dnsnative;
pub mod engine;
pub mod ipc;
pub mod journal;
pub mod netcfg;
pub mod power;
pub mod routesock;
pub mod utun;

/// Best-effort wipe of in-memory secret bytes (volatile writes so the
/// optimizer cannot elide the stores). Not a cryptographic guarantee.
pub fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
}

/// Best-effort wipe of a `String` containing config/secret text.
pub fn wipe_string(s: &mut String) {
    // SAFETY: we only overwrite bytes with 0 and then clear the string.
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
        s.clear();
    }
}
