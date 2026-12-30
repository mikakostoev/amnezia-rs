//! Engine adapter: `UtunDevice` implements `nblib_awg::TunDevice` over a raw
//! utun fd and `EngineHandle` starts/stops a `Node` and reports stats.
//!
//! Async I/O design (H4): the utun fd is non-blocking and registered with
//! the smol reactor (`smol::Async`). `read`/`write` try one syscall first;
//! only on `EAGAIN` do they park on fd readiness (readable/writable)
//! instead of the old fixed 5 ms timer polling (~200 wakeups/s idle).
//! Reads go straight into the caller's buffer (the 4-byte AF header is
//! stripped with an in-place `copy_within`), and writes use `writev`
//! (header iovec + payload iovec) with no allocation or copy. The fd is
//! closed explicitly via an `AtomicBool` flag so shutdown removes the
//! utun interface immediately even while detached engine tasks still
//! hold an `Arc<Node<...>>`; every wait loop re-checks the flag, and
//! closing the fd wakes parked readiness waits. If reactor registration
//! fails, the previous 5 ms timer fallback is used.

use crate::utun::{self, Utun};
use nblib_awg::core::config::{InterfaceConfig, PeerConfig};
use nblib_awg::core::device::TunDevice;
use nblib_awg::Node;
use std::future::Future;
use std::io;
use std::os::raw::{c_int, c_void};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EAGAIN_RETRY: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Age in seconds of the last completed handshake, or -1 if none yet.
    pub handshake_age_s: i64,
    /// H11 baseline counters (safe, secret-free): packets dropped by the
    /// utun reader (short/corrupt/oversize frames).
    pub rx_dropped: u64,
    /// H11: EAGAIN/EWOULDBLOCK waits in utun read/write (polling load).
    pub eagain_retries: u64,
    /// H11: wall time of the last successful tunnel start, ms (0 if none).
    pub connect_ms: u64,
    /// H11: time spent in route exec calls during apply, ms (0 if none).
    pub route_exec_ms: u64,
}

/// Borrowed raw fd for smol reactor registration. Does not own the fd:
/// `UtunDevice` owns it and closes it via the `closed` flag protocol.
#[derive(Debug)]
struct BorrowedFd(c_int);

impl std::os::unix::io::AsRawFd for BorrowedFd {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        self.0
    }
}

impl std::os::fd::AsFd for BorrowedFd {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        // SAFETY: the fd is owned and kept open by UtunDevice for at
        // least the lifetime of this wrapper registration.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(self.0) }
    }
}

pub struct UtunDevice {
    name: String,
    mtu: u32,
    fd: c_int,
    closed: AtomicBool,
    /// Number of in-flight read/write futures currently touching `fd`.
    /// `close` sets `closed` under this mutex, wakes waiters, waits for the
    /// count to drain, drops the reactor registration while the fd is still
    /// open, and only then closes the fd. This prevents raw libc I/O or
    /// reactor deregistration against a recycled fd number.
    active_io: Mutex<usize>,
    idle_cv: Condvar,
    io: Mutex<Option<Arc<smol::Async<BorrowedFd>>>>,
    closed_tx: smol::channel::Sender<()>,
    closed_rx: smol::channel::Receiver<()>,
    rx_dropped: AtomicU64,
    eagain_retries: AtomicU64,
}

/// RAII marker that keeps `fd` alive while a read/write future runs.
struct IoGuard<'a> {
    dev: &'a UtunDevice,
}

impl Drop for IoGuard<'_> {
    fn drop(&mut self) {
        let mut active = self.dev.active_io.lock().unwrap_or_else(|e| e.into_inner());
        *active -= 1;
        if *active == 0 {
            self.dev.idle_cv.notify_all();
        }
    }
}

impl UtunDevice {
    fn new(utun: Utun, mtu: u32) -> Self {
        let name = utun.name().to_string();
        let fd = utun.into_raw_fd();
        let io = smol::Async::new(BorrowedFd(fd)).ok().map(Arc::new);
        let (closed_tx, closed_rx) = smol::channel::unbounded();
        Self {
            name,
            mtu,
            fd,
            closed: AtomicBool::new(false),
            active_io: Mutex::new(0),
            idle_cv: Condvar::new(),
            io: Mutex::new(io),
            closed_tx,
            closed_rx,
            rx_dropped: AtomicU64::new(0),
            eagain_retries: AtomicU64::new(0),
        }
    }

    fn begin_io(&self) -> Option<IoGuard<'_>> {
        let mut active = self.active_io.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        *active += 1;
        drop(active);
        Some(IoGuard { dev: self })
    }

    pub fn close(&self) {
        let mut active = self.active_io.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        // Wake parked readiness waiters (read/write loops select on this).
        for _ in 0..8 {
            let _ = self.closed_tx.try_send(());
        }
        while *active > 0 {
            active = self.idle_cv.wait(active).unwrap_or_else(|e| e.into_inner());
        }
        drop(active);
        // No I/O in flight: deregister from the reactor while the fd is
        // still open, then close it exactly once.
        let reg = self.io.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(reg);
        unsafe {
            libc::close(self.fd);
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn rx_dropped(&self) -> u64 {
        self.rx_dropped.load(Ordering::Relaxed)
    }

    pub fn eagain_retries(&self) -> u64 {
        self.eagain_retries.load(Ordering::Relaxed)
    }

    /// Park until the fd is readable (H4). Uncapped on purpose: the
    /// vendor tun_reader cancels this future on its own 250 ms timeout
    /// and re-enters read(), which re-checks `closed`; fd close also
    /// wakes readiness waiters. Falls back to the 5 ms timer when
    /// reactor registration was unavailable.
    async fn wait_readable(&self) {
        let io = self.io.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(io) = io {
            let closed = async {
                let _ = self.closed_rx.recv().await;
            };
            let readable = async {
                let _ = io.readable().await;
            };
            smol::future::or(readable, closed).await;
        } else {
            let closed = async {
                let _ = self.closed_rx.recv().await;
            };
            let timeout = async {
                smol::Timer::after(EAGAIN_RETRY).await;
            };
            smol::future::or(timeout, closed).await;
        }
    }

    async fn wait_writable(&self) {
        let io = self.io.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(io) = io {
            // Capped: a blocked write is rare, and the cap guarantees
            // prompt `closed` re-checks even if writable never fires.
            let timeout = async {
                smol::Timer::after(EAGAIN_RETRY).await;
            };
            let closed = async {
                let _ = self.closed_rx.recv().await;
            };
            let writable = async {
                let _ = io.writable().await;
            };
            // Race writable, the shutdown signal, and the 5 ms cap.
            smol::future::or(smol::future::or(writable, closed), timeout).await;
        } else {
            let closed = async {
                let _ = self.closed_rx.recv().await;
            };
            let timeout = async {
                smol::Timer::after(EAGAIN_RETRY).await;
            };
            smol::future::or(timeout, closed).await;
        }
    }
}

impl Drop for UtunDevice {
    fn drop(&mut self) {
        self.close();
    }
}

fn last_err_or_closed(dev: &UtunDevice, err: io::Error) -> io::Error {
    if dev.is_closed() {
        io::Error::new(io::ErrorKind::BrokenPipe, "utun device closed")
    } else {
        err
    }
}

// NOTE: The trait in `nblib_awg` is declared with `#[async_trait]`. We spell
// out the expanded method signatures here instead of adding an `async-trait`
// dependency to this crate.

/// Validate a freshly-read utun frame in `buf[..n]` and move the payload
/// to the front of the buffer. Returns the payload length, or None for a
/// malformed/oversize frame (short read, bad AF header, family mismatch).
fn process_read_buffer(buf: &mut [u8], n: usize) -> Option<usize> {
    let payload = utun::decode_packet(&buf[..n]).ok()?;
    let payload_len = payload.len();
    buf.copy_within(4..n, 0);
    Some(payload_len)
}

/// 4-byte big-endian AF header for an outgoing IP packet payload.
fn af_header_for_payload(buf: &[u8]) -> io::Result<[u8; 4]> {
    let af = match buf[0] >> 4 {
        4 => utun::AF_INET,
        6 => utun::AF_INET6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported IP version",
            ));
        }
    };
    Ok(af.to_be_bytes())
}

impl TunDevice for UtunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u32 {
        self.mtu
    }

    fn read<'life0, 'life1, 'async_trait>(
        &'life0 self,
        buf: &'life1 mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: Sync + 'async_trait,
    {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            let Some(_guard) = self.begin_io() else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "utun device closed",
                ));
            };
            loop {
                if self.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "utun device closed",
                    ));
                }
                // H4: read directly into the caller's buffer (the vendor
                // tun_reader buffer is mtu+256, so a full utun packet
                // including its 4-byte header always fits). No temporary
                // allocation, no zero-fill, one in-place memmove below.
                let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    let code = err.raw_os_error();
                    if code == Some(libc::EINTR) {
                        continue;
                    }
                    if code == Some(libc::EAGAIN) || code == Some(libc::EWOULDBLOCK) {
                        self.eagain_retries.fetch_add(1, Ordering::Relaxed);
                        self.wait_readable().await;
                        continue;
                    }
                    return Err(last_err_or_closed(self, err));
                }
                if n == 0 {
                    self.eagain_retries.fetch_add(1, Ordering::Relaxed);
                    self.wait_readable().await;
                    continue;
                }
                match process_read_buffer(buf, n as usize) {
                    Some(payload_len) => return Ok(payload_len),
                    None => {
                        self.rx_dropped.fetch_add(1, Ordering::Relaxed);
                        return Ok(0);
                    }
                }
            }
        })
    }

    fn write<'life0, 'life1, 'async_trait>(
        &'life0 self,
        buf: &'life1 [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: Sync + 'async_trait,
    {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(());
            }
            let mut af = af_header_for_payload(buf)?;
            let total = af.len() + buf.len();
            let Some(_guard) = self.begin_io() else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "utun device closed",
                ));
            };
            loop {
                if self.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "utun device closed",
                    ));
                }
                // H4: writev with header + payload iovecs: no allocation,
                // no copy of the packet into a fresh Vec. Iovecs are built
                // per attempt inside this scope (libc::iovec is not Send
                // and must not live across an await point).
                let n = {
                    let mut iovecs = [
                        libc::iovec {
                            iov_base: af.as_mut_ptr() as *mut c_void,
                            iov_len: af.len(),
                        },
                        libc::iovec {
                            iov_base: buf.as_ptr() as *mut c_void,
                            iov_len: buf.len(),
                        },
                    ];
                    unsafe { libc::writev(self.fd, iovecs.as_mut_ptr(), iovecs.len() as c_int) }
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    let code = err.raw_os_error();
                    if code == Some(libc::EINTR) {
                        continue;
                    }
                    if code == Some(libc::EAGAIN) || code == Some(libc::EWOULDBLOCK) {
                        self.eagain_retries.fetch_add(1, Ordering::Relaxed);
                        self.wait_writable().await;
                        continue;
                    }
                    if code == Some(libc::ENOBUFS) || code == Some(libc::EMSGSIZE) {
                        // Packet dropped by kernel: not fatal.
                        return Ok(());
                    }
                    return Err(last_err_or_closed(self, err));
                }
                if n as usize != total {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short utun write"));
                }
                return Ok(());
            }
        })
    }

    fn up(&self, _peers: &[PeerConfig]) -> io::Result<()> {
        // Interface/address/routes/DNS are applied by netcfg before start.
        Ok(())
    }

    fn down(&self) -> io::Result<()> {
        // Called by Node::shutdown(); close the fd so the utun disappears
        // promptly. Netcfg cleanup is owned by the helper/controller.
        self.close();
        Ok(())
    }

    fn run_command(&self, _command: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shell commands are disabled",
        ))
    }

    fn protect_endpoint(&self, _endpoint: std::net::IpAddr) -> io::Result<()> {
        // Endpoint exclusion is installed as a host route in netcfg.
        Ok(())
    }

    fn reload_routes(
        &self,
        _old_peers: &[PeerConfig],
        _new_peers: &[PeerConfig],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hot route reload is not supported in the prototype",
        ))
    }
}

pub struct EngineHandle {
    node: Arc<Node<UtunDevice>>,
    device: Arc<UtunDevice>,
    ifname: String,
    mtu: u32,
}

impl EngineHandle {
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    pub fn mtu(&self) -> u32 {
        self.mtu
    }

    pub fn stats(&self) -> EngineStats {
        let mut out = EngineStats {
            rx_bytes: 0,
            tx_bytes: 0,
            handshake_age_s: -1,
            rx_dropped: self.device.rx_dropped(),
            eagain_retries: self.device.eagain_retries(),
            connect_ms: 0,
            route_exec_ms: 0,
        };
        if let Some(entry) = self.node.peers_by_public_key.iter().next() {
            let peer = entry.value();
            out.rx_bytes = peer.rx_bytes.load(Ordering::Relaxed);
            out.tx_bytes = peer.tx_bytes.load(Ordering::Relaxed);
            let last = peer.last_handshake_time.load(Ordering::Relaxed);
            if last > 0 {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let age = (now_ms - last) / 1000;
                out.handshake_age_s = if age < 0 { -1 } else { age };
            }
        }
        out
    }

    /// Stop the engine and close the utun fd immediately. Idempotent.
    pub fn stop(&self) {
        self.node.shutdown();
        self.device.close();
    }
}

/// Start the engine on an already-created utun device.
///
/// The helper configures the interface/routes/DNS before calling this.
/// `Node::start()` initiates the initial handshake for the peer, so no
/// synthetic trigger packet is required.
pub fn start(
    utun: Utun,
    mut iface: InterfaceConfig,
    peers: Vec<PeerConfig>,
) -> io::Result<EngineHandle> {
    let ifname = utun.name().to_string();
    let mtu = iface.mtu.max(576);
    // Helper always uses an ephemeral UDP port (never bind a config port).
    iface.listen_port = None;
    let device = Arc::new(UtunDevice::new(utun, mtu));
    let node = match smol::block_on(Node::try_new(
        iface,
        peers,
        device.clone(),
        false,           // print_stats
        false,           // log_ips
        1,               // user_packet_workers
        4 * 1024 * 1024, // user_buffer_bytes: modest per-socket UDP budget
    )) {
        Ok(node) => node,
        Err(e) => {
            device.close();
            return Err(e);
        }
    };
    // Node::start spawns the UDP receivers / tun reader / handshake workers
    // and queues the initial handshake for each peer.
    smol::spawn(node.clone().start()).detach();
    Ok(EngineHandle {
        node,
        device,
        ifname,
        mtu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_read_buffer_strips_header_in_place() {
        let packet: [u8; 20] = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
        ];
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&utun::AF_INET.to_be_bytes());
        buf[4..24].copy_from_slice(&packet);
        let len = process_read_buffer(&mut buf, 24).expect("valid frame");
        assert_eq!(len, 20);
        assert_eq!(&buf[..20], &packet);
    }

    #[test]
    fn process_read_buffer_rejects_malformed_frames() {
        let mut buf = vec![0u8; 64];
        assert_eq!(process_read_buffer(&mut buf, 3), None);
        // Unknown AF header.
        buf[0..4].copy_from_slice(&99u32.to_be_bytes());
        buf[4] = 0x45;
        assert_eq!(process_read_buffer(&mut buf, 5), None);
        // AF_INET header with IPv6 payload nibble.
        buf[0..4].copy_from_slice(&utun::AF_INET.to_be_bytes());
        buf[4] = 0x60;
        assert_eq!(process_read_buffer(&mut buf, 5), None);
    }

    #[test]
    fn af_header_for_payload_maps_versions() {
        assert_eq!(
            af_header_for_payload(&[0x45, 0]).unwrap(),
            utun::AF_INET.to_be_bytes()
        );
        assert_eq!(
            af_header_for_payload(&[0x60, 0]).unwrap(),
            utun::AF_INET6.to_be_bytes()
        );
        assert!(af_header_for_payload(&[0x10, 0]).is_err());
    }
}
