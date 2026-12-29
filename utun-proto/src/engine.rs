//! Engine adapter: `UtunDevice` implements `nblib_awg::TunDevice` over a raw
//! utun fd and `EngineHandle` starts/stops a `Node` and reports stats.
//!
//! Async I/O design (prototype): the utun fd is non-blocking. `read`/`write`
//! perform a single non-blocking syscall per loop iteration and, on
//! `EAGAIN`/`EWOULDBLOCK`, yield with `smol::Timer::after(5ms)` instead of
//! blocking the smol executor thread with `std::thread::sleep` or a blocking
//! `poll`. The fd is closed explicitly via an `AtomicBool` flag so shutdown
//! removes the utun interface immediately even while detached engine tasks
//! still hold an `Arc<Node<...>>`.

use crate::utun::{self, Utun};
use nblib_awg::core::config::{InterfaceConfig, PeerConfig};
use nblib_awg::core::device::TunDevice;
use nblib_awg::Node;
use std::future::Future;
use std::io;
use std::os::raw::{c_int, c_void};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const EAGAIN_RETRY: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Age in seconds of the last completed handshake, or -1 if none yet.
    pub handshake_age_s: i64,
}

pub struct UtunDevice {
    name: String,
    mtu: u32,
    fd: c_int,
    closed: AtomicBool,
}

impl UtunDevice {
    fn new(utun: Utun, mtu: u32) -> Self {
        let name = utun.name().to_string();
        let fd = utun.into_raw_fd();
        Self {
            name,
            mtu,
            fd,
            closed: AtomicBool::new(false),
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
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
            if self.is_closed() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "utun device closed"));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let mut raw = vec![0u8; buf.len().saturating_add(4)];
            loop {
                if self.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "utun device closed",
                    ));
                }
                let n = unsafe {
                    libc::read(self.fd, raw.as_mut_ptr() as *mut c_void, raw.len())
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    let code = err.raw_os_error();
                    if code == Some(libc::EAGAIN) || code == Some(libc::EWOULDBLOCK) {
                        smol::Timer::after(EAGAIN_RETRY).await;
                        continue;
                    }
                    if code == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(last_err_or_closed(self, err));
                }
                let n = n as usize;
                if n == 0 {
                    smol::Timer::after(EAGAIN_RETRY).await;
                    continue;
                }
                if n < 4 {
                    // Malformed short packet: drop and keep reading.
                    return Ok(0);
                }
                match utun::decode_packet(&raw[..n]) {
                    Ok(payload) => {
                        if payload.len() > buf.len() {
                            return Ok(0);
                        }
                        buf[..payload.len()].copy_from_slice(payload);
                        return Ok(payload.len());
                    }
                    Err(_) => {
                        // Corrupt frame: drop and let the engine loop continue.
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
            let nibble = buf[0] >> 4;
            let af = match nibble {
                4 => utun::AF_INET,
                6 => utun::AF_INET6,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unsupported IP version",
                    ));
                }
            };
            let mut packet = Vec::with_capacity(buf.len() + 4);
            packet.extend_from_slice(&af.to_be_bytes());
            packet.extend_from_slice(buf);
            loop {
                if self.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "utun device closed",
                    ));
                }
                let n = unsafe {
                    libc::write(self.fd, packet.as_ptr() as *const c_void, packet.len())
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    let code = err.raw_os_error();
                    if code == Some(libc::EAGAIN) || code == Some(libc::EWOULDBLOCK) {
                        smol::Timer::after(EAGAIN_RETRY).await;
                        continue;
                    }
                    if code == Some(libc::EINTR) {
                        continue;
                    }
                    if code == Some(libc::ENOBUFS) || code == Some(libc::EMSGSIZE) {
                        // Packet dropped by kernel: not fatal.
                        return Ok(());
                    }
                    return Err(last_err_or_closed(self, err));
                }
                if n as usize != packet.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short utun write",
                    ));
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
        false, // print_stats
        false, // log_ips
        1,     // user_packet_workers
        0,     // user_buffer_bytes (engine default)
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
