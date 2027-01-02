//! Sleep/wake notifications (IOKit / CoreFoundation) and reconnect policy.
//!
//! The IOKit observer runs on its own thread with a dedicated `CFRunLoop`.
//! Power callbacks are intentionally tiny: they acknowledge sleep immediately
//! (so macOS does not time out waiting for us) and forward a [`PowerEvent`] to
//! the helper's main loop through an `mpsc` channel.
//!
//! This module also contains the small, pure reconnect retry policy and the
//! in-memory secret config wrapper used by the helper while a tunnel is active.

use std::fmt;
use std::io::{self, Write as _};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use zeroize::Zeroizing;

// IOKit message constants from <IOKit/IOMessage.h> (verified numeric values).
pub const K_IOMESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
pub const K_IOMESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
pub const K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP: u32 = 0xe000_0290;
pub const K_IOMESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;
pub const K_IOMESSAGE_SYSTEM_WILL_POWER_ON: u32 = 0xe000_0320;

const KCFRUNLOOP_RUN_FINISHED: i32 = 1;
const KCFRUNLOOP_RUN_STOPPED: i32 = 2;

/// Initial settle delay after wake before the first reconnect attempt.
pub const DEFAULT_SETTLE_DELAY: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerEvent {
    Sleep,
    Wake,
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::ffi::c_void;
    use std::os::raw::{c_int, c_uint};

    pub type IoConnect = c_uint;
    pub type IoObject = c_uint;
    pub type IoReturn = c_int;
    pub type CfRunLoopRef = *mut c_void;
    pub type CfRunLoopSourceRef = *mut c_void;
    pub type CfRunLoopMode = *const c_void;
    pub type IonotificationPortRef = *mut c_void;

    pub type IoserviceInterestCallback = extern "C" fn(
        refcon: *mut c_void,
        service: IoObject,
        message_type: u32,
        message_argument: *mut c_void,
    );

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        pub fn IORegisterForSystemPower(
            refcon: *mut c_void,
            the_port_ref: *mut IonotificationPortRef,
            callback: IoserviceInterestCallback,
            notifier: *mut IoObject,
        ) -> IoConnect;
        pub fn IODeregisterForSystemPower(notifier: *mut IoObject) -> IoReturn;
        pub fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: isize) -> IoReturn;
        pub fn IONotificationPortGetRunLoopSource(
            notify: IonotificationPortRef,
        ) -> CfRunLoopSourceRef;
        pub fn IONotificationPortDestroy(notify: IonotificationPortRef);
        pub fn IOServiceClose(connect: IoConnect) -> IoReturn;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        pub fn CFRunLoopGetCurrent() -> CfRunLoopRef;
        pub fn CFRunLoopAddSource(
            rl: CfRunLoopRef,
            source: CfRunLoopSourceRef,
            mode: CfRunLoopMode,
        );
        pub fn CFRunLoopRemoveSource(
            rl: CfRunLoopRef,
            source: CfRunLoopSourceRef,
            mode: CfRunLoopMode,
        );
        pub fn CFRunLoopRunInMode(
            mode: CfRunLoopMode,
            seconds: f64,
            return_after_source_handled: u8,
        ) -> i32;
        pub fn CFRunLoopStop(rl: CfRunLoopRef);
        pub fn CFRunLoopWakeUp(rl: CfRunLoopRef);
        pub static kCFRunLoopDefaultMode: CfRunLoopMode;
    }
}

#[cfg(target_os = "macos")]
struct PowerContext {
    root_port: AtomicU32,
    events: Sender<PowerEvent>,
    // Wake byte per event so serve-mode poll() can block on the power
    // channel together with the listener and signal pipe (H5).
    wake_writer: Option<UnixStream>,
}

#[cfg(target_os = "macos")]
extern "C" fn power_callback(
    refcon: *mut std::ffi::c_void,
    _service: ffi::IoObject,
    message_type: u32,
    message_argument: *mut std::ffi::c_void,
) {
    if refcon.is_null() {
        return;
    }
    // SAFETY: refcon is the Arc<PowerContext> pointer passed to
    // IORegisterForSystemPower; the power thread keeps that Arc alive until
    // after deregistration and source removal.
    let ctx = unsafe { &*(refcon as *const PowerContext) };
    let root = ctx.root_port.load(Ordering::Acquire);
    match message_type {
        K_IOMESSAGE_CAN_SYSTEM_SLEEP => {
            // Never veto idle sleep; acknowledge immediately.
            if root != 0 {
                unsafe {
                    let _ = ffi::IOAllowPowerChange(root, message_argument as isize);
                }
            }
        }
        K_IOMESSAGE_SYSTEM_WILL_SLEEP => {
            // Ack first, before touching the channel or main loop.
            if root != 0 {
                unsafe {
                    let _ = ffi::IOAllowPowerChange(root, message_argument as isize);
                }
            }
            let _ = ctx.events.send(PowerEvent::Sleep);
            if let Some(w) = &ctx.wake_writer {
                let _ = (&*w).write(&[1]);
            }
        }
        K_IOMESSAGE_SYSTEM_HAS_POWERED_ON => {
            let _ = ctx.events.send(PowerEvent::Wake);
            if let Some(w) = &ctx.wake_writer {
                let _ = (&*w).write(&[1]);
            }
        }
        K_IOMESSAGE_SYSTEM_WILL_POWER_ON | K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP => {
            // Header: do not acknowledge these; no action needed.
        }
        _ => {}
    }
}

/// Owns the dedicated IOKit power notification thread.
pub struct PowerMonitor {
    events: Receiver<PowerEvent>,
    stop: Arc<AtomicBool>,
    run_loop: Arc<AtomicPtr<std::ffi::c_void>>,
    join: Option<JoinHandle<()>>,
    wake_reader: Option<UnixStream>,
}

/// Spawn the IOKit system power observer thread.
///
/// Returns a clear error if registering with IOKit fails or the thread cannot
/// be started. Callers (the helper) log the failure and continue without wake
/// recovery.
pub fn spawn_power_monitor() -> io::Result<PowerMonitor> {
    let (events_tx, events_rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let stop = Arc::new(AtomicBool::new(false));
    let run_loop = Arc::new(AtomicPtr::new(std::ptr::null_mut()));

    let (wake_reader, wake_writer) = UnixStream::pair()?;
    wake_reader.set_nonblocking(true)?;
    // Non-blocking writer: a full socketpair buffer (run mode never drains
    // the reader) must never block the IOKit power callback thread.
    wake_writer.set_nonblocking(true)?;
    let thread_stop = Arc::clone(&stop);
    let thread_run_loop = Arc::clone(&run_loop);
    let join = thread::Builder::new()
        .name("power-monitor".to_string())
        .spawn(move || {
            power_thread_main(
                events_tx,
                thread_stop,
                thread_run_loop,
                ready_tx,
                Some(wake_writer),
            );
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(PowerMonitor {
            events: events_rx,
            stop,
            run_loop,
            join: Some(join),
            wake_reader: Some(wake_reader),
        }),
        Ok(Err(msg)) => {
            let _ = join.join();
            Err(io::Error::other(msg))
        }
        Err(_) => {
            let _ = join.join();
            Err(io::Error::other(
                "power monitor thread exited before registration",
            ))
        }
    }
}

#[cfg(target_os = "macos")]
fn power_thread_main(
    events: Sender<PowerEvent>,
    stop: Arc<AtomicBool>,
    run_loop_slot: Arc<AtomicPtr<std::ffi::c_void>>,
    ready: Sender<Result<(), String>>,
    wake_writer: Option<UnixStream>,
) {
    let ctx = Arc::new(PowerContext {
        root_port: AtomicU32::new(0),
        events,
        wake_writer,
    });
    let refcon = Arc::as_ptr(&ctx) as *mut std::ffi::c_void;
    let mut port: ffi::IonotificationPortRef = std::ptr::null_mut();
    let mut notifier: ffi::IoObject = 0;

    let root =
        unsafe { ffi::IORegisterForSystemPower(refcon, &mut port, power_callback, &mut notifier) };
    if root == 0 || port.is_null() {
        if !port.is_null() {
            unsafe {
                ffi::IONotificationPortDestroy(port);
            }
        }
        let _ = ready.send(Err("IORegisterForSystemPower failed".to_string()));
        return;
    }
    ctx.root_port.store(root, Ordering::Release);

    let source = unsafe { ffi::IONotificationPortGetRunLoopSource(port) };
    let run_loop = unsafe { ffi::CFRunLoopGetCurrent() };
    if source.is_null() || run_loop.is_null() {
        unsafe {
            let _ = ffi::IODeregisterForSystemPower(&mut notifier);
            ffi::IONotificationPortDestroy(port);
            let _ = ffi::IOServiceClose(root);
        }
        let _ = ready.send(Err("power run-loop source unavailable".to_string()));
        return;
    }

    unsafe {
        ffi::CFRunLoopAddSource(run_loop, source, ffi::kCFRunLoopDefaultMode);
    }
    run_loop_slot.store(run_loop, Ordering::Release);

    if ready.send(Ok(())).is_err() {
        stop.store(true, Ordering::SeqCst);
    }

    // Effectively CFRunLoopRun() (H5: no 2 Hz timer). The 30 s bound
    // only covers a stop racing loop entry before CFRunLoopStop can
    // take effect; the normal stop path interrupts immediately via
    // CFRunLoopStop + CFRunLoopWakeUp in stop_and_join.
    while !stop.load(Ordering::SeqCst) {
        let rc = unsafe { ffi::CFRunLoopRunInMode(ffi::kCFRunLoopDefaultMode, 30.0, 0) };
        if rc == KCFRUNLOOP_RUN_STOPPED || rc == KCFRUNLOOP_RUN_FINISHED {
            break;
        }
    }

    // Deregister before destroying the port/closing the root port. The Arc
    // context stays alive until after callbacks can no longer be delivered.
    unsafe {
        let _ = ffi::IODeregisterForSystemPower(&mut notifier);
        ffi::CFRunLoopRemoveSource(run_loop, source, ffi::kCFRunLoopDefaultMode);
        ffi::IONotificationPortDestroy(port);
        let _ = ffi::IOServiceClose(root);
    }
    run_loop_slot.store(std::ptr::null_mut(), Ordering::Release);
    drop(ctx);
}

#[cfg(not(target_os = "macos"))]
fn power_thread_main(
    _events: Sender<PowerEvent>,
    _stop: Arc<AtomicBool>,
    _run_loop_slot: Arc<AtomicPtr<std::ffi::c_void>>,
    ready: Sender<Result<(), String>>,
    _wake_writer: Option<UnixStream>,
) {
    let _ = ready.send(Err(
        "system power notifications are only implemented on macOS".to_string(),
    ));
}

impl PowerMonitor {
    /// Readable fd signalled (one byte) on every power event, for
    /// poll()-based waits alongside other fds (H5). Non-blocking.
    pub fn wake_fd(&self) -> Option<std::os::unix::io::RawFd> {
        self.wake_reader.as_ref().map(|s| s.as_raw_fd())
    }

    pub fn try_recv(&self) -> Result<PowerEvent, TryRecvError> {
        self.events.try_recv()
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<PowerEvent, RecvTimeoutError> {
        self.events.recv_timeout(timeout)
    }

    /// Signal the observer thread to stop and wait for it to deregister.
    pub fn stop_and_join(&mut self) {
        if self.join.is_none() {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        let run_loop = self.run_loop.load(Ordering::Acquire);
        if !run_loop.is_null() {
            #[cfg(target_os = "macos")]
            unsafe {
                ffi::CFRunLoopStop(run_loop);
                ffi::CFRunLoopWakeUp(run_loop);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = run_loop;
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for PowerMonitor {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// Raw config text kept only while a tunnel session is active/reconnecting.
/// Intentionally not `Clone`/`Serialize`, `Debug` is redacted, and `Drop`
/// wipes the bytes best-effort with [`crate::wipe_string`].
pub struct SecretConfig {
    // Zeroizing<String>: wiped on drop even if an explicit wipe is missed
    // on some error path (H2). The manual `Drop` below additionally clears
    // the String so `wipe()` semantics stay observable in tests.
    text: Zeroizing<String>,
}

impl SecretConfig {
    pub fn new(text: String) -> Self {
        Self {
            text: Zeroizing::new(text),
        }
    }

    pub fn expose(&self) -> &str {
        self.text.as_str()
    }

    /// Best-effort volatile zero of the live bytes (preserves length for
    /// verification; callers normally rely on `Drop`).
    #[doc(hidden)]
    pub fn zeroize_in_place(&mut self) {
        // SAFETY: we only overwrite initialized UTF-8 bytes with zero, which
        // remains valid UTF-8, and do not change the length.
        unsafe {
            let bytes = self.text.as_bytes_mut();
            for b in bytes.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
    }

    /// Wipe and clear immediately (also invoked by `Drop`).
    pub fn wipe(&mut self) {
        crate::wipe_string(&mut self.text);
    }
}

impl Drop for SecretConfig {
    fn drop(&mut self) {
        crate::wipe_string(&mut self.text);
    }
}

impl fmt::Debug for SecretConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretConfig(<redacted>)")
    }
}

/// Non-secret options needed to reproduce `start_tunnel()` after wake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelOptions {
    pub apply_dns: bool,
    pub skip_routes: bool,
    pub allowed_ips: Option<Vec<String>>,
    /// Resolved CIDRs bypassing the tunnel (split-exclusion); retained
    /// so wake reconnect reapplies the same bypass routes.
    pub exclude_ips: Option<Vec<String>>,
    pub profile_name: Option<String>,
}

/// Active tunnel session data retained in memory for wake reconnect.
/// Intentionally has no `Serialize`/`Clone`; dropping wipes the secret.
pub struct ActiveSession {
    secret: SecretConfig,
    options: TunnelOptions,
}

impl ActiveSession {
    pub fn new(text: String, options: TunnelOptions) -> Self {
        Self::with_secret(SecretConfig::new(text), options)
    }

    pub fn with_secret(secret: SecretConfig, options: TunnelOptions) -> Self {
        Self { secret, options }
    }

    pub fn config_text(&self) -> &str {
        self.secret.expose()
    }

    pub fn options(&self) -> &TunnelOptions {
        &self.options
    }

    /// Best-effort volatile zero of the retained config bytes (verification
    /// helper; `Drop` wipes and clears the backing storage).
    #[doc(hidden)]
    pub fn zeroize_in_place(&mut self) {
        self.secret.zeroize_in_place();
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.secret.wipe();
    }
}

/// Outcome of one reconnect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Succeeded,
    /// Retryable failure (e.g. network not ready yet).
    Failed,
    /// Validation/config failure: do not retry.
    Fatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectResult {
    Succeeded(usize),
    Failed,
    Stopped,
}

/// Retry schedule: delay before each attempt (0-based).
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    delays: Vec<Duration>,
}

impl ReconnectPolicy {
    pub const DEFAULT_DELAYS: [Duration; 3] = [
        Duration::from_secs(1),
        Duration::from_secs(3),
        Duration::from_secs(5),
    ];

    pub fn new(delays: &[Duration]) -> Self {
        Self {
            delays: delays.to_vec(),
        }
    }

    pub fn max_attempts(&self) -> usize {
        self.delays.len()
    }

    pub fn delay_before(&self, attempt_index: usize) -> Option<Duration> {
        self.delays.get(attempt_index).copied()
    }
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self::new(&Self::DEFAULT_DELAYS)
    }
}

pub trait Sleeper {
    /// Sleep up to `dur` in interruptible slices; returns false if
    /// `should_stop()` became true before the full delay elapsed.
    fn sleep_interruptible(&mut self, dur: Duration, should_stop: &dyn Fn() -> bool) -> bool;
}

/// Pure reconnect attempt driver with injected sleeper and attempt callback.
pub fn run_reconnect<S, A>(
    policy: &ReconnectPolicy,
    sleeper: &mut S,
    should_stop: &dyn Fn() -> bool,
    mut attempt: A,
) -> ReconnectResult
where
    S: Sleeper,
    A: FnMut(usize) -> AttemptOutcome,
{
    for i in 0..policy.max_attempts() {
        if should_stop() {
            return ReconnectResult::Stopped;
        }
        let Some(delay) = policy.delay_before(i) else {
            break;
        };
        if !sleeper.sleep_interruptible(delay, should_stop) {
            return ReconnectResult::Stopped;
        }
        if should_stop() {
            return ReconnectResult::Stopped;
        }
        match attempt(i) {
            AttemptOutcome::Succeeded => return ReconnectResult::Succeeded(i + 1),
            AttemptOutcome::Fatal => return ReconnectResult::Failed,
            AttemptOutcome::Failed => continue,
        }
    }
    ReconnectResult::Failed
}
