# Recon: Sleep/Wake Recovery for `utun-helper`

Phase: **Recon only** — this document is the only file written. No code edits, no
`sudo`/root commands, no system network changes, no installs, no real `.conf`
reads, and no key/config logging. All verification used synthetic fixtures or
throwaway projects in `/tmp`.

Environment verified on this host: macOS 26.7.3 (25G342) arm64, rustc 1.98,
Xcode SDK at
`/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk`.

---

## 1. Current helper lifecycle (verified source facts)

Files inspected:

- `utun-proto/src/bin/utun-helper.rs`
- `utun-proto/src/netcfg.rs`
- `utun-proto/src/engine.rs`
- `utun-proto/src/utun.rs`
- `utun-proto/src/journal.rs`
- `utun-proto/src/config.rs`
- `utun-proto/src/ipc.rs`
- `helper/launchd/dev.amneziars.helper.plist` (currently `KeepAlive=true`)

### 1.1 What exists today

- `static STOP: AtomicBool` + `install_signal_handlers()` installs `SIGINT`/`SIGTERM`
  handlers that only set `STOP = true`; `SIGPIPE` is ignored. There is no wake
  event source and no network/power state machine.
- `RunningTunnel { engine: Option<EngineHandle>, cleanup: Option<NetCleanup>, iface, mtu }`:
  - `stop()` takes `engine` and calls `engine.stop()` (`Node::shutdown()` +
    `UtunDevice::close()`), then takes `cleanup` and calls `NetCleanup::cleanup()`
    (routes deleted in reverse order, then DNS restored), then removes the
    journal only when cleanup returned no errors.
  - `Drop for RunningTunnel` calls `stop()`.
  - It does **not** retain the raw config text or the connect options.
- `start_tunnel(valid: ValidatedConfig, apply_dns: bool, skip_routes: bool)`:
  1. `Utun::create()`
  2. `netcfg::configure(iface, valid.interface(), valid.peers(), skip_routes, !apply_dns)`
  3. `journal::write_journal(...)` (secret-free cleanup snapshot)
  4. `engine::start(utun, iface_cfg, peers_cfg)` (consumes `ValidatedConfig`)
  5. Returns `RunningTunnel` with `engine`, `cleanup`, `iface`, `mtu`.
  On any failure it rolls back routes/DNS and drops/closes the utun.
- `cmd_run(args)`:
  - parses `<conf-path> [--skip-dns] [--skip-routes]`
  - `load_and_validate(&conf_path)` reads the file, validates, and **wipes the
    raw config text immediately** (`wipe_string(&mut text)`).
  - starts one tunnel, then loops printing `status ...` every ~2 s in twenty
    100 ms slices checking `STOP`; calls `tunnel.stop()` at exit.
- `cmd_serve(args)`:
  - requires root (`geteuid() == 0`), replays `journal::recover_at_startup()`,
    binds/owns the Unix socket, spawns a thread per client via `handle_client`.
  - `HelperState { state: TunnelState, tunnel: Option<RunningTunnel>, iface: Option<String> }`
    with `TunnelState::{Disconnected, Connecting, Connected}`.
  - `handle_connect()` decodes `config_b64`, validates, **wipes the config text**,
    applies optional `allowed_ips` override, computes `apply_dns`, locks
    `HelperState`, sets `Connecting`, starts tunnel, then sets `Connected` and
    stores `RunningTunnel` + `iface`. `skip_routes` is always `false` in serve.
  - `disconnect` calls `HelperState::disconnect()`, which takes/drops
    `RunningTunnel` and resets state/iface.
  - accept loop is non-blocking and sleeps 50 ms on `WouldBlock`.
- `netcfg::configure` consults the live default route via `/sbin/route -n get
  default` and current network service; `DnsGuard::apply_for_interface` captures
  the current DNS servers before setting tunnel DNS and restores them on cleanup.
- `netcfg::add_endpoint_host_route` currently returns
  `ErrorKind::Unsupported` for IPv6 endpoints (separate known gap A). Wake
  reconnect for an IPv6-endpoint profile will therefore fail until that fix
  lands; no extra power work is needed for it.
- `journal` stores only ifname, route deletion argv, and original DNS snapshot
  (no config/keys). `write_journal` overwrites the fixed journal path.
- `/tmp` probes and `cargo test --offline` in `utun-proto` were run; all 47
  existing tests pass (10 lib/unit + 20 config + 8 IPC + 9 journal tests).

### 1.2 Why sleep/wake currently fails

After system sleep the OS may tear down/reset routes and DNS, invalidate the
utun/NAT/UDP state, change the default interface/gateway, and/or renumber
network services. The helper has no power notification registration, so it
never stops/restarts the tunnel, never restores/relocks routes/DNS, and keeps
reporting stale `Connected` state with stale stats.

---

## 2. Verified IOKit / CoreFoundation API (local SDK headers)

Headers inspected in the active SDK:

- `System/Library/Frameworks/IOKit.framework/Headers/pwr_mgt/IOPMLib.h`
  (`IORegisterForSystemPower`, `IODeregisterForSystemPower`,
  `IOAllowPowerChange`, `IOCancelPowerChange`, `IONotificationPortDestroy`)
- `System/Library/Frameworks/IOKit.framework/Headers/IOKitLib.h`
  (`IOServiceInterestCallback`, `IONotificationPortRef`,
  `IONotificationPortGetRunLoopSource`, `IOServiceClose`)
- `System/Library/Frameworks/IOKit.framework/Headers/IOMessage.h`
  (message constants; **there is no `IOMessage.h` or `IOPowerManagement.h`
  under `pwr_mgt/` on this SDK** — `IOMessage.h` is directly under
  `IOKit.framework/Headers/`, and no `IOPowerManagement.h` exists in this SDK;
  the sleep/wake constants used here are all in `IOMessage.h`)
- `System/Library/Frameworks/CoreFoundation.framework/Headers/CFRunLoop.h`
  (`CFRunLoopGetCurrent`, `CFRunLoopAddSource`, `CFRunLoopRunInMode`,
  `kCFRunLoopDefaultMode`)
- `System/Library/Frameworks/IOKit.framework/Headers/IOReturn.h`
  (`sys_iokit = err_system(0x38)`, `sub_iokit_common = err_sub(0)`)
- `System/Library/Frameworks/IOKit.framework/Headers/IOTypes.h` / Mach types:
  `io_connect_t`, `io_object_t`, `io_service_t` are 32-bit Mach ports
  (`uint32_t`); `intptr_t` is 64-bit on arm64.

### 2.1 Exact C declarations from the headers

```c
typedef struct IONotificationPort * IONotificationPortRef;

typedef void
(*IOServiceInterestCallback)(
    void *          refcon,
    io_service_t    service,
    uint32_t        messageType,
    void *          messageArgument );

io_connect_t IORegisterForSystemPower(
    void * refcon,
    IONotificationPortRef * thePortRef,
    IOServiceInterestCallback callback,
    io_object_t * notifier );

IOReturn IODeregisterForSystemPower(io_object_t * notifier);

IOReturn IOAllowPowerChange(
    io_connect_t kernelPort,
    intptr_t notificationID );

CFRunLoopSourceRef IONotificationPortGetRunLoopSource(
    IONotificationPortRef notify );

void IONotificationPortDestroy(IONotificationPortRef notify);

// IOKitLib.h / IOObject.h
IOReturn IOServiceClose(io_connect_t connect);

// CoreFoundation/CFRunLoop.h
CFRunLoopRef CFRunLoopGetCurrent(void);
void CFRunLoopAddSource(CFRunLoopRef rl,
                        CFRunLoopSourceRef source,
                        CFRunLoopMode mode);
CFRunLoopRunResult CFRunLoopRunInMode(CFRunLoopMode mode,
                                      CFTimeInterval seconds,
                                      Boolean returnAfterSourceHandled);
CF_EXPORT const CFRunLoopMode kCFRunLoopDefaultMode;
```

Notes:

- `IOReturn` is `kern_return_t` (`int32_t`); `kIOReturnSuccess == 0`.
- `IORegisterForSystemPower` returns an `io_connect_t` session for
  `IOPMrootDomain` (0 / `IO_OBJECT_NULL` on failure).
- Caller owns the returned notifier and notification port:
  deregister via `IODeregisterForSystemPower(&notifier)` **first**, then
  `IONotificationPortDestroy(port)` (the port destroys its run-loop source),
  then `IOServiceClose(root_port)` after deregistration.
- `IONotificationPortGetRunLoopSource` returns a borrowed `CFRunLoopSourceRef`
  (do not release it; destroy the port).
- `IOServiceInterestCallback`'s fourth argument is `void *messageArgument`.
  For system sleep/wake notifications, `IOPMLib.h`/`IOPMrootDomain` pass the
  notification ID encoded in the pointer-sized argument. It must be treated as
  an integer, not dereferenced: cast `messageArgument as isize` (C:
  `(intptr_t)messageArgument`, or `(long)messageArgument` on LP64) and pass it
  to `IOAllowPowerChange`.

### 2.2 Exact message constants (verified with a C probe)

From `IOMessage.h`:
`#define iokit_common_msg(message) (UInt32)(sys_iokit|sub_iokit_common|message)`,
with `sys_iokit = err_system(0x38) = 0xe0000000`, `sub_iokit_common = 0`.
A C probe compiled against the SDK and run on this arm64 host printed:

```text
kIOMessageCanSystemSleep=0xe0000270
kIOMessageSystemWillSleep=0xe0000280
kIOMessageSystemWillNotSleep=0xe0000290
kIOMessageSystemWillPowerOn=0xe0000320
kIOMessageSystemHasPoweredOn=0xe0000300
sizeof(intptr_t)=8 sizeof(io_connect_t)=4 sizeof(io_object_t)=4
```

Rust constants to use:

```rust
pub const K_IOMESSAGE_CAN_SYSTEM_SLEEP: u32       = 0xe000_0270;
pub const K_IOMESSAGE_SYSTEM_WILL_SLEEP: u32      = 0xe000_0280;
pub const K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP: u32  = 0xe000_0290;
pub const K_IOMESSAGE_SYSTEM_HAS_POWERED_ON: u32  = 0xe000_0300;
pub const K_IOMESSAGE_SYSTEM_WILL_POWER_ON: u32   = 0xe000_0320;
```

### 2.3 Required acknowledgement rules (from `IOPMLib.h`)

| Message | Numeric | Acknowledge? | Action |
|---|---:|---|---|
| `kIOMessageCanSystemSleep` | `0xe0000270` | **Yes** (`IOAllowPowerChange`) | We never veto idle sleep: ack immediately, no reconnect. |
| `kIOMessageSystemWillNotSleep` | `0xe0000290` | No | No action. |
| `kIOMessageSystemWillSleep` | `0xe0000280` | **Yes, immediately** (`IOAllowPowerChange(root_port, messageArgument as isize)`) | Ack first, then mark sleeping/notify main loop. Do not wait for main loop before acking (30 s sleep timeout otherwise). |
| `kIOMessageSystemWillPowerOn` | `0xe0000320` | No | Early wake, most hardware/network not ready; no I/O, no reconnect. |
| `kIOMessageSystemHasPoweredOn` | `0xe0000300` | No | Wake complete; notify main loop to reconnect. |

Do **not** call `IOAllowPowerChange` for `WillPowerOn`,
`HasPoweredOn`, or `WillNotSleep` (header explicitly says only
`CanSystemSleep` and `WillSleep`). Returning from the callback is sufficient for
the others.

---

## 3. Linking / dependency findings

### 3.1 Recommended: raw FFI, zero new crates

A single module can declare the framework links directly:

```rust
#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        the_port_ref: *mut IONotificationPortRef,
        callback: IOServiceInterestCallback,
        notifier: *mut io_object_t,
    ) -> io_connect_t;
    fn IODeregisterForSystemPower(notifier: *mut io_object_t) -> IOReturn;
    fn IOAllowPowerChange(kernel_port: io_connect_t, notification_id: isize) -> IOReturn;
    fn IONotificationPortGetRunLoopSource(notify: IONotificationPortRef) -> CFRunLoopSourceRef;
    fn IONotificationPortDestroy(notify: IONotificationPortRef);
    fn IOServiceClose(connect: io_connect_t) -> IOReturn;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFRunLoopMode);
    fn CFRunLoopRunInMode(mode: CFRunLoopMode, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFRunLoopMode);
    static kCFRunLoopDefaultMode: CFRunLoopMode;
}
```

No `build.rs` is needed; rustc/Cargo links both system frameworks. This avoids
lockfile/dependency churn entirely.

### 3.2 Verified throwaway build in `/tmp`

A minimal `/tmp/power_ffi_probe` crate containing the exact type aliases,
constants, callback, and all nine extern functions above built successfully
with `cargo build --offline` on arm64:

```text
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.21s
```

`otool -L` on the binary shows:

```text
/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit
/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation
/usr/lib/libSystem.B.dylib
```

`nm -u` confirms resolved references to `_IORegisterForSystemPower`,
`_IODeregisterForSystemPower`, `_IOAllowPowerChange`,
`_IONotificationPortGetRunLoopSource`, `_IONotificationPortDestroy`,
`_IOServiceClose`, `_CFRunLoopGetCurrent`, `_CFRunLoopAddSource`,
`_CFRunLoopRunInMode`, `_kCFRunLoopDefaultMode`.

Type details verified by compiling: `io_connect_t`/`io_object_t`/`io_service_t`
= `u32` (`c_uint`), `IOReturn`/`CFRunLoopRunResult` = `i32`, `Boolean` = `u8`,
`CFRunLoopMode`/`CFRunLoopRef`/`CFRunLoopSourceRef`/`CFStringRef` opaque
pointers, `IOAllowPowerChange` id = `isize`.

### 3.3 Optional crates in cache (not preferred, but available offline)

- `core-foundation = "0.10"` (0.10.1): present in `~/.cargo/registry` cache and
  in `app/Cargo.lock`, **not** in `utun-proto/Cargo.lock` or `vendor/`. A
  throwaway `/tmp/cf_probe` with `core-foundation = "0.10"` compiled with
  `cargo build --offline`, linking CoreFoundation.
- `objc2-core-foundation = "0.3"` (0.3.2): cached and in `app/Cargo.lock`; a
  throwaway `/tmp/objcf_probe` compiled offline, but pulls in
  `objc2`, `objc2-encode`, `block2`, `dispatch2`, `bitflags`.
- `core-foundation-sys = "0.8.7"` is already in `utun-proto/Cargo.lock`
  transitively via `chrono`/`iana-time-zone`, but is not a direct dependency
  and still would not provide IOKit bindings.

Recommendation: use raw FFI in a small `utun-proto/src/power.rs` module. If the
implementer prefers `core-foundation` 0.10 for `CFRunLoop` wrappers, it works
offline, but IOKit must still be declared by hand, so raw FFI is fewer moving
parts. `utun-proto` is macOS-only today (`utun.rs`/`netcfg.rs` already use
Darwin-specific libc structs); guard the module with `#[cfg(target_os = "macos")]`
if desired for portability.

---

## 4. Proposed implementation design

### 4.1 File/module changes

| File | Change |
|---|---|
| `utun-proto/src/power.rs` (new) | IOKit/CoreFoundation FFI declarations, numeric constants, `IOServiceInterestCallback` trampoline, `PowerBridge` (event state + immediate `IOAllowPowerChange`), `PowerMonitor` thread spawn/stop, `PowerEvent` constants. |
| `utun-proto/src/reconnect.rs` (new) | `SecretConfig` (raw config text with volatile zeroization on `Drop`), `TunnelOptions` (non-secret flags/allowed_ips/profile_name), pure `ReconnectPolicy`/`ReconnectMachine` with injected sleeper, unit tests (no real sleep). |
| `utun-proto/src/lib.rs` | `pub mod power; pub mod reconnect;` (or keep `SecretConfig` in `config.rs`; either is fine). |
| `utun-proto/src/bin/utun-helper.rs` | Integrate `PowerMonitor` in both `cmd_run` and `cmd_serve`; store `ActiveSession { secret: SecretConfig, options: TunnelOptions }` in `HelperState` only while tunnel active/reconnecting; add generation counter for reconnect cancellation; add shared `handle_wake_reconnect()`; do not hold `HelperState` lock across backoff sleeps; stop/join monitor on shutdown; log only generic status. |
| `utun-proto/src/netcfg.rs` / `engine.rs` / `journal.rs` | No required API changes for power; see journal/DNS caveats in §4.9. IPv6 endpoint exclusion is separate gap A. |
| `utun-proto/src/ipc.rs` | Header comment only if internal `Reconnecting` is exposed; see wire compatibility in §4.6 (recommended wire state `"connecting"`). |
| `helper/launchd/dev.amneziars.helper.plist` | No change needed. `IORegisterForSystemPower` works for the root LaunchDaemon without new entitlements; `KeepAlive=true` already present. |

### 4.2 `power.rs`: FFI types and callback

```rust
#![cfg(target_os = "macos")]
use std::ffi::c_void;
use std::os::raw::{c_int, c_uint};

pub type IoConnect = c_uint;        // io_connect_t / mach_port_t
pub type IoObject = c_uint;         // io_object_t / io_service_t
pub type IoReturn = c_int;          // IOReturn / kern_return_t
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

pub const KCFRUNLOOP_RUN_FINISHED: i32 = 1;
pub const KCFRUNLOOP_RUN_STOPPED: i32 = 2;
pub const KCFRUNLOOP_RUN_TIMED_OUT: i32 = 3;
```

Callback must be panic-free, allocation-free, and non-blocking. Ack sleep
**before** notifying the main loop:

```rust
extern "C" fn power_callback(
    refcon: *mut c_void,
    _service: IoObject,
    message_type: u32,
    message_argument: *mut c_void,
) {
    if refcon.is_null() {
        return;
    }
    // SAFETY: refcon is the live PowerBridge passed to IORegisterForSystemPower;
    // it outlives the notification registration (see spawn_power_monitor).
    let bridge = unsafe { &*(refcon as *const PowerBridge) };
    match message_type {
        K_IOMESSAGE_CAN_SYSTEM_SLEEP => {
            // Must ack; we never veto idle sleep.
            let root = bridge.root_port();
            if root != 0 {
                unsafe { let _ = IOAllowPowerChange(root, message_argument as isize); }
            }
        }
        K_IOMESSAGE_SYSTEM_WILL_SLEEP => {
            // Ack immediately, before touching any lock/main loop.
            let root = bridge.root_port();
            if root != 0 {
                unsafe { let _ = IOAllowPowerChange(root, message_argument as isize); }
            }
            bridge.note_will_sleep(); // short mutex + condvar notify
        }
        K_IOMESSAGE_SYSTEM_HAS_POWERED_ON => {
            // Do NOT call IOAllowPowerChange here.
            bridge.note_has_powered_on();
        }
        K_IOMESSAGE_SYSTEM_WILL_POWER_ON
        | K_IOMESSAGE_SYSTEM_WILL_NOT_SLEEP => {
            // Do NOT acknowledge; no action.
        }
        _ => {}
    }
}
```

`PowerBridge` (shared between power thread, main loop, and optionally run-mode
status loop):

```rust
#[derive(Default)]
struct PowerState {
    sleeping: bool,
    wake_pending: bool,
    sleep_count: u64,
    wake_count: u64,
}

pub struct PowerBridge {
    root_port: AtomicU32,
    state: Mutex<PowerState>,
    cv: Condvar,
}

impl PowerBridge {
    pub fn new() -> Self { /* root_port=0, state default */ }

    fn root_port(&self) -> IoConnect {
        self.root_port.load(Ordering::Acquire)
    }

    fn note_will_sleep(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.sleeping = true;
        s.sleep_count = s.sleep_count.wrapping_add(1);
        self.cv.notify_all();
    }

    fn note_has_powered_on(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.sleeping = false;
        s.wake_pending = true;
        s.wake_count = s.wake_count.wrapping_add(1);
        self.cv.notify_all();
    }

    /// Main loops call this each iteration; drains the coalesced wake flag.
    pub fn take_wake_pending(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut s.wake_pending, false)
    }

    pub fn is_sleeping(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).sleeping
    }

    /// Wait up to `timeout` or until a power event arrives (usable instead of sleep).
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (s, _) = self.cv.wait_timeout(s, timeout).unwrap_or_else(|e| e.into_inner());
        s.wake_pending
    }
}
```

Use `unwrap_or_else(|e| e.into_inner())` for poisoning (no panic in callback
path). `root_port` is stored after `IORegisterForSystemPower` returns and before
the run loop starts; since callbacks are delivered through the notification
port's run-loop source on this same thread, no callback can fire before the
run loop runs. (If ever moving to `IONotificationPortSetDispatchQueue`, use an
`OnceLock`/ready flag instead.)

### 4.3 Dedicated power thread and CFRunLoop

```rust
pub struct PowerMonitor {
    bridge: Arc<PowerBridge>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

pub fn spawn_power_monitor() -> io::Result<PowerMonitor> {
    let bridge = Arc::new(PowerBridge::new());
    let stop = Arc::new(AtomicBool::new(false));
    let thread_bridge = Arc::clone(&bridge);
    let thread_stop = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("power-monitor".into())
        .spawn(move || power_thread_main(thread_bridge, thread_stop))?;
    Ok(PowerMonitor { bridge, stop, join: Some(join) })
}

fn power_thread_main(bridge: Arc<PowerBridge>, stop: Arc<AtomicBool>) {
    // `bridge` owns the refcon allocation and is kept alive until after
    // deregister/destroy/close below.
    let refcon = Arc::as_ptr(&bridge) as *mut c_void;
    let mut port: IonotificationPortRef = std::ptr::null_mut();
    let mut notifier: IoObject = 0;

    let root = unsafe {
        IORegisterForSystemPower(refcon, &mut port, power_callback, &mut notifier)
    };
    if root == 0 || port.is_null() {
        eprintln!("helper: power notifications unavailable");
        return; // helper keeps working, just no automatic wake recovery
    }
    bridge.root_port.store(root, Ordering::Release);

    let source = unsafe { IONotificationPortGetRunLoopSource(port) };
    let run_loop = unsafe { CFRunLoopGetCurrent() };
    unsafe {
        CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
    }

    // Equivalent to CFRunLoopRun(), but with a 0.5 s timeout so the thread can
    // observe shutdown without relying on cross-thread CFRunLoopStop semantics.
    while !stop.load(Ordering::SeqCst) {
        let rc = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, 0) };
        if rc == KCFRUNLOOP_RUN_FINISHED || rc == KCFRUNLOOP_RUN_STOPPED {
            break;
        }
        // rc == KCFRUNLOOP_RUN_TIMED_OUT (or HANDLED_SOURCE) -> loop
    }

    unsafe {
        let _ = IODeregisterForSystemPower(&mut notifier);
        CFRunLoopRemoveSource(run_loop, source, kCFRunLoopDefaultMode);
        IONotificationPortDestroy(port);
        let _ = IOServiceClose(root);
    }
    // `bridge` drops here, after callbacks can no longer run.
}

impl PowerMonitor {
    pub fn bridge(&self) -> Arc<PowerBridge> { Arc::clone(&self.bridge) }

    /// Call from main shutdown; does not block on network/tunnel work.
    pub fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.bridge.cv.notify_all(); // wake wait_timeout() in main loop if needed
        if let Some(join) = self.join.take() {
            let _ = join.join(); // at most ~0.5 s with run-loop timeout
        }
    }
}
```

Notes:

- `Arc::as_ptr(&bridge)` is stable for the whole thread closure; the closure
  keeps the `Arc` alive through the run loop, and cleanup runs before drop.
- `CFRunLoopRun()` (the requested form) also works; the `CFRunLoopRunInMode`
  timeout form is recommended for clean SIGTERM shutdown because it avoids
  needing to wake/stop the run loop from another thread. Do not call
  `CFRunLoopStop` concurrently without checking thread-safety; the timeout loop
  is unambiguous. If using `CFRunLoopRun()` instead, call `CFRunLoopStop` +
  `CFRunLoopWakeUp` only from the power thread (e.g. a self-pipe/source) or let
  launchd kill the process on exit.
- `PowerMonitor::stop_and_join` must be called after the signal handler sets
  `STOP`; its `join` can take up to ~0.5 s, acceptable for launchd
  `ExitTimeOut=10`.

### 4.4 Secure config storage while active

New `SecretConfig` (in `reconnect.rs` or `config.rs`):

```rust
use std::fmt;

/// Raw validated config text kept only while a tunnel session is active.
/// No Clone/Debug contents; volatile zeroization on Drop.
pub struct SecretConfig {
    text: String,
}

impl SecretConfig {
    pub fn new(text: String) -> Self { Self { text } }
    pub fn expose(&self) -> &str { &self.text }

    /// Volatile-zero all live bytes while keeping length (testable helper).
    fn zeroize_bytes(&mut self) {
        // SAFETY: bytes are initialized UTF-8; overwrite with zeros only.
        let bytes = unsafe { self.text.as_bytes_mut() };
        for b in bytes {
            unsafe { std::ptr::write_volatile(b, 0); }
        }
    }
}

impl Drop for SecretConfig {
    fn drop(&mut self) {
        self.zeroize_bytes();
        self.text.clear();
    }
}

impl fmt::Debug for SecretConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretConfig(<redacted>)")
    }
}
```

Rules to enforce in the helper refactor:

- Move the decoded UTF-8 `String` into `SecretConfig` immediately after decode
  (serve) or file read (run). Do not keep a second copy. On every error path the
  wrapper is dropped and wipes itself.
- Validate by borrowing: `config::validate_conf_named(secret.expose(), profile_name)`.
  `ValidatedConfig` consumes into `start_tunnel`; the raw text stays in
  `SecretConfig` only for wake revalidation.
- Store `SecretConfig` **only** in an `ActiveSession` while state is active
  (`Connected`, or while `Connecting`/reconnecting after a wake). On
  `disconnect`, successful stop, final reconnect failure, or SIGTERM, take/drop
  `ActiveSession` so Drop wipes the text.
- Never format/log `SecretConfig`; never log `validate_conf` values; the existing
  `wiped` base64/decoded buffers continue to be wiped on error paths.
- Limitation to note: `ValidatedConfig`/engine `InterfaceConfig` still hold key
  material without a custom zeroizing Drop; this task's requirement is raw
  config text zeroization. Optional follow-up: zeroize parsed key arrays in
  `InterfaceConfig`/`PeerConfig` on drop if the engine type permits.

Options needed for replay:

```rust
/// Non-secret options required to reproduce start_tunnel() after wake.
pub struct TunnelOptions {
    pub apply_dns: bool,
    pub skip_routes: bool,
    pub allowed_ips: Option<Vec<String>>,
    pub profile_name: Option<String>, // sanitized for validate_conf_named summary
}

pub struct ActiveSession {
    pub secret: SecretConfig,
    pub options: TunnelOptions,
}
```

Mapping from current call sites:

- `cmd_run`: `apply_dns = !skip_dns`, `skip_routes = skip_routes`,
  `allowed_ips = None`, `profile_name` = existing sanitized filename mapping.
  Change `load_and_validate` so it returns `(SecretConfig, ValidatedConfig)` (or
  load text first, wrap, validate borrowed) instead of wiping text before start.
- `cmd_serve` `handle_connect`: `apply_dns = req.effective_apply_dns()`,
  `skip_routes = false`, `allowed_ips = req.allowed_ips.clone()`, `profile_name =
  None`. Wrap decoded text in `SecretConfig`; validate; apply override; keep
  wrapper + options in `ActiveSession` on success. Ensure the wrapper is
  created before validation so errors still wipe.

On wake, revalidation replays:

```rust
let validated = config::validate_conf_named(
    session.secret.expose(),
    session.options.profile_name.clone(),
)?; // validation failure is terminal, generic log only
let mut valid = validated;
if let Some(list) = session.options.allowed_ips.as_deref() {
    valid.apply_allowed_ips_override(list)?; // reapply IPC override
}
let tunnel = start_tunnel(
    valid,
    session.options.apply_dns,
    session.options.skip_routes,
)?;
```

### 4.5 `HelperState` changes and wire status compatibility

Current `TunnelState::{Disconnected, Connecting, Connected}` maps directly to
IPC `state` strings. The app (`app/src/helper.rs`) stores `state: String`, and
`app/src/main.rs:552` treats only `"connected"` and `"connecting"` as active:

```rust
HelperConn::Ok(status) if status.state == "connected" || status.state == "connecting" => ...
```

Because `app/` is not assigned/touched here, **do not introduce a new wire
state string** unless app is updated. Recommended internal model:

```rust
enum TunnelState {
    Disconnected,
    Connecting,   // includes wake reconnect; wire state = "connecting"
    Connected,
}

struct HelperState {
    state: TunnelState,
    tunnel: Option<RunningTunnel>,
    session: Option<ActiveSession>, // only while active/reconnecting
    iface: Option<String>,
    generation: u64, // bumped on disconnect/new connect to cancel stale reconnect
    sleeping: bool,  // optional status/debug; not exposed in wire protocol
}
```

Add a `#[derive(Clone, Copy,...)]` internal `reconnecting: bool` only if needed;
`state == Connecting` while `iface == None` correctly reports reconnect in
progress. `status` returns `"connecting"`, `iface: null`, stats zeros/-1 during
reconnect; after success it returns `"connected"` with the new `iface`; after
failure it returns `"disconnected"`. This is both truthful and wire-compatible
with the existing app.

`HelperState::disconnect()` must:

```rust
fn disconnect(&mut self) {
    self.generation = self.generation.wrapping_add(1); // cancels in-flight reconnect
    if let Some(mut tunnel) = self.tunnel.take() {
        tunnel.stop();
    }
    self.session = None; // SecretConfig dropped -> zeroized
    self.iface = None;
    self.state = TunnelState::Disconnected;
}
```

Also bump `generation` / assign on new `connect` success path to invalidate any
old reconnect context. `tunnel` stop may run route/DNS commands; if `disconnect`
is called from a client thread, avoid holding `HelperState` lock across long
cleanup where possible; at minimum keep current behavior (it already holds the
lock across `start_tunnel`), but reconstruction below avoids holding during
backoff sleeps.

### 4.6 Main-loop integration (both modes)

Both `cmd_run` and `cmd_serve` should create `PowerMonitor` after setup and
before entering their main loop:

```rust
let mut power = match power::spawn_power_monitor() {
    Ok(p) => Some(p),
    Err(e) => {
        eprintln!("helper: power monitor start failed: {e}");
        None
    }
};
let bridge = power.as_ref().map(|p| p.bridge());
```

If registration fails, log generic `helper: power notifications unavailable`
and continue normally (no crash, no behavior regression).

**Serve loop** (replace raw 50 ms sleep with bridge wait):

```rust
while !STOP.load(Ordering::SeqCst) {
    if let Some(b) = &bridge {
        if b.take_wake_pending() {
            handle_wake_reconnect(&state, &STOP); // shared state machine
        }
    }
    match listener.accept() {
        Ok((stream, _)) => { /* spawn handle_client as today */ }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            if let Some(b) = &bridge {
                if b.wait_timeout(Duration::from_millis(50)) {
                    // loop drains take_wake_pending() next iteration
                }
            } else {
                thread::sleep(Duration::from_millis(50));
            }
        }
        // Interrupted/error arms as today
    }
}
// Clean shutdown:
{
    let mut guard = lock_state(&state);
    guard.disconnect(); // drops session -> wipes config
}
if let Some(mut p) = power.take() { p.stop_and_join(); }
// remove socket etc.
```

**Run loop**: keep a `HelperState` (wrapped in `Mutex`/`Arc` or local state) with
the active `RunningTunnel` + `ActiveSession`, and use the same
`handle_wake_reconnect` function. Poll/print status every ~200 ms (or use
`bridge.wait_timeout(200ms)`) and drain wake events; current 2 s status interval
in twenty 100 ms slices should be reduced or checked inside the slice loop so
wake handling is not delayed by up to 2 s. On STOP mid-reconnect, abort,
`guard.disconnect()` (wipes config, stops any tunnel), stop/join power monitor,
print `stopped iface=...` when applicable, return appropriate exit code.

Duplicate/coalesced events: `take_wake_pending()` drains a single bool, so
multiple `HasPoweredOn` messages collapse. `handle_wake_reconnect` ignores wake
events unless `state == Connected` and `session.is_some()`; if already
`Connecting`, ignore. If a second wake arrives during reconnect, either ignore
or re-arm after current attempt finishes; simplest safe policy is ignore while
not `Connected` (a new sleep/wake cycle will set the flag again after success).

### 4.7 Wake reconnect flow (shared by serve and run)

Fast paths: on `SystemWillSleep`, only ack + set `sleeping`; do **not** block
the power callback or main loop. On `SystemHasPoweredOn`, call the flow below.
Do not stop/cleanup at `WillSleep` (per task spec; wake cleanup handles stale
post-sleep state; kernel/network may already have torn down interface).

Proposed shared function signature:

```rust
fn handle_wake_reconnect(
    state: &Arc<Mutex<HelperState>>,
    stop: &AtomicBool,
) -> ReconnectOutcome
```

Step-by-step:

1. **Claim session** under `HelperState` lock:
   - If `guard.state != Connected` or `guard.session.is_none()`: return
     `Ignored` (log nothing or generic debug).
   - `let generation = guard.generation;`
   - `let tunnel = guard.tunnel.take();` (move current `RunningTunnel` out)
   - `let session = guard.session.take();` (move `ActiveSession` out; still in
     memory during reconnect, not dropped yet)
   - `guard.iface = None;`
   - `guard.state = Connecting;` (wire `"connecting"`)
   - Release lock. Log generic: `helper: wake detected; reconnecting`.
2. **Stop old tunnel** (outside lock): `if let Some(mut t) = tunnel { t.stop();
   }` (or let `Drop` do it). This calls `engine.stop()` (node shutdown + close
   utun fd) then `NetCleanup::cleanup()` (delete routes reverse, restore DNS),
   and removes journal if cleanup was fully successful. Stop errors should be
   logged only as a generic count/category (no command stderr, no route argv,
   no config); see §4.9 for DNS/journal caveats.
3. **Retry loop with backoff** using `ReconnectPolicy` delays `[1s, 3s, 5s]`:
   - Wait before attempt 1 is 1 s (satisfies ~1–2 s network settle), then 3 s
     before attempt 2 if needed, then 5 s before attempt 3 if needed. Sleep is
     interruptible in 50 ms chunks checking:
     - `stop.load(Ordering::SeqCst)` (SIGTERM/SIGINT) -> stop path,
     - cancellation: lock state briefly and check `guard.generation ==
       generation && guard.state == Connecting` (IPC `disconnect` increments
       generation and sets `Disconnected`). If cancelled, drop `session` (wipes
       secret), return `Cancelled`; state was already set to `Disconnected` by
       disconnect.
   - After sleep, if STOP/cancelled abort as above.
   - Re-check generation under lock briefly before starting; if stale abort.
   - **Revalidate** stored raw text from `session.secret.expose()` with
     `validate_conf_named(..., session.options.profile_name.clone())`; reapply
     `allowed_ips` override (if `Some`). Validation/override error is terminal
     (do not retry; config cannot have changed): generic log
     `helper: wake reconnect failed`, finalize to `Disconnected`, drop session.
   - Call `start_tunnel(valid, session.options.apply_dns,
     session.options.skip_routes)`.
   - On **success**:
     - Re-lock state; if `STOP` set or `generation` changed (disconnect raced
       while starting): release lock, immediately `tunnel.stop()`, drop session
       (wipes secret), return `Stopped`/`Cancelled`. Do not overwrite the newer
       disconnected state.
     - Otherwise install `guard.tunnel = Some(tunnel)`,
       `guard.session = Some(session)`, `guard.iface = Some(iface.clone())`,
       `guard.state = Connected`, release lock; generic log
       `helper: wake reconnect succeeded iface={iface}` (no config/endpoint);
       return `Connected`.
   - On **failure** (start_tunnel returns Err; `start_tunnel` already rolled
     back routes/DNS and closed utun): generic log
     `helper: wake reconnect attempt {i}/3 failed` **without** printing the
     `Err` string (route/DNS command errors may include endpoint/gateway/argv;
     requirement says generic status only). Continue to next policy delay.
4. **Exhausted attempts**:
   - Lock state; if generation still matches, `guard.tunnel = None; guard.iface
     = None; guard.state = Disconnected;` (do not resurrect old session).
   - Drop local `session` -> raw config text zeroized.
   - Generic log `helper: wake reconnect failed; disconnected`.
   - Serve mode: stay alive, accept future IPC `connect` normally. Run mode:
     print `status state=disconnected ...` and exit 1 (or return error from loop)
     after clean `tunnel.stop()`/power monitor stop.
5. **SIGTERM/SIGINT during reconnect**:
   - `STOP` is checked during every 50 ms sleep slice, before revalidation, and
     after `start_tunnel`. If set while a `start_tunnel` is in progress, await
     its return (route commands are bounded), then immediately stop the new
     tunnel if successful and drop session; main shutdown path also calls
     `guard.disconnect()` (idempotent) and `power.stop_and_join()`.
   - Never keep retrying after `STOP`; drop local `ActiveSession` so secret
     text is wiped before exit.
   - `RunningTunnel::stop` / `Drop` and `NetCleanup::Drop` are idempotent via
     `Option::take()`; safe to call from both reconnect abort and main shutdown.

### 4.8 Logging policy for wake path

Only fixed/generic strings and non-secret counters/iface names:

- `helper: wake detected; reconnecting`
- `helper: wake reconnect attempt=1/3` (or failure count)
- `helper: wake reconnect succeeded iface=utunN`
- `helper: wake reconnect failed; disconnected`
- `helper: system will sleep`
- `helper: power notifications unavailable`

Never log: raw config, base64, keys/PSK/header protection key, parsed config
values, validation errors containing values, full route commands / command
stderr, or endpoint/gateway details from wake errors. `ConfigSummary` (which
includes endpoint) should not be printed by wake code; only the existing
startup/run `config ok` behavior remains untouched.

### 4.9 Lifecycle / journal / DNS edge cases to handle carefully

- **Stop order is already correct**: `engine.stop()` closes utun immediately,
  then `NetCleanup::cleanup()` deletes routes in reverse and restores DNS, then
  removes journal only if cleanup had zero errors. `NetCleanup::Drop` also calls
  `cleanup()`, but `RunningTunnel::stop` takes/clears the `Option`, so no double
  cleanup.
- **Post-wake cleanup failures**: immediately after wake, `/sbin/route` and
  `/usr/sbin/networksetup` may fail because network/configd is not ready.
  `NetCleanup::cleanup()` consumes `dns` (`dns.take()`) before restore, so a
  failed DNS restore cannot be retried by calling `cleanup()` again. The
  journal retains the DNS original state only when cleanup returned errors, but
  `start_tunnel()` then writes a new journal, **overwriting** the old one. If
  DNS restore failed and we then start the new tunnel, `DnsGuard::
  apply_for_interface` could capture the tunnel DNS as the "original" DNS and
  restore that on disconnect. Recommended for implementation: keep the old
  cleanup snapshot/journal before overwrite; if cleanup had errors, either
  replay old DNS/route cleanup after the 1 s settle (using `journal::
  replay_journal_with`/`NetCleanupSnapshot`) before `start_tunnel`, or merge old
  cleanup entries into the new journal and avoid applying new DNS until old DNS
  was restored. At minimum log only a generic cleanup failure count on wake.
- **Retry covers route/DNS readiness**: if `netcfg::configure` fails because
  no default route yet (e.g. Wi-Fi still associating), `start_tunnel` returns
  Err and rolls back; the 3 s / 5 s backoff retries should then succeed.
- **Interface name can change**: old utun is closed in step 2, new
  `Utun::create()` picks the next free `utunN`; status/iface must be updated to
  the new name (the app polls status, so it follows automatically).
- **IPv6 endpoint gap**: wake reconnect calls the same `start_tunnel`/
  `netcfg::configure`; an IPv6 endpoint currently fails at
  `add_endpoint_host_route` (`Unsupported`) and will exhaust retries. Once gap A
  lands, no power-specific changes are needed.
- **No sleep-time stop**: we ack `WillSleep` immediately and leave the tunnel
  in place until `HasPoweredOn`; if desired later, engine can be stopped at
  `WillSleep` in main loop for faster sleep, but task spec defines cleanup on
  wake. Never do network I/O or lock waits inside `WillPowerOn` callback.

---

## 5. Unit-testable extraction (no real sleep allowed)

Keep the retry policy and config wipe independent of IOKit/main loop so tests
need no root and no real sleep.

### 5.1 Pure reconnect policy with injected sleeper

In `utun-proto/src/reconnect.rs`:

```rust
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Succeeded,
    Failed,   // retryable start_tunnel failure
    Fatal,    // validation failure: stop immediately
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectResult {
    Succeeded(usize),
    Failed,       // exhausted retries or fatal
    Stopped,      // stop/cancel requested during wait
}

pub trait Sleeper {
    /// Sleep up to `dur` in interruptible slices; return false if `should_stop()`
    /// became true before completion (test doubles record without sleeping).
    fn sleep_interruptible(&mut self, dur: Duration, should_stop: &dyn Fn() -> bool) -> bool;
}

pub struct ReconnectPolicy {
    delays: Vec<Duration>, // wait before attempt i (0-based)
}

impl ReconnectPolicy {
    pub const DEFAULT_DELAYS: [Duration; 3] = [
        Duration::from_secs(1),
        Duration::from_secs(3),
        Duration::from_secs(5),
    ];

    pub fn new(delays: &[Duration]) -> Self {
        Self { delays: delays.to_vec() }
    }
    pub fn max_attempts(&self) -> usize { self.delays.len() }
    pub fn delay_before(&self, attempt_index: usize) -> Option<Duration> {
        self.delays.get(attempt_index).copied()
    }
}

/// Run attempts via closures so production can pass start_tunnel and tests can
/// pass a scripted fake. No real sleep is required in tests.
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
        let Some(delay) = policy.delay_before(i) else { break };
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
```

Test sketch (in `reconnect.rs` `#[cfg(test)]`, no real sleeping):

```rust
struct RecordingSleeper {
    slept: Vec<Duration>,
    stop_after: Option<usize>,
    calls: usize,
}
impl Sleeper for RecordingSleeper {
    fn sleep_interruptible(&mut self, dur: Duration, should_stop: &dyn Fn() -> bool) -> bool {
        self.slept.push(dur);
        self.calls += 1;
        if should_stop() { return false; }
        !self.stop_after.is_some_and(|n| self.calls >= n)
    }
}

#[test]
fn retries_use_1s_3s_5s_then_give_up() {
    let policy = ReconnectPolicy::new(&ReconnectPolicy::DEFAULT_DELAYS);
    let mut s = RecordingSleeper { slept: vec![], stop_after: None, calls: 0 };
    let mut attempts = Vec::new();
    let r = run_reconnect(&policy, &mut s, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Failed
    });
    assert_eq!(r, ReconnectResult::Failed);
    assert_eq!(s.slept, vec![Duration::from_secs(1), Duration::from_secs(3), Duration::from_secs(5)]);
    assert_eq!(attempts, vec![0, 1, 2]);
}

struct StopAfterOneSleep {
    slept: Vec<Duration>,
}
impl Sleeper for StopAfterOneSleep {
    fn sleep_interruptible(&mut self, dur: Duration, _stop: &dyn Fn() -> bool) -> bool {
        self.slept.push(dur);
        false // simulate stop/cancel observed during the first wait
    }
}

#[test]
fn stop_during_first_wait_aborts_without_attempt() {
    let policy = ReconnectPolicy::new(&ReconnectPolicy::DEFAULT_DELAYS);
    let mut s = StopAfterOneSleep { slept: vec![] };
    let mut attempts = Vec::new();
    let r = run_reconnect(&policy, &mut s, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Succeeded
    });
    assert_eq!(r, ReconnectResult::Stopped);
    assert_eq!(s.slept, vec![Duration::from_secs(1)]);
    assert!(attempts.is_empty());
}

#[test]
fn fatal_validation_failure_does_not_retry() {
    let policy = ReconnectPolicy::new(&ReconnectPolicy::DEFAULT_DELAYS);
    let mut s = RecordingSleeper { slept: vec![], stop_after: None, calls: 0 };
    let mut attempts = Vec::new();
    let r = run_reconnect(&policy, &mut s, &|| false, |i| {
        attempts.push(i);
        AttemptOutcome::Fatal
    });
    assert_eq!(r, ReconnectResult::Failed);
    assert_eq!(attempts, vec![0]);
    assert_eq!(s.slept, vec![Duration::from_secs(1)]);
}
```

The production `Sleeper` implementation uses 50 ms `thread::sleep` slices and
checks `should_stop()` plus the `HelperState` generation check between slices
(so SIGTERM and IPC `disconnect` abort reconnect promptly). `Fatal` maps from
validation/override failure and avoids pointless retries.

### 5.2 `SecretConfig` zeroization test

In `reconnect.rs` tests (same module can access private `text`):

```rust
#[test]
fn secret_config_zeroes_bytes_in_place() {
    let mut s = SecretConfig::new("PrivateKey = synthetic-test-material\n".to_string());
    assert!(!s.expose().is_empty());
    s.zeroize_bytes();
    assert!(s.text.as_bytes().iter().all(|&b| b == 0));
}

#[test]
fn secret_config_debug_redacted_and_drop_wipes() {
    let s = SecretConfig::new("PrivateKey = synthetic-test-material\n".to_string());
    assert!(!format!("{s:?}").contains("synthetic"));
    drop(s); // Drop -> zeroize_bytes() + clear(); safe: no read after drop
}
```

Also add tests that `ActiveSession` is `None` after `HelperState::disconnect()`
(using a synthetic config-only state, no `start_tunnel`) and that a failed
reconnect result leaves state `Disconnected`/`iface None`/`session None` in a
testable state-transition helper if the session logic is factored out. Do not
call `IORegisterForSystemPower` or any root/network command in unit tests.

---

## 6. Implementation checklist for the next phase

1. Add `utun-proto/src/power.rs` with FFI/constants/callback/`PowerBridge`/
   `PowerMonitor` (raw FFI, no new crate).
2. Add `utun-proto/src/reconnect.rs` with `SecretConfig`, `TunnelOptions`,
   `ReconnectPolicy`, `run_reconnect`, and tests (delays 1/3/5 s, stop/cancel,
   zeroize, redacted debug).
3. Wire `pub mod power; pub mod reconnect;` in `utun-proto/src/lib.rs`.
4. Refactor helper `load_and_validate` / `handle_connect` to retain
   `SecretConfig` + `TunnelOptions` in `ActiveSession` only while active; wipe
   on all error/disconnect/final-failure paths.
5. Add `generation` + session fields to `HelperState`; `disconnect()` wipes;
   `status` reports `"connecting"` with `iface: null` during reconnect and
   `"connected"` only after `start_tunnel` succeeds; no wire protocol change.
6. Start `PowerMonitor` in both `cmd_run` and `cmd_serve`; both loops poll/wait
   for `take_wake_pending()` and call shared `handle_wake_reconnect()`; both
   stop/join monitor on shutdown.
7. Implement reconnect: take old tunnel/session, stop jail cleanly (engine stop +
   route/DNS cleanup + utun close), wait interruptibly 1 s / 3 s / 5 s,
   revalidate stored config text + reapply `allowed_ips`, start with same
   `apply_dns`/`skip_routes`, handle generation cancellation and SIGTERM,
   generic logs only, update state/iface.
8. Address §4.9 journal/DNS restore failure risk (preserve/replay old cleanup
   or avoid capturing tunnel DNS as original before new apply).
9. Keep all existing tests passing; add only non-root synthetic tests for policy
   and zeroize; verify build/link with `cargo test --offline`.

### Suggested manual test once implemented (owner-run, not by agents)

- Start helper (as existing launchd or root test harness by owner), connect with
  synthetic profile; sleep/wake Mac; check `status` transitions
  `connected -> connecting -> connected` (new iface possible), routes/DNS
  restored and re-applied, stats reset until new handshake.
- Disconnect before sleep: wake must stay disconnected and not reconnect.
- SIGTERM during reconnect backoff: process exits cleanly, routes/DNS restored,
  no lingering utun/journal, config text wiped.
- IPv6 endpoint profile after gap A fix: wake reconnect succeeds.
