use std::ffi::CString;
use std::fs;
use std::io::{self, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use utun_proto::config::{self, ValidatedConfig};
use utun_proto::engine::{self, EngineHandle, EngineStats};
use utun_proto::ipc::{self, Request};
use utun_proto::journal;
use utun_proto::netcfg::{self, NetCleanup};
use utun_proto::power::{
    self, ActiveSession, AttemptOutcome, PowerEvent, PowerMonitor, ReconnectPolicy,
    ReconnectResult, SecretConfig, Sleeper, TunnelOptions,
};
use utun_proto::utun::Utun;
use utun_proto::{wipe_bytes, wipe_string};

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

struct RunningTunnel {
    engine: Option<EngineHandle>,
    cleanup: Option<NetCleanup>,
    iface: String,
    #[allow(dead_code)]
    mtu: u32,
}

impl RunningTunnel {
    fn stats(&self) -> EngineStats {
        self.engine
            .as_ref()
            .map(|e| e.stats())
            .unwrap_or(EngineStats {
                rx_bytes: 0,
                tx_bytes: 0,
                handshake_age_s: -1,
            })
    }

    fn stop(&mut self) -> bool {
        self.stop_with(true)
    }

    /// Stop engine and undo network config. Returns false when cleanup was
    /// incomplete (the journal is then retained for startup recovery).
    /// With `verbose=false` only generic messages are logged (wake path, where
    /// route/DNS stderr may contain endpoint/gateway metadata).
    fn stop_with(&mut self, verbose: bool) -> bool {
        if let Some(engine) = self.engine.take() {
            engine.stop();
        }
        let mut clean = true;
        if let Some(mut cleanup) = self.cleanup.take() {
            let errors = cleanup.cleanup();
            if errors.is_empty() {
                if let Err(e) = journal::remove_journal() {
                    eprintln!("journal: remove failed: {e}");
                }
            } else {
                clean = false;
                if verbose {
                    for err in errors {
                        eprintln!("cleanup: {err}");
                    }
                }
                eprintln!("cleanup: incomplete; journal retained for startup recovery");
            }
        }
        clean
    }
}

impl Drop for RunningTunnel {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn load_and_validate(
    conf_path: &Path,
) -> Result<(SecretConfig, ValidatedConfig, Option<String>), String> {
    let mut bytes = fs::read(conf_path).map_err(|e| format!("cannot read config file: {e}"))?;
    if bytes.len() > config::MAX_CONFIG_BYTES {
        wipe_bytes(&mut bytes);
        return Err(format!(
            "configuration exceeds {} byte limit",
            config::MAX_CONFIG_BYTES
        ));
    }
    let text = match String::from_utf8(std::mem::take(&mut bytes)) {
        Ok(t) => t,
        Err(e) => {
            let mut bad = e.into_bytes();
            wipe_bytes(&mut bad);
            return Err("config is not valid UTF-8".to_string());
        }
    };
    wipe_bytes(&mut bytes);
    // Wrapped immediately so every validation error path wipes the text.
    let secret = SecretConfig::new(text);

    let profile_name: Option<String> = conf_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.chars().filter(|c| !c.is_control()).take(128).collect());

    let validated = config::validate_conf_named(secret.expose(), profile_name.clone())
        .map_err(|e| e.to_string())?;
    Ok((secret, validated, profile_name))
}

fn start_tunnel(
    valid: ValidatedConfig,
    apply_dns: bool,
    skip_routes: bool,
) -> Result<RunningTunnel, String> {
    let mtu = valid.summary().mtu;
    let utun = Utun::create().map_err(|e| format!("utun creation failed: {e}"))?;
    let ifname = utun.name().to_string();
    let cleanup = match netcfg::configure(
        &ifname,
        valid.interface(),
        valid.peers(),
        skip_routes,
        !apply_dns,
    ) {
        Ok(c) => c,
        Err(e) => {
            drop(utun);
            return Err(format!("network configuration failed: {e}"));
        }
    };
    // Persist the non-secret cleanup state before starting the engine.
    let journal_state = journal::JournalState::from_cleanup(&cleanup);
    if let Err(e) = journal::write_journal(&journal_state) {
        let mut cleanup = cleanup;
        let _ = cleanup.cleanup();
        drop(utun);
        return Err(format!("state journal write failed: {e}"));
    }
    let (iface_cfg, peers_cfg) = valid.into_parts();
    let engine = match engine::start(utun, iface_cfg, peers_cfg) {
        Ok(e) => e,
        Err(e) => {
            let mut cleanup = cleanup;
            let errors = cleanup.cleanup();
            if errors.is_empty() {
                if let Err(rem) = journal::remove_journal() {
                    eprintln!("journal: remove failed: {rem}");
                }
            } else {
                eprintln!("cleanup: incomplete; journal retained for startup recovery");
            }
            return Err(format!("engine start failed: {e}"));
        }
    };
    Ok(RunningTunnel {
        engine: Some(engine),
        cleanup: Some(cleanup),
        iface: ifname,
        mtu,
    })
}

struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep_interruptible(&mut self, dur: Duration, should_stop: &dyn Fn() -> bool) -> bool {
        let deadline = Instant::now() + dur;
        loop {
            if should_stop() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconnectOutcome {
    Ignored,
    Connected,
    Failed,
    Stopped,
}

fn start_power_monitor() -> Option<PowerMonitor> {
    match power::spawn_power_monitor() {
        Ok(m) => Some(m),
        Err(e) => {
            eprintln!("helper: power notifications unavailable: {e}");
            None
        }
    }
}

fn reconnect_cancelled(
    state: &Arc<Mutex<HelperState>>,
    stop: &AtomicBool,
    generation: u64,
) -> bool {
    if stop.load(Ordering::SeqCst) {
        return true;
    }
    let guard = lock_state(state);
    guard.generation != generation || guard.state != TunnelState::Connecting
}

fn finalize_reconnect_stopped(state: &Arc<Mutex<HelperState>>, generation: u64) {
    let mut guard = lock_state(state);
    if guard.generation == generation {
        guard.tunnel = None;
        guard.iface = None;
        guard.session = None;
        guard.state = TunnelState::Disconnected;
    }
}

fn perform_reconnect_attempt(
    state: &Arc<Mutex<HelperState>>,
    stop: &AtomicBool,
    generation: u64,
    session_opt: &mut Option<ActiveSession>,
) -> AttemptOutcome {
    let cancel = || reconnect_cancelled(state, stop, generation);
    if cancel() {
        return AttemptOutcome::Failed;
    }

    let (valid, apply_dns, skip_routes) = {
        let Some(session) = session_opt.as_ref() else {
            return AttemptOutcome::Fatal;
        };
        let mut valid = match config::validate_conf_named(
            session.config_text(),
            session.options().profile_name.clone(),
        ) {
            Ok(v) => v,
            Err(_) => return AttemptOutcome::Fatal,
        };
        if let Some(list) = session.options().allowed_ips.as_deref() {
            if valid.apply_allowed_ips_override(list).is_err() {
                return AttemptOutcome::Fatal;
            }
        }
        (
            valid,
            session.options().apply_dns,
            session.options().skip_routes,
        )
    };

    if cancel() {
        return AttemptOutcome::Failed;
    }

    match start_tunnel(valid, apply_dns, skip_routes) {
        Ok(tunnel) => {
            let mut guard = lock_state(state);
            if stop.load(Ordering::SeqCst)
                || guard.generation != generation
                || guard.state != TunnelState::Connecting
            {
                drop(guard);
                let mut tunnel = tunnel;
                tunnel.stop();
                return AttemptOutcome::Failed;
            }
            let iface = tunnel.iface.clone();
            let Some(session) = session_opt.take() else {
                return AttemptOutcome::Fatal;
            };
            guard.tunnel = Some(tunnel);
            guard.session = Some(session);
            guard.iface = Some(iface.clone());
            guard.state = TunnelState::Connected;
            drop(guard);
            eprintln!("helper: wake reconnect succeeded iface={iface}");
            AttemptOutcome::Succeeded
        }
        Err(_) => {
            // Never log route/DNS/config error details on the wake path.
            eprintln!("helper: wake reconnect attempt failed");
            AttemptOutcome::Failed
        }
    }
}

fn handle_wake_reconnect(
    state: &Arc<Mutex<HelperState>>,
    stop: &AtomicBool,
) -> ReconnectOutcome {
    let (generation, old_tunnel, session) = {
        let mut guard = lock_state(state);
        if guard.state != TunnelState::Connected {
            return ReconnectOutcome::Ignored;
        }
        let Some(session) = guard.session.take() else {
            return ReconnectOutcome::Ignored;
        };
        let old_tunnel = guard.tunnel.take();
        guard.iface = None;
        guard.state = TunnelState::Connecting;
        guard.generation = guard.generation.wrapping_add(1);
        (guard.generation, old_tunnel, session)
    };

    eprintln!("helper: wake detected; reconnecting");
    if let Some(mut tunnel) = old_tunnel {
        if !tunnel.stop_with(false) {
            // Do not overwrite the retained journal or capture tunnel DNS as
            // the "original"; stay disconnected and leave recovery to startup
            // reconciliation.
            eprintln!("helper: wake cleanup incomplete; reconnect aborted");
            finalize_reconnect_stopped(state, generation);
            drop(session);
            return ReconnectOutcome::Failed;
        }
    }

    let cancel = || reconnect_cancelled(state, stop, generation);
    let mut sleeper = ThreadSleeper;
    if !sleeper.sleep_interruptible(power::DEFAULT_SETTLE_DELAY, &cancel) {
        finalize_reconnect_stopped(state, generation);
        drop(session);
        return ReconnectOutcome::Stopped;
    }
    if cancel() {
        finalize_reconnect_stopped(state, generation);
        drop(session);
        return ReconnectOutcome::Stopped;
    }

    let mut session_opt = Some(session);
    let first = perform_reconnect_attempt(state, stop, generation, &mut session_opt);
    let result = match first {
        AttemptOutcome::Succeeded => ReconnectResult::Succeeded(1),
        AttemptOutcome::Fatal => ReconnectResult::Failed,
        AttemptOutcome::Failed => {
            if cancel() {
                ReconnectResult::Stopped
            } else {
                let policy = ReconnectPolicy::default();
                let mut retry_sleeper = ThreadSleeper;
                let mut retry = |_i: usize| {
                    perform_reconnect_attempt(state, stop, generation, &mut session_opt)
                };
                power::run_reconnect(&policy, &mut retry_sleeper, &cancel, &mut retry)
            }
        }
    };

    match result {
        ReconnectResult::Succeeded(_) => ReconnectOutcome::Connected,
        ReconnectResult::Failed => {
            let cancelled = cancel();
            finalize_reconnect_stopped(state, generation);
            drop(session_opt);
            if cancelled {
                ReconnectOutcome::Stopped
            } else {
                eprintln!("helper: wake reconnect failed; disconnected");
                ReconnectOutcome::Failed
            }
        }
        ReconnectResult::Stopped => {
            finalize_reconnect_stopped(state, generation);
            drop(session_opt);
            ReconnectOutcome::Stopped
        }
    }
}

fn process_power_event(
    state: &Arc<Mutex<HelperState>>,
    stop: &AtomicBool,
    event: PowerEvent,
) -> ReconnectOutcome {
    match event {
        PowerEvent::Sleep => {
            eprintln!("helper: system will sleep");
            ReconnectOutcome::Ignored
        }
        PowerEvent::Wake => handle_wake_reconnect(state, stop),
    }
}

fn print_run_status(state: &Arc<Mutex<HelperState>>) {
    let guard = lock_state(state);
    let stats = guard.stats();
    println!(
        "status state={} iface={} rx_bytes={} tx_bytes={} handshake_age_s={}",
        if stats.handshake_age_s >= 0 {
            "connected"
        } else {
            "connecting"
        },
        guard.iface.as_deref().unwrap_or("none"),
        stats.rx_bytes,
        stats.tx_bytes,
        stats.handshake_age_s
    );
}

fn cmd_run(args: &[String]) -> i32 {
    let mut conf_path: Option<PathBuf> = None;
    let mut skip_dns = false;
    let mut skip_routes = false;
    for arg in args {
        match arg.as_str() {
            "--skip-dns" => skip_dns = true,
            "--skip-routes" => skip_routes = true,
            other if other.starts_with("--") => {
                eprintln!("utun-helper: unknown option {other}");
                return 2;
            }
            other => {
                if conf_path.is_some() {
                    eprintln!("utun-helper: unexpected extra argument");
                    return 2;
                }
                conf_path = Some(PathBuf::from(other));
            }
        }
    }
    let Some(conf_path) = conf_path else {
        eprintln!("usage: utun-helper run <conf-path> [--skip-dns] [--skip-routes]");
        return 2;
    };

    install_signal_handlers();
    let mut monitor = start_power_monitor();

    let (secret, valid, profile_name) = match load_and_validate(&conf_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("config error: {e}");
            if let Some(mut m) = monitor {
                m.stop_and_join();
            }
            return 1;
        }
    };
    // Sanitized summary only (no secrets).
    println!("config ok: {}", valid.summary());

    let options = TunnelOptions {
        apply_dns: !skip_dns,
        skip_routes,
        allowed_ips: None,
        profile_name,
    };
    let tunnel = match start_tunnel(valid, options.apply_dns, options.skip_routes) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("start failed: {e}");
            if let Some(mut m) = monitor {
                m.stop_and_join();
            }
            return 1;
        }
    };

    let state = Arc::new(Mutex::new(HelperState::new()));
    {
        let mut guard = lock_state(&state);
        guard.generation = guard.generation.wrapping_add(1);
        let iface = tunnel.iface.clone();
        guard.iface = Some(iface);
        guard.tunnel = Some(tunnel);
        guard.session = Some(ActiveSession::with_secret(secret, options));
        guard.state = TunnelState::Connected;
    }
    print_run_status(&state);

    let mut exit_code = 0;
    let mut next_status = Instant::now() + Duration::from_secs(2);
    while !STOP.load(Ordering::SeqCst) {
        if let Some(m) = &monitor {
            loop {
                match m.try_recv() {
                    Ok(ev) => {
                        if process_power_event(&state, &STOP, ev) == ReconnectOutcome::Failed {
                            exit_code = 1;
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        if exit_code != 0 || STOP.load(Ordering::SeqCst) {
            break;
        }
        if Instant::now() >= next_status {
            print_run_status(&state);
            next_status = Instant::now() + Duration::from_secs(2);
        }
        match &monitor {
            Some(m) => match m.recv_timeout(Duration::from_millis(100)) {
                Ok(ev) => {
                    if process_power_event(&state, &STOP, ev) == ReconnectOutcome::Failed {
                        exit_code = 1;
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    thread::sleep(Duration::from_millis(100));
                }
            },
            None => thread::sleep(Duration::from_millis(100)),
        }
    }

    {
        let mut guard = lock_state(&state);
        let iface = guard.iface.clone();
        guard.disconnect();
        if let Some(iface) = iface {
            println!("stopped iface={iface}");
        }
    }
    if let Some(mut m) = monitor.take() {
        m.stop_and_join();
    }
    exit_code
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
}

impl TunnelState {
    fn as_str(&self) -> &'static str {
        match self {
            TunnelState::Disconnected => "disconnected",
            TunnelState::Connecting => "connecting",
            TunnelState::Connected => "connected",
        }
    }
}

struct HelperState {
    state: TunnelState,
    tunnel: Option<RunningTunnel>,
    session: Option<ActiveSession>,
    iface: Option<String>,
    generation: u64,
}

impl HelperState {
    fn new() -> Self {
        Self {
            state: TunnelState::Disconnected,
            tunnel: None,
            session: None,
            iface: None,
            generation: 0,
        }
    }

    fn stats(&self) -> EngineStats {
        self.tunnel
            .as_ref()
            .map(|t| t.stats())
            .unwrap_or(EngineStats {
                rx_bytes: 0,
                tx_bytes: 0,
                handshake_age_s: -1,
            })
    }

    fn disconnect(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(mut tunnel) = self.tunnel.take() {
            tunnel.stop();
        }
        // Drop ActiveSession -> SecretConfig wipes retained config text.
        self.session = None;
        self.iface = None;
        self.state = TunnelState::Disconnected;
    }
}

fn lock_state(
    state: &Mutex<HelperState>,
) -> std::sync::MutexGuard<'_, HelperState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

fn handle_connect(state: &Arc<Mutex<HelperState>>, mut req: Request) -> serde_json::Value {
    let Some(mut b64) = req.config_b64.take() else {
        return ipc::error("connect requires config_b64");
    };
    let decoded = match ipc::decode_config_b64(&b64) {
        Ok(v) => {
            wipe_string(&mut b64);
            v
        }
        Err(e) => {
            wipe_string(&mut b64);
            return ipc::error(e);
        }
    };
    let mut config_bytes = decoded;
    let text = match String::from_utf8(std::mem::take(&mut config_bytes)) {
        Ok(t) => t,
        Err(e) => {
            let mut bad = e.into_bytes();
            wipe_bytes(&mut bad);
            return ipc::error("config is not valid UTF-8");
        }
    };
    wipe_bytes(&mut config_bytes);
    // Keep the raw text in a wiping wrapper from the start so every error
    // path below (validation, override, active-tunnel rejection, start
    // failure) zeroizes it on drop.
    let secret = SecretConfig::new(text);
    let mut valid = match config::validate_conf(secret.expose()) {
        Ok(v) => v,
        Err(e) => return ipc::error(e.to_string()),
    };
    if let Some(list) = req.allowed_ips.as_deref() {
        if let Err(e) = valid.apply_allowed_ips_override(list) {
            return ipc::error(e.to_string());
        }
    }
    let apply_dns = req.effective_apply_dns();
    let options = TunnelOptions {
        apply_dns,
        skip_routes: false,
        allowed_ips: req.allowed_ips.clone(),
        profile_name: None,
    };

    let mut guard = lock_state(state);
    if guard.state != TunnelState::Disconnected {
        // During wake reconnect state is Connecting: reject new connects.
        return ipc::error("tunnel is already active");
    }
    guard.generation = guard.generation.wrapping_add(1);
    guard.state = TunnelState::Connecting;
    match start_tunnel(valid, apply_dns, false) {
        Ok(tunnel) => {
            let iface = tunnel.iface.clone();
            guard.iface = Some(iface.clone());
            guard.tunnel = Some(tunnel);
            guard.session = Some(ActiveSession::with_secret(secret, options));
            guard.state = TunnelState::Connected;
            drop(guard);
            eprintln!("helper: connected iface={iface}");
            json!({"ok": true, "iface": iface})
        }
        Err(e) => {
            guard.state = TunnelState::Disconnected;
            guard.iface = None;
            guard.session = None;
            drop(guard);
            drop(secret);
            eprintln!("helper: connect failed");
            ipc::error(e)
        }
    }
}

fn handle_request(state: &Arc<Mutex<HelperState>>, req: Request) -> serde_json::Value {
    match req.op.as_str() {
        "ping" => ipc::ok(),
        "status" => {
            let guard = lock_state(state);
            let stats = guard.stats();
            json!({
                "ok": true,
                "state": guard.state.as_str(),
                "iface": guard.iface,
                "rx_bytes": stats.rx_bytes,
                "tx_bytes": stats.tx_bytes,
                "handshake_age_s": stats.handshake_age_s,
            })
        }
        "stats" => {
            let guard = lock_state(state);
            let stats = guard.stats();
            json!({
                "ok": true,
                "rx_bytes": stats.rx_bytes,
                "tx_bytes": stats.tx_bytes,
                "handshake_age_s": stats.handshake_age_s,
            })
        }
        "disconnect" => {
            let mut guard = lock_state(state);
            guard.disconnect();
            eprintln!("helper: disconnected");
            ipc::ok()
        }
        "connect" => handle_connect(state, req),
        _ => ipc::error("unknown op"),
    }
}

fn handle_client(mut stream: UnixStream, allowed_uid: u32, state: Arc<Mutex<HelperState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    match ipc::get_peer_uid(&stream) {
        Ok(uid) if uid == allowed_uid && uid != 0 => {}
        Ok(_) => return,
        Err(_) => return,
    }
    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);
    loop {
        match ipc::read_request_line(&mut reader) {
            Ok(None) => break,
            Ok(Some(mut line)) => {
                let parsed: Result<Request, _> = serde_json::from_slice(&line);
                wipe_bytes(&mut line);
                let req = match parsed {
                    Ok(r) => r,
                    Err(_) => {
                        let resp = ipc::error("invalid request json");
                        let _ = ipc::write_json_line(&mut stream, &resp);
                        break;
                    }
                };
                let resp = handle_request(&state, req);
                if ipc::write_json_line(&mut stream, &resp).is_err() {
                    break;
                }
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let resp = ipc::error("request line rejected");
                let _ = ipc::write_json_line(&mut stream, &resp);
                break;
            }
        }
    }
}

fn bind_unix_listener(path: &Path, allowed_uid: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            // Resolve symlinks first (/var/run -> /private/var/run on macOS)
            // and then apply directory ownership/mode checks to the real dir.
            let real_parent = fs::canonicalize(parent)?;
            let md = fs::symlink_metadata(&real_parent)?;
            if !md.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket parent is not a real directory",
                ));
            }
            let owner = std::os::unix::fs::MetadataExt::uid(&md);
            let mode = md.permissions().mode() & 0o777;
            if owner != 0 && owner != allowed_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socket parent directory is owned by an unexpected user",
                ));
            }
            if mode & 0o002 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socket parent directory is world writable",
                ));
            }
            // macOS ships /private/var/run as root:daemon 0775. It is the
            // fixed production socket directory; allow its group-write bit
            // only for that root-owned system directory.
            let is_system_run = real_parent == Path::new("/private/var/run");
            if !is_system_run && mode & 0o020 != 0 && mode & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socket parent directory is group/world writable",
                ));
            }
        }
    }
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => {
            let _ = fs::remove_file(path);
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path exists and is not a socket",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let euid = unsafe { libc::geteuid() };
    if euid != allowed_uid {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
        let rc = unsafe {
            libc::chown(
                cpath.as_ptr(),
                allowed_uid as libc::uid_t,
                !0 as libc::gid_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(path);
            return Err(io::Error::new(
                err.kind(),
                format!("chown socket to allowed uid failed: {err}"),
            ));
        }
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn cmd_serve(args: &[String]) -> i32 {
    let mut socket_path = "/var/run/amneziars-helper.sock".to_string();
    let mut allowed_uid: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("utun-helper: --socket requires a path");
                    return 2;
                }
                socket_path = args[i].clone();
            }
            "--allowed-uid" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("utun-helper: --allowed-uid requires a uid");
                    return 2;
                }
                match args[i].parse::<u32>() {
                    Ok(uid) => allowed_uid = Some(uid),
                    Err(_) => {
                        eprintln!("utun-helper: invalid --allowed-uid");
                        return 2;
                    }
                }
            }
            other => {
                eprintln!("utun-helper: unknown option {other}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(allowed_uid) = allowed_uid else {
        eprintln!("usage: utun-helper serve [--socket path] --allowed-uid <uid>");
        return 2;
    };
    if allowed_uid == 0 {
        eprintln!("utun-helper: --allowed-uid must not be 0");
        return 2;
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("utun-helper: serve must run as root (LaunchDaemon)");
        return 1;
    }

    // Reconcile any stale cleanup state from a previous crashed instance
    // before accepting new connections.
    match journal::recover_at_startup() {
        Ok(o) if o.had_journal => eprintln!(
            "journal: recovered stale state route_errors={} dns_failed={}",
            o.route_errors, o.dns_failed
        ),
        Ok(_) => {}
        Err(_) => {
            eprintln!("journal: invalid state discarded");
            let _ = journal::remove_journal();
        }
    }

    install_signal_handlers();
    let mut monitor = start_power_monitor();

    let path = PathBuf::from(&socket_path);
    let listener = match bind_unix_listener(&path, allowed_uid) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("helper: failed to bind socket: {e}");
            if let Some(mut m) = monitor.take() {
                m.stop_and_join();
            }
            return 1;
        }
    };
    eprintln!(
        "helper: listening on {} allowed_uid={}",
        path.display(),
        allowed_uid
    );

    let state = Arc::new(Mutex::new(HelperState::new()));

    while !STOP.load(Ordering::SeqCst) {
        if let Some(m) = &monitor {
            match m.try_recv() {
                Ok(ev) => {
                    let _ = process_power_event(&state, &STOP, ev);
                    continue;
                }
                Err(_) => {}
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let st = state.clone();
                thread::spawn(move || handle_client(stream, allowed_uid, st));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(m) = &monitor {
                    match m.recv_timeout(Duration::from_millis(50)) {
                        Ok(ev) => {
                            let _ = process_power_event(&state, &STOP, ev);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(50));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("helper: accept error: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    // Clean shutdown: stop tunnel, restore routes/DNS, wipe secret, remove socket.
    {
        let mut guard = lock_state(&state);
        guard.disconnect();
    }
    if let Some(mut m) = monitor.take() {
        m.stop_and_join();
    }
    drop(listener);
    if let Ok(md) = fs::symlink_metadata(&path) {
        if md.file_type().is_socket() {
            let _ = fs::remove_file(&path);
        }
    }
    eprintln!("helper: stopped");
    0
}

fn harden_process() {
    // Never let the root helper write a core dump containing key material,
    // and keep any files it creates private.
    unsafe {
        libc::umask(0o077);
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}

fn main() {
    harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("serve") => cmd_serve(&args[1..]),
        _ => {
            eprintln!("usage: utun-helper run <conf-path> [--skip-dns] [--skip-routes]");
            eprintln!("       utun-helper serve [--socket path] --allowed-uid <uid>");
            2
        }
    };
    std::process::exit(code);
}
