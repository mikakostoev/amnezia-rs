//! Unix-socket IPC client for the root `utun-helper`.
//!
//! Wire format: newline-delimited JSON, one request and one response per
//! connection. This module deliberately builds raw JSON objects instead of
//! using `utun_proto::ipc::Request`, so the app stays decoupled from optional
//! helper-side request fields.

use serde_json::{json, Value};
use std::cell::RefCell;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const SOCKET_PATH: &str = "/var/run/amneziars-helper.sock";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// Timeout for slow one-shot operations (connect/disconnect) whose helper
/// side runs route/DNS commands synchronously before replying.
pub const SLOW_TIMEOUT: Duration = Duration::from_secs(20);
const HELPER_BINARY_PATH: &str = "/usr/local/libexec/amneziars-helper";
const HELPER_PLIST_PATH: &str = "/Library/LaunchDaemons/dev.amneziars.helper.plist";
/// connect/disconnect can take longer: the helper runs route/DNS commands
/// synchronously before replying.
const SLOW_IO_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub enum HelperError {
    /// The socket does not exist or refused the connection: helper missing.
    Unavailable,
    /// Any other IPC or helper-reported error (already sanitized, no secrets).
    Other(String),
}

#[derive(Debug, Clone)]
pub struct HelperStatus {
    pub state: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub handshake_age_s: i64,
    /// H11 baseline counters from the helper (0 when absent/older helper).
    /// Carried for diagnostics/future UI; not yet rendered.
    #[allow(dead_code)]
    pub rx_dropped: u64,
    #[allow(dead_code)]
    pub eagain_retries: u64,
    #[allow(dead_code)]
    pub connect_ms: u64,
    #[allow(dead_code)]
    pub route_exec_ms: u64,
}

impl HelperStatus {
    pub fn disconnected() -> Self {
        Self {
            state: "disconnected".to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            handshake_age_s: -1,
            rx_dropped: 0,
            eagain_retries: 0,
            connect_ms: 0,
            route_exec_ms: 0,
        }
    }
}

/// Rich transport result for one-shot CLI calls: keeps the helper's stable
/// machine-readable error `code` (when present) so automation can branch
/// without matching human-readable message text.
#[derive(Debug, Clone)]
pub enum CallError {
    /// Socket missing/refused: helper not installed or not running.
    Unavailable,
    /// Transport/protocol failure (already sanitized, no secrets).
    Io(String),
    /// Helper answered `ok:false`.
    Helper {
        message: String,
        code: Option<String>,
    },
}

/// Parse a helper `status`/`stats` response value into [`HelperStatus`].
/// Missing fields fall back to disconnected defaults (older helpers).
pub fn parse_status_value(value: &Value) -> HelperStatus {
    HelperStatus {
        state: value
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("disconnected")
            .to_string(),
        rx_bytes: value.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0),
        tx_bytes: value.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0),
        handshake_age_s: value
            .get("handshake_age_s")
            .and_then(Value::as_i64)
            .unwrap_or(-1),
        rx_dropped: value.get("rx_dropped").and_then(Value::as_u64).unwrap_or(0),
        eagain_retries: value
            .get("eagain_retries")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        connect_ms: value.get("connect_ms").and_then(Value::as_u64).unwrap_or(0),
        route_exec_ms: value
            .get("route_exec_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    }
}

fn sanitize_text(s: &str) -> String {
    let mut out: String = s.chars().filter(|c| !c.is_control()).take(256).collect();
    if out.trim().is_empty() {
        out = "helper error".to_string();
    }
    out
}

/// Open one request/response exchange with the helper (2 s read/write
/// timeout for status polling). Returns the response object when `ok` is true.
pub fn request(req: &Value) -> Result<Value, HelperError> {
    request_with_timeout(req, IO_TIMEOUT, true)
}

/// Same as `request`, but with a longer timeout for disconnect (idempotent).
pub fn request_slow(req: &Value) -> Result<Value, HelperError> {
    request_with_timeout(req, SLOW_IO_TIMEOUT, true)
}

/// Connect is NOT retried automatically on IO timeout: the helper may have
/// already received the request and be applying routes/DNS, so a blind resend
/// could hit "tunnel is already active". The UI reconciles via status polling.
///
/// The cached connection is dropped first: the helper closes idle connections
/// after 15 s, and writing a connect to that stale Unix socket fails with
/// EPIPE. Because connect cannot be safely retried after a send, it must start
/// from a fresh connection instead of reusing an arbitrarily idle one.
pub fn request_connect(req: &Value) -> Result<Value, HelperError> {
    CONN.with(|slot| *slot.borrow_mut() = None);
    request_with_timeout(req, SLOW_IO_TIMEOUT, false)
}

/// True when the fixed root-helper install artifacts exist. Used to avoid
/// prompting for an admin reinstall when the daemon is merely restarting or
/// briefly unreachable.
pub fn helper_is_installed() -> bool {
    Path::new(HELPER_BINARY_PATH).is_file() && Path::new(HELPER_PLIST_PATH).is_file()
}

struct PersistentConn {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

// One persistent connection per thread (H5). The helper's per-connection
// handler loop answers sequential requests, so the status poller reuses
// its connection instead of reconnecting every poll. Per-thread (not a
// shared mutex) so a slow connect on a worker thread can never block a
// disconnect/status from another thread (H6). Any IO error drops the
// connection and the request retries once on a fresh one; helper-level
// `ok:false` answers are returned as-is without reconnecting.
thread_local! {
    static CONN: RefCell<Option<PersistentConn>> = const { RefCell::new(None) };
}

enum ExchangeError {
    Io(std::io::Error),
    /// Framing/protocol violation: the persistent connection is desynced
    /// and must be dropped before any subsequent request.
    Protocol(HelperError),
    Helper(HelperError),
}

fn exchange(
    conn: &mut PersistentConn,
    req: &Value,
    timeout: Duration,
) -> Result<Value, ExchangeError> {
    conn.stream
        .set_read_timeout(Some(timeout))
        .map_err(ExchangeError::Io)?;
    conn.stream
        .set_write_timeout(Some(timeout))
        .map_err(ExchangeError::Io)?;

    // H2: the serialized line can contain the base64 config (secret).
    // Wipe it on every exit path once it exists.
    let mut line = serde_json::to_vec(req).map_err(|e| {
        ExchangeError::Helper(HelperError::Other(sanitize_text(&format!(
            "Helper IPC encode: {e}"
        ))))
    })?;
    if line.len() > MAX_LINE_BYTES {
        utun_proto::wipe_bytes(&mut line);
        return Err(ExchangeError::Protocol(HelperError::Other(
            "Helper IPC request is too large".to_string(),
        )));
    }
    line.push(b'\n');
    let write_result = conn
        .stream
        .write_all(&line)
        .and_then(|_| conn.stream.flush());
    utun_proto::wipe_bytes(&mut line);
    write_result.map_err(ExchangeError::Io)?;

    let mut response = Vec::new();
    let read = conn
        .reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut response);
    match read {
        Ok(0) => {
            return Err(ExchangeError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed the connection without a response",
            )));
        }
        Ok(_) => {}
        Err(e) => {
            utun_proto::wipe_bytes(&mut response);
            return Err(ExchangeError::Io(e));
        }
    }
    if response.len() > MAX_LINE_BYTES {
        utun_proto::wipe_bytes(&mut response);
        return Err(ExchangeError::Protocol(HelperError::Other(
            "Helper IPC response is too large".to_string(),
        )));
    }
    while matches!(response.last(), Some(b'\n' | b'\r')) {
        response.pop();
    }
    if response.is_empty() {
        utun_proto::wipe_bytes(&mut response);
        return Err(ExchangeError::Protocol(HelperError::Other(
            "Helper returned an empty response".to_string(),
        )));
    }
    let value: Value = match serde_json::from_slice(&response) {
        Ok(v) => v,
        Err(_) => {
            utun_proto::wipe_bytes(&mut response);
            return Err(ExchangeError::Protocol(HelperError::Other(
                "Helper returned invalid JSON".to_string(),
            )));
        }
    };
    // H2: response buffer wiped after parsing (it may echo helper errors).
    utun_proto::wipe_bytes(&mut response);

    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .map(sanitize_text)
            .unwrap_or_else(|| "helper error".to_string());
        let code = value.get("code").and_then(Value::as_str);
        if code == Some("request_line_rejected")
            || (code.is_none() && msg == "request line rejected")
        {
            // Stale connection (helper-side idle read timeout closed it):
            // treat as IO failure so an idempotent caller reconnects.
            return Err(ExchangeError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper closed the idle connection",
            )));
        }
        Err(ExchangeError::Helper(HelperError::Other(msg)))
    }
}

fn request_with_timeout(
    req: &Value,
    timeout: Duration,
    allow_retry: bool,
) -> Result<Value, HelperError> {
    let mut last_io: Option<io::Error> = None;
    let attempts = if allow_retry { 2 } else { 1 };
    for _attempt in 0..attempts {
        let result = CONN.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_none() {
                match UnixStream::connect(Path::new(SOCKET_PATH)) {
                    Ok(stream) => match stream.try_clone() {
                        Ok(clone) => {
                            *slot = Some(PersistentConn {
                                stream,
                                reader: BufReader::new(clone),
                            });
                        }
                        Err(e) => return Err(ExchangeError::Io(e)),
                    },
                    Err(e) => return Err(ExchangeError::Io(e)),
                }
            }
            exchange(slot.as_mut().expect("conn just opened"), req, timeout)
        });
        match result {
            Ok(value) => return Ok(value),
            Err(ExchangeError::Helper(h)) => return Err(h),
            Err(ExchangeError::Protocol(h)) => {
                CONN.with(|slot| *slot.borrow_mut() = None);
                return Err(h);
            }
            Err(ExchangeError::Io(e)) => {
                CONN.with(|slot| *slot.borrow_mut() = None);
                last_io = Some(e);
            }
        }
    }
    let e = last_io.expect("two attempts made");
    Err(match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => HelperError::Unavailable,
        _ => HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))),
    })
}

pub fn ping() -> Result<(), HelperError> {
    request(&json!({ "op": "ping" })).map(|_| ())
}

pub fn status() -> Result<HelperStatus, HelperError> {
    let value = request(&json!({ "op": "status" }))?;
    Ok(parse_status_value(&value))
}

/// One-shot request/response exchange on a caller-chosen socket (CLI).
/// Never retried: a timed-out connect may already be applying routes
/// helper-side, so callers must observe exactly one attempt. The
/// serialized request line (which can carry the base64 config) is wiped
/// by `write_json_line` on every path.
pub fn call_once(socket: &Path, req: &Value, timeout: Duration) -> Result<Value, CallError> {
    let mut stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => CallError::Unavailable,
        _ => CallError::Io(sanitize_text(&format!("helper IPC error: {e}"))),
    })?;
    apply_timeouts(&stream, timeout)?;
    let Ok(mut reader_stream) = stream.try_clone() else {
        return Err(CallError::Io(
            "helper IPC error: clone stream failed".to_string(),
        ));
    };
    utun_proto::ipc::write_json_line(&mut stream, req)
        .map_err(|e| CallError::Io(sanitize_text(&format!("helper IPC error: {e}"))))?;
    let mut reader = BufReader::new(&mut reader_stream);
    let response = utun_proto::ipc::read_json_line(&mut reader)
        .map_err(|e| CallError::Io(sanitize_text(&format!("helper IPC error: {e}"))))?;
    let value = response
        .ok_or_else(|| CallError::Io("helper closed connection without a response".to_string()))?;
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        Err(CallError::Helper {
            message: sanitize_text(
                value
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("helper error"),
            ),
            code: value.get("code").and_then(Value::as_str).map(sanitize_text),
        })
    }
}

fn apply_timeouts(stream: &UnixStream, timeout: Duration) -> Result<(), CallError> {
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| CallError::Io(sanitize_text(&format!("helper IPC error: {e}"))))
}

pub fn ping_at(socket: &Path, timeout: Duration) -> Result<(), CallError> {
    call_once(socket, &json!({ "op": "ping" }), timeout).map(|_| ())
}

pub fn status_at(socket: &Path, timeout: Duration) -> Result<HelperStatus, CallError> {
    let value = call_once(socket, &json!({ "op": "status" }), timeout)?;
    Ok(parse_status_value(&value))
}

pub fn disconnect_at(socket: &Path, timeout: Duration) -> Result<(), CallError> {
    call_once(socket, &json!({ "op": "disconnect" }), timeout).map(|_| ())
}

/// Connect via one-shot call. `req` must be built with
/// `utun_proto::ipc::request_connect_with_options` (or equivalent) so the
/// optional `allowed_ips`/`apply_dns` fields ride along.
pub fn connect_at(socket: &Path, req: &Value, timeout: Duration) -> Result<Value, CallError> {
    call_once(socket, req, timeout)
}

pub fn disconnect() -> Result<(), HelperError> {
    request_slow(&json!({ "op": "disconnect" })).map(|_| ())
}
