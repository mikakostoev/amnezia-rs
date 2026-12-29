//! Unix-socket IPC client for the root `utun-helper`.
//!
//! Wire format: newline-delimited JSON, one request and one response per
//! connection. This module deliberately builds raw JSON objects instead of
//! using `utun_proto::ipc::Request`, so the app stays decoupled from optional
//! helper-side request fields.

use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const SOCKET_PATH: &str = "/var/run/amneziars-helper.sock";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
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
}

impl HelperStatus {
    pub fn disconnected() -> Self {
        Self {
            state: "disconnected".to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            handshake_age_s: -1,
        }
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
    request_with_timeout(req, IO_TIMEOUT)
}

/// Same as `request`, but with a longer timeout for connect/disconnect.
pub fn request_slow(req: &Value) -> Result<Value, HelperError> {
    request_with_timeout(req, SLOW_IO_TIMEOUT)
}

fn request_with_timeout(req: &Value, timeout: Duration) -> Result<Value, HelperError> {
    let mut stream = UnixStream::connect(Path::new(SOCKET_PATH)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
            HelperError::Unavailable
        }
        _ => HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))),
    })?;

    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))))?;

    let mut line = serde_json::to_vec(req)
        .map_err(|e| HelperError::Other(sanitize_text(&format!("Helper IPC encode: {e}"))))?;
    if line.len() > MAX_LINE_BYTES {
        return Err(HelperError::Other(
            "Helper IPC request is too large".to_string(),
        ));
    }
    line.push(b'\n');
    stream
        .write_all(&line)
        .and_then(|_| stream.flush())
        .map_err(|e| HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))))?;

    let mut reader = std::io::BufReader::new(
        stream
            .try_clone()
            .map_err(|e| HelperError::Other(sanitize_text(&format!("Helper IPC error: {e}"))))?,
    );
    let mut response = Vec::new();
    let read = reader
        .by_ref()
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut response);
    match read {
        Ok(0) => {
            return Err(HelperError::Other(
                "Helper closed the connection without a response".to_string(),
            ));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(HelperError::Other(sanitize_text(&format!(
                "Helper IPC error: {e}"
            ))));
        }
    }
    if response.len() > MAX_LINE_BYTES {
        return Err(HelperError::Other(
            "Helper IPC response is too large".to_string(),
        ));
    }
    while matches!(response.last(), Some(b'\n' | b'\r')) {
        response.pop();
    }
    if response.is_empty() {
        return Err(HelperError::Other(
            "Helper returned an empty response".to_string(),
        ));
    }
    let value: Value = serde_json::from_slice(&response)
        .map_err(|_| HelperError::Other("Helper returned invalid JSON".to_string()))?;

    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(value)
    } else {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .map(sanitize_text)
            .unwrap_or_else(|| "helper error".to_string());
        Err(HelperError::Other(msg))
    }
}

pub fn ping() -> Result<(), HelperError> {
    request(&json!({ "op": "ping" })).map(|_| ())
}

pub fn status() -> Result<HelperStatus, HelperError> {
    let value = request(&json!({ "op": "status" }))?;
    Ok(HelperStatus {
        state: value
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("disconnected")
            .to_string(),
        rx_bytes: value
            .get("rx_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        tx_bytes: value
            .get("tx_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        handshake_age_s: value
            .get("handshake_age_s")
            .and_then(Value::as_i64)
            .unwrap_or(-1),
    })
}

pub fn disconnect() -> Result<(), HelperError> {
    request_slow(&json!({ "op": "disconnect" })).map(|_| ())
}
