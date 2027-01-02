//! Newline-delimited JSON IPC over a Unix stream socket.
//!
//! Wire protocol (one JSON object per line, UTF-8, max line 4 MiB):
//!
//! ```text
//! {"op":"ping"}                                   -> {"ok":true}
//! {"op":"status"}                                 -> {"ok":true,"state":"disconnected|connecting|connected","iface":string|null,"rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}
//! {"op":"stats"}                                  -> {"ok":true,"rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}
//! {"op":"connect","config_b64":"<base64 .conf>"}  -> {"ok":true,"iface":"utunN"} | {"ok":false,"error":"..."}
//! {"op":"disconnect"}                             -> {"ok":true}
//! ```
//!
//! `connect` optionally accepts `allowed_ips` (a non-empty array of CIDR
//! strings replacing the peer's `AllowedIPs`), `exclude_ips` (a non-empty
//! array of CIDR strings routed via the original default gateway instead
//! of the tunnel; mutually exclusive with `allowed_ips`), and `apply_dns`
//! (boolean, default `true`; `false` skips DNS changes while routes still
//! apply). All fields are optional so older clients remain compatible.
//! Unknown fields are rejected.
//!
//! Requests are validated against a fixed op set by the helper. Peer
//! credentials are checked with `getpeereid()` before reading any payload.

use crate::config::MAX_CONFIG_BYTES;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum accepted IPC line size (4 MiB).
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum decoded `.conf` size (64 KiB).
pub const MAX_CONFIG_BYTES_DECODED: usize = MAX_CONFIG_BYTES;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub op: String,
    /// Base64-encoded `.conf` (secret). Wrapped in `Zeroizing` so every
    /// copy is wiped on drop — including serde temporaries on parse-error
    /// paths — and `Debug` never prints the payload.
    #[serde(default)]
    pub config_b64: Option<Zeroizing<String>>,
    /// Optional replacement for `peers[0].allowed_ips`, each entry a CIDR.
    /// `None` keeps the config's `AllowedIPs`; `Some([])` is rejected.
    /// Mutually exclusive with `exclude_ips`.
    #[serde(default)]
    pub allowed_ips: Option<Vec<String>>,
    /// Optional CIDRs that bypass the tunnel via the original default
    /// gateway (split-exclusion). `None` excludes nothing; `Some([])` is
    /// rejected. Mutually exclusive with `allowed_ips`.
    #[serde(default)]
    pub exclude_ips: Option<Vec<String>>,
    /// Whether the helper applies DNS. `None` defaults to true.
    #[serde(default)]
    pub apply_dns: Option<bool>,
}

impl Request {
    /// DNS is applied unless the request explicitly disables it.
    pub fn effective_apply_dns(&self) -> bool {
        self.apply_dns.unwrap_or(true)
    }

    pub fn effective_skip_dns(&self) -> bool {
        !self.effective_apply_dns()
    }
}

/// Decode base64 config payload with a hard decoded-size limit.
pub fn decode_config_b64(b64: &str) -> Result<Vec<u8>, String> {
    // Cheap pre-check to reject absurd inputs before allocating.
    let max_encoded = MAX_CONFIG_BYTES.div_ceil(3) * 4;
    if b64.len() > max_encoded + 4 {
        return Err(format!("config exceeds {} byte limit", MAX_CONFIG_BYTES));
    }
    let decoded = STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| "invalid base64 config".to_string())?;
    if decoded.len() > MAX_CONFIG_BYTES {
        return Err(format!("config exceeds {} byte limit", MAX_CONFIG_BYTES));
    }
    Ok(decoded)
}

/// Decode base64 config into a zeroizing buffer (H2): the decoded bytes
/// are wiped on drop unless ownership is explicitly taken out with
/// `std::mem::take` on the dereferenced `Vec<u8>` (then the caller wipes
/// any error copy itself, as the helper does for invalid UTF-8).
pub fn decode_config_b64_secret(b64: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    decode_config_b64(b64).map(Zeroizing::new)
}

pub fn read_line_limited<R: BufRead>(reader: &mut R, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out: Vec<u8> = Vec::new();
    loop {
        let (chunk, found_newline) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                if out.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(out));
            }
            let newline = available.iter().position(|&b| b == b'\n');
            let take = newline.unwrap_or(available.len());
            if out.len().saturating_add(take) > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC line exceeds maximum size",
                ));
            }
            let chunk = available[..take].to_vec();
            (chunk, newline.is_some())
        };
        out.extend_from_slice(&chunk);
        if found_newline {
            reader.consume(chunk.len() + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(Some(out));
        }
        reader.consume(chunk.len());
    }
}

pub fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("json encode: {e}")))?;
    let result = if bytes.len() > MAX_LINE_BYTES {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC response exceeds maximum size",
        ))
    } else {
        bytes.push(b'\n');
        writer.write_all(&bytes).and_then(|_| writer.flush())
    };
    // The serialized line can carry secret payloads (connect config_b64).
    crate::wipe_bytes(&mut bytes);
    result
}

pub fn read_json_line<R: BufRead>(reader: &mut R) -> io::Result<Option<Value>> {
    match read_line_limited(reader, MAX_LINE_BYTES)? {
        None => Ok(None),
        Some(line) => {
            if line.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty IPC line"));
            }
            let value: Value = serde_json::from_slice(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC json"))?;
            Ok(Some(value))
        }
    }
}

pub fn ok() -> Value {
    json!({"ok": true})
}

/// Error response. Caller must pass a sanitized message (never key material
/// or raw config values); this also bounds length and strips controls.
pub fn error(message: impl AsRef<str>) -> Value {
    let clean: String = message
        .as_ref()
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    json!({"ok": false, "error": clean})
}

/// Error response with a stable machine-readable code so clients do not
/// have to match human-readable message text.
pub fn error_code(message: impl AsRef<str>, code: &str) -> Value {
    let mut value = error(message);
    if let Some(obj) = value.as_object_mut() {
        obj.insert("code".to_string(), json!(code));
    }
    value
}

pub fn request_ping() -> Value {
    json!({"op": "ping"})
}

pub fn request_status() -> Value {
    json!({"op": "status"})
}

pub fn request_stats() -> Value {
    json!({"op": "stats"})
}

pub fn request_disconnect() -> Value {
    json!({"op": "disconnect"})
}

pub fn request_connect(config_b64: &str) -> Value {
    json!({"op": "connect", "config_b64": config_b64})
}

/// Build a `connect` request with optional AllowedIPs override,
/// exclusion list, and DNS toggle. Optional fields are omitted when
/// `None`.
pub fn request_connect_with_options(
    config_b64: &str,
    allowed_ips: Option<&[String]>,
    exclude_ips: Option<&[String]>,
    apply_dns: Option<bool>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("op".to_string(), json!("connect"));
    obj.insert("config_b64".to_string(), json!(config_b64));
    if let Some(list) = allowed_ips {
        obj.insert("allowed_ips".to_string(), json!(list));
    }
    if let Some(list) = exclude_ips {
        obj.insert("exclude_ips".to_string(), json!(list));
    }
    if let Some(apply) = apply_dns {
        obj.insert("apply_dns".to_string(), json!(apply));
    }
    Value::Object(obj)
}

/// Check the peer's effective uid using `getpeereid(2)`.
pub fn get_peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let fd = stream.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid as u32)
}

/// Returns Ok(true) if the peer uid matches `allowed_uid` (and is non-root
/// unless `allowed_uid` itself is 0, which callers should avoid).
pub fn peer_uid_allowed(stream: &UnixStream, allowed_uid: u32) -> io::Result<bool> {
    let uid = get_peer_uid(stream)?;
    Ok(uid == allowed_uid)
}

/// Send one request on an existing stream and read one response line.
pub fn send_request_on_stream(stream: &mut UnixStream, request: &Value) -> io::Result<Value> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    write_json_line(stream, request)?;
    let mut reader = io::BufReader::new(stream.try_clone()?);
    match read_json_line(&mut reader)? {
        Some(value) => Ok(value),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "helper closed connection without a response",
        )),
    }
}

/// Connect to a helper socket, send one request, and read one response.
pub fn send_request(socket_path: &Path, request: &Value) -> io::Result<Value> {
    let mut stream = UnixStream::connect(socket_path)?;
    send_request_on_stream(&mut stream, request)
}

/// Read a raw request line from a stream reader (used by helper client
/// threads). Returns `Ok(None)` on clean EOF.
pub fn read_request_line<R: BufRead>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    read_line_limited(reader, MAX_LINE_BYTES)
}

#[allow(dead_code)]
fn _read_trait_assert<R: Read>(_: &R) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_reader_enforces_limit() {
        let data = b"0123456789\nnext\n";
        let mut r = io::Cursor::new(&data[..]);
        let line = read_line_limited(&mut r, 10).unwrap().unwrap();
        assert_eq!(line, b"0123456789");
        let line2 = read_line_limited(&mut r, 10).unwrap().unwrap();
        assert_eq!(line2, b"next");
        assert!(read_line_limited(&mut r, 10).unwrap().is_none());

        let data = b"01234567890\n";
        let mut r = io::Cursor::new(&data[..]);
        assert!(read_line_limited(&mut r, 10).is_err());
    }
}
