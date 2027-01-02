//! Strict Premium `.conf` validator.
//!
//! Wraps the vendored engine's `nblib_awg::core::config::parse_text` (which is
//! intentionally lax for backwards compatibility) with:
//!
//! * a clean-room section/key scan: unknown keys and unknown sections are
//!   rejected, and the error contains only the key *name*, line number and
//!   error kind — never a value;
//! * duplicate scalar key rejection;
//! * `PostUp`/`PostDown` rejection (the helper, not shell hooks, owns routes);
//! * app-level gates: exactly one `[Peer]` and a required `Endpoint`.
//!
//! Engine parse errors are never echoed verbatim: the engine parser includes
//! raw values in some of its error strings, so they are mapped to a sanitized
//! [`ConfigError`] instead.
//!
//! `Endpoint` syntax: IPv4 `a.b.c.d:port`, DNS hostname `host:port`, or
//! bracketed IPv6 `[addr]:port` (port 1..=65535). Unbracketed IPv6 literals
//! are rejected because their colons are ambiguous with the port separator.

use nblib_awg::core::config::{parse_text, InterfaceConfig, PeerConfig};
use nblib_awg::core::routing::Cidr;
use std::fmt;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::time::Duration;
use zeroize::Zeroize;

/// Maximum accepted `.conf` size (bytes), matching the audit's 64 KiB limit.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Bound for hostname-endpoint resolution during validation (H9). The
/// vendor parser resolves eagerly with no timeout; our pre-resolution
/// replaces that with a capped lookup on a helper thread.
pub const ENDPOINT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);

/// Allowed keys in `[Interface]` (case-insensitive), AWG 3.1 set.
const INTERFACE_KEYS: &[&str] = &[
    "privatekey",
    "address",
    "dns",
    "mtu",
    "listenport",
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "headerprotectionkey",
    "contentpaddingaddition",
    "randomtrailers",
    "disablecookies",
    "rekeyaftertime",
    "rekeytimeout",
    "rejectaftertime",
    "keepalivetimeout",
    "maxhandshakeattempts",
    "infinitehandshakes",
];

/// Allowed keys in `[Peer]` (case-insensitive).
const PEER_KEYS: &[&str] = &[
    "publickey",
    "presharedkey",
    "allowedips",
    "endpoint",
    "persistentkeepalive",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigErrorKind {
    TooLarge,
    InvalidLine,
    UnknownSection,
    UnknownKey,
    KeyOutsideSection,
    DuplicateKey,
    ForbiddenKey,
    PeerCount,
    MissingEndpoint,
    MissingRequired,
    InvalidValue,
    EngineRejected,
}

impl ConfigErrorKind {
    /// Static, value-free description used in `Display`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ConfigErrorKind::TooLarge => "configuration exceeds maximum size",
            ConfigErrorKind::InvalidLine => "invalid line",
            ConfigErrorKind::UnknownSection => "unknown section",
            ConfigErrorKind::UnknownKey => "unknown key",
            ConfigErrorKind::KeyOutsideSection => "key outside section",
            ConfigErrorKind::DuplicateKey => "duplicate key",
            ConfigErrorKind::ForbiddenKey => "key is not allowed",
            ConfigErrorKind::PeerCount => "exactly one [Peer] is required",
            ConfigErrorKind::MissingEndpoint => "Endpoint is required",
            ConfigErrorKind::MissingRequired => "required key is missing",
            ConfigErrorKind::InvalidValue => "invalid value",
            ConfigErrorKind::EngineRejected => "invalid or unsupported value",
        }
    }
}

/// Sanitized configuration error. `detail` is always static/redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub line: usize,
    pub key: Option<String>,
    pub kind: ConfigErrorKind,
    pub detail: String,
}

impl ConfigError {
    fn new(line: usize, key: Option<String>, kind: ConfigErrorKind) -> Self {
        Self {
            line,
            key,
            kind,
            detail: kind.as_str().to_string(),
        }
    }

    /// Optional non-secret hint for engine-level rejection (static only).
    fn engine(line: usize, key: Option<&str>) -> Self {
        Self {
            line,
            key: key.map(|k| k.to_string()),
            kind: ConfigErrorKind::EngineRejected,
            detail: ConfigErrorKind::EngineRejected.as_str().to_string(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "line {}: ", self.line)?;
        }
        if let Some(key) = &self.key {
            write!(f, "key {}: ", key)?;
        }
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for ConfigError {}

/// Sanitized summary of a validated profile (never contains key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSummary {
    pub profile_name: Option<String>,
    pub endpoint: String,
    pub mtu: u32,
    pub peer_count: usize,
    pub address_count: usize,
    pub dns_count: usize,
    pub allowed_ip_count: usize,
    pub has_preshared_key: bool,
    pub has_header_protection_key: bool,
    /// Static, value-free notes about accepted-but-incomplete engine support.
    pub warnings: Vec<&'static str>,
}

impl fmt::Display for ConfigSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.profile_name.as_deref().unwrap_or("<unnamed>");
        write!(
            f,
            "profile={} endpoint={} mtu={} peers={} addresses={} dns={} allowed_ips={} psk={} hpk={}",
            name,
            self.endpoint,
            self.mtu,
            self.peer_count,
            self.address_count,
            self.dns_count,
            self.allowed_ip_count,
            self.has_preshared_key,
            self.has_header_protection_key
        )?;
        for w in &self.warnings {
            write!(f, " warning=\"{w}\"")?;
        }
        Ok(())
    }
}

/// Validated config + sanitized summary. `Debug` is redacted.
///
/// Key material is stored behind `Option` so `Drop` wipes it automatically
/// on every path that does not hand ownership to the engine via
/// `into_parts`.
pub struct ValidatedConfig {
    interface: Option<InterfaceConfig>,
    peers: Option<Vec<PeerConfig>>,
    summary: ConfigSummary,
}

impl Drop for ValidatedConfig {
    fn drop(&mut self) {
        if let (Some(iface), Some(peers)) = (self.interface.as_mut(), self.peers.as_mut()) {
            wipe_config_secrets(iface, peers);
        }
    }
}

impl fmt::Debug for ValidatedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedConfig")
            .field("summary", &self.summary)
            .finish()
    }
}

/// Validate and apply an IPC `AllowedIPs` override to `peers[0]`.
///
/// Error text names only the list/index, never a rejected input value, and
/// the override is applied atomically (no partial mutation on error).
/// Each entry must be a strict CIDR (`addr/prefix`); bare IPs and surrounding
/// whitespace are rejected.
pub fn apply_allowed_ips_override(
    peers: &mut [PeerConfig],
    allowed_ips: &[String],
) -> Result<(), ConfigError> {
    if peers.is_empty() {
        return Err(ConfigError::new(0, None, ConfigErrorKind::PeerCount));
    }
    let parsed = parse_cidr_list(allowed_ips, "allowed_ips")?;
    peers[0].allowed_ips = parsed;
    Ok(())
}

/// Strictly parse an IPC CIDR list (`addr/prefix` per entry; bare IPs and
/// surrounding whitespace are rejected). Error text names only the list
/// key/index, never a rejected input value. Used for both `allowed_ips`
/// and `exclude_ips`. Duplicates are preserved (callers de-duplicate).
pub fn parse_cidr_list(list: &[String], key: &str) -> Result<Vec<Cidr>, ConfigError> {
    if list.is_empty() {
        return Err(ConfigError {
            line: 0,
            key: Some(key.to_string()),
            kind: ConfigErrorKind::InvalidValue,
            detail: format!("{key} must not be empty"),
        });
    }
    let mut parsed: Vec<Cidr> = Vec::with_capacity(list.len());
    for (index, entry) in list.iter().enumerate() {
        if entry.is_empty() || entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError {
                line: 0,
                key: Some(key.to_string()),
                kind: ConfigErrorKind::InvalidValue,
                detail: format!("invalid {key} entry at index {index}"),
            });
        }
        match Cidr::try_from_string(entry) {
            Ok(cidr) => parsed.push(cidr),
            Err(_) => {
                // Never propagate the engine message: it echoes the input.
                return Err(ConfigError {
                    line: 0,
                    key: Some(key.to_string()),
                    kind: ConfigErrorKind::InvalidValue,
                    detail: format!("invalid {key} entry at index {index}"),
                });
            }
        }
    }
    Ok(parsed)
}

impl ValidatedConfig {
    pub fn summary(&self) -> &ConfigSummary {
        &self.summary
    }

    pub fn interface(&self) -> &InterfaceConfig {
        self.interface
            .as_ref()
            .expect("validated interface present")
    }

    pub fn peers(&self) -> &[PeerConfig] {
        self.peers.as_deref().expect("validated peers present")
    }

    /// Replace `peers[0].allowed_ips` and keep the sanitized summary in sync.
    pub fn apply_allowed_ips_override(
        &mut self,
        allowed_ips: &[String],
    ) -> Result<(), ConfigError> {
        let peers = self.peers.as_mut().expect("validated peers present");
        apply_allowed_ips_override(peers, allowed_ips)?;
        self.summary.allowed_ip_count = peers[0].allowed_ips.len();
        Ok(())
    }

    /// Consume the wrapper for engine construction. `Drop` then sees empty
    /// `Option`s and does not wipe the moved-out configs.
    pub fn into_parts(mut self) -> (InterfaceConfig, Vec<PeerConfig>) {
        (
            self.interface.take().expect("validated interface present"),
            self.peers.take().expect("validated peers present"),
        )
    }

    /// Zeroize all key material held in the wrapped vendor configs (H2).
    /// Drop already does this; kept for callers that wipe eagerly.
    pub fn zeroize_keys(&mut self) {
        if let (Some(iface), Some(peers)) = (self.interface.as_mut(), self.peers.as_mut()) {
            wipe_config_secrets(iface, peers);
        }
    }
}

fn parse_u32_val(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<u32>().ok()
}

/// Single u32 or an `a-b` range with `a <= b`.
fn parse_u32_range(s: &str) -> Option<(u32, u32)> {
    let t = s.trim();
    if let Some((a, b)) = t.split_once('-') {
        let lo = parse_u32_val(a)?;
        let hi = parse_u32_val(b)?;
        (lo <= hi).then_some((lo, hi))
    } else {
        let v = parse_u32_val(t)?;
        Some((v, v))
    }
}

/// Comma-separated IP addresses.
fn valid_ip_list(s: &str) -> bool {
    let mut any = false;
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() || p.parse::<std::net::IpAddr>().is_err() {
            return false;
        }
        any = true;
    }
    any
}

/// Comma-separated `IP` or `IP/prefix` entries (Interface Addrress).
fn valid_ip_or_cidr_list(s: &str) -> bool {
    let mut any = false;
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return false;
        }
        match p.split_once('/') {
            Some((addr, prefix)) => {
                let Ok(ip) = addr.trim().parse::<std::net::IpAddr>() else {
                    return false;
                };
                let Ok(pref) = prefix.trim().parse::<u8>() else {
                    return false;
                };
                let max = if ip.is_ipv4() { 32 } else { 128 };
                if pref > max {
                    return false;
                }
            }
            None => {
                if p.parse::<std::net::IpAddr>().is_err() {
                    return false;
                }
            }
        }
        any = true;
    }
    any
}

/// Comma-separated CIDR entries (`addr/prefix`).
fn valid_cidr_list(s: &str) -> bool {
    let mut any = false;
    for part in s.split(',') {
        let p = part.trim();
        let Some((addr, prefix)) = p.split_once('/') else {
            return false;
        };
        let Ok(ip) = addr.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(pref) = prefix.trim().parse::<u8>() else {
            return false;
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if pref > max {
            return false;
        }
        any = true;
    }
    any
}

/// Validate the CPS template syntax used by I1-I5.
/// Supported tags (matching the engine): `<b HEX>`, `<c>`, `<t>`,
/// `<r N>`, `<rc N>`, `<rd N>`. Unknown tags are rejected so unsupported
/// obfuscation is never silently dropped.
fn valid_cps(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '<' {
            continue;
        }
        let mut tag = String::new();
        let mut closed = false;
        while let Some(&next) = chars.peek() {
            if next == '>' {
                chars.next();
                closed = true;
                break;
            }
            tag.push(chars.next().unwrap());
        }
        if !closed {
            return false;
        }
        let tag = tag.trim();
        if let Some(hex) = tag.strip_prefix('b') {
            let hex = hex.trim().trim_start_matches("0x");
            if hex.is_empty()
                || !hex.len().is_multiple_of(2)
                || !hex.chars().all(|c| c.is_ascii_hexdigit())
            {
                return false;
            }
        } else if matches!(tag, "c" | "t" | "r" | "rc" | "rd") {
            // ok
        } else if let Some(rest) = tag
            .strip_prefix("r ")
            .or_else(|| tag.strip_prefix("rc "))
            .or_else(|| tag.strip_prefix("rd "))
        {
            if rest.trim().parse::<usize>().is_err() {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// Unscoped IPv6 link-local endpoints (`fe80::/10`) cannot be used because the
/// engine endpoint has no scope id; reject them during validation.
fn is_link_local_v6(ip: &std::net::Ipv6Addr) -> bool {
    (ip.octets()[0] == 0xfe) && (ip.octets()[1] & 0xc0) == 0x80
}

/// Validate an `Endpoint` value without echoing it in errors.
///
/// Accepted forms:
/// * bracketed IPv6 `[<Ipv6Addr>]:<port>` — the ONLY accepted IPv6 form;
///   scoped link-local addresses (`[fe80::1%en0]:port`) are rejected because
///   the engine endpoint type is `SocketAddr` without a scope id;
/// * IPv4 `a.b.c.d:<port>`;
/// * hostname `host:<port>` (resolved by the engine).
///
/// Rejects whitespace/control characters, unbracketed IPv6 literals (ambiguous
/// colons), non-numeric/missing/out-of-range/zero ports, and malformed brackets.
fn valid_endpoint(s: &str) -> bool {
    if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let valid_port = |p: &str| -> bool {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && matches!(p.parse::<u16>(), Ok(port) if port > 0)
    };

    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return false;
        };
        if host.contains(['[', ']']) || port.contains(['[', ']', ':']) {
            return false;
        }
        return host
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| !is_link_local_v6(&ip))
            .unwrap_or(false)
            && valid_port(port);
    }
    if s.contains(['[', ']']) {
        return false;
    }
    // Exactly one colon for IPv4/hostname:port; this rejects unbracketed IPv6.
    if s.matches(':').count() != 1 {
        return false;
    }
    let Some((host, port)) = s.split_once(':') else {
        return false;
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        || !host.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    valid_port(port)
}

fn validate_value(key_lower: &str, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v.chars().any(|c| c.is_control()) {
        return false;
    }
    match key_lower {
        "mtu" => matches!(parse_u32_val(v), Some(m) if (576..=65_535).contains(&m)),
        "listenport" => matches!(parse_u32_val(v), Some(p) if p <= 65_535),
        "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => parse_u32_val(v).is_some(),
        "h1" | "h2" | "h3" | "h4" => parse_u32_range(v).is_some(),
        "i1" | "i2" | "i3" | "i4" | "i5" => valid_cps(v),
        "randomtrailers" | "disablecookies" | "infinitehandshakes" => {
            v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("off")
        }
        "contentpaddingaddition"
        | "rekeyaftertime"
        | "rekeytimeout"
        | "rejectaftertime"
        | "keepalivetimeout"
        | "maxhandshakeattempts"
        | "persistentkeepalive" => parse_u32_range(v).is_some(),
        "address" => valid_ip_or_cidr_list(v),
        "dns" => valid_ip_list(v),
        "allowedips" => valid_cidr_list(v),
        "endpoint" => valid_endpoint(v),
        _ => true,
    }
}

fn truncate_key(key: &str) -> String {
    // Key names are not secret; still bound the error length and strip
    // control characters so a hostile config cannot inject terminal escapes.
    let mut out: String = key.chars().filter(|c| !c.is_control()).take(128).collect();
    if out.is_empty() {
        out.push_str("<empty>");
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Section {
    Interface,
    Peer,
}

/// Zeroize every key held in vendor `InterfaceConfig`/`PeerConfig`
/// strings (private key, header-protection key, ML-KEM keys, peer
/// public/preshared keys). Lengths are cleared as well as bytes.
pub fn wipe_config_secrets(iface: &mut InterfaceConfig, peers: &mut [PeerConfig]) {
    iface.private_key.zeroize();
    if let Some(k) = &mut iface.header_protection_key {
        k.zeroize();
    }
    if let Some(k) = &mut iface.mlkem512_private_key {
        k.zeroize();
    }
    if let Some(k) = &mut iface.mlkem768_private_key {
        k.zeroize();
    }
    for peer in peers.iter_mut() {
        peer.public_key.zeroize();
        if let Some(k) = &mut peer.preshared_key {
            k.zeroize();
        }
        if let Some(k) = &mut peer.mlkem512_public_key {
            k.zeroize();
        }
        if let Some(k) = &mut peer.mlkem768_public_key {
            k.zeroize();
        }
    }
}

/// Classify an already syntax-validated Endpoint value: returns
/// `(host, port)` for hostname forms (needing resolution, H9), None
/// for IP-literal forms (no DNS involved).
fn hostname_endpoint(value: &str) -> Option<(String, u16)> {
    if value.starts_with('[') {
        return None;
    }
    let (host, port_text) = value.split_once(':')?;
    if host.is_empty() || host.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    let port: u16 = port_text.parse().ok()?;
    Some((host.to_string(), port))
}

/// Replace the (single, scan-validated) Endpoint assignment value with a
/// placeholder literal so the vendor parser never resolves DNS itself.
fn replace_endpoint_with_placeholder(text: &str, port: u16) -> String {
    let placeholder = format!("0.0.0.0:{port}");
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let is_endpoint = line
            .trim()
            .split_once('=')
            .map(|(k, _)| k.trim().eq_ignore_ascii_case("endpoint"))
            .unwrap_or(false);
        if is_endpoint {
            if let Some(eq) = line.find('=') {
                out.push_str(&line[..=eq]);
                out.push_str(&placeholder);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

/// Resolve a hostname endpoint with a hard timeout (H9), returning all
/// addresses' preferred choice: first IPv4 if any, otherwise first
/// IPv6. Runs the blocking lookup on a detached thread so the caller's
/// thread (helper IPC thread, outside the state lock) never parks
/// unbounded; errors are sanitized (no hostname echoed).
fn resolve_endpoint_hostname(host: &str, port: u16) -> Result<std::net::SocketAddr, ConfigError> {
    let err = || {
        ConfigError::new(
            0,
            Some("Endpoint".to_string()),
            ConfigErrorKind::InvalidValue,
        )
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let query = format!("{host}:{port}");
    std::thread::spawn(move || {
        let _ = tx.send(
            query
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<std::net::SocketAddr>>()),
        );
    });
    let addrs = rx
        .recv_timeout(ENDPOINT_RESOLVE_TIMEOUT)
        .map_err(|_| err())?
        .map_err(|_| err())?;
    let mut deduped: Vec<std::net::SocketAddr> = Vec::new();
    for addr in addrs {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
    }
    deduped
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| deduped.first())
        .cloned()
        .ok_or_else(err)
}

/// Strictly validate `.conf` text with no profile name.
pub fn validate_conf(text: &str) -> Result<ValidatedConfig, ConfigError> {
    validate_conf_named(text, None)
}

/// Strictly validate `.conf` text, recording an optional non-secret profile
/// name in the summary.
pub fn validate_conf_named(
    text: &str,
    profile_name: Option<String>,
) -> Result<ValidatedConfig, ConfigError> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::new(0, None, ConfigErrorKind::TooLarge));
    }

    let mut section: Option<Section> = None;
    let mut interface_seen = false;
    let mut peer_count = 0u32;
    // Duplicate tracking by bitmask over the static key tables (H8):
    // one mask for [Interface], one mask per [Peer] section. Key indexes
    // come from INTERFACE_KEYS/PEER_KEYS positions (31 + 5 entries),
    // so no per-call HashSet or key-string clones are needed.
    let mut interface_seen_mask: u32 = 0;
    let mut peer_seen_masks: Vec<u32> = Vec::new();
    let mut h_intervals: Vec<(u32, u32)> = Vec::new();
    let mut has_address = false;
    let mut has_allowed_ips = false;
    let mut keepalive_timeout_seen = false;
    let mut endpoint_raw: Option<String> = None;

    for (idx, raw_line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let mut line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if idx == 0 {
            line = line.strip_prefix('\u{feff}').unwrap_or(line);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            let inner = trimmed
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim);
            match inner {
                Some(name) if name.eq_ignore_ascii_case("interface") => {
                    if interface_seen {
                        return Err(ConfigError::new(
                            line_no,
                            Some("Interface".to_string()),
                            ConfigErrorKind::DuplicateKey,
                        ));
                    }
                    interface_seen = true;
                    section = Some(Section::Interface);
                }
                Some(name) if name.eq_ignore_ascii_case("peer") => {
                    // Reject a second [Peer] during the scan, BEFORE the
                    // vendor parser runs: it would otherwise resolve
                    // hostname endpoints itself without our bounded lookup.
                    if peer_count >= 1 {
                        return Err(ConfigError::new(line_no, None, ConfigErrorKind::PeerCount));
                    }
                    peer_count = peer_count.saturating_add(1);
                    peer_seen_masks.push(0);
                    section = Some(Section::Peer);
                }
                Some(name) => {
                    return Err(ConfigError::new(
                        line_no,
                        Some(truncate_key(name)),
                        ConfigErrorKind::UnknownSection,
                    ));
                }
                None => {
                    return Err(ConfigError::new(
                        line_no,
                        None,
                        ConfigErrorKind::InvalidLine,
                    ));
                }
            }
            continue;
        }

        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            return Err(ConfigError::new(
                line_no,
                None,
                ConfigErrorKind::InvalidLine,
            ));
        };
        let key_original = raw_key.trim();
        if key_original.is_empty() || raw_value.trim().is_empty() {
            let key = if key_original.is_empty() {
                None
            } else {
                Some(truncate_key(key_original))
            };
            return Err(ConfigError::new(line_no, key, ConfigErrorKind::InvalidLine));
        }
        let key_lower = key_original.to_ascii_lowercase();
        let key_display = truncate_key(key_original);

        let Some(sec) = section else {
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::KeyOutsideSection,
            ));
        };

        if key_lower == "postup" || key_lower == "postdown" {
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::ForbiddenKey,
            ));
        }

        let key_index = match sec {
            Section::Interface => INTERFACE_KEYS.iter().position(|k| *k == key_lower.as_str()),
            Section::Peer => PEER_KEYS.iter().position(|k| *k == key_lower.as_str()),
        };
        let Some(key_index) = key_index else {
            // Report the key name only, never the value.
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::UnknownKey,
            ));
        };

        let seen_mask = match sec {
            Section::Interface => &mut interface_seen_mask,
            Section::Peer => peer_seen_masks
                .last_mut()
                .expect("peer section implies a mask entry"),
        };
        let bit = 1u32 << key_index;
        if *seen_mask & bit != 0 {
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::DuplicateKey,
            ));
        }
        *seen_mask |= bit;

        // Value-level validation (error names the key only, never the value).
        if !validate_value(&key_lower, raw_value) {
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::InvalidValue,
            ));
        }
        match key_lower.as_str() {
            "h1" | "h2" | "h3" | "h4" => {
                if let Some(interval) = parse_u32_range(raw_value) {
                    h_intervals.push(interval);
                }
            }
            "address" => has_address = true,
            "allowedips" => has_allowed_ips = true,
            "endpoint" => endpoint_raw = Some(raw_value.trim().to_string()),
            "keepalivetimeout" => keepalive_timeout_seen = true,
            _ => {}
        }
    }

    if !has_address {
        return Err(ConfigError::new(
            0,
            Some("Address".to_string()),
            ConfigErrorKind::MissingRequired,
        ));
    }
    if !has_allowed_ips {
        return Err(ConfigError::new(
            0,
            Some("AllowedIPs".to_string()),
            ConfigErrorKind::MissingRequired,
        ));
    }
    // H1..H4 must be pairwise disjoint ranges.
    for i in 0..h_intervals.len() {
        for j in (i + 1)..h_intervals.len() {
            let (a1, b1) = h_intervals[i];
            let (a2, b2) = h_intervals[j];
            if a1 <= b2 && a2 <= b1 {
                return Err(ConfigError::new(
                    0,
                    Some("H1".to_string()),
                    ConfigErrorKind::InvalidValue,
                ));
            }
        }
    }

    // H9: hostname endpoints are resolved by us (bounded, multi-address)
    // instead of the vendor parser's unbounded blocking lookup. Swap
    // the hostname for a placeholder literal before the engine parse,
    // then substitute the resolved address afterwards. Literal
    // endpoints take the direct path unchanged (no DNS at all).
    let mut resolve_target: Option<(String, u16)> = None;
    // Owned placeholder config (contains the full secret text) is wiped
    // immediately after the vendor parse, on both success and error paths.
    let owned_placeholder: Option<String> =
        match endpoint_raw.as_deref().and_then(hostname_endpoint) {
            Some((host, port)) => {
                resolve_target = Some((host, port));
                Some(replace_endpoint_with_placeholder(text, port))
            }
            None => None,
        };
    let parse_input: &str = match &owned_placeholder {
        Some(placeholder) => placeholder.as_str(),
        None => text,
    };

    // Engine parse (lax). Sanitize any error it produces: do not include the
    // engine message, because some of them embed raw values.
    let parsed_result = parse_text(parse_input);
    if let Some(mut placeholder) = owned_placeholder {
        crate::wipe_string(&mut placeholder);
    }
    let (mut iface, mut peers) = match parsed_result {
        Ok(parsed) => parsed,
        Err(e) => {
            // The vendor message can embed raw values: inspect it only long
            // enough to classify the key name, then wipe it.
            let mut msg = e.to_string();
            let key = if msg.contains("PrivateKey") {
                Some("PrivateKey")
            } else if msg.contains("HeaderProtectionKey") {
                Some("HeaderProtectionKey")
            } else if msg.contains("PublicKey") {
                Some("PublicKey")
            } else if msg.contains("PresharedKey") {
                Some("PresharedKey")
            } else if msg.contains("Endpoint") {
                Some("Endpoint")
            } else if msg.contains("DNS") {
                Some("DNS")
            } else if msg.contains("MTU") {
                Some("MTU")
            } else {
                None
            };
            crate::wipe_string(&mut msg);
            return Err(ConfigError::engine(0, key));
        }
    };

    // App-level gates. On every post-parse error path the vendor configs
    // (which hold private/preshared keys as plain Strings) are wiped
    // before dropping (H2).
    if !iface.post_up.is_empty() {
        wipe_config_secrets(&mut iface, &mut peers);
        return Err(ConfigError::new(
            0,
            Some("PostUp".to_string()),
            ConfigErrorKind::ForbiddenKey,
        ));
    }
    if !iface.post_down.is_empty() {
        wipe_config_secrets(&mut iface, &mut peers);
        return Err(ConfigError::new(
            0,
            Some("PostDown".to_string()),
            ConfigErrorKind::ForbiddenKey,
        ));
    }
    if peers.len() != 1 {
        wipe_config_secrets(&mut iface, &mut peers);
        return Err(ConfigError::new(0, None, ConfigErrorKind::PeerCount));
    }
    let endpoint = match peers[0].endpoint {
        Some(ep) => ep,
        None => {
            wipe_config_secrets(&mut iface, &mut peers);
            return Err(ConfigError::new(
                0,
                Some("Endpoint".to_string()),
                ConfigErrorKind::MissingEndpoint,
            ));
        }
    };
    let endpoint = if let Some((host, port)) = &resolve_target {
        match resolve_endpoint_hostname(host, *port) {
            Ok(chosen) => {
                peers[0].endpoint = Some(chosen);
                chosen
            }
            Err(e) => {
                wipe_config_secrets(&mut iface, &mut peers);
                return Err(e);
            }
        }
    } else {
        endpoint
    };

    let mut warnings: Vec<&'static str> = Vec::new();
    if keepalive_timeout_seen {
        warnings.push("KeepaliveTimeout accepted but not yet implemented by the engine (P3)");
    }
    let summary = ConfigSummary {
        profile_name,
        endpoint: endpoint.to_string(),
        mtu: iface.mtu,
        peer_count: peers.len(),
        address_count: iface.addresses.len(),
        dns_count: iface.dns_servers.len(),
        allowed_ip_count: peers[0].allowed_ips.len(),
        has_preshared_key: peers[0].preshared_key.is_some(),
        has_header_protection_key: iface.header_protection_key.is_some(),
        warnings,
    };

    Ok(ValidatedConfig {
        interface: Some(iface),
        peers: Some(peers),
        summary,
    })
}
