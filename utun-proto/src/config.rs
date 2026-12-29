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
use std::collections::HashSet;
use std::fmt;

/// Maximum accepted `.conf` size (bytes), matching the audit's 64 KiB limit.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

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
pub struct ValidatedConfig {
    interface: InterfaceConfig,
    peers: Vec<PeerConfig>,
    summary: ConfigSummary,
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
    if allowed_ips.is_empty() {
        return Err(ConfigError {
            line: 0,
            key: Some("allowed_ips".to_string()),
            kind: ConfigErrorKind::InvalidValue,
            detail: "allowed_ips must not be empty".to_string(),
        });
    }
    if peers.is_empty() {
        return Err(ConfigError::new(0, None, ConfigErrorKind::PeerCount));
    }
    let mut parsed: Vec<Cidr> = Vec::with_capacity(allowed_ips.len());
    for (index, entry) in allowed_ips.iter().enumerate() {
        if entry.is_empty() || entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError {
                line: 0,
                key: Some("allowed_ips".to_string()),
                kind: ConfigErrorKind::InvalidValue,
                detail: format!("invalid allowed_ips entry at index {index}"),
            });
        }
        match Cidr::try_from_string(entry) {
            Ok(cidr) => parsed.push(cidr),
            Err(_) => {
                // Never propagate the engine message: it echoes the input.
                return Err(ConfigError {
                    line: 0,
                    key: Some("allowed_ips".to_string()),
                    kind: ConfigErrorKind::InvalidValue,
                    detail: format!("invalid allowed_ips entry at index {index}"),
                });
            }
        }
    }
    peers[0].allowed_ips = parsed;
    Ok(())
}

impl ValidatedConfig {
    pub fn summary(&self) -> &ConfigSummary {
        &self.summary
    }

    pub fn interface(&self) -> &InterfaceConfig {
        &self.interface
    }

    pub fn peers(&self) -> &[PeerConfig] {
        &self.peers
    }

    /// Replace `peers[0].allowed_ips` and keep the sanitized summary in sync.
    pub fn apply_allowed_ips_override(
        &mut self,
        allowed_ips: &[String],
    ) -> Result<(), ConfigError> {
        apply_allowed_ips_override(&mut self.peers, allowed_ips)?;
        self.summary.allowed_ip_count = self.peers[0].allowed_ips.len();
        Ok(())
    }

    /// Consume the wrapper for engine construction.
    pub fn into_parts(self) -> (InterfaceConfig, Vec<PeerConfig>) {
        (self.interface, self.peers)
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
        if tag.starts_with('b') {
            let hex = tag[1..].trim().trim_start_matches("0x");
            if hex.is_empty()
                || hex.len() % 2 != 0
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
        "contentpaddingaddition" | "rekeyaftertime" | "rekeytimeout" | "rejectaftertime"
        | "keepalivetimeout" | "maxhandshakeattempts" | "persistentkeepalive" => {
            parse_u32_range(v).is_some()
        }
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
    let mut out: String = key
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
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

    let interface_allowed: HashSet<&'static str> = INTERFACE_KEYS.iter().copied().collect();
    let peer_allowed: HashSet<&'static str> = PEER_KEYS.iter().copied().collect();

    let mut section: Option<Section> = None;
    let mut interface_seen = false;
    let mut peer_count = 0u32;
    let mut seen_keys: HashSet<(u32, String)> = HashSet::new();
    let mut h_intervals: Vec<(u32, u32)> = Vec::new();
    let mut has_address = false;
    let mut has_allowed_ips = false;
    let mut keepalive_timeout_seen = false;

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
                    peer_count = 0;
                    section = Some(Section::Interface);
                }
                Some(name) if name.eq_ignore_ascii_case("peer") => {
                    peer_count = peer_count.saturating_add(1);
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
                    return Err(ConfigError::new(line_no, None, ConfigErrorKind::InvalidLine));
                }
            }
            continue;
        }

        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            return Err(ConfigError::new(line_no, None, ConfigErrorKind::InvalidLine));
        };
        let key_original = raw_key.trim();
        if key_original.is_empty() || raw_value.trim().is_empty() {
            let key = if key_original.is_empty() {
                None
            } else {
                Some(truncate_key(key_original))
            };
            return Err(ConfigError::new(
                line_no,
                key,
                ConfigErrorKind::InvalidLine,
            ));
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

        let allowed = match sec {
            Section::Interface => interface_allowed.contains(key_lower.as_str()),
            Section::Peer => peer_allowed.contains(key_lower.as_str()),
        };
        if !allowed {
            // Report the key name only, never the value.
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::UnknownKey,
            ));
        }

        let scope = match sec {
            Section::Interface => 0u32,
            Section::Peer => peer_count.max(1),
        };
        if !seen_keys.insert((scope, key_lower.clone())) {
            return Err(ConfigError::new(
                line_no,
                Some(key_display),
                ConfigErrorKind::DuplicateKey,
            ));
        }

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
            "keepalivetimeout" => keepalive_timeout_seen = true,
            _ => {}
        }
    }

    if !has_address {
        return Err(ConfigError::new(0, Some("Address".to_string()), ConfigErrorKind::MissingRequired));
    }
    if !has_allowed_ips {
        return Err(ConfigError::new(0, Some("AllowedIPs".to_string()), ConfigErrorKind::MissingRequired));
    }
    // H1..H4 must be pairwise disjoint ranges.
    for i in 0..h_intervals.len() {
        for j in (i + 1)..h_intervals.len() {
            let (a1, b1) = h_intervals[i];
            let (a2, b2) = h_intervals[j];
            if a1 <= b2 && a2 <= b1 {
                return Err(ConfigError::new(0, Some("H1".to_string()), ConfigErrorKind::InvalidValue));
            }
        }
    }

    // Engine parse (lax). Sanitize any error it produces: do not include the
    // engine message, because some of them embed raw values.
    let (iface, peers) = match parse_text(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            let msg = e.to_string();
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
            return Err(ConfigError::engine(0, key));
        }
    };

    // App-level gates.
    if !iface.post_up.is_empty() {
        return Err(ConfigError::new(
            0,
            Some("PostUp".to_string()),
            ConfigErrorKind::ForbiddenKey,
        ));
    }
    if !iface.post_down.is_empty() {
        return Err(ConfigError::new(
            0,
            Some("PostDown".to_string()),
            ConfigErrorKind::ForbiddenKey,
        ));
    }
    if peers.len() != 1 {
        return Err(ConfigError::new(0, None, ConfigErrorKind::PeerCount));
    }
    let endpoint = match peers[0].endpoint {
        Some(ep) => ep,
        None => {
            return Err(ConfigError::new(
                0,
                Some("Endpoint".to_string()),
                ConfigErrorKind::MissingEndpoint,
            ));
        }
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
        interface: iface,
        peers,
        summary,
    })
}
