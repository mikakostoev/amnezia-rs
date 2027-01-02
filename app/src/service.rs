//! Shared application service layer (CLI-first architecture).
//!
//! Every business operation — profile import/remove/select, split
//! tunneling, config validation, connect — lives here exactly once and is
//! called by both the menu bar UI (`src/main.rs`) and the `amnezia` CLI
//! (`src/cli.rs`). Interfaces only translate: the UI maps
//! [`ServiceError`] to menu notices, the CLI maps it to stable JSON
//! `code` fields and exit codes. New features are implemented here first,
//! then exposed through both frontends.
//!
//! Security invariants (unchanged from the GUI-only era): secret config
//! text is wiped on every error path, error messages never echo rejected
//! input values, and the root helper remains the validation authority for
//! profile connects (the standalone `check` operation validates locally).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::net::ToSocketAddrs;
use std::path::Path;
use std::time::Duration;
use utun_proto::config::{ConfigSummary, MAX_CONFIG_BYTES};
use utun_proto::ipc;

use crate::helper::{self, CallError, HelperError};
use crate::keychain;
use crate::prefs::{self, Prefs, SplitPrefs};

/// Typed service failure. [`ServiceError::code`] is the stable
/// machine-readable identifier used by the CLI JSON contract;
/// [`ServiceError::exit_code`] is its process exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceErrorKind {
    HelperUnavailable,
    Helper,
    ConfigInvalid,
    ConfigUnreadable,
    ProfileNotFound,
    NoProfileSelected,
    TunnelActive,
    InvalidInput,
    DomainResolution,
    Io,
    Keychain,
    Prefs,
    Install,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceError {
    pub kind: ServiceErrorKind,
    pub message: String,
}

impl ServiceError {
    pub fn new(kind: ServiceErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Stable machine-readable code (part of the CLI JSON contract).
    pub fn code(&self) -> &'static str {
        match self.kind {
            ServiceErrorKind::HelperUnavailable => "helper_unavailable",
            ServiceErrorKind::Helper => "helper_error",
            ServiceErrorKind::ConfigInvalid => "config_invalid",
            ServiceErrorKind::ConfigUnreadable => "config_unreadable",
            ServiceErrorKind::ProfileNotFound => "profile_not_found",
            ServiceErrorKind::NoProfileSelected => "no_profile_selected",
            ServiceErrorKind::TunnelActive => "tunnel_active",
            ServiceErrorKind::InvalidInput => "invalid_input",
            ServiceErrorKind::DomainResolution => "domain_resolution_failed",
            ServiceErrorKind::Io => "io_error",
            ServiceErrorKind::Keychain => "keychain_error",
            ServiceErrorKind::Prefs => "prefs_error",
            ServiceErrorKind::Install => "install_failed",
        }
    }

    /// Process exit code: 0 success, 1 operation failed, 2 usage
    /// (CLI-side only), 3 helper unavailable, 4 invalid input.
    pub fn exit_code(&self) -> i32 {
        match self.kind {
            ServiceErrorKind::HelperUnavailable => 3,
            ServiceErrorKind::Helper
            | ServiceErrorKind::TunnelActive
            | ServiceErrorKind::DomainResolution
            | ServiceErrorKind::Io
            | ServiceErrorKind::Keychain
            | ServiceErrorKind::Prefs
            | ServiceErrorKind::Install => 1,
            ServiceErrorKind::ConfigInvalid
            | ServiceErrorKind::ConfigUnreadable
            | ServiceErrorKind::ProfileNotFound
            | ServiceErrorKind::NoProfileSelected
            | ServiceErrorKind::InvalidInput => 4,
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ServiceError {}

/// GUI compatibility: the menu bar branches on helper availability
/// (auto-install prompt), everything else is a plain error notice.
impl From<ServiceError> for HelperError {
    fn from(e: ServiceError) -> Self {
        match e.kind {
            ServiceErrorKind::HelperUnavailable => HelperError::Unavailable,
            _ => HelperError::Other(e.message),
        }
    }
}

/// Map a one-shot IPC failure to a service error (CLI + GUI shared).
pub fn map_call_error(socket: &Path, e: CallError) -> ServiceError {
    match e {
        CallError::Unavailable => ServiceError::new(
            ServiceErrorKind::HelperUnavailable,
            format!(
                "helper unavailable at {} (is the helper installed and running?)",
                socket.display()
            ),
        ),
        CallError::Helper { message, code } => {
            let kind = match code.as_deref() {
                Some("tunnel_active") => ServiceErrorKind::TunnelActive,
                _ => ServiceErrorKind::Helper,
            };
            ServiceError::new(kind, message)
        }
        CallError::Io(message) => ServiceError::new(ServiceErrorKind::Io, message),
    }
}

fn invalid_input(message: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorKind::InvalidInput, message)
}

// ---------------------------------------------------------------------------
// Profile names and config file reading (former GUI helpers, now shared).
// ---------------------------------------------------------------------------

pub fn sanitize_profile_name(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(128).collect();
    let trimmed = clean.trim().to_string();
    if trimmed.is_empty() {
        "config".to_string()
    } else {
        trimmed
    }
}

pub fn file_stem_name(path: &Path) -> String {
    let raw = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    sanitize_profile_name(&raw)
}

/// Decode raw config bytes into `(profile name, text)`, wiped on error.
pub fn config_from_bytes(
    mut data: Vec<u8>,
    name: String,
) -> Result<(String, String), ServiceError> {
    if data.len() > MAX_CONFIG_BYTES {
        utun_proto::wipe_bytes(&mut data);
        return Err(ServiceError::new(
            ServiceErrorKind::ConfigInvalid,
            "configuration exceeds maximum size",
        ));
    }
    match String::from_utf8(data) {
        Ok(text) => Ok((name, text)),
        Err(e) => {
            let mut bad = e.into_bytes();
            utun_proto::wipe_bytes(&mut bad);
            Err(ServiceError::new(
                ServiceErrorKind::ConfigInvalid,
                "file is not valid UTF-8",
            ))
        }
    }
}

/// Read a `.conf` file into `(profile name from file stem, text)`.
pub fn read_config_file(path: &Path) -> Result<(String, String), ServiceError> {
    let meta = fs::metadata(path).map_err(|_| {
        ServiceError::new(ServiceErrorKind::ConfigUnreadable, "could not read file")
    })?;
    if !meta.is_file() {
        return Err(ServiceError::new(
            ServiceErrorKind::ConfigUnreadable,
            "not a regular file",
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(ServiceError::new(
            ServiceErrorKind::ConfigInvalid,
            "configuration exceeds maximum size",
        ));
    }
    let data = fs::read(path).map_err(|_| {
        ServiceError::new(ServiceErrorKind::ConfigUnreadable, "could not read file")
    })?;
    config_from_bytes(data, file_stem_name(path))
}

/// Read config text from stdin (CLI `--file -`), bounded by the same size
/// limit as files. The profile name is supplied by the caller.
pub fn read_config_stdin(name: &str) -> Result<(String, String), ServiceError> {
    let mut data: Vec<u8> = Vec::new();
    let mut stdin = std::io::stdin().lock();
    let read = stdin
        .by_ref()
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut data);
    if read.is_err() {
        utun_proto::wipe_bytes(&mut data);
        return Err(ServiceError::new(
            ServiceErrorKind::ConfigUnreadable,
            "could not read stdin",
        ));
    }
    config_from_bytes(data, sanitize_profile_name(name))
}

/// Read a split-tunneling list (`.txt`, one IP, `IP/prefix` or domain per
/// line, `#` comments allowed), normalized and de-duplicated.
pub fn read_split_file(path: &Path) -> Result<SplitPrefs, ServiceError> {
    read_split_file_mode(path, false)
}

/// Like [`read_split_file`] but installs the list as an exclusion
/// (full tunnel except the listed addresses/domains).
pub fn read_split_file_exclude(path: &Path) -> Result<SplitPrefs, ServiceError> {
    read_split_file_mode(path, true)
}

fn read_split_file_mode(path: &Path, exclude: bool) -> Result<SplitPrefs, ServiceError> {
    let meta = fs::metadata(path).map_err(|_| invalid_input("could not read file"))?;
    if !meta.is_file() {
        return Err(invalid_input("not a regular file"));
    }
    if meta.len() > 1024 * 1024 {
        return Err(invalid_input("address list is too large"));
    }
    let text = fs::read_to_string(path).map_err(|_| invalid_input("could not read file"))?;
    let mut cidrs = Vec::new();
    let mut domains = Vec::new();
    let mut seen_cidrs = HashSet::new();
    let mut seen_domains = HashSet::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(cidr) = prefs::normalize_cidr(trimmed) {
            if seen_cidrs.insert(cidr.clone()) {
                cidrs.push(cidr);
            }
            continue;
        }
        let domain = prefs::normalize_domain(trimmed)
            .map_err(|e| invalid_input(format!("bad line {}: {}", idx + 1, e)))?;
        if seen_domains.insert(domain.clone()) {
            domains.push(domain);
        }
    }
    if cidrs.is_empty() && domains.is_empty() {
        return Err(invalid_input("list is empty"));
    }
    Ok(if exclude {
        SplitPrefs::Exclude { cidrs, domains }
    } else {
        SplitPrefs::Custom { cidrs, domains }
    })
}

// ---------------------------------------------------------------------------
// Config validation (standalone `check` operation).
// ---------------------------------------------------------------------------

/// Validate config text locally and return its sanitized summary.
/// Vendor key material is zeroized before returning.
pub fn check_config_text(name: &str, text: &str) -> Result<ConfigSummary, ServiceError> {
    match utun_proto::config::validate_conf_named(text, Some(name.to_string())) {
        Ok(mut valid) => {
            let summary = valid.summary().clone();
            valid.zeroize_keys();
            Ok(summary)
        }
        Err(e) => Err(ServiceError::new(
            ServiceErrorKind::ConfigInvalid,
            format!("invalid config: {e}"),
        )),
    }
}

/// Validate a `.conf` file (or stdin when `path` is `-`).
pub fn check_config_path(path: &Path) -> Result<ConfigSummary, ServiceError> {
    if path.as_os_str() == "-" {
        let (name, mut text) = read_config_stdin("stdin")?;
        let result = check_config_text(&name, &text);
        utun_proto::wipe_string(&mut text);
        result
    } else {
        let (name, mut text) = read_config_file(path)?;
        let result = check_config_text(&name, &text);
        utun_proto::wipe_string(&mut text);
        result
    }
}

// ---------------------------------------------------------------------------
// Profile operations. Callers persist `prefs` afterwards and (for the GUI)
// own the "disconnect first" tunnel-active guard, mirroring prior behavior.
// ---------------------------------------------------------------------------

/// Validate and store a profile in the Keychain, then register it in
/// `prefs` (selecting it when `select` is set). Re-importing an existing
/// name overwrites its Keychain item, matching the GUI import action.
/// Does not persist `prefs`.
pub fn import_profile(
    prefs: &mut Prefs,
    name: &str,
    text: &str,
    select: bool,
) -> Result<(), ServiceError> {
    let _ = check_config_text(name, text)?;
    keychain::save_profile(name, text.as_bytes()).map_err(|e| {
        ServiceError::new(
            ServiceErrorKind::Keychain,
            format!("could not save profile: {e}"),
        )
    })?;
    if !prefs.profiles.iter().any(|p| p == name) {
        prefs.profiles.push(name.to_string());
    }
    if select {
        prefs.selected = Some(name.to_string());
    }
    Ok(())
}

/// Delete a profile from the Keychain and `prefs`. When the removed
/// profile was selected, the first remaining profile becomes selected
/// (GUI behavior). Does not persist `prefs`.
pub fn remove_profile(prefs: &mut Prefs, name: &str) -> Result<(), ServiceError> {
    if !prefs.profiles.iter().any(|p| p == name) {
        return Err(ServiceError::new(
            ServiceErrorKind::ProfileNotFound,
            format!("profile '{name}' not found"),
        ));
    }
    keychain::delete_profile(name).map_err(|e| {
        ServiceError::new(
            ServiceErrorKind::Keychain,
            format!("could not delete profile: {e}"),
        )
    })?;
    prefs.profiles.retain(|p| p != name);
    if prefs.selected.as_deref() == Some(name) {
        prefs.selected = prefs.profiles.first().cloned();
    }
    Ok(())
}

/// Select an imported profile. Does not persist `prefs`.
pub fn select_profile(prefs: &mut Prefs, name: &str) -> Result<(), ServiceError> {
    if !prefs.profiles.iter().any(|p| p == name) {
        return Err(ServiceError::new(
            ServiceErrorKind::ProfileNotFound,
            format!("profile '{name}' not found"),
        ));
    }
    prefs.selected = Some(name.to_string());
    Ok(())
}

// ---------------------------------------------------------------------------
// Split tunneling.
// ---------------------------------------------------------------------------

/// Normalize and install a split-tunneling preference. Custom/Exclude
/// CIDRs and domains are normalized/deduplicated; an empty list is
/// rejected. Does not persist `prefs`.
pub fn set_split(prefs: &mut Prefs, split: SplitPrefs) -> Result<(), ServiceError> {
    let normalized = match split {
        SplitPrefs::Full => SplitPrefs::Full,
        SplitPrefs::Custom { cidrs, domains } => normalize_list_pref(cidrs, domains, false)?,
        SplitPrefs::Exclude { cidrs, domains } => normalize_list_pref(cidrs, domains, true)?,
    };
    prefs.split = normalized;
    Ok(())
}

fn normalize_list_pref(
    cidrs: Vec<String>,
    domains: Vec<String>,
    exclude: bool,
) -> Result<SplitPrefs, ServiceError> {
    let mut clean_cidrs = Vec::new();
    let mut seen_cidrs = HashSet::new();
    for cidr in &cidrs {
        let norm = prefs::normalize_cidr(cidr).map_err(invalid_input)?;
        if seen_cidrs.insert(norm.clone()) {
            clean_cidrs.push(norm);
        }
    }
    let mut clean_domains = Vec::new();
    let mut seen_domains = HashSet::new();
    for domain in &domains {
        let norm = prefs::normalize_domain(domain).map_err(invalid_input)?;
        if seen_domains.insert(norm.clone()) {
            clean_domains.push(norm);
        }
    }
    if clean_cidrs.is_empty() && clean_domains.is_empty() {
        return Err(invalid_input("address list is empty"));
    }
    Ok(if exclude {
        SplitPrefs::Exclude {
            cidrs: clean_cidrs,
            domains: clean_domains,
        }
    } else {
        SplitPrefs::Custom {
            cidrs: clean_cidrs,
            domains: clean_domains,
        }
    })
}

/// Bounded resolver timeout for split-tunneling domain entries.
const SPLIT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(4);

fn resolution_error(index: usize) -> ServiceError {
    ServiceError::new(
        ServiceErrorKind::DomainResolution,
        format!("could not resolve split domain at index {index}"),
    )
}

/// Resolve one domain to canonical `/32` and `/128` CIDRs. Runs the blocking
/// lookup on a detached thread with a hard timeout; errors never echo the
/// hostname (security invariant).
fn resolve_domain_cidrs(domain: &str, index: usize) -> Result<Vec<String>, ServiceError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let query = format!("{domain}:0");
    std::thread::spawn(move || {
        let _ = tx.send(
            query
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<std::net::SocketAddr>>()),
        );
    });
    let addrs = rx
        .recv_timeout(SPLIT_RESOLVE_TIMEOUT)
        .map_err(|_| resolution_error(index))?
        .map_err(|_| resolution_error(index))?;
    let mut out = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        let cidr = if ip.is_ipv4() {
            format!("{ip}/32")
        } else {
            format!("{ip}/128")
        };
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    if out.is_empty() {
        return Err(resolution_error(index));
    }
    Ok(out)
}

/// Normalize a stored CIDR/domain list and resolve domains to host
/// CIDRs, de-duplicated in first-seen order.
fn resolve_split_list<F>(
    cidrs: &[String],
    domains: &[String],
    resolve_domain: &mut F,
) -> Result<Vec<String>, ServiceError>
where
    F: FnMut(&str, usize) -> Result<Vec<String>, ServiceError>,
{
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for cidr in cidrs {
        let norm = prefs::normalize_cidr(cidr).map_err(invalid_input)?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    for (idx, domain) in domains.iter().enumerate() {
        let norm = prefs::normalize_domain(domain).map_err(invalid_input)?;
        let resolved = resolve_domain(&norm, idx + 1)?;
        for cidr in resolved {
            let norm = prefs::normalize_cidr(&cidr).map_err(invalid_input)?;
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    if out.is_empty() {
        return Err(invalid_input("address list is empty"));
    }
    Ok(out)
}

/// `(allowed_ips, exclude_ips, apply_dns)` resolved for one connect.
pub type ConnectOptions = (Option<Vec<String>>, Option<Vec<String>>, Option<bool>);

fn connect_options_with_resolver<F>(
    split: &SplitPrefs,
    allowed_override: Option<&[String]>,
    no_dns: bool,
    mut resolve_domain: F,
) -> Result<ConnectOptions, ServiceError>
where
    F: FnMut(&str, usize) -> Result<Vec<String>, ServiceError>,
{
    let (allowed, exclude) = match allowed_override {
        Some(list) => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for entry in list {
                let norm = prefs::normalize_cidr(entry).map_err(invalid_input)?;
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
            if out.is_empty() {
                return Err(invalid_input("allowed ips list is empty"));
            }
            (Some(out), None)
        }
        None => match split {
            SplitPrefs::Custom { cidrs, domains } => {
                let out = resolve_split_list(cidrs, domains, &mut resolve_domain)?;
                (Some(out), None)
            }
            SplitPrefs::Exclude { cidrs, domains } => {
                let out = resolve_split_list(cidrs, domains, &mut resolve_domain)?;
                (None, Some(out))
            }
            SplitPrefs::Full => (None, None),
        },
    };
    let apply_dns =
        if no_dns || (allowed_override.is_none() && matches!(split, SplitPrefs::Custom { .. })) {
            Some(false)
        } else {
            None
        };
    Ok((allowed, exclude, apply_dns))
}

/// Resolve connect IPC options from persisted split prefs plus explicit
/// overrides (CLI `--allowed-ips` / `--no-dns`). Precedence: an explicit
/// `--allowed-ips` list replaces the split list (including any persisted
/// exclusion); `--no-dns` forces `apply_dns=false`; otherwise a custom
/// split implies `apply_dns=false` (GUI behavior) and full/exclude splits
/// leave `apply_dns` unset (helper default). An exclude split sends its
/// resolved list as `exclude_ips` and keeps the config AllowedIPs
/// untouched. Domain entries are resolved fresh on every call so changing
/// DNS answers are picked up on reconnect. Returns
/// `(allowed_ips, exclude_ips, apply_dns)` for the IPC request.
pub fn connect_options_for(
    split: &SplitPrefs,
    allowed_override: Option<&[String]>,
    no_dns: bool,
) -> Result<ConnectOptions, ServiceError> {
    connect_options_with_resolver(split, allowed_override, no_dns, resolve_domain_cidrs)
}

// ---------------------------------------------------------------------------
// Connect operations.
// ---------------------------------------------------------------------------

/// True when the helper reports an active (connected/connecting) tunnel.
/// Unreachable/error states count as inactive, so offline profile
/// management stays available (GUI parity).
pub fn tunnel_active(socket: &Path, timeout: Duration) -> bool {
    match helper::status_at(socket, timeout) {
        Ok(status) => status.state == "connected" || status.state == "connecting",
        Err(_) => false,
    }
}

/// Send raw config bytes to the helper for connection. Returns the
/// interface name reported by the helper (empty when absent).
pub fn connect_with_config_bytes(
    bytes: &[u8],
    allowed_ips: Option<&[String]>,
    exclude_ips: Option<&[String]>,
    apply_dns: Option<bool>,
    socket: &Path,
    timeout: Duration,
) -> Result<String, ServiceError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ServiceError::new(
            ServiceErrorKind::ConfigInvalid,
            "configuration exceeds maximum size",
        ));
    }
    let mut b64 = STANDARD.encode(bytes);
    let mut request = ipc::request_connect_with_options(&b64, allowed_ips, exclude_ips, apply_dns);
    utun_proto::wipe_string(&mut b64);
    let result = helper::connect_at(socket, &request, timeout);
    if let Some(obj) = request.as_object_mut() {
        if let Some(serde_json::Value::String(mut sent)) = obj.remove("config_b64") {
            utun_proto::wipe_string(&mut sent);
        }
    }
    let value = result.map_err(|e| map_call_error(socket, e))?;
    Ok(value
        .get("iface")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string())
}

/// Connect by importing profile name: load from Keychain and ask the
/// helper to connect. No local validation (H8): the root helper is the
/// validation authority at its IPC boundary, same as the GUI worker.
pub fn connect_profile_with_options(
    name: &str,
    split: &SplitPrefs,
    allowed_override: Option<&[String]>,
    no_dns: bool,
    socket: &Path,
    timeout: Duration,
) -> Result<String, ServiceError> {
    let bytes = match keychain::load_profile(name) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(ServiceError::new(
                ServiceErrorKind::ProfileNotFound,
                format!("profile '{name}' not found in Keychain"),
            ));
        }
        Err(e) => {
            return Err(ServiceError::new(
                ServiceErrorKind::Keychain,
                format!("could not load profile: {e}"),
            ));
        }
    };
    let mut text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => {
            // Wipe the erroneous UTF-8 copy (secret material) before
            // returning; the plain String drop would not zeroize it.
            let mut bad = e.into_bytes();
            utun_proto::wipe_bytes(&mut bad);
            return Err(ServiceError::new(
                ServiceErrorKind::ConfigInvalid,
                "saved profile is not valid UTF-8",
            ));
        }
    };
    let (allowed, exclude, apply_dns) = match connect_options_for(split, allowed_override, no_dns) {
        Ok(options) => options,
        Err(e) => {
            utun_proto::wipe_string(&mut text);
            return Err(e);
        }
    };
    let result = connect_with_config_bytes(
        text.as_bytes(),
        allowed.as_deref(),
        exclude.as_deref(),
        apply_dns,
        socket,
        timeout,
    );
    utun_proto::wipe_string(&mut text);
    result
}

/// Connect the named Keychain profile using persisted split prefs
/// (the exact GUI connect path, parameterized by socket/timeout).
pub fn connect_profile(
    name: &str,
    split: &SplitPrefs,
    socket: &Path,
    timeout: Duration,
) -> Result<String, ServiceError> {
    connect_profile_with_options(name, split, None, false, socket, timeout)
}

/// Persist prefs, mapping failures to a typed service error.
pub fn save_prefs(prefs: &Prefs) -> Result<(), ServiceError> {
    prefs::save_prefs(prefs).map_err(|e| {
        ServiceError::new(
            ServiceErrorKind::Prefs,
            format!("could not save preferences: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefs::Prefs;

    #[test]
    fn connect_options_follow_split_and_overrides() {
        let full = SplitPrefs::Full;
        let custom = SplitPrefs::Custom {
            cidrs: vec!["192.0.2.0/24".into()],
            domains: vec![],
        };
        // Full tunnel: helper defaults (no override fields).
        assert_eq!(
            connect_options_for(&full, None, false).unwrap(),
            (None, None, None)
        );
        // Custom split: cidrs sent, DNS skipped (GUI behavior).
        assert_eq!(
            connect_options_for(&custom, None, false).unwrap(),
            (Some(vec!["192.0.2.0/24".into()]), None, Some(false))
        );
        // Explicit allowed-ips replaces the split list; DNS untouched.
        assert_eq!(
            connect_options_for(&custom, Some(&["10.0.0.5".into()]), false).unwrap(),
            (Some(vec!["10.0.0.5/32".into()]), None, None)
        );
        // --no-dns always wins.
        assert_eq!(
            connect_options_for(&full, None, true).unwrap(),
            (None, None, Some(false))
        );
        // Invalid entries are rejected without echoing the value.
        let err = connect_options_for(&full, Some(&["bogus-SECRET".into()]), false).unwrap_err();
        assert_eq!(err.kind, ServiceErrorKind::InvalidInput);
        assert!(!err.message.contains("SECRET"));
        assert!(connect_options_for(&full, Some(&[]), false).is_err());
    }

    #[test]
    fn connect_options_resolve_domains_and_dedupe() {
        let split = SplitPrefs::Custom {
            cidrs: vec!["192.0.2.0/24".into()],
            domains: vec!["example.com".into()],
        };
        let mut calls = Vec::new();
        let (allowed, exclude, apply_dns) =
            connect_options_with_resolver(&split, None, false, |domain, index| {
                calls.push((domain.to_string(), index));
                Ok(vec!["192.0.2.10/32".into(), "2001:db8::1/128".into()])
            })
            .unwrap();
        assert_eq!(calls, vec![("example.com".to_string(), 1)]);
        assert_eq!(
            allowed,
            Some(vec![
                "192.0.2.0/24".into(),
                "192.0.2.10/32".into(),
                "2001:db8::1/128".into()
            ])
        );
        assert_eq!(exclude, None);
        assert_eq!(apply_dns, Some(false));

        // Resolver errors are surfaced without the domain name.
        let err = connect_options_with_resolver(&split, None, false, |_, index| {
            Err(resolution_error(index))
        })
        .unwrap_err();
        assert_eq!(err.kind, ServiceErrorKind::DomainResolution);
        assert_eq!(err.code(), "domain_resolution_failed");
        assert_eq!(err.exit_code(), 1);
        assert!(!err.message.contains("example.com"));
    }

    #[test]
    fn connect_options_exclude_keeps_full_tunnel_and_resolves_domains() {
        let split = SplitPrefs::Exclude {
            cidrs: vec!["192.0.2.55".into()],
            domains: vec!["example.com".into()],
        };
        let (allowed, exclude, apply_dns) =
            connect_options_with_resolver(&split, None, false, |_, _| {
                Ok(vec!["192.0.2.10/32".into(), "2001:db8::1/128".into()])
            })
            .unwrap();
        // No AllowedIPs override: the config tunnel stays full.
        assert_eq!(allowed, None);
        assert_eq!(
            exclude,
            Some(vec![
                "192.0.2.55/32".into(),
                "192.0.2.10/32".into(),
                "2001:db8::1/128".into()
            ])
        );
        // DNS handling stays at the helper default (unlike custom split).
        assert_eq!(apply_dns, None);

        // An explicit --allowed-ips override replaces the split list,
        // including any persisted exclusion.
        let (allowed, exclude, _) =
            connect_options_with_resolver(&split, Some(&["10.0.0.5".into()]), false, |_, i| {
                Err(resolution_error(i))
            })
            .unwrap();
        assert_eq!(allowed, Some(vec!["10.0.0.5/32".into()]));
        assert_eq!(exclude, None);
    }

    #[test]
    fn set_split_normalizes_dedupes_and_rejects_empty() {
        let mut prefs = Prefs::default();
        set_split(
            &mut prefs,
            SplitPrefs::Custom {
                cidrs: vec![
                    "192.0.2.7".into(),
                    "192.0.2.7/32".into(),
                    "2001:db8::/32".into(),
                ],
                domains: vec!["Example.COM".into(), "example.com".into()],
            },
        )
        .unwrap();
        assert_eq!(
            prefs.split,
            SplitPrefs::Custom {
                cidrs: vec!["192.0.2.7/32".into(), "2001:db8::/32".into()],
                domains: vec!["example.com".into()],
            }
        );
        assert!(set_split(
            &mut prefs,
            SplitPrefs::Custom {
                cidrs: vec![],
                domains: vec![],
            }
        )
        .is_err());
        set_split(&mut prefs, SplitPrefs::Full).unwrap();
        assert_eq!(prefs.split, SplitPrefs::Full);
        // Exclude variant normalizes the same way and stays distinct.
        set_split(
            &mut prefs,
            SplitPrefs::Exclude {
                cidrs: vec!["192.0.2.7".into(), "192.0.2.7/32".into()],
                domains: vec!["Example.COM".into(), "example.com".into()],
            },
        )
        .unwrap();
        assert_eq!(
            prefs.split,
            SplitPrefs::Exclude {
                cidrs: vec!["192.0.2.7/32".into()],
                domains: vec!["example.com".into()],
            }
        );
        assert!(set_split(
            &mut prefs,
            SplitPrefs::Exclude {
                cidrs: vec![],
                domains: vec![],
            }
        )
        .is_err());
    }

    #[test]
    fn select_profile_requires_imported_profile() {
        let mut prefs = Prefs {
            profiles: vec!["work".into()],
            ..Prefs::default()
        };
        select_profile(&mut prefs, "work").unwrap();
        assert_eq!(prefs.selected.as_deref(), Some("work"));
        let err = select_profile(&mut prefs, "missing").unwrap_err();
        assert_eq!(err.kind, ServiceErrorKind::ProfileNotFound);
        assert_eq!(err.code(), "profile_not_found");
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn import_profile_rejects_invalid_config_before_keychain() {
        let mut prefs = Prefs::default();
        let err = import_profile(&mut prefs, "bad", "[Interface]\nPrivateKey = nope\n", true)
            .unwrap_err();
        assert_eq!(err.kind, ServiceErrorKind::ConfigInvalid);
        assert!(prefs.profiles.is_empty());
    }

    #[test]
    fn split_file_parser_normalizes_and_rejects_empty() {
        let dir = std::env::temp_dir().join(format!("amnezia-service-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("split.txt");
        fs::write(
            &path,
            "# comment\n192.0.2.7\n2001:db8::/32\n192.0.2.7\nTelemost.Yandex.RU\ntelemost.yandex.ru\n",
        )
        .unwrap();
        let list = read_split_file(&path).unwrap();
        assert_eq!(
            list,
            SplitPrefs::Custom {
                cidrs: vec!["192.0.2.7/32".into(), "2001:db8::/32".into()],
                domains: vec!["telemost.yandex.ru".into()],
            }
        );
        let exclude = read_split_file_exclude(&path).unwrap();
        assert_eq!(
            exclude,
            SplitPrefs::Exclude {
                cidrs: vec!["192.0.2.7/32".into(), "2001:db8::/32".into()],
                domains: vec!["telemost.yandex.ru".into()],
            }
        );
        fs::write(&path, "# only comments\n\n").unwrap();
        assert!(read_split_file(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(
            ServiceError::new(ServiceErrorKind::HelperUnavailable, "x").exit_code(),
            3
        );
        assert_eq!(
            ServiceError::new(ServiceErrorKind::TunnelActive, "x").exit_code(),
            1
        );
        assert_eq!(
            ServiceError::new(ServiceErrorKind::ConfigInvalid, "x").exit_code(),
            4
        );
        assert_eq!(
            ServiceError::new(ServiceErrorKind::Helper, "x").code(),
            "helper_error"
        );
    }
}
