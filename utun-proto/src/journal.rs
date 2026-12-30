//! Crash-recovery journal for the root helper.
//!
//! Journal-before-apply (H1): `netcfg::configure_with_journal` builds the
//! full cleanup plan (utun name, fixed `/sbin/route` deletion argv arrays,
//! and the original DNS servers/service) and invokes the journal callback
//! BEFORE the first mutating call (`route add` / DNS set / interface ioctl).
//! A crash at any later point therefore cannot orphan routes or DNS: the
//! journal already covers every change the apply phase may have made
//! (replaying a delete for a not-yet-added route is a harmless no-op).
//! Clean stop removes the journal. If the helper crashes hard (`kill -9`,
//! panic/abort, reboot not clearing `/var/run`), the next `serve` startup
//! replays those fixed-argv cleanup commands before binding the socket.
//!
//! The journal never contains config text or key material, and replay never
//! accepts an arbitrary program path: routes always use `/sbin/route` and DNS
//! always uses `/usr/sbin/networksetup`.

use crate::netcfg::{self, NetCleanup, NetCleanupSnapshot, PlannedRoute};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const JOURNAL_DIR: &str = "/var/run/amneziars-helper";
pub const JOURNAL_FILE_NAME: &str = "state.json";
pub const JOURNAL_VERSION: u32 = 2;
/// Legacy v1 journals carried route-delete argv arrays; still readable
/// (argv replay) so a crash of an older helper before upgrade recovers.
const JOURNAL_VERSION_LEGACY_V1: u32 = 1;

/// Maximum accepted journal file size (defense against corrupt/hostile files).
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const ROUTE_PROGRAM: &str = "/sbin/route";
const NETWORKSETUP_PROGRAM: &str = "/usr/sbin/networksetup";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsJournal {
    pub service: String,
    pub original_servers: Vec<IpAddr>,
}

/// One structured route in a v2 journal (H7). Mirrors
/// `netcfg::PlannedRoute`; kept as a separate serde type so the on-disk
/// format stays explicit and versionable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalRoute {
    pub destination: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub gateway_scope: Option<String>,
    pub interface: String,
    pub host: bool,
}

impl From<&PlannedRoute> for JournalRoute {
    fn from(route: &PlannedRoute) -> Self {
        Self {
            destination: route.destination,
            prefix: route.prefix,
            gateway: route.gateway,
            gateway_scope: route.gateway_scope.clone(),
            interface: route.interface.clone(),
            host: route.host,
        }
    }
}

impl From<&JournalRoute> for PlannedRoute {
    fn from(route: &JournalRoute) -> Self {
        Self {
            destination: route.destination,
            prefix: route.prefix,
            gateway: route.gateway,
            gateway_scope: route.gateway_scope.clone(),
            interface: route.interface.clone(),
            host: route.host,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalState {
    pub version: u32,
    pub ifname: String,
    /// Legacy v1 only: route deletion argv arrays in apply order.
    /// Always empty in v2 journals (structured `routes` instead).
    #[serde(default)]
    pub route_del_args: Vec<Vec<String>>,
    /// v2: structured routes in apply order; recovery replays in reverse.
    #[serde(default)]
    pub routes: Vec<JournalRoute>,
    /// Original DNS state only if DNS was applied; None when apply_dns=false.
    pub dns: Option<DnsJournal>,
}

impl JournalState {
    pub fn from_cleanup(cleanup: &NetCleanup) -> Self {
        Self::from_snapshot(&cleanup.snapshot())
    }

    pub fn from_snapshot(snapshot: &NetCleanupSnapshot) -> Self {
        Self {
            version: JOURNAL_VERSION,
            ifname: snapshot.ifname.clone(),
            route_del_args: Vec::new(),
            routes: snapshot.routes.iter().map(JournalRoute::from).collect(),
            dns: snapshot.dns.as_ref().map(|d| DnsJournal {
                service: d.service.clone(),
                original_servers: d.original_servers.clone(),
            }),
        }
    }
}

/// Validate one structured journal route (v2).
pub fn validate_journal_route(route: &JournalRoute) -> Result<(), String> {
    let max_prefix: u8 = if route.destination.is_ipv4() { 32 } else { 128 };
    if route.prefix > max_prefix {
        return Err("invalid journal route prefix".to_string());
    }
    if route.host && route.prefix != max_prefix {
        return Err("host journal route must use the maximum prefix".to_string());
    }
    // Interface may be a system interface (endpoint bypass) or utunN
    // (tunnel CIDR routes).
    if netcfg::validate_system_ifname(&route.interface).is_err()
        && netcfg::validate_ifname(&route.interface).is_err()
    {
        return Err("invalid journal route interface".to_string());
    }
    if let Some(scope) = &route.gateway_scope {
        netcfg::validate_system_ifname(scope)
            .map_err(|_| "invalid journal route gateway scope".to_string())?;
    }
    if let Some(gw) = route.gateway {
        if gw.is_ipv6() != route.destination.is_ipv6() {
            return Err("journal route gateway family mismatch".to_string());
        }
        if !route.host {
            return Err("non-host journal route must not carry a gateway".to_string());
        }
        if let IpAddr::V6(v6) = gw {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            if link_local && route.gateway_scope.is_none() {
                return Err("link-local journal gateway requires a scope".to_string());
            }
        }
    } else if route.gateway_scope.is_some() {
        return Err("journal route gateway scope without gateway".to_string());
    }
    Ok(())
}

/// Strictly parse legacy v1 route-delete argv into a structured
/// `PlannedRoute`. Only the exact grammar produced by
/// `netcfg::route_delete_argv` is accepted; replay then derives argv from
/// the typed fields instead of executing stored arguments.
pub fn parse_legacy_del_args(del_args: &[String], ifname: &str) -> Result<PlannedRoute, String> {
    for arg in del_args {
        if arg.is_empty()
            || arg.len() > 128
            || arg
                .chars()
                .any(|c| c == '\0' || c.is_control() || c.is_whitespace())
        {
            return Err("invalid journal route argument".to_string());
        }
    }
    if del_args.len() < 2 || del_args[0] != "-n" || del_args[1] != "delete" {
        return Err("invalid journal route argv".to_string());
    }
    let mut i = 2;
    let mut inet6 = false;
    if del_args.get(i).map(String::as_str) == Some("-inet6") {
        inet6 = true;
        i += 1;
    }
    match del_args.get(i).map(String::as_str) {
        Some("-host") => {
            i += 1;
            let dest_text = del_args
                .get(i)
                .ok_or_else(|| "invalid journal route argv".to_string())?;
            i += 1;
            let destination: IpAddr = dest_text
                .parse()
                .map_err(|_| "invalid journal route destination".to_string())?;
            if inet6 != destination.is_ipv6() {
                return Err("journal route family flag mismatch".to_string());
            }
            let gateway;
            let gateway_scope;
            let interface;
            match del_args.get(i).map(String::as_str) {
                Some("-gateway") => {
                    i += 1;
                    let gw_text = del_args
                        .get(i)
                        .ok_or_else(|| "invalid journal route argv".to_string())?;
                    i += 1;
                    let (gw_part, scope_part) = match gw_text.split_once('%') {
                        Some((gw, scope)) => (gw, Some(scope.to_string())),
                        None => (gw_text.as_str(), None),
                    };
                    gateway = Some(
                        gw_part
                            .parse::<IpAddr>()
                            .map_err(|_| "invalid journal route gateway".to_string())?,
                    );
                    gateway_scope = scope_part;
                    if gateway_scope.is_some() && gateway.map(|g| g.is_ipv6()) != Some(true) {
                        return Err("journal route gateway scope mismatch".to_string());
                    }
                    // v1 host-gateway argv did not record the system
                    // interface; reuse the journal's validated utun name.
                    interface = ifname.to_string();
                }
                Some("-interface") => {
                    i += 1;
                    interface = del_args
                        .get(i)
                        .ok_or_else(|| "invalid journal route argv".to_string())?
                        .clone();
                    i += 1;
                    gateway = None;
                    gateway_scope = None;
                }
                _ => return Err("invalid journal route argv".to_string()),
            }
            if i != del_args.len() {
                return Err("invalid journal route argv".to_string());
            }
            if gateway.is_none() && interface.is_empty() {
                return Err("invalid journal route argv".to_string());
            }
            let prefix = if destination.is_ipv4() { 32 } else { 128 };
            let route = PlannedRoute {
                destination,
                prefix,
                gateway,
                gateway_scope,
                interface,
                host: true,
            };
            validate_journal_route(&JournalRoute::from(&route))?;
            Ok(route)
        }
        Some("-net") => {
            i += 1;
            let cidr_text = del_args
                .get(i)
                .ok_or_else(|| "invalid journal route argv".to_string())?;
            i += 1;
            let (addr_text, prefix_text) = cidr_text
                .split_once('/')
                .ok_or_else(|| "invalid journal route destination".to_string())?;
            let destination: IpAddr = addr_text
                .parse()
                .map_err(|_| "invalid journal route destination".to_string())?;
            let prefix: u8 = prefix_text
                .parse()
                .map_err(|_| "invalid journal route prefix".to_string())?;
            if inet6 != destination.is_ipv6() {
                return Err("journal route family flag mismatch".to_string());
            }
            if del_args.get(i).map(String::as_str) != Some("-interface") {
                return Err("invalid journal route argv".to_string());
            }
            i += 1;
            let interface = del_args
                .get(i)
                .ok_or_else(|| "invalid journal route argv".to_string())?
                .clone();
            i += 1;
            if i != del_args.len() {
                return Err("invalid journal route argv".to_string());
            }
            let route = PlannedRoute {
                destination,
                prefix,
                gateway: None,
                gateway_scope: None,
                interface,
                host: false,
            };
            validate_journal_route(&JournalRoute::from(&route))?;
            Ok(route)
        }
        _ => Err("invalid journal route argv".to_string()),
    }
}

/// Checks version (v1 legacy argv or v2 structured routes), utun ifname,
/// route shape, and DNS service name. Original DNS servers are typed as
/// `IpAddr` by serde.
pub fn validate_journal_state(state: &JournalState) -> Result<(), String> {
    if state.version != JOURNAL_VERSION && state.version != JOURNAL_VERSION_LEGACY_V1 {
        return Err("unsupported journal version".to_string());
    }
    netcfg::validate_ifname(&state.ifname)
        .map_err(|_| "invalid journal interface name".to_string())?;
    if state.version == JOURNAL_VERSION_LEGACY_V1 {
        if !state.routes.is_empty() {
            return Err("legacy journal must not carry structured routes".to_string());
        }
        for del_args in &state.route_del_args {
            parse_legacy_del_args(del_args, &state.ifname)?;
        }
    } else {
        if !state.route_del_args.is_empty() {
            return Err("v2 journal must not carry legacy route argv".to_string());
        }
        for route in &state.routes {
            validate_journal_route(route)?;
        }
    }
    if let Some(dns) = &state.dns {
        netcfg::validate_service_name(&dns.service)
            .map_err(|_| "invalid journal DNS service name".to_string())?;
    }
    Ok(())
}

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(md) => validate_private_dir(dir, &md),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            let md = fs::symlink_metadata(dir)?;
            validate_private_dir(dir, &md)
        }
        Err(e) => Err(e),
    }
}

fn validate_private_dir(_dir: &Path, md: &fs::Metadata) -> io::Result<()> {
    if !md.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal directory is not a real directory",
        ));
    }
    if md.uid() != euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal directory is owned by an unexpected user",
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal directory has overly permissive mode",
        ));
    }
    Ok(())
}

pub fn write_journal_at(dir: &Path, state: &JournalState) -> io::Result<()> {
    validate_journal_state(state).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    ensure_private_dir(dir)?;

    let tmp_path = dir.join(format!("{JOURNAL_FILE_NAME}.tmp"));
    let final_path = dir.join(JOURNAL_FILE_NAME);

    // Never follow a pre-existing temp path/symlink.
    match fs::symlink_metadata(&tmp_path) {
        Ok(_) => fs::remove_file(&tmp_path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let bytes = serde_json::to_vec(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("journal encode: {e}")))?;

    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, &final_path)?;
        fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600))?;
        sync_dir(dir)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

pub fn read_journal_at(dir: &Path) -> io::Result<Option<JournalState>> {
    let path = dir.join(JOURNAL_FILE_NAME);
    let md = match fs::symlink_metadata(&path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !md.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal state is not a regular file",
        ));
    }
    if md.uid() != euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal state is owned by an unexpected user",
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal state has overly permissive mode",
        ));
    }
    if md.len() > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal state is too large",
        ));
    }
    let bytes = fs::read(&path)?;
    let state: JournalState = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid journal state"))?;
    validate_journal_state(&state).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(state))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let file = fs::File::open(dir)?;
    file.sync_all()
}

pub fn remove_journal_at(dir: &Path) -> io::Result<()> {
    let path = dir.join(JOURNAL_FILE_NAME);
    match fs::remove_file(&path) {
        Ok(()) => sync_dir(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn write_journal(state: &JournalState) -> io::Result<()> {
    write_journal_at(Path::new(JOURNAL_DIR), state)
}

pub fn read_journal() -> io::Result<Option<JournalState>> {
    read_journal_at(Path::new(JOURNAL_DIR))
}

pub fn remove_journal() -> io::Result<()> {
    remove_journal_at(Path::new(JOURNAL_DIR))
}

/// Replays cleanup using the injected fixed-argv runner (the exec
/// fallback seam): v1 journals replay their stored argv, v2 journals
/// replay delete argv derived from the structured routes, both in
/// reverse apply order. Tests pass a recording closure and never exec.
pub fn replay_journal_with<F>(state: &JournalState, mut run_fixed: F) -> Vec<String>
where
    F: FnMut(&str, &[String]) -> io::Result<()>,
{
    if let Err(e) = validate_journal_state(state) {
        return vec![format!("journal state rejected: {e}")];
    }
    let mut errors = Vec::new();
    if state.version == JOURNAL_VERSION_LEGACY_V1 {
        for del_args in state.route_del_args.iter().rev() {
            let planned = match parse_legacy_del_args(del_args, &state.ifname) {
                Ok(p) => p,
                Err(e) => {
                    errors.push(format!("journal state rejected: {e}"));
                    continue;
                }
            };
            let args = netcfg::route_delete_argv(&planned);
            if let Err(e) = run_fixed(ROUTE_PROGRAM, &args) {
                errors.push(format!("route cleanup failed: {e}"));
            }
        }
    } else {
        for route in state.routes.iter().rev() {
            let planned = PlannedRoute::from(route);
            let del_args = netcfg::route_delete_argv(&planned);
            if let Err(e) = run_fixed(ROUTE_PROGRAM, &del_args) {
                errors.push(format!("route cleanup failed: {e}"));
            }
        }
    }
    if let Some(dns) = &state.dns {
        let mut args = vec!["-setdnsservers".to_string(), dns.service.clone()];
        if dns.original_servers.is_empty() {
            args.push("Empty".to_string());
        } else {
            for ip in &dns.original_servers {
                args.push(ip.to_string());
            }
        }
        if let Err(e) = run_fixed(NETWORKSETUP_PROGRAM, &args) {
            errors.push(format!("DNS restore failed: {e}"));
        }
    }
    errors
}

/// Production replay: v2 routes are deleted via the native PF_ROUTE
/// socket with exec fallback (`netcfg::delete_routes_or_fallback`),
/// legacy v1 journals replay their stored argv, DNS is restored via
/// networksetup. Never accepts program paths from journal content.
pub fn replay_journal(state: &JournalState) -> Vec<String> {
    if let Err(e) = validate_journal_state(state) {
        return vec![format!("journal state rejected: {e}")];
    }
    let mut errors = Vec::new();
    if state.version == JOURNAL_VERSION_LEGACY_V1 {
        let mut planned: Vec<PlannedRoute> = Vec::new();
        for del_args in &state.route_del_args {
            match parse_legacy_del_args(del_args, &state.ifname) {
                Ok(route) => planned.push(route),
                Err(e) => errors.push(format!("journal state rejected: {e}")),
            }
        }
        errors.extend(netcfg::delete_routes_or_fallback(&planned));
    } else {
        let planned: Vec<PlannedRoute> = state.routes.iter().map(PlannedRoute::from).collect();
        errors.extend(netcfg::delete_routes_or_fallback(&planned));
    }
    if let Some(dns) = &state.dns {
        if let Err(e) = netcfg::restore_dns_servers(&dns.service, &dns.original_servers) {
            errors.push(format!("DNS restore failed: {e}"));
        }
    }
    errors
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub had_journal: bool,
    pub route_errors: usize,
    pub dns_failed: bool,
}

pub fn recover_at_startup_with<F>(dir: &Path, run_fixed: F) -> io::Result<RecoveryOutcome>
where
    F: FnMut(&str, &[String]) -> io::Result<()>,
{
    let state = match read_journal_at(dir)? {
        Some(state) => state,
        None => return Ok(RecoveryOutcome::default()),
    };
    let errors = replay_journal_with(&state, run_fixed);
    if errors.is_empty() {
        remove_journal_at(dir)?;
    }
    Ok(recovery_outcome(&errors))
}

fn recovery_outcome(errors: &[String]) -> RecoveryOutcome {
    RecoveryOutcome {
        had_journal: true,
        route_errors: errors
            .iter()
            .filter(|e| e.starts_with("route cleanup failed"))
            .count(),
        dns_failed: errors.iter().any(|e| e.starts_with("DNS restore failed")),
    }
}

pub fn recover_at_startup_at(dir: &Path) -> io::Result<RecoveryOutcome> {
    let state = match read_journal_at(dir)? {
        Some(state) => state,
        None => return Ok(RecoveryOutcome::default()),
    };
    let errors = replay_journal(&state);
    if errors.is_empty() {
        remove_journal_at(dir)?;
    }
    Ok(recovery_outcome(&errors))
}

pub fn recover_at_startup() -> io::Result<RecoveryOutcome> {
    recover_at_startup_at(Path::new(JOURNAL_DIR))
}
