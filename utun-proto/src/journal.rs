//! Crash-recovery journal for the root helper.
//!
//! Immediately after `netcfg::configure` succeeds the helper writes a small,
//! secret-free snapshot of the cleanup actions it owns (utun name, fixed
//! `/sbin/route` deletion argv arrays, and the original DNS servers/service).
//! Clean stop removes the journal. If the helper crashes hard (`kill -9`,
//! panic/abort, reboot not clearing `/var/run`), the next `serve` startup
//! replays those fixed-argv cleanup commands before binding the socket.
//!
//! The journal never contains config text or key material, and replay never
//! accepts an arbitrary program path: routes always use `/sbin/route` and DNS
//! always uses `/usr/sbin/networksetup`.

use crate::netcfg::{self, NetCleanup, NetCleanupSnapshot};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const JOURNAL_DIR: &str = "/var/run/amneziars-helper";
pub const JOURNAL_FILE_NAME: &str = "state.json";
pub const JOURNAL_VERSION: u32 = 1;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalState {
    pub version: u32,
    pub ifname: String,
    /// Route deletion argv arrays, in apply order; recovery replays in reverse.
    pub route_del_args: Vec<Vec<String>>,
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
            route_del_args: snapshot.route_del_args.clone(),
            dns: snapshot.dns.as_ref().map(|d| DnsJournal {
                service: d.service.clone(),
                original_servers: d.original_servers.clone(),
            }),
        }
    }
}

/// Checks version, utun ifname, route argv shape/characters, DNS service name.
/// Original DNS servers are typed as `IpAddr` by serde.
pub fn validate_journal_state(state: &JournalState) -> Result<(), String> {
    if state.version != JOURNAL_VERSION {
        return Err("unsupported journal version".to_string());
    }
    netcfg::validate_ifname(&state.ifname).map_err(|_| "invalid journal interface name".to_string())?;
    for del_args in &state.route_del_args {
        if del_args.len() < 2 || del_args[0] != "-n" || del_args[1] != "delete" {
            return Err("invalid journal route argv".to_string());
        }
        for arg in del_args {
            if arg.is_empty()
                || arg.len() > 128
                || arg.chars().any(|c| c == '\0' || c.is_control() || c.is_whitespace())
            {
                return Err("invalid journal route argument".to_string());
            }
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
    validate_journal_state(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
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
    validate_journal_state(&state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(state))
}

pub fn remove_journal_at(dir: &Path) -> io::Result<()> {
    let path = dir.join(JOURNAL_FILE_NAME);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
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

/// Replays cleanup using the injected runner. Production passes fixed-argv
/// `netcfg::run_fixed`; tests pass a recording closure and never exec anything.
pub fn replay_journal_with<F>(state: &JournalState, mut run_fixed: F) -> Vec<String>
where
    F: FnMut(&str, &[String]) -> io::Result<()>,
{
    if let Err(e) = validate_journal_state(state) {
        return vec![format!("journal state rejected: {e}")];
    }
    let mut errors = Vec::new();
    for del_args in state.route_del_args.iter().rev() {
        if let Err(e) = run_fixed(ROUTE_PROGRAM, del_args) {
            errors.push(format!("route cleanup failed: {e}"));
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

pub fn replay_journal(state: &JournalState) -> Vec<String> {
    replay_journal_with(state, |program, args| {
        netcfg::run_fixed(program, args).map(|_| ())
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub had_journal: bool,
    pub route_errors: usize,
    pub dns_failed: bool,
}

pub fn recover_at_startup_with<F>(
    dir: &Path,
    run_fixed: F,
) -> io::Result<RecoveryOutcome>
where
    F: FnMut(&str, &[String]) -> io::Result<()>,
{
    let state = match read_journal_at(dir)? {
        Some(state) => state,
        None => return Ok(RecoveryOutcome::default()),
    };
    let errors = replay_journal_with(&state, run_fixed);
    let route_errors = errors
        .iter()
        .filter(|e| e.starts_with("route cleanup failed"))
        .count();
    let dns_failed = errors.iter().any(|e| e.starts_with("DNS restore failed"));
    remove_journal_at(dir)?;
    Ok(RecoveryOutcome {
        had_journal: true,
        route_errors,
        dns_failed,
    })
}

pub fn recover_at_startup_at(dir: &Path) -> io::Result<RecoveryOutcome> {
    recover_at_startup_with(dir, |program, args| {
        netcfg::run_fixed(program, args).map(|_| ())
    })
}

pub fn recover_at_startup() -> io::Result<RecoveryOutcome> {
    recover_at_startup_at(Path::new(JOURNAL_DIR))
}
