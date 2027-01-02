//! Non-secret preferences stored as JSON at
//! `~/Library/Application Support/AmneziaRust/prefs.json`.
//!
//! Full `.conf` text lives only in the Keychain. This file contains profile
//! names, the selected name, and split-tunneling CIDRs/domains.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
#[derive(Default)]
pub enum SplitPrefs {
    #[default]
    Full,
    Custom {
        #[serde(default)]
        cidrs: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
    },
    /// Full tunnel from config, except listed addresses/domains which
    /// bypass the tunnel via the original default gateway.
    Exclude {
        #[serde(default)]
        cidrs: Vec<String>,
        #[serde(default)]
        domains: Vec<String>,
    },
}

/// Bump together with the Keychain service version in `keychain.rs`.
/// Version 2 moves profiles to `dev.amneziars.menubar.profiles.v2` so the app
/// never touches legacy ad-hoc-ACL Keychain items.
pub const STORAGE_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Prefs {
    /// Missing in legacy `prefs.json`; field-level serde default yields 0 so
    /// the migration in `normalize_and_migrate` triggers. New defaults use
    /// `STORAGE_VERSION` via the manual `Default` impl below.
    #[serde(default)]
    pub storage_version: u32,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub selected: Option<String>,
    #[serde(default)]
    pub split: SplitPrefs,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            storage_version: STORAGE_VERSION,
            profiles: Vec::new(),
            selected: None,
            split: SplitPrefs::default(),
        }
    }
}

/// Normalize a single `IP` or `IP/prefix` string to canonical `IP/prefix`.
/// Error text never echoes the rejected input.
pub fn normalize_cidr(input: &str) -> Result<String, String> {
    if input.is_empty() || input.chars().any(|c| c.is_whitespace()) {
        return Err("invalid address".to_string());
    }
    if let Some((addr, prefix)) = input.split_once('/') {
        if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_digit()) {
            return Err("invalid prefix".to_string());
        }
        let ip: IpAddr = addr.parse().map_err(|_| "invalid IP address".to_string())?;
        let prefix: u8 = prefix.parse().map_err(|_| "invalid prefix".to_string())?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err("invalid prefix".to_string());
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = input
            .parse()
            .map_err(|_| "invalid IP address".to_string())?;
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        Ok(format!("{ip}/{prefix}"))
    }
}

/// Normalize a domain name to lowercase ASCII form. Domains must contain a
/// dot (so a bare invalid token is not silently accepted as a hostname).
/// Error text never echoes the rejected input.
pub fn normalize_domain(input: &str) -> Result<String, String> {
    if input.is_empty() || input.chars().any(|c| c.is_whitespace()) {
        return Err("invalid domain".to_string());
    }
    let trimmed = input.strip_suffix('.').unwrap_or(input);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("invalid domain".to_string());
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err("expected a domain, not an IP address".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains('.') {
        return Err("invalid domain".to_string());
    }
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid domain".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("invalid domain".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid domain".to_string());
        }
    }
    Ok(lower)
}

pub fn prefs_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("AmneziaRust")
            .join("prefs.json"),
    )
}

/// Parse and normalize prefs JSON, applying the one-time storage migration.
/// Returns `(prefs, migrated)`. Pure; never touches the Keychain.
pub fn normalize_and_migrate(mut prefs: Prefs) -> (Prefs, bool) {
    let mut migrated = false;
    // Legacy prefs.json has no storage_version (serde fills 0). The profile
    // names refer to the old ad-hoc-ACL Keychain service, so drop them without
    // reading the old service; keep non-secret split preferences.
    if prefs.storage_version < STORAGE_VERSION {
        prefs.profiles.clear();
        prefs.selected = None;
        prefs.storage_version = STORAGE_VERSION;
        migrated = true;
    }

    let mut seen = HashSet::new();
    prefs
        .profiles
        .retain(|name| !name.is_empty() && seen.insert(name.clone()));
    if let Some(selected) = &prefs.selected {
        if !prefs.profiles.iter().any(|name| name == selected) {
            prefs.selected = None;
        }
    }
    let listed = match &prefs.split {
        SplitPrefs::Custom { cidrs, domains } => Some((cidrs, domains, false)),
        SplitPrefs::Exclude { cidrs, domains } => Some((cidrs, domains, true)),
        SplitPrefs::Full => None,
    };
    if let Some((cidrs, domains, exclude)) = listed {
        let mut clean_cidrs = Vec::new();
        let mut seen_cidrs = HashSet::new();
        for cidr in cidrs {
            if let Ok(norm) = normalize_cidr(cidr) {
                if seen_cidrs.insert(norm.clone()) {
                    clean_cidrs.push(norm);
                }
            }
        }
        let mut clean_domains = Vec::new();
        let mut seen_domains = HashSet::new();
        for domain in domains {
            if let Ok(norm) = normalize_domain(domain) {
                if seen_domains.insert(norm.clone()) {
                    clean_domains.push(norm);
                }
            }
        }
        prefs.split = if clean_cidrs.is_empty() && clean_domains.is_empty() {
            SplitPrefs::Full
        } else if exclude {
            SplitPrefs::Exclude {
                cidrs: clean_cidrs,
                domains: clean_domains,
            }
        } else {
            SplitPrefs::Custom {
                cidrs: clean_cidrs,
                domains: clean_domains,
            }
        };
    }
    (prefs, migrated)
}

pub fn parse_prefs(bytes: &[u8]) -> Prefs {
    serde_json::from_slice(bytes).unwrap_or_default()
}

/// Load preferences and persist migration best-effort. Returns the migrated
/// flag so the app can show a one-time re-import notice.
pub fn load_prefs_with_status() -> (Prefs, bool) {
    let Some(path) = prefs_path() else {
        return (Prefs::default(), false);
    };
    let Ok(bytes) = fs::read(&path) else {
        return (Prefs::default(), false);
    };
    let (prefs, migrated) = normalize_and_migrate(parse_prefs(&bytes));
    if migrated {
        let _ = save_prefs(&prefs);
    }
    (prefs, migrated)
}

#[allow(dead_code)]
pub fn load_prefs() -> Prefs {
    load_prefs_with_status().0
}

pub fn save_prefs(prefs: &Prefs) -> Result<(), String> {
    let path = prefs_path().ok_or_else(|| "HOME is not set".to_string())?;
    let dir = path
        .parent()
        .ok_or_else(|| "invalid preferences path".to_string())?;
    fs::create_dir_all(dir).map_err(|e| format!("create preferences directory: {e}"))?;

    let data = serde_json::to_vec_pretty(prefs).map_err(|e| format!("encode preferences: {e}"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".prefs.json.tmp.{}.{}", std::process::id(), nanos));

    let write_result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create temporary preferences file: {e}"))?;
        file.write_all(&data)
            .map_err(|e| format!("write preferences: {e}"))?;
        let _ = file.sync_all();
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace preferences: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_json_shape_matches_contract() {
        let full = Prefs {
            storage_version: STORAGE_VERSION,
            profiles: vec!["work".into()],
            selected: Some("work".into()),
            split: SplitPrefs::Full,
        };
        let v: serde_json::Value = serde_json::to_value(&full).unwrap();
        assert_eq!(v["storage_version"], STORAGE_VERSION);
        assert_eq!(v["profiles"][0], "work");
        assert_eq!(v["selected"], "work");
        assert_eq!(v["split"]["mode"], "full");
        assert!(v["split"].get("cidrs").is_none());

        let custom = Prefs {
            storage_version: STORAGE_VERSION,
            profiles: vec![],
            selected: None,
            split: SplitPrefs::Custom {
                cidrs: vec!["192.0.2.0/24".into()],
                domains: vec!["example.com".into()],
            },
        };
        let v: serde_json::Value = serde_json::to_value(&custom).unwrap();
        assert!(v["selected"].is_null());
        assert_eq!(v["split"]["mode"], "custom");
        assert_eq!(v["split"]["cidrs"][0], "192.0.2.0/24");
        assert_eq!(v["split"]["domains"][0], "example.com");

        let round: Prefs = serde_json::from_value(v).unwrap();
        assert_eq!(round.storage_version, STORAGE_VERSION);
        assert_eq!(round.split, custom.split);
    }

    #[test]
    fn default_prefs_use_current_storage_version() {
        assert_eq!(Prefs::default().storage_version, STORAGE_VERSION);
        assert!(Prefs::default().profiles.is_empty());
    }

    #[test]
    fn legacy_prefs_migrate_once_and_keep_split_prefs() {
        let legacy = br#"{
            "profiles": ["old-a", "old-b"],
            "selected": "old-a",
            "split": {"mode": "custom", "cidrs": ["192.0.2.5", "192.0.2.0/24"]}
        }"#;
        let parsed = parse_prefs(legacy);
        assert_eq!(parsed.storage_version, 0);

        let (migrated, changed) = normalize_and_migrate(parsed);
        assert!(changed);
        assert_eq!(migrated.storage_version, STORAGE_VERSION);
        assert!(migrated.profiles.is_empty());
        assert!(migrated.selected.is_none());
        assert_eq!(
            migrated.split,
            SplitPrefs::Custom {
                cidrs: vec!["192.0.2.5/32".into(), "192.0.2.0/24".into()],
                domains: vec![],
            }
        );

        // Persisted v2 prefs migrate again? No: current version is kept as-is.
        let json = serde_json::to_vec(&migrated).unwrap();
        let reparsed = parse_prefs(&json);
        assert_eq!(reparsed.storage_version, STORAGE_VERSION);
        let (again, changed_again) = normalize_and_migrate(reparsed);
        assert!(!changed_again);
        assert_eq!(again.storage_version, STORAGE_VERSION);
    }

    #[test]
    fn current_prefs_keep_profiles_and_selection() {
        let current = br#"{
            "storage_version": 2,
            "profiles": ["work"],
            "selected": "work",
            "split": {"mode": "full"}
        }"#;
        let (prefs, changed) = normalize_and_migrate(parse_prefs(current));
        assert!(!changed);
        assert_eq!(prefs.profiles, vec!["work"]);
        assert_eq!(prefs.selected.as_deref(), Some("work"));
    }

    #[test]
    fn corrupt_prefs_fall_back_to_current_default() {
        let prefs = parse_prefs(b"{ not valid json");
        assert_eq!(prefs.storage_version, STORAGE_VERSION);
        assert!(prefs.profiles.is_empty());
    }

    #[test]
    fn cidr_normalization_is_strict_and_value_free() {
        assert_eq!(normalize_cidr("192.0.2.5").unwrap(), "192.0.2.5/32");
        assert_eq!(normalize_cidr("2001:db8::/32").unwrap(), "2001:db8::/32");
        assert_eq!(normalize_cidr("10.0.0.0/8").unwrap(), "10.0.0.0/8");
        let err = normalize_cidr("bogus-SECRET").unwrap_err();
        assert!(!err.contains("SECRET"));
        assert!(normalize_cidr("192.0.2.1/33").is_err());
        assert!(normalize_cidr(" 192.0.2.1").is_err());
    }

    #[test]
    fn domain_normalization_is_strict_and_value_free() {
        assert_eq!(
            normalize_domain("Telemost.Yandex.RU.").unwrap(),
            "telemost.yandex.ru"
        );
        assert_eq!(
            normalize_domain("sub.example.com").unwrap(),
            "sub.example.com"
        );
        let err = normalize_domain("bogus-SECRET").unwrap_err();
        assert!(!err.contains("SECRET"));
        assert!(normalize_domain("https://example.com").is_err());
        assert!(normalize_domain("example.com/path").is_err());
        assert!(normalize_domain("192.0.2.1").is_err());
        assert!(normalize_domain("*.example.com").is_err());
        assert!(normalize_domain("-bad.example.com").is_err());
    }
}
