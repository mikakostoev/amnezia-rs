use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use utun_proto::journal::{
    read_journal_at, recover_at_startup_with, remove_journal_at, replay_journal_with,
    validate_journal_state, write_journal_at, DnsJournal, JournalState, JOURNAL_FILE_NAME,
    JOURNAL_VERSION,
};
use utun_proto::netcfg::{DnsSnapshot, NetCleanupSnapshot};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Returns a unique path that does not exist yet (write_journal_at creates
    /// it with mode 0700).
    fn new_path(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "amneziars-journal-test-{}-{}-{}-{}",
            label,
            std::process::id(),
            nanos,
            n
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }

    fn create_0700(label: &str) -> Self {
        let t = Self::new_path(label);
        fs::create_dir_all(&t.path).expect("create temp dir");
        fs::set_permissions(&t.path, fs::Permissions::from_mode(0o700))
            .expect("chmod temp dir");
        t
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_state() -> JournalState {
    JournalState {
        version: JOURNAL_VERSION,
        ifname: "utun4".to_string(),
        route_del_args: vec![
            vec![
                "-n".into(),
                "delete".into(),
                "-host".into(),
                "192.0.2.10".into(),
                "-gateway".into(),
                "192.0.2.1".into(),
            ],
            vec![
                "-n".into(),
                "delete".into(),
                "-net".into(),
                "0.0.0.0/1".into(),
                "-interface".into(),
                "utun4".into(),
            ],
            vec![
                "-n".into(),
                "delete".into(),
                "-net".into(),
                "128.0.0.0/1".into(),
                "-interface".into(),
                "utun4".into(),
            ],
        ],
        dns: Some(DnsJournal {
            service: "Wi-Fi".to_string(),
            original_servers: vec!["192.0.2.53".parse::<IpAddr>().unwrap()],
        }),
    }
}

#[test]
fn journal_state_serialize_roundtrip_no_secrets() {
    for state in [
        sample_state(),
        JournalState {
            dns: None,
            ..sample_state()
        },
    ] {
        let json = serde_json::to_string(&state).expect("serialize");
        let back: JournalState = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, state);
        for forbidden in [
            "PrivateKey",
            "PresharedKey",
            "HeaderProtectionKey",
            "config_b64",
            "allowed_ips",
        ] {
            assert!(!json.contains(forbidden), "journal leaked field {forbidden}");
        }
    }

    let mut value = serde_json::to_value(sample_state()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<JournalState>(value).is_err(),
        "deny_unknown_fields must reject extra fields"
    );
}

#[test]
fn journal_write_read_remove_temp_dir() {
    let tmp = TempDir::new_path("rw");
    let state = sample_state();
    write_journal_at(tmp.path(), &state).expect("write journal");

    let dir_md = fs::symlink_metadata(tmp.path()).expect("dir metadata");
    assert!(dir_md.file_type().is_dir());
    assert_eq!(dir_md.permissions().mode() & 0o777, 0o700);

    let file_path = tmp.path().join(JOURNAL_FILE_NAME);
    let file_md = fs::symlink_metadata(&file_path).expect("state metadata");
    assert!(file_md.file_type().is_file());
    assert_eq!(file_md.permissions().mode() & 0o777, 0o600);

    let read = read_journal_at(tmp.path())
        .expect("read journal")
        .expect("some state");
    assert_eq!(read, state);

    remove_journal_at(tmp.path()).expect("remove journal");
    assert!(read_journal_at(tmp.path()).expect("read missing").is_none());
    // Removing a missing journal is a no-op.
    remove_journal_at(tmp.path()).expect("remove missing journal");
    // Directory remains in place.
    assert!(tmp.path().is_dir());
}

#[test]
fn journal_write_rejects_symlink_or_bad_permissions() {
    let state = sample_state();

    // Overly permissive directory is rejected.
    let wide = TempDir::create_0700("wide");
    fs::set_permissions(wide.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(write_journal_at(wide.path(), &state).is_err());

    // Symlinked directory is rejected.
    let real = TempDir::create_0700("real");
    let link_parent = TempDir::new_path("linkparent");
    fs::create_dir_all(link_parent.path()).unwrap();
    fs::set_permissions(link_parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let link_path = link_parent.path().join("link");
    symlink(real.path(), &link_path).unwrap();
    assert!(write_journal_at(&link_path, &state).is_err());

    // Symlinked state.json is rejected on read.
    let sl = TempDir::create_0700("state-symlink");
    let target = sl.path().join("target.json");
    fs::write(&target, b"{}").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, sl.path().join(JOURNAL_FILE_NAME)).unwrap();
    assert!(read_journal_at(sl.path()).is_err());

    // Overly permissive state.json is rejected on read.
    let sloppy = TempDir::new_path("sloppy");
    write_journal_at(sloppy.path(), &state).unwrap();
    fs::set_permissions(
        sloppy.path().join(JOURNAL_FILE_NAME),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(read_journal_at(sloppy.path()).is_err());
}

#[test]
fn journal_validation_rejects_bad_ifname_argv_and_service() {
    let base = sample_state();
    validate_journal_state(&base).expect("valid fixture accepted");

    let mut bad = base.clone();
    bad.ifname = "en0".to_string();
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.version = JOURNAL_VERSION + 1;
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.route_del_args.push(Vec::new());
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.route_del_args[0] = vec!["delete".into(), "-n".into()];
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.route_del_args[0].push("bad arg".into());
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.route_del_args[0].push("bad\x01arg".into());
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base.clone();
    bad.dns = Some(DnsJournal {
        service: "-evil".to_string(),
        original_servers: Vec::new(),
    });
    assert!(validate_journal_state(&bad).is_err());

    let mut bad = base;
    bad.dns = Some(DnsJournal {
        service: "bad\nservice".to_string(),
        original_servers: Vec::new(),
    });
    assert!(validate_journal_state(&bad).is_err());
}

#[test]
fn journal_snapshot_from_netcleanup() {
    let snapshot = NetCleanupSnapshot {
        ifname: "utun4".to_string(),
        route_del_args: sample_state().route_del_args.clone(),
        dns: Some(DnsSnapshot {
            service: "Wi-Fi".to_string(),
            original_servers: vec![
                "192.0.2.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ],
        }),
    };
    let state = JournalState::from_snapshot(&snapshot);
    assert_eq!(state.version, JOURNAL_VERSION);
    assert_eq!(state.ifname, "utun4");
    assert_eq!(state.route_del_args, snapshot.route_del_args);
    assert_eq!(
        state.dns,
        Some(DnsJournal {
            service: "Wi-Fi".to_string(),
            original_servers: vec![
                "192.0.2.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
            ],
        })
    );

    let no_dns = NetCleanupSnapshot {
        ifname: snapshot.ifname,
        route_del_args: snapshot.route_del_args,
        dns: None,
    };
    let state = JournalState::from_snapshot(&no_dns);
    assert_eq!(state.dns, None);
}

#[test]
fn replay_journal_with_uses_fixed_programs_and_reverse_order() {
    let state = sample_state();
    let mut calls: Vec<(String, Vec<String>)> = Vec::new();
    let errors = replay_journal_with(&state, |program, args| {
        calls.push((program.to_string(), args.to_vec()));
        Ok(())
    });
    assert!(errors.is_empty(), "unexpected errors: {errors:?}");

    assert_eq!(calls.len(), state.route_del_args.len() + 1);
    for (i, expected) in state.route_del_args.iter().rev().enumerate() {
        assert_eq!(calls[i].0, "/sbin/route");
        assert_eq!(&calls[i].1, expected);
    }
    let last = calls.last().unwrap();
    assert_eq!(last.0, "/usr/sbin/networksetup");
    assert_eq!(
        last.1,
        vec![
            "-setdnsservers".to_string(),
            "Wi-Fi".to_string(),
            "192.0.2.53".to_string(),
        ]
    );
}

#[test]
fn replay_journal_with_empty_original_dns_uses_empty() {
    let mut state = sample_state();
    state.dns = Some(DnsJournal {
        service: "Wi-Fi".to_string(),
        original_servers: Vec::new(),
    });
    let mut dns_args: Option<Vec<String>> = None;
    let errors = replay_journal_with(&state, |program, args| {
        if program == "/usr/sbin/networksetup" {
            dns_args = Some(args.to_vec());
        }
        Ok(())
    });
    assert!(errors.is_empty());
    let args = dns_args.expect("dns restore called");
    assert_eq!(args.last().map(String::as_str), Some("Empty"));
    assert_eq!(args[0], "-setdnsservers");
    assert_eq!(args[1], "Wi-Fi");
}

#[test]
fn replay_journal_with_continues_after_route_error() {
    let state = sample_state();
    let mut calls = 0usize;
    let errors = replay_journal_with(&state, |_program, _args| {
        calls += 1;
        if calls == 1 {
            Err(io::Error::new(io::ErrorKind::Other, "synthetic route error"))
        } else {
            Ok(())
        }
    });
    assert_eq!(calls, state.route_del_args.len() + 1);
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("route cleanup failed"));
}

#[test]
fn recover_at_startup_with_temp_dir() {
    let tmp = TempDir::new_path("recover");
    let state = sample_state();
    write_journal_at(tmp.path(), &state).unwrap();

    let mut calls: Vec<(String, Vec<String>)> = Vec::new();
    let outcome = recover_at_startup_with(tmp.path(), |program, args| {
        calls.push((program.to_string(), args.to_vec()));
        if program == "/sbin/route" && args.iter().any(|a| a == "-host") {
            Err(io::Error::new(io::ErrorKind::Other, "synthetic route failure"))
        } else if program == "/usr/sbin/networksetup" {
            Err(io::Error::new(io::ErrorKind::Other, "synthetic dns failure"))
        } else {
            Ok(())
        }
    })
    .expect("recover");

    assert!(outcome.had_journal);
    assert_eq!(outcome.route_errors, 1);
    assert!(outcome.dns_failed);
    assert_eq!(calls.len(), state.route_del_args.len() + 1);
    assert!(read_journal_at(tmp.path()).expect("read after recover").is_none());

    // Second startup with no journal performs no calls.
    let mut second_calls = 0usize;
    let outcome2 = recover_at_startup_with(tmp.path(), |_program, _args| {
        second_calls += 1;
        Ok(())
    })
    .expect("recover empty");
    assert!(!outcome2.had_journal);
    assert_eq!(outcome2.route_errors, 0);
    assert!(!outcome2.dns_failed);
    assert_eq!(second_calls, 0);
}
