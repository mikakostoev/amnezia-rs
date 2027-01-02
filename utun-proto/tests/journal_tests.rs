use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nblib_awg::core::routing::Cidr;
use utun_proto::journal::{
    read_journal_at, recover_at_startup_with, remove_journal_at, replay_journal_with,
    validate_journal_state, write_journal_at, DnsJournal, JournalRoute, JournalState,
    JOURNAL_FILE_NAME, JOURNAL_VERSION,
};
use utun_proto::netcfg::{
    build_cleanup_plan, route_add_argv, route_delete_argv, DefaultRoute, DnsCleanupPlan,
    DnsSnapshot, ExcludeRoutes, NetCleanupSnapshot, PlannedRoute,
};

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
        fs::set_permissions(&t.path, fs::Permissions::from_mode(0o700)).expect("chmod temp dir");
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
    // Legacy v1 fixture: argv-carrying journals must stay readable.
    JournalState {
        version: 1,
        routes: Vec::new(),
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
            assert!(
                !json.contains(forbidden),
                "journal leaked field {forbidden}"
            );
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
fn journal_v2_route_validation_rejects_bad_routes() {
    fn v2_state(routes: Vec<JournalRoute>) -> JournalState {
        JournalState {
            version: JOURNAL_VERSION,
            ifname: "utun4".to_string(),
            route_del_args: Vec::new(),
            routes,
            dns: None,
        }
    }
    fn route(
        destination: &str,
        prefix: u8,
        gateway: Option<&str>,
        scope: Option<&str>,
        host: bool,
    ) -> JournalRoute {
        JournalRoute {
            destination: destination.parse().unwrap(),
            prefix,
            gateway: gateway.map(|g| g.parse().unwrap()),
            gateway_scope: scope.map(str::to_string),
            interface: "en0".to_string(),
            host,
        }
    }
    // Valid host route with global gateway.
    assert!(validate_journal_state(&v2_state(vec![route(
        "192.0.2.10",
        32,
        Some("192.0.2.1"),
        None,
        true
    )]))
    .is_ok());
    // Prefix out of range.
    assert!(
        validate_journal_state(&v2_state(vec![route("192.0.2.10", 33, None, None, false)]))
            .is_err()
    );
    // Host route must use the maximum prefix.
    assert!(validate_journal_state(&v2_state(vec![route(
        "192.0.2.10",
        24,
        Some("192.0.2.1"),
        None,
        true
    )]))
    .is_err());
    // Gateway family mismatch.
    assert!(validate_journal_state(&v2_state(vec![route(
        "2001:db8::1",
        128,
        Some("192.0.2.1"),
        None,
        true
    )]))
    .is_err());
    // Link-local gateway without scope.
    assert!(validate_journal_state(&v2_state(vec![route(
        "2001:db8::1",
        128,
        Some("fe80::1"),
        None,
        true
    )]))
    .is_err());
    // Link-local gateway with scope is accepted.
    assert!(validate_journal_state(&v2_state(vec![route(
        "2001:db8::1",
        128,
        Some("fe80::1"),
        Some("en0"),
        true
    )]))
    .is_ok());
    // Non-host route must not carry a gateway.
    assert!(validate_journal_state(&v2_state(vec![route(
        "192.0.2.0",
        24,
        Some("192.0.2.1"),
        None,
        false
    )]))
    .is_err());
    // Bad interface name.
    let mut bad = route("192.0.2.0", 24, None, None, false);
    bad.interface = "en0;rm".to_string();
    assert!(validate_journal_state(&v2_state(vec![bad])).is_err());
    // v2 must not carry legacy argv; v1 must not carry structured routes.
    let mut legacy_in_v2 = v2_state(vec![]);
    legacy_in_v2
        .route_del_args
        .push(vec!["-n".into(), "delete".into()]);
    assert!(validate_journal_state(&legacy_in_v2).is_err());
    let mut structured_in_v1 = sample_state();
    structured_in_v1
        .routes
        .push(route("192.0.2.0", 24, None, None, false));
    assert!(validate_journal_state(&structured_in_v1).is_err());
}

#[test]
fn journal_snapshot_from_netcleanup() {
    let snapshot = NetCleanupSnapshot {
        ifname: "utun4".to_string(),
        routes: vec![PlannedRoute {
            destination: "192.0.2.10".parse().unwrap(),
            prefix: 32,
            gateway: Some("192.0.2.1".parse().unwrap()),
            gateway_scope: None,
            interface: "en0".to_string(),
            host: true,
        }],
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
    assert!(state.route_del_args.is_empty());
    assert_eq!(state.routes.len(), snapshot.routes.len());
    assert_eq!(state.routes[0].destination, snapshot.routes[0].destination);
    assert_eq!(state.routes[0].gateway, snapshot.routes[0].gateway);
    assert!(state.routes[0].host);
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
        routes: snapshot.routes,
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
            Err(io::Error::other("synthetic route error"))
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
            Err(io::Error::other("synthetic route failure"))
        } else if program == "/usr/sbin/networksetup" {
            Err(io::Error::other("synthetic dns failure"))
        } else {
            Ok(())
        }
    })
    .expect("recover");

    assert!(outcome.had_journal);
    assert_eq!(outcome.route_errors, 1);
    assert!(outcome.dns_failed);
    assert_eq!(calls.len(), state.route_del_args.len() + 1);
    // Incomplete recovery must retain the journal so the next startup retries.
    assert!(read_journal_at(tmp.path())
        .expect("read after recover")
        .is_some());

    // Next startup replays the retained journal and removes it on success.
    let mut second_calls = 0usize;
    let outcome2 = recover_at_startup_with(tmp.path(), |_program, _args| {
        second_calls += 1;
        Ok(())
    })
    .expect("recover retained");
    assert!(outcome2.had_journal);
    assert_eq!(outcome2.route_errors, 0);
    assert!(!outcome2.dns_failed);
    assert_eq!(second_calls, state.route_del_args.len() + 1);
    assert!(read_journal_at(tmp.path())
        .expect("read after second recover")
        .is_none());

    // Third startup with no journal performs no calls.
    let mut third_calls = 0usize;
    let outcome3 = recover_at_startup_with(tmp.path(), |_program, _args| {
        third_calls += 1;
        Ok(())
    })
    .expect("recover empty");
    assert!(!outcome3.had_journal);
    assert_eq!(outcome3.route_errors, 0);
    assert!(!outcome3.dns_failed);
    assert_eq!(third_calls, 0);
}

/// H1 crash-injection: the journal is written from the full cleanup plan
/// BEFORE any route/DNS mutation. Simulate a crash after the journal
/// write but before / between / after each planned `route add`, then run
/// startup recovery: every planned delete (reverse order) plus the DNS
/// restore must be replayed, at every injection point. No exec happens:
/// applies and replays are recorded by closures.
#[test]
fn crash_after_journal_before_apply_recovers_at_every_point() {
    let default = DefaultRoute {
        gateway: Some("192.0.2.1".parse::<IpAddr>().unwrap()),
        gateway_scope: None,
        interface: "en0".to_string(),
    };
    let allowed_ips = vec![
        Cidr::try_from_string("0.0.0.0/0").expect("cidr"),
        Cidr::try_from_string("2001:db8::/32").expect("cidr"),
    ];
    let dns = DnsCleanupPlan {
        service: "Wi-Fi".to_string(),
        service_uuid: None,
        original_servers: vec!["192.0.2.53".parse::<IpAddr>().unwrap()],
        desired_servers: vec!["10.8.0.53".parse::<IpAddr>().unwrap()],
    };
    let plan = build_cleanup_plan(
        "utun4",
        Some("192.0.2.10".parse::<IpAddr>().unwrap()),
        Some(&default),
        &allowed_ips,
        &ExcludeRoutes::none(),
        Some(dns),
    )
    .expect("plan builds");
    assert_eq!(plan.routes.len(), 1 + 2 + 1, "endpoint + /0 halves + v6");
    let snapshot = plan.snapshot();
    assert_eq!(snapshot.routes.len(), plan.routes.len());
    assert_eq!(
        snapshot.dns.as_ref().map(|d| d.service.as_str()),
        Some("Wi-Fi")
    );

    for applied in 0..=plan.routes.len() {
        let tmp = TempDir::new_path(&format!("crash-after-{applied}"));
        // Journal-before-apply: persist first, then (notionally) apply.
        write_journal_at(tmp.path(), &JournalState::from_snapshot(&snapshot))
            .expect("journal written before apply");
        // Simulated applies up to the crash point (no real exec).
        let mut applied_adds: Vec<Vec<String>> = Vec::new();
        for route in plan.routes.iter().take(applied) {
            applied_adds.push(route_add_argv(route));
        }
        assert_eq!(applied_adds.len(), applied);
        // CRASH: no cleanup runs; the process simply dies here.
        drop(applied_adds);

        let mut replayed: Vec<(String, Vec<String>)> = Vec::new();
        let outcome = recover_at_startup_with(tmp.path(), |program, args| {
            replayed.push((program.to_string(), args.to_vec()));
            Ok(())
        })
        .expect("recovery");
        assert!(outcome.had_journal, "applied={applied}");
        assert_eq!(outcome.route_errors, 0, "applied={applied}");
        assert!(!outcome.dns_failed, "applied={applied}");

        // Every planned delete replayed exactly once, in reverse order,
        // regardless of how many adds happened before the crash.
        let expected_dels: Vec<Vec<String>> =
            plan.routes.iter().rev().map(route_delete_argv).collect();
        let route_replays: Vec<Vec<String>> = replayed
            .iter()
            .filter(|(p, _)| p == "/sbin/route")
            .map(|(_, a)| a.clone())
            .collect();
        assert_eq!(route_replays, expected_dels, "applied={applied}");
        // DNS snapshot restored last, from the pre-apply original servers.
        let last = replayed.last().expect("dns replay");
        assert_eq!(last.0, "/usr/sbin/networksetup", "applied={applied}");
        assert_eq!(
            last.1,
            vec![
                "-setdnsservers".to_string(),
                "Wi-Fi".to_string(),
                "192.0.2.53".to_string()
            ],
            "applied={applied}"
        );
        assert!(
            read_journal_at(tmp.path())
                .expect("read after recover")
                .is_none(),
            "applied={applied}"
        );
    }
}

#[test]
fn legacy_v1_argv_is_strictly_parsed_and_never_executed_verbatim() {
    use utun_proto::journal::parse_legacy_del_args;

    let valid = sample_state();
    for args in &valid.route_del_args {
        let parsed = parse_legacy_del_args(args, &valid.ifname).expect("valid v1 argv parses");
        assert_eq!(&route_delete_argv(&parsed), args);
    }

    // Extra/unknown options, shell-ish characters and wrong grammar are rejected.
    let bad_cases: Vec<Vec<String>> = vec![
        vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            "192.0.2.1".into(),
        ],
        vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            "192.0.2.1".into(),
            "-gateway".into(),
            "192.0.2.254".into(),
            "-extra".into(),
            "x".into(),
        ],
        vec![
            "-n".into(),
            "delete".into(),
            "-net".into(),
            "not-a-cidr".into(),
            "-interface".into(),
            "utun4".into(),
        ],
        vec![
            "-n".into(),
            "delete".into(),
            "-inet6".into(),
            "-host".into(),
            "192.0.2.1".into(),
            "-interface".into(),
            "utun4".into(),
        ],
        vec![
            "-n".into(),
            "delete".into(),
            "-host".into(),
            "192.0.2.1;rm".into(),
            "-interface".into(),
            "utun4".into(),
        ],
    ];
    for args in bad_cases {
        assert!(
            parse_legacy_del_args(&args, "utun4").is_err(),
            "argv must be rejected: {args:?}"
        );
        let mut state = valid.clone();
        state.route_del_args = vec![args];
        assert!(validate_journal_state(&state).is_err());
    }
}
