//! End-to-end tests for the canonical `amnezia` CLI (docs/CLI.md).
//!
//! Only read-only operations are exercised (help/version/check/status
//! against a missing socket/profile list/split show): tests never mutate
//! the real prefs/Keychain and never need the root helper. Config
//! fixtures are synthetic with generated dummy keys, mirroring
//! `utun-proto/tests/config_tests.rs`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_amnezia"))
        .args(args)
        .output()
        .expect("run amnezia binary")
}

fn stdout_json(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("stdout is not one JSON object ({e}): {text}"))
}

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn synthetic_conf() -> String {
    format!(
        "[Interface]\n\
         PrivateKey = {privkey}\n\
         Address = 10.0.0.2/32\n\
         DNS = 192.0.2.53\n\
         MTU = 1280\n\
         ListenPort = 0\n\
         Jc = 4\n\
         Jmin = 10\n\
         Jmax = 50\n\
         S1 = 12\n\
         S2 = 13\n\
         S3 = 14\n\
         S4 = 15\n\
         H1 = 1\n\
         H2 = 2\n\
         H3 = 3\n\
         H4 = 4\n\
         I1 = <b 0x0102>\n\
         I2 = <t>\n\
         I3 = <r 10>\n\
         I4 = <rc 10>\n\
         I5 = <rd 20>\n\
         HeaderProtectionKey = {hpk}\n\
         ContentPaddingAddition = 10-100\n\
         RandomTrailers = on\n\
         DisableCookies = on\n\
         RekeyAfterTime = 100-120\n\
         RekeyTimeout = 3-7\n\
         RejectAfterTime = 150-180\n\
         KeepaliveTimeout = 5-15\n\
         MaxHandshakeAttempts = 15-20\n\
         InfiniteHandshakes = off\n\
         \n\
         [Peer]\n\
         PublicKey = {pubkey}\n\
         PresharedKey = {psk}\n\
         AllowedIPs = 0.0.0.0/0\n\
         Endpoint = 192.0.2.10:51820\n\
         PersistentKeepalive = 25-35\n",
        privkey = key(0x11),
        pubkey = key(0x22),
        psk = key(0x33),
        hpk = key(0x44),
    )
}

fn temp_conf(name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("amnezia-cli-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, contents).unwrap();
    path
}

fn missing_socket() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("amnezia-cli-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.join("no-such-helper.sock")
}

#[test]
fn help_version_and_usage_exits() {
    let out = run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("connect"), "help lists commands: {text}");
    assert!(text.contains("--json"), "help documents --json: {text}");

    let out = run(&["--json", "version"]);
    assert_eq!(out.status.code(), Some(0));
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["command"], "version");
    assert!(v["version"].as_str().is_some_and(|s| !s.is_empty()));

    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2), "no args is a usage error");

    let out = run(&["--json", "frobnicate", "extra"]);
    assert_eq!(out.status.code(), Some(2));
    let v = stdout_json(&out);
    assert_eq!(v["code"], "usage");
    assert_eq!(v["ok"], json!(false));
}

#[test]
fn check_valid_config_json_and_no_secret_leak() {
    let privkey = key(0x11);
    let path = temp_conf("valid.conf", &synthetic_conf());
    let out = run(&["--json", "check", path.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["command"], "check");
    assert_eq!(v["summary"]["endpoint"], "192.0.2.10:51820");
    assert_eq!(v["summary"]["mtu"], 1280);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains(&privkey),
        "check output must not contain key material"
    );

    // Legacy bare-path form still works (human mode).
    let out = run(&[path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok: config valid"));
}

#[test]
fn check_invalid_config_is_exit_4_without_echoing_value() {
    let mut conf = synthetic_conf();
    conf = conf.replace("[Peer]", "SomeUnknownKey = super-secret-value\n\n[Peer]");
    let path = temp_conf("invalid.conf", &conf);
    let out = run(&["--json", "check", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(4));
    let v = stdout_json(&out);
    assert_eq!(v["code"], "config_invalid");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains("super-secret-value"),
        "errors never echo values"
    );
    assert!(text.contains("SomeUnknownKey"), "error names the key only");
}

#[test]
fn check_missing_file_is_exit_4() {
    let missing = Path::new("/nonexistent/definitely-missing.conf");
    let out = run(&["--json", "check", missing.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(stdout_json(&out)["code"], "config_unreadable");
}

#[test]
fn status_and_ping_unavailable_are_exit_3() {
    let socket = missing_socket();
    let socket = socket.to_str().unwrap();

    let out = run(&["--json", "--socket", socket, "status"]);
    assert_eq!(out.status.code(), Some(3));
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["code"], "helper_unavailable");
    assert_eq!(v["helper"], "unavailable");

    let out = run(&["--socket", socket, "ping"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error:"),
        "human errors go to stderr: {stderr}"
    );
    assert!(out.stdout.is_empty(), "no stdout payload on human failure");
}

#[test]
fn doctor_unavailable_reports_checks_exit_3() {
    let socket = missing_socket();
    let out = run(&["--json", "--socket", socket.to_str().unwrap(), "doctor"]);
    assert_eq!(out.status.code(), Some(3));
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(false));
    let checks = v["checks"].as_array().expect("checks array");
    assert!(checks
        .iter()
        .any(|c| c["name"] == "helper_reachable" && c["ok"] == json!(false)));
}

#[test]
fn profile_list_and_split_show_are_read_only_json() {
    let out = run(&["--json", "profile", "list"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = stdout_json(&out);
    assert_eq!(v["command"], "profile_list");
    assert!(v["profiles"].is_array());

    let out = run(&["--json", "split", "show"]);
    assert_eq!(out.status.code(), Some(0));
    let v = stdout_json(&out);
    let mode = v["split"]["mode"].as_str().expect("split mode");
    assert!(mode == "full" || mode == "custom" || mode == "exclude");
}

#[test]
fn split_custom_accepts_domains_and_reports_json() {
    let home = std::env::temp_dir().join(format!(
        "amnezia-cli-home-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&home).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_amnezia"))
        .env("HOME", &home)
        .args([
            "--json",
            "split",
            "custom",
            "--cidr",
            "192.0.2.0/24",
            "--domain",
            "Telemost.Yandex.RU,example.com",
        ])
        .output()
        .expect("run amnezia binary");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["command"], "split_custom");
    assert_eq!(v["split"]["mode"], "custom");
    assert_eq!(v["split"]["cidrs"], json!(["192.0.2.0/24"]));
    assert_eq!(
        v["split"]["domains"],
        json!(["telemost.yandex.ru", "example.com"])
    );

    let out = Command::new(env!("CARGO_BIN_EXE_amnezia"))
        .env("HOME", &home)
        .args(["--json", "split", "show"])
        .output()
        .expect("run amnezia binary");
    assert_eq!(out.status.code(), Some(0));
    let v = stdout_json(&out);
    assert_eq!(
        v["split"]["domains"],
        json!(["telemost.yandex.ru", "example.com"])
    );

    let _ = fs::remove_dir_all(&home);
}

#[test]
fn split_exclude_accepts_domains_and_reports_json() {
    let home = std::env::temp_dir().join(format!(
        "amnezia-cli-exclude-home-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&home).unwrap();
    let list = std::env::temp_dir().join(format!(
        "amnezia-cli-exclude-list-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::write(&list, "# bypass\n192.0.2.0/24\nexample.com\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_amnezia"))
        .env("HOME", &home)
        .args(["--json", "split", "exclude", "--file"])
        .arg(&list)
        .output()
        .expect("run amnezia binary");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = stdout_json(&out);
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["command"], "split_exclude");
    assert_eq!(v["split"]["mode"], "exclude");
    assert_eq!(v["split"]["cidrs"], json!(["192.0.2.0/24"]));
    assert_eq!(v["split"]["domains"], json!(["example.com"]));

    let out = Command::new(env!("CARGO_BIN_EXE_amnezia"))
        .env("HOME", &home)
        .args(["--json", "split", "show"])
        .output()
        .expect("run amnezia binary");
    assert_eq!(out.status.code(), Some(0));
    let v = stdout_json(&out);
    assert_eq!(v["split"]["mode"], "exclude");
    assert_eq!(v["split"]["domains"], json!(["example.com"]));

    let _ = fs::remove_file(&list);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn connect_profile_and_file_together_is_usage() {
    let out = run(&["--json", "connect", "work", "--file", "x.conf"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout_json(&out)["code"], "usage");
}
