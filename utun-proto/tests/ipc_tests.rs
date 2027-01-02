use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::json;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::net::UnixStream;

use utun_proto::config::MAX_CONFIG_BYTES;
use utun_proto::ipc::{
    decode_config_b64, decode_config_b64_secret, get_peer_uid, read_json_line, read_line_limited,
    request_connect_with_options, write_json_line, Request, MAX_LINE_BYTES,
};
use zeroize::Zeroize;

#[test]
fn ipc_roundtrip_newline_json() {
    let (mut client, server) = UnixStream::pair().expect("unix socketpair");
    let request = json!({"op": "ping"});
    write_json_line(&mut client, &request).unwrap();

    let mut srv_reader = BufReader::new(server.try_clone().unwrap());
    let value = read_json_line(&mut srv_reader)
        .unwrap()
        .expect("request line");
    assert_eq!(value["op"], "ping");

    let response = json!({"ok": true});
    let mut server = server;
    write_json_line(&mut server, &response).unwrap();

    let mut cli_reader = BufReader::new(client);
    let value = read_json_line(&mut cli_reader)
        .unwrap()
        .expect("response line");
    assert_eq!(value["ok"], true);
}

#[test]
fn ipc_peer_uid_matches_current_process() {
    let (a, _b) = UnixStream::pair().expect("unix socketpair");
    let uid = get_peer_uid(&a).expect("getpeereid on socketpair");
    let euid = unsafe { libc::geteuid() } as u32;
    assert_eq!(uid, euid);
}

#[test]
fn ipc_line_limit_enforced() {
    let mut data = Vec::new();
    data.extend_from_slice(&[b'a'; 64]);
    data.push(b'\n');
    let mut reader = Cursor::new(data);
    assert!(read_line_limited(&mut reader, 32).is_err());

    // Also verify the public constant is the documented 4 MiB.
    assert_eq!(MAX_LINE_BYTES, 4 * 1024 * 1024);
}

#[test]
fn base64_config_size_limit() {
    let ok_bytes = vec![b'#'; MAX_CONFIG_BYTES];
    let ok_b64 = STANDARD.encode(&ok_bytes);
    let decoded = decode_config_b64(&ok_b64).expect("exact limit accepted");
    assert_eq!(decoded.len(), MAX_CONFIG_BYTES);

    let too_big = vec![b'#'; MAX_CONFIG_BYTES + 1];
    let too_big_b64 = STANDARD.encode(&too_big);
    let err = decode_config_b64(&too_big_b64).expect_err("over limit rejected");
    assert!(err.contains("limit"));

    assert!(decode_config_b64("not base64 !!!").is_err());

    // Oversized request line over a real socket should be rejected by the
    // line reader before parsing.
    let (mut client, server) = UnixStream::pair().unwrap();
    let big = vec![b'x'; 2048];
    let _ = client.write_all(&big);
    let _ = client.write_all(b"\n");
    let mut reader = BufReader::new(server);
    assert!(read_line_limited(&mut reader, 1024).is_err());
}

#[test]
fn connect_request_parses_optional_fields() {
    let raw =
        r#"{"op":"connect","config_b64":"AA==","allowed_ips":["192.0.2.0/24"],"apply_dns":false}"#;
    let req: Request = serde_json::from_str(raw).expect("new fields parse");
    assert_eq!(req.op, "connect");
    assert_eq!(req.config_b64.as_deref().map(|s| s.as_str()), Some("AA=="));
    assert_eq!(req.allowed_ips, Some(vec!["192.0.2.0/24".to_string()]));
    assert_eq!(req.apply_dns, Some(false));
    assert!(!req.effective_apply_dns());
    assert!(req.effective_skip_dns());
}

#[test]
fn connect_request_defaults_when_fields_missing() {
    let raw = r#"{"op":"connect","config_b64":"AA=="}"#;
    let req: Request = serde_json::from_str(raw).expect("legacy request parses");
    assert_eq!(req.allowed_ips, None);
    assert_eq!(req.apply_dns, None);
    assert!(req.effective_apply_dns());
    assert!(!req.effective_skip_dns());
}

#[test]
fn request_rejects_unknown_fields_with_new_schema() {
    assert!(serde_json::from_str::<Request>(r#"{"op":"ping","extra":1}"#).is_err());
    assert!(serde_json::from_str::<Request>(
        r#"{"op":"connect","config_b64":"AA==","unknown":true}"#
    )
    .is_err());
}

#[test]
fn request_debug_redacts_config_b64() {
    // Distinctive base64-shaped marker that must never appear in Debug.
    let raw = r#"{"op":"connect","config_b64":"U0VDUkVUTUFSW0VS"}"#;
    let req: Request = serde_json::from_str(raw).expect("parses");
    let debug = format!("{req:?}");
    assert!(
        !debug.contains("U0VDUkVUTUFSW0VS"),
        "Debug leaked b64: {debug}"
    );
    assert!(!debug.contains("SECRET"));
}

#[test]
fn request_config_b64_zeroizes_on_wipe() {
    let mut req: Request =
        serde_json::from_str(r#"{"op":"connect","config_b64":"QUJDREVGRw=="}"#).expect("parses");
    let b64 = req.config_b64.as_mut().expect("present");
    assert_eq!(b64.as_str(), "QUJDREVGRw==");
    b64.zeroize();
    assert!(b64.is_empty(), "Zeroizing<String> wipe cleared the payload");
}

#[test]
fn decode_config_b64_secret_zeroizes_and_redacts() {
    let mut secret = decode_config_b64_secret("QUJDREVGR0g=").expect("decodes");
    assert_eq!(&*secret, b"ABCDEFGH");
    let debug = format!("{secret:?}");
    assert!(!debug.contains("ABCDEFGH"), "Debug leaked secret bytes");
    secret.zeroize();
    assert!(secret.is_empty());
    assert!(decode_config_b64_secret("not base64 !!!").is_err());
}

#[test]
fn request_connect_with_options_emits_expected_json() {
    let ips = vec!["10.0.0.0/8".to_string(), "2001:db8::/32".to_string()];
    let with_opts = request_connect_with_options("AA==", Some(&ips), None, Some(false));
    assert_eq!(with_opts["op"], "connect");
    assert_eq!(with_opts["config_b64"], "AA==");
    assert_eq!(with_opts["allowed_ips"][0], "10.0.0.0/8");
    assert_eq!(with_opts["allowed_ips"][1], "2001:db8::/32");
    assert_eq!(with_opts["apply_dns"], false);
    let parsed: Request = serde_json::from_value(with_opts).expect("roundtrip");
    assert_eq!(parsed.allowed_ips, Some(ips.clone()));
    assert_eq!(parsed.apply_dns, Some(false));

    let minimal = request_connect_with_options("AA==", None, None, None);
    assert!(minimal.get("allowed_ips").is_none());
    assert!(minimal.get("apply_dns").is_none());
    let parsed_min: Request = serde_json::from_value(minimal).expect("roundtrip minimal");
    assert_eq!(parsed_min.allowed_ips, None);
    assert_eq!(parsed_min.apply_dns, None);

    let dns_only = request_connect_with_options("AA==", None, None, Some(true));
    assert!(dns_only.get("allowed_ips").is_none());
    assert_eq!(dns_only["apply_dns"], true);

    let with_exclude = request_connect_with_options("AA==", None, Some(&ips), None);
    assert_eq!(with_exclude["exclude_ips"][0], "10.0.0.0/8");
    assert!(with_exclude.get("allowed_ips").is_none());
    let parsed_ex: Request = serde_json::from_value(with_exclude).expect("roundtrip exclude");
    assert_eq!(parsed_ex.exclude_ips, Some(ips));
    assert_eq!(parsed_ex.allowed_ips, None);
}
