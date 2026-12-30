use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use utun_proto::config::{
    apply_allowed_ips_override, validate_conf, ConfigErrorKind, MAX_CONFIG_BYTES,
};

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn synthetic_conf() -> String {
    format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = 10.0.0.2/32\n\
         DNS = 192.0.2.53, 192.0.2.54\n\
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
         HeaderProtectionKey = {}\n\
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
         PublicKey = {}\n\
         PresharedKey = {}\n\
         AllowedIPs = 0.0.0.0/0, 192.0.2.0/24\n\
         Endpoint = 192.0.2.10:51820\n\
         PersistentKeepalive = 25-35\n",
        key(0x11),
        key(0x44),
        key(0x22),
        key(0x33),
    )
}

#[test]
fn accepts_valid_all_params_awg31() {
    let conf = synthetic_conf();
    let valid = validate_conf(&conf).expect("synthetic AWG 3.1 config must validate");
    let summary = valid.summary();
    assert_eq!(summary.mtu, 1280);
    assert_eq!(summary.endpoint, "192.0.2.10:51820");
    assert_eq!(summary.peer_count, 1);
    assert_eq!(summary.address_count, 1);
    assert_eq!(summary.dns_count, 2);
    assert_eq!(summary.allowed_ip_count, 2);
    assert!(summary.has_preshared_key);
    assert!(summary.has_header_protection_key);

    // Summary must never contain key material.
    let rendered = summary.to_string();
    for secret in [key(0x11), key(0x22), key(0x33), key(0x44)] {
        assert!(!rendered.contains(&secret));
    }
    let debug = format!("{:?}", valid);
    for secret in [key(0x11), key(0x22), key(0x33), key(0x44)] {
        assert!(!debug.contains(&secret));
    }
}

#[test]
fn zeroize_keys_wipes_vendor_key_material() {
    let mut valid = validate_conf(&synthetic_conf()).expect("validates");
    assert!(!valid.interface().private_key.is_empty());
    assert!(valid.peers()[0].preshared_key.is_some());
    valid.zeroize_keys();
    assert!(valid.interface().private_key.is_empty());
    assert_eq!(valid.interface().header_protection_key.as_deref(), Some(""));
    assert!(valid.interface().mlkem512_private_key.is_none());
    assert!(valid.peers()[0].public_key.is_empty());
    assert_eq!(valid.peers()[0].preshared_key.as_deref(), Some(""));
    for secret in [key(0x11), key(0x22), key(0x33), key(0x44)] {
        assert!(!valid.interface().private_key.contains(&secret));
        assert!(!valid.peers()[0].public_key.contains(&secret));
    }
}

#[test]
fn rejects_unknown_key_with_name_only() {
    let mut conf = synthetic_conf();
    conf = conf.replace("[Peer]", "SomeUnknownKey = super-secret-value\n\n[Peer]");
    let err = validate_conf(&conf).expect_err("unknown key must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::UnknownKey);
    assert_eq!(err.key.as_deref(), Some("SomeUnknownKey"));
    let text = err.to_string();
    assert!(text.contains("SomeUnknownKey"));
    assert!(!text.contains("super-secret-value"));
}

#[test]
fn rejects_unknown_peer_key_case_insensitively_with_name() {
    let mut conf = synthetic_conf();
    conf.push_str("MysteryPeerOption = whatever\n");
    let err = validate_conf(&conf).expect_err("unknown peer key must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::UnknownKey);
    assert_eq!(err.key.as_deref(), Some("MysteryPeerOption"));
    assert!(!err.to_string().contains("whatever"));
}

#[test]
fn rejects_postup_and_postdown() {
    for (key_name, line) in [
        ("PostUp", "PostUp = /bin/echo leaked-value\n"),
        ("PostDown", "PostDown = /bin/echo leaked-value\n"),
    ] {
        let conf = synthetic_conf().replace("[Peer]", &format!("{}\n[Peer]", line));
        let err = validate_conf(&conf).expect_err("PostUp/PostDown must be rejected");
        assert_eq!(err.kind, ConfigErrorKind::ForbiddenKey);
        assert_eq!(err.key.as_deref(), Some(key_name));
        assert!(!err.to_string().contains("leaked-value"));
    }
}

#[test]
fn rejects_two_peers() {
    let conf = format!(
        "{}\n[Peer]\nPublicKey = {}\nAllowedIPs = 192.0.2.0/24\nEndpoint = 192.0.2.11:51820\n",
        synthetic_conf(),
        key(0x55)
    );
    let err = validate_conf(&conf).expect_err("two peers must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::PeerCount);
}

#[test]
fn rejects_missing_endpoint() {
    let conf = synthetic_conf().replace("Endpoint = 192.0.2.10:51820\n", "");
    let err = validate_conf(&conf).expect_err("missing endpoint must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::MissingEndpoint);
    assert_eq!(err.key.as_deref(), Some("Endpoint"));
}

#[test]
fn engine_errors_do_not_echo_values() {
    let secret_value = "not-an-ip-secretvalue";
    let conf = synthetic_conf().replace(
        "DNS = 192.0.2.53, 192.0.2.54",
        &format!("DNS = {secret_value}"),
    );
    let err = validate_conf(&conf).expect_err("bad DNS value must be rejected");
    let text = err.to_string();
    assert!(!text.contains(secret_value), "error leaked value: {text}");
    assert!(text.contains("DNS"));
}

#[test]
fn rejects_duplicate_key_and_unknown_section() {
    let mut conf = synthetic_conf();
    conf = conf.replace("MTU = 1280\n", "MTU = 1280\nMTU = 1280\n");
    let err = validate_conf(&conf).expect_err("duplicate key must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::DuplicateKey);
    assert_eq!(err.key.as_deref(), Some("MTU"));

    let conf = synthetic_conf().replace("[Peer]", "[Peers]");
    let err = validate_conf(&conf).expect_err("unknown section must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::UnknownSection);
}

#[test]
fn rejects_oversize_config() {
    let mut conf = synthetic_conf();
    while conf.len() <= MAX_CONFIG_BYTES {
        conf.push_str("# padding padding padding padding padding padding padding\n");
    }
    let err = validate_conf(&conf).expect_err("oversize config must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::TooLarge);
}

#[test]
fn rejects_h_value_overflow() {
    let mut conf = synthetic_conf();
    conf = conf.replace("H1 = 1", "H1 = 4294967296");
    let err = validate_conf(&conf).expect_err("H1 beyond u32 must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
}

#[test]
fn rejects_overlapping_h_ranges() {
    let mut conf = synthetic_conf();
    conf = conf.replace("H2 = 2", "H2 = 1-5");
    let err = validate_conf(&conf).expect_err("overlapping H ranges must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
}

#[test]
fn rejects_unknown_cps_tag_and_odd_hex() {
    let conf = synthetic_conf().replace("I1 = <b 0x0102>", "I1 = <dz>");
    let err = validate_conf(&conf).expect_err("unsupported CPS tag must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("I1"));

    let conf = synthetic_conf().replace("I1 = <b 0x0102>", "I1 = <b 0x010>");
    let err = validate_conf(&conf).expect_err("odd hex in <b> must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
}

#[test]
fn rejects_non_on_off_boolean() {
    let conf = synthetic_conf().replace("RandomTrailers = on", "RandomTrailers = maybe");
    let err = validate_conf(&conf).expect_err("bad boolean must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
}

#[test]
fn rejects_missing_address_or_allowed_ips() {
    let conf = synthetic_conf().replace("Address = 10.0.0.2/32\n", "");
    let err = validate_conf(&conf).expect_err("Address is required");
    assert_eq!(err.kind, ConfigErrorKind::MissingRequired);

    let conf = synthetic_conf().replace(
        "AllowedIPs = 0.0.0.0/0, 192.0.2.0/24",
        "AllowedIPs = not-an-ip",
    );
    let err = validate_conf(&conf).expect_err("bad AllowedIPs must be rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
}

#[test]
fn keepalive_timeout_warning_is_static_and_secret_free() {
    let valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    let summary = valid.summary();
    assert!(summary
        .warnings
        .iter()
        .any(|w| w.contains("KeepaliveTimeout")));
    let rendered = summary.to_string();
    for secret in [key(0x11), key(0x22), key(0x33), key(0x44)] {
        assert!(!rendered.contains(&secret));
    }
}

#[test]
fn allowed_ips_override_replaces_peer_and_updates_summary() {
    let mut valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    let list = vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()];
    valid
        .apply_allowed_ips_override(&list)
        .expect("valid override");
    let peers = valid.peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].allowed_ips.len(), 2);
    assert_eq!(peers[0].allowed_ips[0].address.to_string(), "192.0.2.0");
    assert_eq!(peers[0].allowed_ips[0].prefix, 24);
    assert_eq!(peers[0].allowed_ips[1].prefix, 32);
    assert_eq!(valid.summary().allowed_ip_count, 2);
}

#[test]
fn allowed_ips_override_rejects_empty_list() {
    let mut valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    let before: Vec<_> = valid.peers()[0].allowed_ips.clone();
    let err = valid
        .apply_allowed_ips_override(&[])
        .expect_err("empty override rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("allowed_ips"));
    let text = err.to_string();
    assert!(text.contains("allowed_ips"));
    assert!(text.contains("must not be empty"));
    assert_eq!(valid.peers()[0].allowed_ips, before);
    assert_eq!(valid.summary().allowed_ip_count, before.len());
}

#[test]
fn allowed_ips_override_rejects_invalid_entry_with_index_only() {
    let mut valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    let before: Vec<_> = valid.peers()[0].allowed_ips.clone();
    let err = valid
        .apply_allowed_ips_override(&[
            "192.0.2.0/24".to_string(),
            "not-a-cidr-SECRETVALUE".to_string(),
        ])
        .expect_err("invalid override rejected");
    let text = err.to_string();
    assert!(text.contains("index 1"), "error was: {text}");
    assert!(!text.contains("SECRETVALUE"));
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(valid.peers()[0].allowed_ips, before);

    let err0 = valid
        .apply_allowed_ips_override(&["".to_string()])
        .expect_err("empty entry rejected");
    let text0 = err0.to_string();
    assert!(text0.contains("index 0"), "error was: {text0}");
    assert_eq!(valid.peers()[0].allowed_ips, before);
}

#[test]
fn allowed_ips_override_rejects_missing_peer() {
    let mut peers: Vec<nblib_awg::core::config::PeerConfig> = Vec::new();
    let err = apply_allowed_ips_override(&mut peers, &["192.0.2.0/24".to_string()])
        .expect_err("missing peer rejected");
    assert_eq!(err.kind, ConfigErrorKind::PeerCount);
}

#[test]
fn allowed_ips_override_requires_strict_cidr() {
    let mut valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    let before: Vec<_> = valid.peers()[0].allowed_ips.clone();
    for bad in ["192.0.2.0", " 192.0.2.0/24 ", "192.0.2.0/33"] {
        let err = valid
            .apply_allowed_ips_override(&[bad.to_string()])
            .expect_err("non-strict CIDR rejected");
        let text = err.to_string();
        assert!(text.contains("index 0"));
        assert!(!text.contains(bad.trim()));
    }
    assert_eq!(valid.peers()[0].allowed_ips, before);
    assert_eq!(valid.summary().allowed_ip_count, before.len());
}

#[test]
fn accepts_ipv6_endpoint_address_dns_and_allowed_ips() {
    let conf = synthetic_conf()
        .replace("Address = 10.0.0.2/32", "Address = fd00::2/64")
        .replace(
            "DNS = 192.0.2.53, 192.0.2.54",
            "DNS = 2001:db8::53, 192.0.2.54",
        )
        .replace(
            "AllowedIPs = 0.0.0.0/0, 192.0.2.0/24",
            "AllowedIPs = ::/0, 2001:db8::/32",
        )
        .replace(
            "Endpoint = 192.0.2.10:51820",
            "Endpoint = [2001:db8::1]:51820",
        );
    let valid = validate_conf(&conf).expect("IPv6 synthetic config must validate");
    let summary = valid.summary();
    assert_eq!(summary.endpoint, "[2001:db8::1]:51820");
    assert_eq!(summary.address_count, 1);
    assert_eq!(summary.dns_count, 2);
    assert_eq!(summary.allowed_ip_count, 2);
    assert_eq!(
        valid.peers()[0].endpoint.unwrap().to_string(),
        "[2001:db8::1]:51820"
    );
    let rendered = summary.to_string();
    for secret in [key(0x11), key(0x22), key(0x33), key(0x44)] {
        assert!(!rendered.contains(&secret));
    }
}

#[test]
fn rejects_malformed_endpoints_without_echoing_value() {
    for bad in [
        "[2001:db8::1]",
        "2001:db8::1",
        "2001:db8::1:51820",
        "[2001:db8::1]:",
        "[2001:db8::1]:abc",
        "[2001:db8::1]:0",
        "[2001:db8::1]:70000",
        "[2001:db8::1:51820",
        "2001:db8::1]:51820",
        "[fe80::1%en0]:51820",
        "192.0.2.10:abc",
        "192.0.2.10",
        "192.0.2.10:",
        "host with space:51820",
    ] {
        let conf =
            synthetic_conf().replace("Endpoint = 192.0.2.10:51820", &format!("Endpoint = {bad}"));
        let err = validate_conf(&conf).expect_err("malformed endpoint must be rejected");
        assert_eq!(err.kind, ConfigErrorKind::InvalidValue, "endpoint={bad}");
        assert_eq!(err.key.as_deref(), Some("Endpoint"), "endpoint={bad}");
        let text = err.to_string();
        assert!(!text.contains(bad), "error leaked endpoint value: {text}");
    }
}

#[test]
fn accepts_hostname_and_ipv4_endpoints() {
    for good in ["192.0.2.10:51820", "localhost:51820", "[2001:db8::1]:1"] {
        let conf =
            synthetic_conf().replace("Endpoint = 192.0.2.10:51820", &format!("Endpoint = {good}"));
        validate_conf(&conf).unwrap_or_else(|e| panic!("endpoint {good} rejected: {e}"));
    }
}

#[test]
fn hostname_endpoint_resolves_with_ipv4_preference() {
    let conf =
        synthetic_conf().replace("Endpoint = 192.0.2.10:51820", "Endpoint = localhost:51820");
    let valid = validate_conf(&conf).expect("localhost endpoint resolves");
    assert_eq!(valid.summary().endpoint, "127.0.0.1:51820");
    assert_eq!(
        valid.peers()[0].endpoint.map(|a| a.to_string()).as_deref(),
        Some("127.0.0.1:51820")
    );
}

#[test]
fn unresolvable_hostname_endpoint_rejected_without_echo() {
    let host = "nonexistent-name-xyz.invalid";
    let conf = synthetic_conf().replace(
        "Endpoint = 192.0.2.10:51820",
        &format!("Endpoint = {host}:51820"),
    );
    let err = validate_conf(&conf).expect_err("unresolvable endpoint rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("Endpoint"));
    assert!(
        !err.to_string().contains(host),
        "error echoed hostname: {err}"
    );
}

#[test]
fn rejects_invalid_ipv6_address_allowed_ips_and_dns() {
    let bad_address = synthetic_conf().replace("Address = 10.0.0.2/32", "Address = fd00::2/129");
    let err = validate_conf(&bad_address).expect_err("IPv6 address prefix > 128 rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("Address"));

    let bad_allowed = synthetic_conf().replace(
        "AllowedIPs = 0.0.0.0/0, 192.0.2.0/24",
        "AllowedIPs = 2001:db8::/129",
    );
    let err = validate_conf(&bad_allowed).expect_err("IPv6 AllowedIPs prefix > 128 rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("AllowedIPs"));

    let bad_dns = synthetic_conf().replace("DNS = 192.0.2.53, 192.0.2.54", "DNS = 2001:db8::zz");
    let err = validate_conf(&bad_dns).expect_err("invalid IPv6 DNS rejected");
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("DNS"));
}

#[test]
fn allowed_ips_override_accepts_ipv6_full_tunnel() {
    let mut valid = validate_conf(&synthetic_conf()).expect("valid synthetic config");
    valid
        .apply_allowed_ips_override(&["::/0".to_string(), "192.0.2.0/24".to_string()])
        .expect("IPv6 override accepted");
    let peers = valid.peers();
    assert_eq!(peers[0].allowed_ips.len(), 2);
    assert!(peers[0].allowed_ips[0].address.is_ipv6());
    assert_eq!(peers[0].allowed_ips[0].prefix, 0);
    assert!(peers[0].allowed_ips[1].address.is_ipv4());
    assert_eq!(valid.summary().allowed_ip_count, 2);
}

#[test]
fn second_peer_is_rejected_before_vendor_parse_even_with_hostname_endpoint() {
    // First peer carries a hostname endpoint, second peer an IP endpoint:
    // the scan must reject the second [Peer] immediately, before the vendor
    // parser could perform its own unbounded DNS resolution.
    let conf = format!(
        "{}\n[Peer]\nPublicKey = {}==\nAllowedIPs = 192.0.2.0/24\n",
        synthetic_conf().replace(
            "Endpoint = 192.0.2.10:51820",
            "Endpoint = slow-host.invalid:51820"
        ),
        "A".repeat(43)
    );
    let err = validate_conf(&conf).expect_err("second peer rejected");
    assert_eq!(err.kind, ConfigErrorKind::PeerCount);
}

#[test]
fn validated_config_drop_wipes_keys_and_into_parts_moves_them() {
    let conf = synthetic_conf();
    {
        let valid = validate_conf(&conf).expect("valid config");
        assert_eq!(valid.peers().len(), 1);
        // Dropping without into_parts wipes automatically (no panic, no leak
        // observable here, but exercises the Drop path).
    }
    let valid = validate_conf(&conf).expect("valid config");
    let (iface, peers) = valid.into_parts();
    assert!(!iface.private_key.is_empty());
    assert_eq!(peers.len(), 1);
    // into_parts must not wipe the moved-out values.
    let mut iface = iface;
    let mut peers = peers;
    utun_proto::config::wipe_config_secrets(&mut iface, &mut peers);
}
