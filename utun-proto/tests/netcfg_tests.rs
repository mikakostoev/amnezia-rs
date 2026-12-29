use std::net::IpAddr;

use utun_proto::netcfg::parse_default_route_output;

#[test]
fn parse_default_route_output_v6_link_local_gateway() {
    let out = "   route to: ::\n\
               destination: ::\n\
               \x20      mask: default\n\
               \x20   gateway: fe80::c2b3:c8ff:fed7:836a%en0\n\
               \x20 interface: en0\n\
               \x20     flags: <UP,GATEWAY,DONE,PRCLONING,GLOBAL>\n";
    let route = parse_default_route_output(out).expect("link-local v6 default route parses");
    assert_eq!(
        route.gateway,
        Some("fe80::c2b3:c8ff:fed7:836a".parse::<IpAddr>().unwrap())
    );
    assert_eq!(route.gateway_scope.as_deref(), Some("en0"));
    assert_eq!(route.interface, "en0");
}

#[test]
fn parse_default_route_output_v6_global_gateway_and_link_reference() {
    let global = "destination: ::\n gateway: 2001:db8::1\n interface: en1\n";
    let route = parse_default_route_output(global).expect("global v6 gateway parses");
    assert_eq!(route.gateway, Some("2001:db8::1".parse::<IpAddr>().unwrap()));
    assert_eq!(route.gateway_scope, None);
    assert_eq!(route.interface, "en1");

    let link = "destination: ::\n gateway: link#6\n interface: en0\n";
    let route = parse_default_route_output(link).expect("link#N route parses");
    assert_eq!(route.gateway, None);
    assert_eq!(route.gateway_scope, None);
    assert_eq!(route.interface, "en0");
}

#[test]
fn parse_default_route_output_v6_missing_interface_or_bad_scope_errors() {
    assert!(parse_default_route_output("destination: ::\n gateway: 2001:db8::1\n").is_err());
    assert!(
        parse_default_route_output("gateway: fe80::1%\ninterface: en0\n").is_err()
    );
    assert!(
        parse_default_route_output("gateway: fe80::1%en0;rm\ninterface: en0\n").is_err()
    );
}
