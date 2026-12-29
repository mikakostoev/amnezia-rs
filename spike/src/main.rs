//! Простой проверочный запуск (Stage 0 spike):
//! два движка AmneziaWG на одном Mac, трафик туда и обратно по loopback UDP.
//! Ключи генерируются на месте и никуда не печатаются.

use nblib_awg::core::config::parse_text;
use nblib_awg::core::cryptography::generate_keypair;
use nblib_awg::AwgLibrary;
use std::process::exit;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("не смог занять временный порт")
        .local_addr()
        .unwrap()
        .port()
}
const MARKER_A: &[u8] = b"hello-from-a";
const MARKER_B: &[u8] = b"hello-from-b";

fn main() {
    env_logger::init();
    // --- Ключи на месте, в файл не пишем, на экран не выводим ---
    let b_port = free_port();
    let (a_priv, a_pub) = generate_keypair();
    let (b_priv, b_pub) = generate_keypair();
    let header_key = generate_keypair().0.to_base64();
    let psk = generate_keypair().0.to_base64();

    // --- Конфиги как у Amnezia Premium (AWG 3.1), только адреса тестовые ---
    // SPIKE_MODE: plain | junk | pads | hp | cpa | trailers | cookies | cps | pads+hp+...
    // без переменной — всё сразу (как в Premium)
    let mode = std::env::var("SPIKE_MODE").unwrap_or_else(|_| "all".into());
    let has = |tok: &str| mode == "all" || mode.split('+').any(|t| t == tok);
    let plain = mode == "plain";
    let mut awg = String::new();
    if has("junk") {
        awg += "Jc = 5\nJmin = 10\nJmax = 50\n";
    }
    if has("pads") || has("hp") {
        awg += "S1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n";
    }
    if has("cps") {
        awg += "I1 = <b 4a756e6b31>\n";
    }
    if has("hp") {
        awg += &format!("HeaderProtectionKey = {header_key}\n");
    }
    if has("cpa") {
        awg += "ContentPaddingAddition = 10-100\n";
    }
    if has("trailers") {
        awg += "RandomTrailers = on\n";
    }
    if has("cookies") {
        awg += "DisableCookies = on\n";
    }
    awg += "MTU = 1420\n";
    let common_awg = awg;

    let conf_a = format!(
        "[Interface]\nAddress = 10.0.0.1/32\nDNS = 1.1.1.1\nPrivateKey = {}\n{common_awg}\
         [Peer]\nPublicKey = {}\nPresharedKey = {psk}\nAllowedIPs = 0.0.0.0/0\n\
         Endpoint = 127.0.0.1:{b_port}\nPersistentKeepalive = 25\n",
        a_priv.to_base64(),
        b_pub.to_base64()
    );
    let conf_b = format!(
        "[Interface]\nAddress = 10.0.0.2/32\nListenPort = {b_port}\nPrivateKey = {}\n{common_awg}\
         [Peer]\nPublicKey = {}\nPresharedKey = {psk}\nAllowedIPs = 10.0.0.1/32\n",
        b_priv.to_base64(),
        a_pub.to_base64()
    );

    // --- 1) Движок понимает .conf? ---
    let (iface_a, peers_a) = parse_text(&conf_a).expect("конфиг A не распарсился");
    let (iface_b, peers_b) = parse_text(&conf_b).expect("конфиг B не распарсился");
    println!(
        "Конфиг разобран: Jc={} S1={}..S4={} H1={} защита заголовка={} peer={} endpoint={:?}",
        iface_a.awg_jc,
        iface_a.awg_s1,
        iface_a.awg_s4,
        iface_a.awg_h1,
        iface_a.header_protection_key.is_some(),
        peers_a.len(),
        peers_a[0].endpoint,
    );
    if mode == "all" {
        assert_eq!(iface_b.awg_jc, 5);
    }
    let _ = plain;
    assert_eq!(peers_b.len(), 1);

    // --- 2) Поднимаем оба движка ---
    let lib_b = make_lib(iface_b, peers_b, "B (сервер)");
    let lib_a = make_lib(iface_a, peers_a, "A (клиент)");
    println!("Оба движка запущены, пробую передать пакеты...");

    // --- 3) A -> B ---
    let pkt_a = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], MARKER_A);
    let got_b = send_until(&lib_a, &pkt_a, &lib_b, MARKER_A);
    if got_b {
        println!("A -> B: пакет дошёл");
    }

    // --- 4) B -> A ---
    let pkt_b = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], MARKER_B);
    let got_a = got_b && send_until(&lib_b, &pkt_b, &lib_a, MARKER_B);
    if got_a {
        println!("B -> A: пакет дошёл");
    }

    lib_a.shutdown();
    lib_b.shutdown();

    if got_b && got_a {
        println!("ИТОГ: движок работает, пакеты ходят туда и обратно");
    } else {
        println!("ИТОГ: НЕ работает (A->B={got_b}, B->A={got_a})");
        exit(1);
    }
}

fn make_lib(
    iface: nblib_awg::InterfaceConfig,
    peers: Vec<nblib_awg::PeerConfig>,
    who: &str,
) -> AwgLibrary {
    match smol::block_on(AwgLibrary::new(iface, peers)) {
        Ok(lib) => lib,
        Err(e) => {
            println!("Не смог запустить движок {who}: {e}");
            exit(1);
        }
    }
}

/// Шлём свой пакет, пока вторая сторона не получит маркер (до 15 секунд).
fn send_until(from: &AwgLibrary, packet: &[u8], to: &AwgLibrary, marker: &[u8]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut last_send = Instant::now() - Duration::from_secs(1);
    while Instant::now() < deadline {
        if last_send.elapsed() >= Duration::from_millis(500) {
            let _ = from.send_ip_packet(packet);
            last_send = Instant::now();
        }
        if let Some(pkt) = to.receive_ip_packet() {
            if pkt.windows(marker.len()).any(|w| w == marker) {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Минимальный IPv4/UDP пакет с payload.
fn ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8 + payload.len()];
    p[0] = 0x45; // IPv4, заголовок 20 байт
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64; // TTL
    p[9] = 17; // UDP
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    // контрольная сумма заголовка IPv4
    let mut sum: u32 = 0;
    for i in (0..20).step_by(2) {
        sum += u16::from_be_bytes([p[i], p[i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cksum = !(sum as u16);
    p[10..12].copy_from_slice(&cksum.to_be_bytes());
    p[20..22].copy_from_slice(&12345u16.to_be_bytes());
    p[22..24].copy_from_slice(&54321u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}
