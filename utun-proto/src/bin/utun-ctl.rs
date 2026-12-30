use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::fs;
use std::path::PathBuf;

use utun_proto::config;
use utun_proto::ipc;
use utun_proto::{wipe_bytes, wipe_string};

const DEFAULT_SOCKET: &str = "/var/run/amneziars-helper.sock";

fn usage() {
    eprintln!("usage: utun-ctl [--socket path] <connect <conf-path>|status|stats|disconnect|ping>");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket_path = DEFAULT_SOCKET.to_string();
    let mut i = 0;
    if i < args.len() && args[i] == "--socket" {
        i += 1;
        if i >= args.len() {
            eprintln!("utun-ctl: --socket requires a path");
            std::process::exit(2);
        }
        socket_path = args[i].clone();
        i += 1;
    }
    let Some(cmd) = args.get(i).cloned() else {
        usage();
        std::process::exit(2);
    };
    let rest = &args[i + 1..];

    let request = match cmd.as_str() {
        "ping" => {
            if !rest.is_empty() {
                usage();
                std::process::exit(2);
            }
            ipc::request_ping()
        }
        "status" => {
            if !rest.is_empty() {
                usage();
                std::process::exit(2);
            }
            ipc::request_status()
        }
        "stats" => {
            if !rest.is_empty() {
                usage();
                std::process::exit(2);
            }
            ipc::request_stats()
        }
        "disconnect" => {
            if !rest.is_empty() {
                usage();
                std::process::exit(2);
            }
            ipc::request_disconnect()
        }
        "connect" => {
            if rest.len() != 1 {
                usage();
                std::process::exit(2);
            }
            let path = PathBuf::from(&rest[0]);
            let mut bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("utun-ctl: cannot read config file: {e}");
                    std::process::exit(1);
                }
            };
            if bytes.len() > config::MAX_CONFIG_BYTES {
                wipe_bytes(&mut bytes);
                eprintln!(
                    "utun-ctl: configuration exceeds {} byte limit",
                    config::MAX_CONFIG_BYTES
                );
                std::process::exit(1);
            }
            let mut b64 = STANDARD.encode(&bytes);
            wipe_bytes(&mut bytes);
            let req = ipc::request_connect(&b64);
            wipe_string(&mut b64);
            req
        }
        _ => {
            usage();
            std::process::exit(2);
        }
    };

    let mut request = request;
    let send_result = ipc::send_request(std::path::Path::new(&socket_path), &request);
    // Wipe the base64 config copy held in the request Value.
    if let Some(obj) = request.as_object_mut() {
        if let Some(serde_json::Value::String(mut b64)) = obj.remove("config_b64") {
            wipe_string(&mut b64);
        }
    }
    match send_result {
        Ok(resp) => {
            println!("{}", resp);
            let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ok {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("utun-ctl: helper IPC error: {e}");
            std::process::exit(1);
        }
    }
}
