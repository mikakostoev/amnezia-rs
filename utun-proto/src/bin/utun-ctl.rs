//! Low-level helper IPC command-line tool.
//!
//! The canonical user-facing CLI is `amnezia` (app crate, docs/CLI.md);
//! `utun-ctl` remains the thin, dependency-free IPC probe used for
//! debugging the helper socket directly. It deliberately shares no
//! business logic with `amnezia` beyond `utun_proto::ipc` request
//! builders, and follows the same automation contract: `--json` emits
//! exactly one JSON object, exit codes are 0 ok · 1 failed · 2 usage ·
//! 3 helper unavailable · 4 invalid input.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value};
use std::fs;
use std::io;
use std::path::PathBuf;

use utun_proto::config;
use utun_proto::ipc;
use utun_proto::{wipe_bytes, wipe_string};

const DEFAULT_SOCKET: &str = "/var/run/amneziars-helper.sock";

const USAGE: &str = "\
usage: utun-ctl [--socket path] [--json] <connect <conf-path>|status|stats|disconnect|ping>
note: canonical user CLI is `amnezia` (docs/CLI.md); utun-ctl is the low-level IPC tool";

fn print_json_error(command: &str, code: &str, message: &str, json_mode: bool) -> ! {
    if json_mode {
        println!(
            "{}",
            json!({"ok": false, "command": command, "code": code, "error": message})
        );
    } else {
        eprintln!("utun-ctl: {message}");
    }
    std::process::exit(match code {
        "usage" => 2,
        "helper_unavailable" => 3,
        "config_unreadable" | "config_invalid" => 4,
        _ => 1,
    });
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    // Boolean --json is accepted anywhere (never takes a value).
    let mut json_mode = false;
    let mut args: Vec<String> = Vec::with_capacity(raw_args.len());
    for token in raw_args {
        if token == "--json" {
            json_mode = true;
        } else {
            args.push(token);
        }
    }

    let mut socket_path = DEFAULT_SOCKET.to_string();
    let mut i = 0;
    if i < args.len() && args[i] == "--socket" {
        i += 1;
        if i >= args.len() {
            print_json_error("usage", "usage", "--socket requires a path", json_mode);
        }
        socket_path = args[i].clone();
        i += 1;
    }
    if i < args.len() && (args[i] == "-h" || args[i] == "--help" || args[i] == "help") {
        println!("{USAGE}");
        return;
    }
    let Some(cmd) = args.get(i).cloned() else {
        if json_mode {
            println!(
                "{}",
                json!({"ok": false, "command": "usage", "code": "usage", "error": "missing command", "usage": USAGE})
            );
        } else {
            eprintln!("{USAGE}");
        }
        std::process::exit(2);
    };
    let rest = &args[i + 1..];

    let request = match cmd.as_str() {
        "ping" | "status" | "stats" | "disconnect" => {
            if !rest.is_empty() {
                let mut obj = Map::new();
                obj.insert("ok".to_string(), json!(false));
                obj.insert("command".to_string(), json!("usage"));
                obj.insert("code".to_string(), json!("usage"));
                obj.insert(
                    "error".to_string(),
                    json!(format!("{cmd} takes no arguments")),
                );
                obj.insert("usage".to_string(), json!(USAGE));
                if json_mode {
                    println!("{}", Value::Object(obj));
                } else {
                    eprintln!("{USAGE}");
                }
                std::process::exit(2);
            }
            match cmd.as_str() {
                "ping" => ipc::request_ping(),
                "status" => ipc::request_status(),
                "stats" => ipc::request_stats(),
                _ => ipc::request_disconnect(),
            }
        }
        "connect" => {
            if rest.len() != 1 {
                if json_mode {
                    println!(
                        "{}",
                        json!({"ok": false, "command": "usage", "code": "usage", "error": "connect requires exactly one <conf-path> argument", "usage": USAGE})
                    );
                } else {
                    eprintln!("{USAGE}");
                }
                std::process::exit(2);
            }
            let path = PathBuf::from(&rest[0]);
            let mut bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(_) => {
                    print_json_error(
                        "connect",
                        "config_unreadable",
                        "cannot read config file",
                        json_mode,
                    );
                }
            };
            if bytes.len() > config::MAX_CONFIG_BYTES {
                wipe_bytes(&mut bytes);
                print_json_error(
                    "connect",
                    "config_invalid",
                    &format!(
                        "configuration exceeds {} byte limit",
                        config::MAX_CONFIG_BYTES
                    ),
                    json_mode,
                );
            }
            let mut b64 = STANDARD.encode(&bytes);
            wipe_bytes(&mut bytes);
            let req = ipc::request_connect(&b64);
            wipe_string(&mut b64);
            req
        }
        _ => {
            if json_mode {
                println!(
                    "{}",
                    json!({"ok": false, "command": "usage", "code": "usage", "error": format!("unknown command '{cmd}'"), "usage": USAGE})
                );
            } else {
                eprintln!("{USAGE}");
            }
            std::process::exit(2);
        }
    };

    let mut request = request;
    let send_result = ipc::send_request(std::path::Path::new(&socket_path), &request);
    // Wipe the base64 config copy held in the request Value.
    if let Some(obj) = request.as_object_mut() {
        if let Some(Value::String(mut b64)) = obj.remove("config_b64") {
            wipe_string(&mut b64);
        }
    }
    match send_result {
        Ok(mut resp) => {
            if json_mode {
                if let Some(obj) = resp.as_object_mut() {
                    // Helper responses carry no command field; add it so
                    // automation can correlate without extra state.
                    obj.entry("command").or_insert_with(|| json!(cmd));
                }
            }
            println!("{resp}");
            let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ok {
                std::process::exit(1);
            }
        }
        Err(e) => {
            let unavailable = matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            );
            let (code, message) = if unavailable {
                (
                    "helper_unavailable",
                    format!("helper unavailable at {socket_path}"),
                )
            } else {
                ("io_error", format!("helper IPC error: {e}"))
            };
            print_json_error(&cmd, code, &message, json_mode);
        }
    }
}
