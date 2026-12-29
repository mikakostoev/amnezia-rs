# Recon: Keychain + utun-helper menubar rewrite

Scope: recon only for the existing `app/` menubar. No app source was changed
here. All findings below were checked on this host (macOS 26.7.3 arm64,
rustc 1.98, cargo). No real `.conf` was read or printed, no `sudo`/admin
command was run, and no `osascript ... with administrator privileges` was run.

---

## 1. Current `app/src/main.rs` structure (889 lines)

The file is a single-file AppKit menubar app that still uses the old
Network Extension + embedded engine + SOCKS/system-proxy design. Comments are
mostly Russian; menu/status strings are already English. It must be rewritten
to talk only to `/var/run/amneziars-helper.sock`.

### Data types

- `Profile { name: String, iface: InterfaceConfig, peers: Vec<PeerConfig>, raw_text: String }`
  — parsed with `nblib_awg::core::config::parse_text`, not the strict
  `utun_proto::config` validator. `raw_text` was kept verbatim for the
  Network Extension provider.
- `enum SplitMode { Full, Custom(Vec<Cidr>), AppProxy { apps: Vec<String>, port: Option<u16> } }`
  — `AppProxy` and local SOCKS exist only for the abandoned proxy fallback;
  drop them (or keep only a future/helper-owned split design later).
- `PrevProxy { service, enabled, server, port }` — for restoring the system
  SOCKS proxy; drop.
- `State` (inside `RefCell`):
  - `profile: Option<Profile>`
  - `lib: Option<AwgLibrary>` (embedded engine; drop)
  - `tunnel: Option<TunnelManager>` (Network Extension; drop)
  - `activation_request: Option<tunnel_manager::ActivationRequest>` (drop)
  - `split: SplitMode`
  - `message: String`
  - `socks_port: Option<u16>` (drop)
  - `prev_proxy: Option<PrevProxy>` (drop)
- `Ivars` (inside `define_class!` `Controller`):
  - `state: RefCell<State>`
  - `bar_item: RefCell<Option<Retained<NSStatusItem>>>`
  - `status_item`, `toggle_item`, `split_full`, `split_custom`, `split_app`:
    `RefCell<Option<Retained<NSMenuItem>>>`
- Type aliases: `RetainedItem = Retained<NSMenuItem>`,
  `RetainedBarItem = Retained<NSStatusItem>`.

### `Controller` (`define_class!`, `NSObject`, `MainThreadOnly`)

Methods/selectors:

- `importAction:` — `do_import(&mut state)` (rfd `.conf` picker).
- `toggleAction:` — `do_toggle(&mut state)`.
- `splitFullAction:` / `splitCustomAction:` / `splitAppAction:` — set
  split mode / pick `.txt` list / pick `.app` folder.
- `quitAction:` — restores system proxy, stops tunnel/engine, terminates app.
  New version must send `disconnect` to the helper (or at least best-effort;
  decide whether Quit disconnects or leaves the system tunnel up).
- `timerTick:` — calls `refresh_ui()` inside `catch_unwind`.
- `Controller::new(mtm)`: `Self::alloc(mtm).set_ivars(Ivars::default())` then
  `msg_send![super(this), init]`.
- `run(closure)`: `catch_unwind` around closure, then `refresh_ui()`.
- `refresh_ui()`: borrows state, computes `Phase` and status line; updates
  bar button title (`○ AWG` / `◐ AWG` / `● AWG`), status item title,
  Connect/Disconnect title, and checkmarks (`setState(1/0)`) for split items.

### Menu building in `main()`

- CLI mode: if `args().nth(1)` is present, exits with `check_only(path)`.
- `NSApplication::sharedApplication`, activation policy `Accessory`.
- Status menu items created with `make_item(mtm, title, action)`:
  1. `status_item` (disabled, initial "No profile")
  2. separator
  3. "Import .conf..." → `importAction:`
  4. "Connect"/"Disconnect" → `toggleAction:`
  5. "Split tunneling" submenu with "Full tunnel (from config)",
     "My addresses only (from file)...", "By app (local proxy)..."
  6. separator
  7. "Quit" → `quitAction:`
- All items target the `Controller` via `setTarget(Some(any_controller))`.
- `NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength)`,
  `setMenu(Some(&menu))`, `setVisible(true)`, button title `○ AWG`.
- Stores menu/bar references into controller ivars.
- `NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(0.5, target, sel!(timerTick:), None, true)`
  retained in `_timer` local (the run loop retains scheduled timers).

### Old logic to delete/replace

- `current_phase`, `handshake_seconds`, `first_peer`, `traffic` read
  `AwgLibrary` peer atomics/status.
- `run_networksetup`, `default_service`, `get_socks`, `set_socks`,
  `apply_system_proxy`, `restore_system_proxy` — networksetup SOCKS proxy
  fallback; delete.
- `do_import`: rfd `.conf` picker, `load_profile`, stops old engine/tunnel.
- `do_toggle`: tries Network Extension `TunnelManager::start` for Full mode,
  falls back to `AwgLibrary::new` + `start_socks5` + system proxy; delete all.
- `trigger_handshake`, `ipv4_packet` — synthetic packet to trigger engine
  handshake; delete.
- `do_import_split` + `load_split_file` (rfd `.txt`, `Cidr::try_from_string`)
  and `do_import_split_app` (rfd `.pick_folder()`); either drop split UI for
  the helper-only rewrite or later map to helper-supported features.
- `load_profile`: reads file, `parse_text`, rejects PostUp/PostDown, requires
  exactly 1 peer with endpoint; uses file stem as profile name.
- `status_line`, `split_label`, `profile_name`, `human(bytes)`, `truncate(s)`
  (140 chars + ellipsis).

### `check_only(path)` CLI mode

- Called when a positional arg is present; exits 0/1.
- Currently uses `load_profile` (`nblib_awg::parse_text`) and prints:
  `Config is OK: profile '<name>', Jc=<n>, S1=<n>, header protection=<bool>, server port=<n>`.
- Rewrite should use `utun_proto::config::validate_conf_named(text, Some(name))`,
  print only the sanitized summary/error (`ConfigError` is value-free), and
  never print keys/config text.

---

## 2. Rust Keychain API (compile-verified + runtime-verified)

Crate: `security-framework = "3.7.0"` (pulled `security-framework-sys 2.17.0`,
`core-foundation 0.10.1`, etc.). Built in `/tmp/kctest` and `/tmp/appdeps`.

### Imports and exact signatures

```rust
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
```

From `security-framework-3.7.0/src/passwords.rs`:

```rust
pub fn set_generic_password(service: &str, account: &str, password: &[u8]) -> Result<()>
pub fn get_generic_password(service: &str, account: &str) -> Result<Vec<u8>>
pub fn delete_generic_password(service: &str, account: &str) -> Result<()>
```

`Result<T>` is `security_framework::base::Result<T, security_framework::base::Error>`.
`set_generic_password` **creates or updates** (it calls `SecItemAdd`, and on
`errSecDuplicateItem` (-25299) calls `SecItemUpdate`), so re-import/overwrite
does not need delete-first.

`get_generic_password` is marked `#[doc(hidden)]` in 3.7.0 but is public and
works. The documented alternative is:

```rust
use security_framework::passwords::{generic_password, PasswordOptions};
let bytes = generic_password(PasswordOptions::new_generic_password(service, account))?;
```

`PasswordOptions` also has `set_label(&mut self, label: &str)` and
`set_access_synchronized(&mut self, synchronized: Option<bool>)` (use
`Some(false)` for device-only/non-iCloud). It does **not** expose a
`kSecAttrAccessible...` setter in 3.7.0, so the plan's
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` is not directly settable
through this safe API (default login-keychain ACL/accessibility applies).

### Error handling

```rust
use security_framework::base::Error as SfError;
// e.code() -> OSStatus (i32); e.message() -> Option<String>; Display prints message or code
```

Known codes (`security-framework-sys`):

- `errSecItemNotFound = -25300` — `get`/`delete` when entry is absent. Treat
  as "no saved profile" / already deleted, not a hard error.
- `errSecDuplicateItem = -25299` — handled internally by `set`.
- `errSecAuthFailed = -25293` — user denied/cancelled or keychain locked;
  show sanitized message, never retry-loop.

### Copy-paste module snippet

```rust
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

pub const KC_SERVICE: &str = "dev.amneziars.app.profiles";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

fn kc_err(e: security_framework::base::Error) -> String {
    // Error messages are OS status text only; never include config bytes.
    format!("Keychain error ({}): {}", e.code(), e)
}

pub fn save_profile(account: &str, raw_conf: &[u8]) -> Result<(), String> {
    set_generic_password(KC_SERVICE, account, raw_conf).map_err(kc_err)
}

pub fn load_profile(account: &str) -> Result<Option<Vec<u8>>, String> {
    match get_generic_password(KC_SERVICE, account) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
        Err(e) => Err(kc_err(e)),
    }
}

pub fn delete_profile(account: &str) -> Result<(), String> {
    match delete_generic_password(KC_SERVICE, account) {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
        Err(e) => Err(kc_err(e)),
    }
}
```

Account naming: use the sanitized profile name (or a UUID/stable id if
multi-profile). The raw `.conf` bytes are the password value. Load only on
Connect, encode to base64 for IPC, then wipe buffers with
`utun_proto::wipe_bytes` / `wipe_string`. Never log bytes or config text.

### Runtime verification result (done, cleaned up)

`/tmp/kctest` ran `cycle` against service `dev.amneziars.test.verify`,
account `test`, value `dummy-non-secret-bytes` (22 bytes):

```text
save: Ok(())
load ok: 22 bytes match=true
delete: Ok(())
after delete err (expected): The specified item could not be found in the keychain. code=-25300
```

No keychain prompt appeared on this host. A subsequent load reported
`code=-25300` and delete returned `Err(code: -25300, message: ...)`.
The test item was deleted; nothing was left stored.

---

## 3. Admin install from the app + AppleScript escaping + repo root

### Repo root from `current_exe()`

For `.../AmneziaRust.app/Contents/MacOS/amnezia-menubar`:

- `ancestors().nth(0)` = executable file
- `nth(1)` = `.../Contents/MacOS`
- `nth(2)` = `.../Contents`
- `nth(3)` = `.../AmneziaRust.app`
- `nth(4)` = directory containing `AmneziaRust.app` = repo root in this layout

It also happens to give repo root for the cargo build binary
`app/target/release/amnezia-menubar` (0 exe, 1 `release`, 2 `target`,
3 `app`, 4 repo root). Validate the candidate instead of trusting depth:

```rust
use std::path::{Path, PathBuf};

fn repo_root_from_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let root = exe.ancestors().nth(4)?.to_path_buf();
    if root.join("scripts").join("install-helper.sh").is_file() {
        Some(root)
    } else {
        None
    }
}

fn path_to_applescript_literal(s: &str) -> Result<String, String> {
    if s.chars().any(|c| c == '\n' || c == '\r' || c.is_control()) {
        return Err("path contains control characters".into());
    }
    // Order matters: escape backslash first, then double quote.
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn admin_shell_script_osascript(shell_command: &str) -> Result<String, String> {
    let literal = path_to_applescript_literal(shell_command)?;
    Ok(format!(
        "do shell script {literal} with administrator privileges"
    ))
}

// Usage (never invoke from an agent; only from the app at owner request):
fn osascript_args_for_admin_install(root: &Path) -> Result<Vec<String>, String> {
    let script_path = root.join("scripts").join("install-helper.sh");
    let cmd = format!("sh {}", shell_single_quote(&script_path.to_string_lossy()));
    // NOTE: see blocker below; wrapping the current script in `with administrator
    // privileges` runs it as root and it refuses to run as root.
    Ok(vec![
        "-e".into(),
        admin_shell_script_osascript(&cmd)?,
    ])
}
```

Invocation must use fixed argv, not a shell:

```rust
let args = osascript_args_for_admin_install(&root)?;
let status = std::process::Command::new("/usr/bin/osascript")
    .args(&args)
    .status()
    .map_err(|e| format!("could not run osascript: {e}"))?;
```

### Exact escaping rules (verified non-admin on this host)

Two layers:

1. **Shell layer** (`do shell script` passes the string to `/bin/sh -c`):
   wrap the path in single quotes and replace each `'` with `'\''`
   (close quote, escaped literal quote, reopen quote). Example path with
   spaces, single quote, double quote and backslash all round-tripped
   correctly via non-admin `printf`.
2. **AppleScript string literal**: escape `\` as `\\` first, then `"` as
   `\"`. Example:

   ```text
   shell command: sh '/Users/example/My Projects/amnezia-rs/scripts/install-helper.sh'
   osascript -e:   do shell script "sh '/Users/example/My Projects/amnezia-rs/scripts/install-helper.sh'" with administrator privileges
   ```

Test used only a harmless non-admin `printf` with a path containing spaces,
`'`, `"` and `\`; output matched the original path. The admin form was never
executed.

### Important blocker: `install-helper.sh` refuses root

`scripts/install-helper.sh` has `require_normal_user()` (fails when
`id -u == 0`) and later calls interactive `sudo -v` / `sudo ...`. Therefore
`do shell script "sh '.../scripts/install-helper.sh'" with administrator
privileges` will run the script as root and fail immediately with
`ERROR: do not run this script as root or via sudo.` (exit 2).

Recommended app-safe options (choose in next phase):

- **A (safest, matches script design):** open Terminal and run the script as
  the normal user, letting the script prompt for sudo; no admin osascript:
  AppleScript `tell application "Terminal" to do script "<shell-quoted 'sh <path>'>"`
  (still only for an explicit Install button; do not use admin osascript).
- **B:** add a non-interactive root mode / dedicated fixed-command installer
  path for the app, where the app's admin osascript runs only the exact
  validated install commands (fixed paths `/usr/local/libexec/amneziars-helper`,
  `/Library/LaunchDaemons/dev.amneziars.helper.plist`,
  `launchctl bootstrap system ...`), not `install-helper.sh` as root. This
  needs an explicit design decision and owner review; do not silently bypass
  the script's root check.
- **C:** show instructions and let the owner run the script manually.

Also note `do shell script` does not display stdout interactively; capture
result/error text for a small status dialog, and never pass secrets in the
command string.

---

## 4. `app/Cargo.toml` dependency verification

Current `app/Cargo.toml` deps: `nblib_awg`, `smol`, `rfd`, `objc2`,
`objc2-foundation`, `objc2-app-kit`, `objc2-network-extension`,
`objc2-system-extensions`, `dispatch2`, `objc2-core-foundation`, `block2`.

After deleting `tunnel_manager.rs` and the engine/proxy code, the following
are no longer used by the app and can be dropped:

- `nblib_awg` (still linked transitively through `utun-proto`; see caveat)
- `smol`
- `objc2-network-extension`
- `objc2-system-extensions`
- `dispatch2`
- `block2`
- `objc2-core-foundation` (only used by `tunnel_manager.rs`; drop too)

Keep: `rfd = "0.18"`, `objc2 = "0.6"`, `objc2-foundation` (NSObject, NSString,
NSTimer, NSDate features — trim to what the rewritten app uses),
`objc2-app-kit` (status bar/menu features), `security-framework = "3.7.0"`,
`base64 = "0.22"`, `serde_json = "1"`, and:

```toml
utun-proto = { path = "../utun-proto" }
```

Verified in `/tmp/appdeps` with a normal binary crate depending on
`utun-proto = { path = "<repo>/utun-proto" }`,
`base64 = "0.22"`, `serde_json = "1"`, `security-framework = "3.7.0"`:
`cargo check` succeeded (18s, only pre-existing vendor warnings). It compiled
against `utun_proto::config::{validate_conf_named, MAX_CONFIG_BYTES}` and
`utun_proto::ipc::{request_connect, request_disconnect, request_status}` with
`serde_json` serialization. `utun-proto` has both `[lib] name = "utun_proto"`
and its bins, and links fine into a separate normal binary.

Caveat: `utun-proto`'s library includes `pub mod engine;` and depends on
`nblib_awg`, so the app binary will still link the engine code transitively
even if app code never calls it. If "no embedded engine in the app binary" is
interpreted strictly (binary size/audit), later split the strict validator +
IPC request helpers into a small lightweight crate or feature-gate `engine`
in `utun-proto`. For the current requirement (app talks only over IPC, no
engine API calls), `utun-proto` path dep is sufficient.

### IPC integration snippet

```rust
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::path::Path;
use utun_proto::ipc::{self, send_request};
use utun_proto::{wipe_bytes, wipe_string};

const HELPER_SOCKET: &str = "/var/run/amneziars-helper.sock";

fn helper_request(req: &serde_json::Value) -> Result<serde_json::Value, String> {
    match send_request(Path::new(HELPER_SOCKET), req) {
        Ok(v) => {
            if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                Ok(v)
            } else {
                Err(v.get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("helper error")
                    .to_string())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
            || e.kind() == std::io::ErrorKind::ConnectionRefused =>
        {
            Err("Helper is not installed or not running".to_string())
        }
        Err(e) => Err(format!("Helper IPC error: {e}")),
    }
}

fn helper_status() -> Result<serde_json::Value, String> {
    helper_request(&ipc::request_status())
}

fn helper_connect(mut conf_bytes: Vec<u8>) -> Result<serde_json::Value, String> {
    let mut b64 = STANDARD.encode(&conf_bytes);
    wipe_bytes(&mut conf_bytes);
    let req = ipc::request_connect(&b64);
    wipe_string(&mut b64);
    helper_request(&req)
}

fn helper_disconnect() -> Result<serde_json::Value, String> {
    helper_request(&ipc::request_disconnect())
}
```

Response shapes from `utun-proto/src/ipc.rs`:

- `status`: `{"ok":true,"state":"disconnected|connecting|connected","iface":string|null,"rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}`
- `stats`: `{"ok":true,"rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}`
- `connect`: `{"ok":true,"iface":"utunN"}` or `{"ok":false,"error":"..."}`
- `disconnect`: `{"ok":true}`
- `ping`: `{"ok":true}`

Implementation notes for the rewrite:

- `send_request` uses a 15s read/write timeout. Do **not** call
  `helper_connect` on the AppKit main thread inside a timer/menu action; run
  connect and periodic `status` polling on a background worker thread (or
  with short timeouts) and deliver results to the main thread. The helper's
  `connect` creates utun + routes + DNS synchronously before replying.
- The helper allows only uid-matched peers; socket is `/var/run/amneziars-helper.sock`
  (mode 0600, chowned to allowed uid).
- `app/src/tunnel_manager.rs`, `app/app.entitlements`, and the sysex
  preservation block in `app/make-app.sh` are obsolete and should be removed
  in the rewrite step (not modified in this recon).
- Keep `make-app.sh` ad-hoc signing; no Network Extension entitlement needed.
- UI strings must stay English. Validate `.conf` with
  `validate_conf_named` before save/connect; its `ConfigError` never includes
  secret values. For Connect, re-read raw bytes from Keychain, send via IPC
  (base64), then wipe local buffers; never log keys/config.
