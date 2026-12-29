# Recon: Helper IPC extensions, AllowedIPs override, and crash-recovery journal

Phase: Recon (design only; no code modified). This document specifies the exact
helper-side changes needed so the menubar app can talk **only** to the root
`utun-helper` over the Unix socket IPC, with no Network Extension, no SOCKS /
system proxy, and no embedded engine in the app.

Repo root: `<repo>`.

Verified source facts:

- `utun-proto/src/ipc.rs` — newline-delimited JSON, `Request { op, config_b64 }`
  with `#[serde(deny_unknown_fields)]`, 4 MiB line cap, 64 KiB config cap,
  `getpeereid()` uid check.
- `utun-proto/src/config.rs` — strict `.conf` validator; `ValidatedConfig`
  owns `InterfaceConfig` + `Vec<PeerConfig>` + `ConfigSummary`; errors sanitized.
- `utun-proto/src/netcfg.rs` — ioctl interface setup, fixed-argv `/sbin/route`,
  fixed-argv `/usr/sbin/networksetup` DNS guard, `NetCleanup`.
- `utun-proto/src/engine.rs` — `engine::start(utun, iface, peers) -> io::Result<EngineHandle>`;
  stats from first peer, `handshake_age_s = -1` until a handshake completed.
- `utun-proto/src/bin/utun-helper.rs` — `run <conf>` and `serve --socket ... --allowed-uid N`.
- `helper/launchd/dev.amneziars.helper.plist` — currently `KeepAlive=false`.
- `utun-proto/tests/{config_tests.rs,ipc_tests.rs}` — synthetic fixtures only.

Hard constraints respected by this plan: no sudo/root commands in agents, no
`osascript` admin, no real `.conf` reads, no logging of keys/config text, only
synthetic fixtures in tests, and files touched by later phases stay inside their
assigned paths.

---

## 1. IPC `Request` extension and AllowedIPs override

### 1.1 `utun-proto/src/ipc.rs`

Extend `Request` (keep `deny_unknown_fields`):

```rust
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub op: String,
    #[serde(default)]
    pub config_b64: Option<String>,
    /// Optional replacement for peers[0].allowed_ips, each entry a CIDR.
    /// `None` keeps the config's AllowedIPs; `Some([])` is rejected.
    #[serde(default)]
    pub allowed_ips: Option<Vec<String>>,
    /// Whether the helper applies DNS. `None` defaults to true.
    #[serde(default)]
    pub apply_dns: Option<bool>,
}

impl Request {
    pub fn effective_apply_dns(&self) -> bool {
        self.apply_dns.unwrap_or(true)
    }

    pub fn effective_skip_dns(&self) -> bool {
        !self.effective_apply_dns()
    }
}
```

Add a client-construction helper (existing `request_connect` stays compatible):

```rust
pub fn request_connect(config_b64: &str) -> Value;

pub fn request_connect_with_options(
    config_b64: &str,
    allowed_ips: Option<&[String]>,
    apply_dns: Option<bool>,
) -> Value;
```

`request_connect_with_options` emits `op`/`config_b64` and only includes
`allowed_ips` / `apply_dns` when `Some(...)`. Wire examples:

```json
{"op":"connect","config_b64":"<base64>"}
{"op":"connect","config_b64":"<base64>","allowed_ips":["192.0.2.0/24","2001:db8::/32"],"apply_dns":false}
```

Because of `deny_unknown_fields`, any older/other field still fails parsing.
Missing `allowed_ips`/`apply_dns` parse as `None` (backward compatible).

### 1.2 Validated AllowedIPs override (`config.rs`)

Verified import path and method in the vendored engine:

- `nblib_awg::core::routing::Cidr` (struct `{ address: IpAddr, prefix: u8 }`)
- `Cidr::try_from_string(s: &str) -> Result<Cidr, String>`

**Important:** the engine returns `Err(format!("invalid CIDR: {s}"))`, which
echoes the input. The helper must never propagate that string; map every parse
failure to an index-only error.

Add in `utun-proto/src/config.rs`:

```rust
use nblib_awg::core::routing::Cidr;

/// Validate and apply an IPC AllowedIPs override to peers[0].
/// Error text names only the list/index, never the rejected input value.
pub fn apply_allowed_ips_override(
    peers: &mut [PeerConfig],
    allowed_ips: &[String],
) -> Result<(), ConfigError>;
```

Behavior:

- `allowed_ips.is_empty()` -> `Err(ConfigError)` with
  `key: Some("allowed_ips")`, `kind: InvalidValue`, detail
  `"allowed_ips must not be empty"`. Do **not** treat `Some([])` as "no
  override".
- `peers.is_empty()` -> `Err(ConfigError::new(0, None, ConfigErrorKind::PeerCount))`.
- For each `(index, entry)`:
  - trim? No: require a strict CIDR string; empty string or whitespace-only
    is rejected before parsing (do not silently trim).
  - call `Cidr::try_from_string(entry)`; on `Err(_)` return a `ConfigError`
    with `key: Some("allowed_ips")`, `kind: InvalidValue`, and detail
    `format!("invalid allowed_ips entry at index {index}")`. Never include
    `entry` or the `Cidr` error string. This satisfies "naming only the index".
  - push parsed `Cidr`.
- Only after **all** entries validate, assign `peers[0].allowed_ips = parsed`
  (atomic replace; no partial mutation on error).

Add a method on `ValidatedConfig` so the cached summary stays consistent:

```rust
impl ValidatedConfig {
    pub fn apply_allowed_ips_override(
        &mut self,
        allowed_ips: &[String],
    ) -> Result<(), ConfigError> {
        apply_allowed_ips_override(&mut self.peers, allowed_ips)?;
        self.summary.allowed_ip_count = self.peers[0].allowed_ips.len();
        Ok(())
    }
}
```

Note `ConfigError::detail` is currently documented as static/redacted; the
index-only dynamic string is safe (integer only) and should be noted in the
comment. Alternatively add a `ConfigError::allowed_ips_index(index)` private
constructor to keep construction centralized.

### 1.3 Helper connect flow and `start_tunnel` refactor

Current signature (`utun-proto/src/bin/utun-helper.rs`):

```rust
fn start_tunnel(
    valid: ValidatedConfig,
    skip_dns: bool,
    skip_routes: bool,
) -> Result<RunningTunnel, String>;
```

Refactor to an explicit `apply_dns` boolean (mapping directly to
`skip_dns = !apply_dns` when calling `netcfg::configure`):

```rust
fn start_tunnel(
    valid: ValidatedConfig,
    apply_dns: bool,
    skip_routes: bool,
) -> Result<RunningTunnel, String>;
```

- Existing one-shot `cmd_run`: map `--skip-dns` to `apply_dns = !skip_dns`;
  `--skip-routes` stays `skip_routes`. Behavior unchanged.
- `handle_connect` (`serve`): `apply_dns = req.apply_dns.unwrap_or(true)`,
  `skip_routes = false`.

`handle_connect` order:

1. Take/wipe `config_b64`, decode, validate UTF-8, `config::validate_conf`,
   wipe text (existing). Keep sanitized errors only.
2. If `let Some(list) = req.allowed_ips.as_deref()` call
   `valid.apply_allowed_ips_override(list)`; on error return
   `ipc::error(e.to_string())` **before** touching tunnel state/utun.
3. Compute `apply_dns = req.effective_apply_dns()`.
4. Lock state; if not `Disconnected` return `"tunnel is already active"`.
5. Set `Connecting`, call `start_tunnel(valid, apply_dns, false)`.
6. On success set `iface`, `tunnel`, `Connected`; on error reset state to
   `Disconnected`.

Because the override is applied to `ValidatedConfig` **before**
`start_tunnel` calls `netcfg::configure(..., valid.interface(), valid.peers(), ...)`
and later `valid.into_parts()` -> `engine::start(utun, iface_cfg, peers_cfg)`,
both route installation and engine routing use the overridden AllowedIPs.
Verify order inside `start_tunnel`: configure uses `valid.peers()`, then
`into_parts()` consumes the same overridden peers for `engine::start`.

`apply_dns=false` maps to `skip_dns=true` in `netcfg::configure`. In
`configure`, `dns_needed = !skip_dns && !iface.dns_servers.is_empty()`; with
`skip_dns=true` no DNS service is read/changed, while routes (including the
endpoint bypass) still apply because `skip_routes=false`. `NetCleanup.dns`
stays `None`.

Keepalive/route behavior is unchanged. The helper still never logs raw config,
keys, or rejected AllowedIPs values.

---

## 2. Crash-recovery journal for the root helper

### 2.1 Current `NetCleanup` fields (verified in `netcfg.rs`)

```rust
struct RouteEntry {
    program: &'static str,      // always "/sbin/route" currently
    del_args: Vec<String>,
}

pub struct DnsGuard {
    service: String,
    original: Vec<IpAddr>,
    applied: bool,
}

pub struct NetCleanup {
    routes: Vec<RouteEntry>,
    dns: Option<DnsGuard>,
    ifname: String,
}
```

- `cleanup()` drains routes in reverse and runs `run_fixed(entry.program, &entry.del_args)`,
  then restores DNS via `DnsGuard::restore()` (`-setdnsservers <service> <original...>`
  or `Empty` when original list is empty). `Drop` calls `cleanup()`.
- All route entries currently have `program == "/sbin/route"`. No other
  program is used for routes, so the journal stores only route deletion argv
  arrays and recovery always uses the fixed program `/sbin/route`.

### 2.2 `netcfg.rs` additions (non-secret snapshot only)

Expose a snapshot rather than making private fields public:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSnapshot {
    pub service: String,
    pub original_servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCleanupSnapshot {
    pub ifname: String,
    pub route_del_args: Vec<Vec<String>>,
    pub dns: Option<DnsSnapshot>,
}

impl NetCleanup {
    /// Cleanup data for the journal. Never includes config/keys/peer data
    /// beyond endpoint IPs/gateways already present in route deletion argv.
    pub fn snapshot(&self) -> NetCleanupSnapshot;
}
```

`snapshot()` copies:
- `ifname`,
- each `RouteEntry.del_args` (assert/only include entries with
  `program == "/sbin/route"`),
- if `self.dns` is `Some(guard)` and `guard.applied`, `DnsSnapshot { service, original_servers }`.

Also expose validation / fixed-argv helpers for recovery (crate-visible or
public; tests inject a runner and never execute them):

```rust
pub(crate) fn validate_service_name(service: &str) -> io::Result<()>; // already exists, make pub(crate)
pub(crate) fn run_fixed(program: &str, args: &[String]) -> io::Result<String>; // already exists
```

### 2.3 New `utun-proto/src/journal.rs` (export in `lib.rs`)

Paths and exact serde structs:

```rust
pub const JOURNAL_DIR: &str = "/var/run/amneziars-helper";
pub const JOURNAL_FILE_NAME: &str = "state.json";
pub const JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsJournal {
    pub service: String,
    pub original_servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalState {
    pub version: u32,
    pub ifname: String,
    /// Route deletion argv arrays, in apply order; recovery replays in reverse.
    pub route_del_args: Vec<Vec<String>>,
    /// Original DNS state only if DNS was applied; None when apply_dns=false.
    pub dns: Option<DnsJournal>,
}
```

Serialized example (synthetic values only; **no keys, config text, or DNS
requested servers** — only original DNS and cleanup argv):

```json
{
  "version": 1,
  "ifname": "utun4",
  "route_del_args": [
    ["-n", "delete", "-host", "192.0.2.10", "-gateway", "192.0.2.1"],
    ["-n", "delete", "-net", "0.0.0.0/1", "-interface", "utun4"],
    ["-n", "delete", "-net", "128.0.0.0/1", "-interface", "utun4"]
  ],
  "dns": { "service": "Wi-Fi", "original_servers": ["192.0.2.53"] }
}
```

Constructors and validation:

```rust
impl JournalState {
    pub fn from_cleanup(cleanup: &NetCleanup) -> Self;
    pub fn from_snapshot(snapshot: &NetCleanupSnapshot) -> Self;
}

/// Checks version, utun ifname, route argv shape/characters, DNS service name.
/// Original DNS servers are typed as IpAddr by serde.
pub fn validate_journal_state(state: &JournalState) -> Result<(), String>;
```

Validation rules (defense in depth even though the file is root-only):
- `version == JOURNAL_VERSION`;
- `netcfg::validate_ifname(&state.ifname).is_ok()`;
- each `del_args`: non-empty, `del_args[0] == "-n"`, `del_args[1] == "delete"`,
  each arg length `1..=128`, no NUL/control chars, no whitespace in an arg;
- `DnsJournal.service` passes `validate_service_name`.

Persistence API (tear-off `_at(dir)` variants are testable with a temp dir):

```rust
pub fn write_journal_at(dir: &Path, state: &JournalState) -> io::Result<()>;
pub fn read_journal_at(dir: &Path) -> io::Result<Option<JournalState>>;
pub fn remove_journal_at(dir: &Path) -> io::Result<()>;

pub fn write_journal(state: &JournalState) -> io::Result<()>;   // uses JOURNAL_DIR
pub fn read_journal() -> io::Result<Option<JournalState>>;
pub fn remove_journal() -> io::Result<()>;
```

`write_journal_at`:
1. `validate_journal_state(state)` first.
2. Ensure `dir` exists as a real directory (not symlink) with mode `0700`
   (`DirBuilderExt::mode(0o700)` if creating). Verify
   `symlink_metadata(dir)` is a directory, owner == `geteuid()` (root in
   production, test user in tests), and `mode & 0o077 == 0`; reject otherwise.
3. Write atomically: serialize compact JSON; create `state.json.tmp` with
   `OpenOptionsExt::mode(0o600)` (create/truncate), write, `sync_all`, rename
   to `state.json`; ensure final mode `0600`. No secrets are ever written.
4. Production `write_journal` is called only as root; euid check enforces root
   ownership of `/var/run/amneziars-helper`.

`read_journal_at`: missing `state.json` -> `Ok(None)`; reject symlink/non-regular
file/overly permissive mode; `serde_json::from_slice` (with
`deny_unknown_fields`) then `validate_journal_state`.

`remove_journal_at`: remove `state.json` if present (NotFound -> `Ok(())`);
leave the `0700` directory in place.

### 2.4 Recovery execution (best-effort, fixed argv, testable runner)

```rust
/// Replays cleanup using the injected runner. Production passes fixed-argv
/// `netcfg::run_fixed`; tests pass a recording closure and never exec anything.
pub fn replay_journal_with<F>(
    state: &JournalState,
    mut run_fixed: F,
) -> Vec<String>
where
    F: FnMut(&str, &[String]) -> io::Result<()>;

pub fn replay_journal(state: &JournalState) -> Vec<String>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryOutcome {
    pub had_journal: bool,
    pub route_errors: usize,
    pub dns_failed: bool,
}

pub fn recover_at_startup_with<F>(
    dir: &Path,
    run_fixed: F,
) -> io::Result<RecoveryOutcome>
where
    F: FnMut(&str, &[String]) -> io::Result<()>;

pub fn recover_at_startup_at(dir: &Path) -> io::Result<RecoveryOutcome>;
pub fn recover_at_startup() -> io::Result<RecoveryOutcome>;
```

`replay_journal_with`:
- Calls `run_fixed("/sbin/route", &del_args)` for each route argv in
  **reverse** order (matching `NetCleanup::cleanup`), continuing on errors.
- If `dns` is `Some(d)`: builds fixed argv
  `["-setdnsservers", d.service, ...original_servers]` or appends `"Empty"`
  when `original_servers` is empty; calls
  `run_fixed("/usr/sbin/networksetup", &args)`.
- Returns sanitized error strings (existing `run_fixed` sanitizes stderr and
  limits length; no secrets involved). Errors never abort subsequent steps.

`recover_at_startup_with`:
1. `read_journal_at(dir)`: `None` -> `RecoveryOutcome::default()` (no calls).
2. Validate journal (already done on read). On parse/validation failure return
   an error; caller logs generic status and discards the unreadable file.
3. Replay with the injected runner, count route errors and DNS failure.
4. Remove `state.json` after the attempt (even if some best-effort command
   failed, as required) and return the outcome.
5. Caller logs only generic status, e.g.
   `journal: startup recovery applied route_errors=N dns_failed=bool` or
   `journal: no stale state`; never log argv, IPs, service names, or config.

`utun-helper serve` integration (`cmd_serve`):
- After `geteuid() == 0` and `--allowed-uid != 0` checks, **before**
  `bind_unix_listener`:
  ```rust
  match journal::recover_at_startup() {
      Ok(o) if o.had_journal => eprintln!(
          "journal: recovered stale state route_errors={} dns_failed={}",
          o.route_errors, o.dns_failed
      ),
      Ok(_) => {}
      Err(_) => {
          eprintln!("journal: invalid state discarded");
          let _ = journal::remove_journal();
      }
  }
  ```
- Then bind socket and serve as today. Do not start serving until recovery has
  completed.

### 2.5 Journal lifecycle in `start_tunnel` / `RunningTunnel`

Required ordering:

1. `let utun = Utun::create()?`
2. `let cleanup = netcfg::configure(&ifname, valid.interface(), valid.peers(), skip_routes, skip_dns)?`
   - If `configure` fails, `configure` already performs rollback internally
     (`cleanup.cleanup()` before returning `Err`, plus `Drop` no-op); caller
     drops `utun`. **No journal was written, so nothing to remove.**
3. Immediately after `configure` succeeds (before `engine::start`):
   ```rust
   let journal_state = journal::JournalState::from_cleanup(&cleanup);
   if let Err(e) = journal::write_journal(&journal_state) {
       let mut cleanup = cleanup;
       let _ = cleanup.cleanup();
       drop(utun);
       return Err(format!("state journal write failed: {e}"));
   }
   ```
   If journal write fails, roll back routes/DNS and do not start the engine.
4. `let (iface_cfg, peers_cfg) = valid.into_parts();`
   `engine::start(utun, iface_cfg, peers_cfg)`
   - On error: call `cleanup.cleanup()`; if errors are empty remove journal;
     otherwise retain journal for startup recovery and log generic status; return
     `"engine start failed: ..."`.
5. On success return `RunningTunnel` (add `journal_active: bool` if helpful,
   or rely on fixed journal path/single tunnel state).

`RunningTunnel::stop` (called by `disconnect`, signal shutdown, and `Drop`):

```rust
fn stop(&mut self) {
    if let Some(engine) = self.engine.take() {
        engine.stop();
    }
    if let Some(mut cleanup) = self.cleanup.take() {
        let errors = cleanup.cleanup();
        if errors.is_empty() {
            if let Err(e) = journal::remove_journal() {
                eprintln!("journal: remove failed: {e}");
            }
        } else {
            for err in errors {
                eprintln!("cleanup: {err}");
            }
            eprintln!("cleanup: incomplete; journal retained for startup recovery");
        }
    }
}
```

- Clean disconnect / SIGTERM / normal `serve` shutdown: engine stopped, routes
  deleted, DNS restored, then journal removed.
- Hard kill/crash (`kill -9`, panic/abort, power loss not clearing `/var/run`):
  journal remains; `KeepAlive=true` relaunches helper; startup recovery replays
  the saved deletions/DNS restore and removes the journal before binding socket.
- Note residual window: a hard kill between mutating a route/DNS inside
  `netcfg::configure` and the journal write after `configure` returns can leave
  unrecorded state (same as current prototype). This plan writes the journal
  immediately after `configure` succeeds per the task requirement; a full
  write-ahead per mutation is future work.
- If cleanup fails and journal is retained while the same daemon stays alive,
  recommend calling `journal::recover_at_startup()` before a new connect (while
  state is `Disconnected`) so the old cleanup is not overwritten.

---

## 3. Helper state / status / stats semantics (confirmed)

`utun-helper serve` `HelperState`:

- `disconnect` -> `iface = None`, `state = Disconnected`.
- `handle_connect`:
  - sets `state = Connecting` before `start_tunnel`, but holds the state mutex
    for the entire synchronous `start_tunnel`; concurrent `status` blocks until
    connect finishes, so `"connecting"` is mostly an internal/transient value.
  - on success sets `iface = Some(utunN)` and `state = Connected` immediately
    after `engine::start` succeeds — **before any handshake**.
  - on failure resets `state = Disconnected`, `iface = None`.
- `status` returns:
  ```json
  {"ok":true,"state":"disconnected|connecting|connected","iface":"utunN"|null,
   "rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}
  ```
- `stats` returns:
  ```json
  {"ok":true,"rx_bytes":u64,"tx_bytes":u64,"handshake_age_s":i64}
  ```
  (no `state` or `iface`).

`EngineHandle::stats()` uses the first peer in `node.peers_by_public_key`:
- `handshake_age_s = -1` when `last_handshake_time == 0` (no handshake yet) or
  clock moved backwards; otherwise integer age in seconds.
- `rx_bytes`/`tx_bytes` are 0 when no tunnel; `handshake_age_s = -1`.

Therefore the app must derive display tunnel state from **both** fields:
- `state == "connected"` and `handshake_age_s < 0` -> still `connecting`;
- `state == "connected"` and `handshake_age_s >= 0` -> `connected`;
- `state == "disconnected"` -> disconnected.
This matches the live report that `utun4`/routes/DNS are up before the first
handshake completes; `state` alone is not proof of a working handshake.

One-shot `utun-helper run` prints `connecting|connected` based directly on
`handshake_age_s >= 0` (no `Connected` helper state object).

---

## 4. Root requirement, socket ownership, and LaunchDaemon KeepAlive

Confirmed in `cmd_serve` / `bind_unix_listener` / `handle_client`:

- `--allowed-uid` is required and must be non-zero; parsing error or `0` exits
  2 with usage text.
- `serve` checks `geteuid() == 0`; non-root exits 1 with
  `"utun-helper: serve must run as root (LaunchDaemon)"`.
- Parent directory of `--socket`:
  - created with `create_dir_all` if missing;
  - `symlink_metadata` must show a real directory (symlinks rejected);
  - owner must be root (`0`) or `allowed_uid`;
  - mode must have `mode & 0o022 == 0` (not group/world writable).
  - Note default `/var/run` is root-owned and not group/world writable.
- Socket path:
  - if an existing socket is present, unlink it; any existing non-socket path
    is refused (`AlreadyExists`);
  - `UnixListener::bind`, then `chmod 0600`;
  - because euid is root != allowed_uid, `chown` socket to
    `allowed_uid` (gid unchanged); on chown failure unlink and fail;
  - listener set non-blocking.
- Client authorization in `handle_client`: `getpeereid()` uid must equal
  `allowed_uid` **and** uid must not be 0; otherwise close immediately. Read
  and write timeouts are 15 s. One request/response loop per connection;
  malformed JSON closes connection with sanitized error.
- `harden_process`: `umask(0o077)`, `RLIMIT_CORE=0` before dispatch.
- New journal directory `/var/run/amneziars-helper` is created by the root
  helper with mode `0700` (owner root), `state.json` mode `0600`, verified on
  both write and read. `/var/run` is root-owned; no install-script change is
  required for the directory (helper creates it at runtime), though the
  installer may optionally document/clean it.

**LaunchDaemon plist change required:** current
`helper/launchd/dev.amneziars.helper.plist` has:

```xml
<key>KeepAlive</key>
<false/>
```

Set it to true for crash restart:

```xml
<key>KeepAlive</key>
<true/>
```

`ThrottleInterval` is already `5`, which prevents a tight crash loop; keep
`RunAtLoad=true`, `ExitTimeOut=10`, `ProcessType=Background`, log paths, and
`<ALLOWED_UID>` placeholder unchanged. Without `KeepAlive=true`, a crashed
helper would not restart until next login/boot, so journal reconciliation would
not run automatically. Docs (`docs/UTUN_PROTO.md`, installer comments/install
plan text) should be updated in the implementation phase to say `KeepAlive`
true and describe the journal/reconcile behavior.

---

## 5. Testability and concrete test list

All new logic that needs testing belongs in the library (`config.rs`, `ipc.rs`,
`netcfg.rs`, `journal.rs`), not in the binary. Tests use synthetic fixtures
(`192.0.2.0/24`, `2001:db8::/32`, base64 of synthetic text) only, run without
root, and never invoke `/sbin/route`, `/usr/sbin/networksetup`, or any sudo.

### 5.1 `utun-proto/tests/ipc_tests.rs` additions

1. `connect_request_parses_optional_fields`:
   parse `{"op":"connect","config_b64":"AA==","allowed_ips":["192.0.2.0/24"],"apply_dns":false}`
   into `Request`; assert `allowed_ips == Some(vec!["192.0.2.0/24"])`,
   `apply_dns == Some(false)`, `effective_apply_dns() == false`.
2. `connect_request_defaults_when_fields_missing`:
   parse `{"op":"connect","config_b64":"AA=="}`; assert `allowed_ips == None`,
   `apply_dns == None`, `effective_apply_dns() == true`.
3. `request_rejects_unknown_fields_with_new_schema`:
   `{"op":"ping","extra":1}` and connect with unknown field both fail
   `serde_json::from_str::<Request>`.
4. `request_connect_with_options_emits_expected_json`:
   verify `request_connect_with_options(..., Some(&["10.0.0.0/8".into()]), Some(false))`
   contains both fields; `None` variants omit them; JSON parses back into
   `Request`.

### 5.2 `utun-proto/tests/config_tests.rs` additions

1. `allowed_ips_override_replaces_peer_and_updates_summary`:
   validate `synthetic_conf()`, call
   `valid.apply_allowed_ips_override(&["192.0.2.0/24".into(), "2001:db8::/32".into()])`;
   assert `peers[0].allowed_ips` has exactly those two `Cidr`s and
   `summary.allowed_ip_count == 2`.
2. `allowed_ips_override_rejects_empty_list`:
   assert `Err`, error string contains `allowed_ips` / non-empty message, and
   original peer AllowedIPs remain unchanged.
3. `allowed_ips_override_rejects_invalid_entry_with_index_only`:
   list `["192.0.2.0/24", "not-a-cidr-SECRETVALUE"]`; assert error contains
   `index 1`, does **not** contain `SECRETVALUE`, and peers unchanged (atomic).
   Also test index 0 with an empty string `""` -> error names index 0.
4. `allowed_ips_override_rejects_missing_peer`:
   call free function `apply_allowed_ips_override(&mut [], &[])` / with valid
   list; assert `ConfigErrorKind::PeerCount`.
5. `allowed_ips_override_accepts_bare_and_rejects_whitespace`:
   verify strict behavior (e.g. `" 192.0.2.0/24 "` rejected by
   `Cidr::try_from_string`; no trimming), value never echoed.

### 5.3 `utun-proto/tests/journal_tests.rs` (new)

1. `journal_state_serialize_roundtrip_no_secrets`:
   build `JournalState` with synthetic `route_del_args` and DNS
   `Some`/`None`; serialize to JSON, deserialize equal; assert JSON contains no
   `PrivateKey`/`PresharedKey`/`HeaderProtectionKey`/`config_b64` fields;
   `deny_unknown_fields` rejects an extra field.
2. `journal_write_read_remove_temp_dir`:
   create unique temp dir (`std::env::temp_dir()` + pid + timestamp/counter,
   no new dependency); call `write_journal_at`, assert `state.json` exists,
   mode `0600`, dir mode `0700`, `read_journal_at` returns `Some(equal)`,
   `remove_journal_at` then `read_journal_at` returns `None`, missing remove
   is `Ok(())`; clean up temp dir.
3. `journal_write_rejects_symlink_or_bad_permissions`:
   symlinked dir/file and/or dir mode `0777` are rejected; no root needed.
   (Use `PermissionsExt` and `std::os::unix::fs::symlink`.)
4. `journal_validation_rejects_bad_ifname_argv_and_service`:
   `validate_journal_state` rejects `ifname = "en0"`, wrong version, empty
   `del_args`, argv not starting `-n delete`, control chars in args, and
   invalid DNS service name; accepts valid fixture.
5. `journal_snapshot_from_netcleanup` (unit/integration):
   convert a `NetCleanupSnapshot` (or a `NetCleanup` test constructor snapshot)
   via `JournalState::from_snapshot`; assert `ifname`, route `del_args` order,
   DNS original servers, and `apply_dns=false` case (`dns: None`).
6. `replay_journal_with_uses_fixed_programs_and_reverse_order`:
   pass a closure recording `(program, args)`; assert route deletions are
   called with `/sbin/route` in reverse of `route_del_args`, then
   `/usr/sbin/networksetup -setdnsservers <service> <original...>`; no process
   spawned.
7. `replay_journal_with_empty_original_dns_uses_Empty`:
   closure asserts final argv ends with `"Empty"`.
8. `replay_journal_with_continues_after_route_error`:
   closure returns `Err` for the first route call and `Ok` afterward; assert
   remaining route calls and DNS restore still run and an error string is
   returned (best-effort).
9. `recover_at_startup_with_temp_dir`:
   write valid journal into temp dir, call `recover_at_startup_with(dir, recorder)`;
   assert recorder saw expected commands, `state.json` removed, outcome reports
   `had_journal=true` and error counts; second call with no file sees no calls
   and `had_journal=false`. No fixed-argv command is executed.
10. `journal_lifecycle_cleanup_failure_retains` (optional pure helper test):
    if lifecycle removal decision is factored into a small helper, test that
    non-empty cleanup errors retain the journal and empty errors remove it.

### 5.4 What cannot be unit-tested in this phase

- Actual `utun`/route/DNS application, crash kill -9 recovery, and launchd
  restart remain owner-only live tests (`sudo`, real network changes). Tests
  must not run them. The design keeps all command execution behind injectable
  `run_fixed` closures so test coverage stays root-free.

---

## 6. Implementation file touch list (for subsequent phase)

Only these paths need changes (plus docs updates):

- `utun-proto/src/ipc.rs` — `Request` fields, `effective_apply_dns`/`skip_dns`,
  `request_connect_with_options`, doc comment update; tests in `tests/ipc_tests.rs`.
- `utun-proto/src/config.rs` — `Cidr` import,
  `apply_allowed_ips_override` free fn + `ValidatedConfig` method; tests in
  `tests/config_tests.rs`.
- `utun-proto/src/netcfg.rs` — `NetCleanupSnapshot`/`DnsSnapshot`,
  `NetCleanup::snapshot`, `pub(crate)` access to `run_fixed` and
  `validate_service_name` (no behavior change to configure/cleanup).
- `utun-proto/src/journal.rs` (new) + `utun-proto/src/lib.rs` (`pub mod journal;`)
  — serde structs, validation, temp-dir read/write/remove, injected-runner
  replay/recovery; tests in `tests/journal_tests.rs`.
- `utun-proto/src/bin/utun-helper.rs` — refactor `start_tunnel` to
  `(valid, apply_dns, skip_routes)`, apply AllowedIPs override in
  `handle_connect`, write journal after `configure`, remove after clean
  cleanup, call `journal::recover_at_startup()` in `cmd_serve` before binding
  socket, generic logs only.
- `helper/launchd/dev.amneziars.helper.plist` — `KeepAlive` -> `<true/>`.
- `docs/UTUN_PROTO.md`, installer comments/docs — update `KeepAlive` and
  journal/reconcile behavior, and note `apply_dns`/`allowed_ips` IPC fields.
- App rework (`app/`) is a separate task: app should send
  `allowed_ips`/`apply_dns` to helper IPC only, drop `tunnel_manager`,
  Network Extension, SOCKS/system proxy, embedded engine; keep English UI.

## 7. Residual notes / open points

- Endpoint IPv6 exclusion and IPv6 leak policy are still unsupported in
  `netcfg`; an IPv6 endpoint fails `configure`. This recon does not change that.
- Journal stores route deletion argv containing endpoint/gateway IPs and
  original DNS servers/service name, which are non-secret network metadata.
  It must never grow key/config fields; keep `deny_unknown_fields` and tests
  asserting no secret keys appear.
- The journal directory lives under `/var/run` (runtime, not boot-persistent on
  macOS); a crash within the same boot is recovered on helper restart.
  Persisting across reboot is intentionally out of scope (boot-id check not
  required for `/var/run`).
- `check_no_secrets.sh` static scan should remain clean for new code; avoid
  logging secret identifiers in `eprintln!` calls and keep error strings
  sanitized.
