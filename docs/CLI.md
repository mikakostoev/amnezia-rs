# AmneziaRust CLI — canonical interface

`amnezia` is the primary, fully functional interface of AmneziaRust
(CLI-first architecture). Everything the menu bar offers — profiles,
split tunneling, connect/disconnect, helper installation, diagnostics —
is available through it, for humans in a terminal and for AI agents /
scripts. The menu bar app is a thin frontend over the same service
layer; `amnezia-menubar` with any argument delegates to this CLI.

```bash
amnezia --help
```

## Automation contract (stable)

These properties are the integration contract for agents and scripts.
Fields, command names, error `code`s and exit codes below are stable;
additive JSON fields may appear, existing ones will not be renamed or
removed without a major version bump.

- **Non-interactive.** Commands never prompt. The single exception is
  `helper install`, which triggers the macOS administrator
  authorization dialog (an OS dialog, not a CLI prompt) and therefore
  needs an interactive user session.
- **`--json`** (accepted anywhere): exactly one JSON object on stdout,
  success or failure. Human-readable output goes to stdout on success
  and `error: ...` to stderr on failure; JSON mode never writes to
  stderr.
- **Success shape:** `{"ok":true,"command":"<name>", ...payload}`.
- **Failure shape:**
  `{"ok":false,"command":"<name>","code":"<stable_code>","error":"<sanitized message>", ...}`.
  Usage failures additionally carry a `usage` field.
- **Exit codes:**

  | Code | Meaning |
  |------|---------|
  | 0 | success |
  | 1 | operation failed (helper rejected, tunnel_active, keychain/prefs/install failure) |
  | 2 | usage error (bad flags/arguments) |
  | 3 | helper unavailable (socket missing/refused) |
  | 4 | invalid input (bad config, missing profile, bad CIDR) |

- **No secret leakage.** Output never contains config contents, key
  material, or rejected input values. Errors carry key names, line
  numbers and static detail strings only (same rule as the helper IPC).
- **`-q`/`--quiet`** suppresses human-mode success output (JSON mode
  is unaffected).

Global options (before the subcommand): `--json`, `-q`, `--quiet`,
`--socket PATH` (default `/var/run/amneziars-helper.sock`),
`--timeout SECS` (1–300; per-call IPC timeout), `-h/--help`,
`-V/--version`. `--json`/`-q` are also accepted after the subcommand.

## Commands

### `status`

Helper reachability + tunnel state + counters + selected profile +
split mode. Exit 0 when the helper answers (any tunnel state), 3 when
unavailable (local profile/split fields are still reported).

```bash
amnezia --json status | jq '{state, iface, handshake_age_s}'
```

Human example:

```text
$ amnezia status
state: connected
iface: utun4
profile: work
split: full
rx_bytes: 17079027
tx_bytes: 42647745
handshake_age_s: 43
```

### `ping` · `stats`

Liveness probe answers `{"ok":true,"helper":"reachable"}`; `stats`
prints the secret-free counters (`rx_bytes`, `tx_bytes`,
`handshake_age_s`, `rx_dropped`, `eagain_retries`, `connect_ms`,
`route_exec_ms`).

### `doctor`

Aggregated diagnostics for support and agents: one entry per check
(`helper_installed`, `helper_reachable`, `selected_profile`) plus
helper/profile/split state. Exit 0 = all checks pass, 3 = helper
unreachable, 1 = other checks failed. In human mode the checklist is
printed to stdout even on failure.

```bash
amnezia doctor
# [ok] helper_installed: helper artifacts found
# [ok] helper_reachable: helper answered ping
# [ok] selected_profile: selected profile 'work'
```

### `connect [PROFILE] [--file <path|->] [--allowed-ips ...] [--no-dns]`

Synchronous: returns after the helper has applied routes/DNS (or
failed). Target resolution, in order: `--file` (config file, or `-`
for stdin), positional `PROFILE`, otherwise the selected profile.

```bash
amnezia connect                      # selected profile
amnezia profile select work && amnezia connect
amnezia connect --file ~/vpn.conf    # one-off, not imported
amnezia connect work --allowed-ips 10.0.0.0/8,192.0.2.1 --no-dns
```

- `--file` configs are validated locally first, so a bad file exits 4
  with `code:"config_invalid"` before anything reaches the helper.
  Profile connects skip local validation (the root helper is the
  validation authority, same as the menu bar path).
- `--allowed-ips CIDR[,CIDR...]` (repeatable) replaces the persisted
  split list for this connection only. Bare IPs are normalized to
  `/32` (or `/128`).
- `--no-dns` skips DNS changes for this connection.
- With neither flag, the persisted split mode applies: a custom split
  sends its CIDRs and skips DNS (menu-bar parity); an exclude split
  sends its resolved CIDRs as bypass routes and keeps the config
  AllowedIPs; a full split sends neither field (helper defaults).
- Connecting while a tunnel is active fails with exit 1,
  `code:"tunnel_active"`. A disconnect issued mid-connect fails the
  connect with `code:"connect_canceled"`.

Success JSON: `{"ok":true,"command":"connect","profile":"work","iface":"utun4","state":"connected"}`.

### `disconnect`

Idempotent; always succeeds once the helper answers.

### `check <path|->`

Validate a `.conf` without connecting and print the sanitized summary
(endpoint, MTU, counts, warnings — never key material). `-` reads
stdin. The legacy single-argument form (`amnezia file.conf`, inherited
from the old check-only mode) is equivalent to `amnezia check file.conf`.

```bash
amnezia --json check ~/vpn.conf | jq .summary.endpoint
amnezia --json check - < ~/vpn.conf
```

Exit 0 valid · 4 invalid (`config_invalid`) or unreadable
(`config_unreadable`). Error messages name the offending key and line
only.

### `profile list|add|remove|select`

Profiles live in the macOS Keychain (`dev.amneziars.menubar.profiles.v2`);
names/selected/split live in prefs JSON. The CLI, the menu bar and
`amnezia` share this store — CLI changes are visible in the GUI and
vice versa.

```bash
amnezia profile list
# * work
#   home

amnezia profile add --file ~/vpn.conf            # validated, stored, selected
amnezia profile add --file ~/lab.conf --name lab --no-select
cat ~/vpn.conf | amnezia profile add --file - --name work
amnezia profile select home
amnezia profile remove lab
```

- `add` validates before storing; re-adding a name overwrites it
  (GUI import parity). Default name is the file stem; `--name` wins.
  `--file -` (stdin) requires `--name`.
- `remove` of the selected profile selects the first remaining one.
- `add`/`remove`/`select` require a disconnected tunnel; otherwise
  exit 1 with `code:"tunnel_active"`. When the helper is unreachable
  they proceed offline (same as the GUI).
- Profile contents are never printed by any command.

### `split show|full|custom|exclude`

Persisted split tunneling; applies on the next connect (setting it
while connected succeeds and notes `tunnel_active:true`).

```bash
amnezia split show
amnezia split full
amnezia split custom --file ~/addresses.txt   # one IP, IP/prefix or domain per line, # comments ok
amnezia split custom --cidr 10.0.0.0/8 --cidr 192.0.2.1
amnezia split custom --domain telemost.yandex.ru
amnezia split exclude --file ~/bypass.txt    # full tunnel except listed
amnezia split exclude --domain 2ip.example
```

Modes: `custom` routes **only** the listed addresses through the
tunnel; `exclude` keeps the tunnel exactly as the config specifies
(typically full) and routes listed addresses **outside** it via the
original default gateway (more-specific host/network routes win over
the tunnel routes); `full` ignores any list. Entries may be
IPs/CIDRs, domains, or both. Domains are stored normalized
(lowercase ASCII) and resolved fresh on each connect to all returned
A/AAAA addresses (`/32` and `/128`), so DNS changes are picked up on
reconnect. Resolution is bounded (4 s per domain) and happens in the
app before IPC; the helper still receives only CIDRs. If a domain
cannot be resolved, connect fails with
`code:"domain_resolution_failed"` (exit 1) without echoing the
hostname. `split show --json` reports `split.mode` plus
`split.cidrs` and `split.domains` for list modes. An exclusion whose
address family has no default route is skipped (the connect still
succeeds). Explicit `--allowed-ips` on `connect` replaces the
persisted mode entirely, including any exclusion list.

Note: adding a file alone does nothing — the list must be installed
with `split custom|exclude --file <path>` (or the menu-bar file
picker) and takes effect on the next connect. A helper older than
this feature rejects the `exclude_ips` IPC field; reinstall the
helper (`helper install`) after upgrading the app.

### `helper status|install`

```bash
amnezia helper status     # installed? reachable? socket? tunnel state?
amnezia helper install    # macOS admin dialog; same verified trust chain as the GUI
```

`helper install` verifies embedded sha256 hashes (and the app bundle
signature when bundled) before invoking the root installer, which
re-verifies as root — plain `cargo build` binaries fail closed by
design (build via `app/make-app.sh`). Exit 1 with
`code:"helper_not_installed"` is reported by `helper status` when the
artifacts are absent.

### `version` · `help`

`amnezia version`, `--version`/`-V`; `amnezia help <command>` or
`<command> --help` for per-command help.

## Error codes

| `code` | Exit | Meaning |
|--------|------|---------|
| `usage` | 2 | bad flags/arguments (`usage` field included) |
| `helper_unavailable` | 3 | socket missing/refused |
| `helper_error` | 1 | helper answered `ok:false` (see `error`) |
| `tunnel_active` | 1 | tunnel already up / disconnect required first |
| `connect_canceled` | 1 | connect superseded by a disconnect |
| `config_invalid` | 4 | config failed validation (incl. oversize/non-UTF-8) |
| `config_unreadable` | 4 | config file missing/not a regular file |
| `profile_not_found` | 4 | named profile not imported |
| `no_profile_selected` | 4 | bare `connect` with nothing selected |
| `invalid_input` | 4 | bad CIDR/address list |
| `io_error` | 1 | other IPC/IO failure |
| `keychain_error` | 1 | Keychain read/write/delete failed |
| `prefs_error` | 1 | preferences persist failed |
| `install_failed` | 1 | helper installation failed/canceled |
| `helper_not_installed` | 1 | helper artifacts absent (`helper status`) |
| `doctor_failed` | 1 | a doctor check failed (helper reachable) |

## Agent recipes

```bash
# Wait until connected (bounded), then report state:
amnezia --json connect work >/dev/null && amnezia --json status

# Branch on the stable code, not message text:
code=$(amnezia --json --socket /tmp/x.sock ping | jq -r .code // empty)
[ "$code" = helper_unavailable ] && echo "helper down"

# Validate a config an agent generated, without connecting:
amnezia --json check ./candidate.conf >/dev/null && echo valid

# Full diagnostics as one JSON document:
amnezia --json doctor | jq '{ok, checks}'
```

## Low-level tool: `utun-ctl`

`utun-ctl` (in `utun-proto`) is the dependency-free IPC probe used to
debug the helper socket directly (`ping|status|stats|disconnect|connect <conf>`).
It follows the same `--json`/exit-code conventions but exposes only raw
helper responses and has no profile/Keychain awareness. Prefer
`amnezia` for all user and agent automation; reach for `utun-ctl` only
when isolating IPC problems below the application layer.

## Where things live

| Concern | Location |
|---------|----------|
| CLI parsing/rendering/exit codes | `app/src/cli.rs` |
| Business logic (shared with GUI) | `app/src/service.rs` |
| Helper install (shared) | `app/src/install.rs` |
| IPC client (persistent GUI + one-shot CLI) | `app/src/helper.rs` |
| Profiles/prefs | `app/src/keychain.rs`, `app/src/prefs.rs` |
| Thin binaries | `app/src/bin/amnezia.rs`, `app/src/main.rs` |
| Helper daemon + `utun-ctl` | `utun-proto/src/bin/` |

Adding a feature: implement it in `service`, expose a command in
`cli.rs`, document it here, and add tests (unit + `app/tests/cli_tests.rs`).
