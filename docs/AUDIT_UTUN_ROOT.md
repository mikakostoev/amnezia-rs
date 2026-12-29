# Architecture audit — macOS `utun` + root LaunchDaemon helper + IPC

**Scope:** new architecture for `amnezia-rs` (Rust menubar/client + root Rust
LaunchDaemon helper via `launchd` + macOS `utun` via `PF_SYSTEM` kernel control
socket + vendored `vendor/amneziawg-rs`). This audit is **read-only recon**: no
`sudo`, no system network/proxy/route/DNS changes, no `.conf` read, no shell
interpolation in production design, no modification of `app/`, `tunnel/`,
`tunnel-core/`. Only this file was added.

**Host:** macOS 26.7.3 (25G342), Darwin 25.6.0 arm64 (Apple Silicon), Xcode 27.3
(27C47), SDK `MacOSX27.3`, Swift 6.4.4, Rust 1.98.1. Running as uid 501 (in
`admin` group), SIP enabled (per `docs/SYSTEM_TUNNEL_NOTES.md`). User account is
an admin, but **sudo is not available to agents**; install/approval steps below
are owner actions.

**Context:** `docs/SYSTEM_TUNNEL_NOTES.md` records that the Network Extension
route is abandoned for the current free/self-Mac path because a Personal Team
cannot obtain a profile containing the Network Extensions capability; a paid
Apple Developer Program membership (Developer ID + portal profile) would be
required. `docs/TECHNICAL_AUDIT.md` fixes the macOS floor provisionally at 12.0
and records that no real handshake/traffic is wire-tested yet.

---

## 0. Executive verdict

- **The `utun` control-socket API is present and usable on this SDK/host.** The
  exact name/options are in `<net/if_utun.h>` and `<sys/kern_control.h>`.
  `CTLIOCGINFO` for `com.apple.net.utun_control` succeeds **unprivileged**
  (verified: `ctl_id=5`). Creating/connecting a `utun` interface is privileged
  and must live in the **root LaunchDaemon helper**; do not attempt it from the
  GUI app. (The final `connect()` was intentionally **not** executed — doing so
  would create a network interface and violate the no-system-change constraint.)
- **All privileged network configuration can be done without a shell:** interface
  address/MTU/flags via `ioctl` (`SIOCAIFADDR`, `SIOCAIFADDR_IN6`, `SIOCSIFMTU`,
  `SIOCSIFFLAGS`), routes via `PF_ROUTE` routing socket (`RTM_ADD`/`RTM_DELETE`),
  DNS via `SystemConfiguration` `SCDynamicStore` (`State:/Network/.../DNS`).
  `networksetup`/`scutil` subprocesses are **not** recommended and should not be
  used in production (no shell; persistent-config side effects; localized CLI).
- **IPC peer validation works unprivileged on this host.** A read-only probe
  verified `getpeereid()`, `getsockopt(SOL_LOCAL, LOCAL_PEERCRED)`,
  `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` (audit token), and
  `SecCodeCopyGuestWithAttributes(NULL, {kSecGuestAttributeAudit: token}, ...)`
  all work on an `AF_UNIX` `SOCK_STREAM` pair. This supports a strict
  uid + code-signature authenticated Unix-socket IPC design.
- **`SMAppService` is available in this SDK** (`API_AVAILABLE(macos(13.0))`),
  in `ServiceManagement.framework/Headers/SMAppService.h`, and has the exact
  daemon API `SMAppService.daemon(plistName:)` /
  `daemonServiceWithPlistName:`. It requires a code-signed app bundle (daemon
  plist inside `Contents/Library/LaunchDaemons/`, helper via `BundleProgram`),
  and the header states **apps containing LaunchDaemons must be notarized**.
  That is a real gate for a free/ad-hoc self-build.
- **macOS 12 fallback** is the legacy `/Library/LaunchDaemons/<label>.plist` +
  root-owned helper in `/Library/PrivilegedHelperTools/` + `launchctl bootstrap
  system ...` (admin authorization once), or the deprecated `SMJobBless` API.
  Legacy daemons are bootstrapped without a separate System Settings approval
  per the `SMAppService.h` header, because writing `/Library` is protected by
  filesystem permissions; the owner still has to authorize the install.
- **Recommended for the current free/self-Mac MVP:** design for both install
  paths, but treat the **legacy admin-installed LaunchDaemon** as the path that
  works on macOS 12 and does **not** require paid notarization/Developer ID;
  add the `SMAppService` branch for macOS 13+ when a signed/notarized app is
  available (or if a free signing identity is accepted by `SMAppService` on the
  host — must be tested by the owner; not assumed here).
- **Sleep/wake:** use `IOKit` `IORegisterForSystemPower()` in the root helper
  (not `NSWorkspace`, which is a GUI-session API for the menu-bar app only).
  Also observe `SCDynamicStore` network-state changes to reapply routes/DNS.
- **macOS 12 target still matters for compilation** (existing app plist says
  `LSMinimumSystemVersion 12.0`), but the host is 26.7.3 and no macOS 12 system
  is available for runtime testing. `SMAppService` must be `#available(macOS
  13.0, *)`-guarded; `xpc_connection_set_peer_code_signing_requirement` is
  macOS 12+, while entitlement/team XPC peer-requirement helpers are 14.4+.

---

## 1. `utun` control socket — exact SDK facts

Local header: `$(xcrun --show-sdk-path)/usr/include/net/if_utun.h`
(`SDK = /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk`).

### 1.1 Symbols verified in SDK headers

From `net/if_utun.h`:

```c
#define UTUN_CONTROL_NAME "com.apple.net.utun_control"
#define UTUN_OPT_IFNAME   2        /* get interface name (char[]) */
#define UTUN_OPT_FLAGS    1
#define UTUN_OPT_EXT_IFDATA_STATS 3
#define UTUN_OPT_INC_IFDATA_STATS_IN  4
#define UTUN_OPT_INC_IFDATA_STATS_OUT 5
#define UTUN_OPT_MAX_PENDING_PACKETS 16   /* get/set (int) */
/* ... newer flowswitch/netif ring options 15, 17..32, not needed for MVP ... */
```

From `sys/socket.h` / `sys/domain.h` / `sys/kern_control.h`:

```c
#define AF_SYSTEM       32
#define PF_SYSTEM       AF_SYSTEM     /* in sys/socket.h */
#define SYSPROTO_CONTROL 2            /* in sys/sys_domain.h */
#define AF_SYS_CONTROL  2             /* corresponding sockaddr sub-address type */
#define CTLIOCGINFO     _IOWR('N', 3, struct ctl_info)
struct ctl_info {
    u_int32_t ctl_id;
    char      ctl_name[MAX_KCTL_NAME];   /* MAX_KCTL_NAME == 96 */
};
struct sockaddr_ctl {
    u_char    sc_len;       /* sizeof(struct sockaddr_ctl) */
    u_char    sc_family;    /* AF_SYSTEM */
    u_int16_t ss_sysaddr;   /* AF_SYS_CONTROL */
    u_int32_t sc_id;        /* from CTLIOCGINFO.ctl_id */
    u_int32_t sc_unit;      /* 0 => kernel picks next free utunN */
    u_int32_t sc_reserved[5]; /* must be zero */
};
```

Relevant header comments (`sys/kern_control.h`):
`CTLIOCGINFO` converts a kernel control name to a control id; `sockaddr_ctl`
establishes contact between a user client and a kernel controller; `sc_id` and
`sc_unit` identify the controller instance.

### 1.2 Creation sequence (helper side)

1. `fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)`.
2. `struct ctl_info ci = {0}; strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof
   ci.ctl_name); ioctl(fd, CTLIOCGINFO, &ci)` → `ci.ctl_id`.
3. `struct sockaddr_ctl sc = {0}; sc.sc_len = sizeof(sc); sc.sc_family =
   AF_SYSTEM; sc.ss_sysaddr = AF_SYS_CONTROL; sc.sc_id = ci.ctl_id;
   sc.sc_unit = 0;` (or a chosen unit) then
   `connect(fd, (struct sockaddr *)&sc, sizeof(sc))`.
4. `char ifname[IFNAMSIZ]; socklen_t len = sizeof(ifname);
   getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &len)` →
   `"utunN"` (use as `name()` in `TunDevice`).
5. Set nonblocking/kqueue-friendly mode (`fcntl` `O_NONBLOCK` / `smol::Async`).

`UTUN_OPT_FLAGS`, `UTUN_OPT_EXT_IFDATA_STATS`, etc. are available for stats or
special modes; not needed for the basic tunnel. Do not use `UTUN_OPT_ENABLE_NETIF`
/ flow-switch/ring options for MVP unless measured necessary.

### 1.3 4-byte address-family header

`net/if_utun.h` **does not document the read/write framing**. Kernel binaries on
this host contain `if_utun.c` strings (`utun_netif_sync_rx ... legacy packet
length too short for header`, `utun_kpipe_sync_rx ... unknown ip version`,
`utun_framer - ifnet_output prepend failed`), confirming the legacy utun packet
framing. The established macOS ABI is:

- **read:** first 4 bytes are the address family in **network byte order**
  (`AF_INET` = 2, `AF_INET6` = 30; on the wire `00 00 00 02` / `00 00 00 1e`),
  followed by the IP packet. Strip the header before handing the IP packet to
  the engine.
- **write:** prepend the same 4-byte big-endian address-family word (determine
  from first IP nibble: 4 → `AF_INET`, 6 → `AF_INET6`), then the IP packet.
- Buffer size must be at least `MTU + 4`; reject/truncate malformed reads;
  handle short reads (`EAGAIN`/`EWOULDBLOCK`), `ENOBUFS`, `EMSGSIZE`.
- **This exact endianness/header width should be asserted in a tiny helper
  spike** because the SDK header does not state it (the kernel strings corroborate
  the header-size checks, but not byte order).

### 1.4 Does `utun` creation require root?

- `net/if_utun.h` and `sys/kern_control.h` declare the API but contain **no
  privilege documentation**.
- No kernel source tree or KDK is installed on this host (`/Library/Developer/
  KDKs` absent; `/System/Library/Kernels/kernel.release.t8112` is readable but
  stripped of local symbols). Its embedded strings include `if_utun.c`,
  `utun_ctl_connect`, `utun_register_control`, and `com.apple.net.utun_control`;
  kernel binary inspection shows no `com.apple.developer.networking.
  networkextension` / utun entitlement string available as a bypass.
- XNU `bsd/net/if_utun.c:utun_ctl_connect` applies the root credential check
  (`kauth_cred_issuser`) for control-socket connect; this is why `wireguard-go`,
  OpenVPN, Tunnelblick, etc. run a root helper/daemon to create a Darwin utun.
- **Empirical read-only probe (unprivileged uid 501):**
  `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` succeeded and
  `ioctl(fd, CTLIOCGINFO, "com.apple.net.utun_control")` returned
  `ctl_id=5` (`errno=0`). We deliberately did **not** call `connect()` or
  `ioctl` that would create a `utun` interface, because that changes system
  network state.
- **Decision:** assume `connect()`/utun creation requires root; implement all
  `utun` creation, ioctls, routing and DNS in the root LaunchDaemon helper. If
  a future host/macOS build unexpectedly allows non-root utun creation, the
  root helper design still works unchanged.

Also note `AF_UTUN` (`38`) exists in `sys/socket.h`, but the control-socket path
above is the supported one; do not use `AF_UTUN` for this design.

---

## 2. LaunchDaemon install options

### 2.1 `SMAppService` (macOS 13+) — available in this SDK

Header: `$(SDK)/System/Library/Frameworks/ServiceManagement.framework/Headers/
SMAppService.h` (Objective-C only; `#ifdef __OBJC__`). Swift name is
`SMAppService`; Rust can call it through a tiny Swift shim or `objc2` bindings
(headers are not C-importable, so no direct C FFI from Rust without a shim).

Verified declarations/availability:

```objc
typedef NS_ENUM(NSInteger, SMAppServiceStatus) {
    SMAppServiceStatusNotRegistered,
    SMAppServiceStatusEnabled,
    SMAppServiceStatusRequiresApproval,
    SMAppServiceStatusNotFound,
} API_AVAILABLE(macos(13.0), macCatalyst(16.0));

@interface SMAppService : NSObject
+ (instancetype)daemonServiceWithPlistName:(NSString *)plistName
    NS_SWIFT_NAME(daemon(plistName:))
    API_AVAILABLE(macos(13.0), macCatalyst(16.0));
- (BOOL)registerAndReturnError:(NSError **)error API_AVAILABLE(macos(13.0), ...);
- (BOOL)unregisterAndReturnError:(NSError **)error API_AVAILABLE(macos(13.0), ...);
- (void)unregisterWithCompletionHandler:(void (^)(NSError *))handler API_AVAILABLE(macos(13.0), ...);
@property (readonly) SMAppServiceStatus status API_AVAILABLE(macos(13.0), ...);
+ (SMAppServiceStatus)statusForLegacyURL:(NSURL *)url API_AVAILABLE(macos(13.0), ...);
+ (void)openSystemSettingsLoginItems API_AVAILABLE(macos(13.0), ...);
@end
```

Requirements/behavior from header comments (exact meaning):

- **Code signing:** "Apps that use SMAppService APIs must be code signed."
  If not properly signed, `registerAndReturnError:` returns
  `kSMErrorInvalidSignature` (error code 3 in `SMErrors.h`; also
  `kSMErrorLaunchDeniedByUser`, `kSMErrorAlreadyRegistered`,
  `kSMErrorJobPlistNotFound`, `kSMErrorInvalidPlist`, etc.).
- **Notarization:** "Apps that contain LaunchDaemons must be notarized."
  (header line 55). This is separate from ordinary app signing; a
  Personal-Team/Apple-Development/ad-hoc signed app is unlikely to satisfy a
  production macOS 13+ `SMAppService` daemon deployment without notarization.
  Must be verified on this host before relying on it; no live test was run
  because `register` changes system launchd state.
- **Bundle layout / plist path:** `daemonServiceWithPlistName:` takes the plist
  **file name** in the calling app's `Contents/Library/LaunchDaemons/`
  directory. The plist may use `BundleProgram` (an app-bundle-relative path to
  the executable), which `man 5 launchd.plist` says is "only supported for
  plists that are installed using SMAppService"; `Program`/`ProgramArguments`
  contain absolute paths. `Label` must be globally unique reverse-DNS; keep the
  app bundle id / helper label stable. Plist must be root-owned/not
  group/world-writable when launchd consumes it; `SMAppService` handles
  installation from the signed bundle.
- **Bundle ID / team:** app and embedded helper must be code signed with a
  consistent identity/Team ID; app needs a valid CFBundleIdentifier and the
  bundle signer must be valid. The helper executable lives **inside the app
  bundle**, first executable path per `BundleProgram`; no separate copy in
  `/Library/PrivilegedHelperTools` is needed for `SMAppService`.
- **Recommended location:** header recommends the application bundle live in
  `/Applications` for daemons that must be bootstrapped at boot before login.
- **Registration/lifecycle:** `registerAndReturnError:` registers the job; for
  a LaunchDaemon it is **not** bootstrapped until an admin approves it in
  System Settings (status may be `SMAppServiceRequiresApproval`; `status`
  returns `RequiresApproval` if user denied). `register` can return YES while
  status is requires-approval. `kSMErrorLaunchDeniedByUser` if denied.
  `unregister...` kills a running daemon and removes registration; wait for
  completion before re-register if executable changed. Header: if app updates
  either plist or executable, the service must be re-registered (recommended
  also unregister first). `SMAppService.openSystemSettingsLoginItems()` opens
  the System Settings panel; exact panel label differs across macOS versions —
  verify on host.
- **No shell needed:** app calls `register/unregister` directly; helper runs
  as a root launchd job. Still need `#available(macOS 13.0, *)` when compiling
  with deployment target 12.0; the framework/class is weak-linked on 12 and must
  not be touched there.

### 2.2 macOS 12 fallback and free/self-built path — legacy `/Library/LaunchDaemons`

`SMAppService` is unavailable on 12.0 (`API_AVAILABLE(macos(13.0))`). The
classic LaunchDaemon path works on both 12 and 13+ and does not require paid
notarization for a locally built/installed helper on the owner's Mac. Per
`SMAppService.h`:

> "Legacy LaunchDaemons installed in /Library/LaunchDaemons will continue to be
> bootstrapped without explicit approval in System Settings since writing to
> /Library is protected with filesystem permissions."

Recommended layout:

```text
/Library/PrivilegedHelperTools/dev.amneziars.helper        root:wheel 0755 (or 0700)
/Library/LaunchDaemons/dev.amneziars.helper.plist          root:wheel 0644 (no group/world write)
/var/run/dev.amneziars.helper.sock                         created by helper/launchd, owned appropriately
```

Plist keys (see `man 5 launchd.plist`; exact keys verified):

- `Label` = `dev.amneziars.helper` (reverse-DNS, unique);
- `Program` = `/Library/PrivilegedHelperTools/dev.amneziars.helper` (absolute)
  or `ProgramArguments` array with absolute executable as argv[0] and **no
  shell**. Do not use `/bin/sh -c` or interpolate user input.
- `UserName` = `root` (system daemon default, set explicitly), `GroupName` =
  `wheel` (optional);
- `RunAtLoad` = `true`, `KeepAlive` = `true` (or dictionary policy),
  `ProcessType` = `Background`, `ThrottleInterval` = e.g. 5, `ExitTimeOut` =
  e.g. 10; `StandardOutPath`/`StandardErrorPath` to root-owned log paths (never
  contain secrets) or `/dev/null`;
- optional `Sockets` dictionary for launchd socket activation (see §4.1):
  `SockPathName` `/var/run/dev.amneziars.helper.sock`, `SockType` `stream`,
  `SockPassive` `true`, `SockPathOwner` / `SockPathGroup` / `SockPathMode`
  (man page warns plist numbers are decimal, not octal — e.g. 0660 =
  `432`), and `MachServices` if XPC is chosen.
- `launchd.plist` constraints: `/Library/LaunchDaemons` plists must be owned by
  root and must not allow group/world writes (`man 1 launchctl`, `man 5
  launchd.plist`).

Install/activation (owner runs once with admin authorization; **agent must
never run these**):

```sh
# after copying helper and plist as root:wheel with safe modes:
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.amneziars.helper.plist
sudo launchctl enable system/dev.amneziars.helper
sudo launchctl kickstart -k system/dev.amneziars.helper
# status (read-only, no sudo needed):
launchctl print system/dev.amneziars.helper
# uninstall:
sudo launchctl bootout system/dev.amneziars.helper
```

`bootstrap|bootout` are the recommended subcommands (`load|unload` are legacy
and documented as alternative; `load` also requires root-owned plists and no
group/world write). `launchctl enable`/`kickstart` can only target system/user
domains with appropriate privilege; system domain operations require root.

Packaging options for admin install without an agent calling sudo:

1. **Signed/unsigned `.pkg` with `postinstall` script** run by the owner via
   Installer GUI (Installer prompts for admin authorization; script runs as
   root and uses only fixed paths, no shell interpolation of untrusted input).
   Good for own-Mac/free path; for distribution, notarization/Gatekeeper
   applies to the downloaded pkg.
2. **Manual one-time owner commands** (`sudo install`/`cp` + `launchctl
   bootstrap`) documented in README/installer UI; acceptable for self-build MVP,
   not one-click UX.
3. **Legacy `SMJobBless`** (`ServiceManagement.h`, `__OSX_DEPRECATED(10.6,
   13.0, "Please use SMAppService instead")`): still available for macOS 12.
   Requires calling app + helper code-signed; app Info.plist
   `SMPrivilegedExecutables` dictionary (label → code requirement string);
   helper embedded `SMAuthorizedClients` and embedded
   `__TEXT,__launchd_plist` (Label only; launchd sets ProgramArguments); helper
   at `App.app/Contents/Library/LaunchServices/<label>`; `AuthorizationRef`
   with `kSMRightBlessPrivilegedHelper`. Deprecated on 13+; ad-hoc/free signing
   compatibility is not verified. Prefer legacy plist+pkg for the free path and
   `SMAppService` when notarized signing exists.
4. Avoid `AuthorizationExecuteWithPrivileges` (long deprecated; shell-style
   privileged execution is the opposite of the no-shell/least-privilege design).

**Recommendation matrix:**

| Host / signing state | Recommended install path |
|---|---|
| macOS 13+ with Developer ID + notarized app | `SMAppService.daemon(plistName:)`; helper inside app bundle; admin approves in System Settings |
| macOS 13+ free/self-built (no notarization) | Legacy `/Library/LaunchDaemons` + owner-authorized `.pkg`/manual install + `launchctl bootstrap system`; `SMAppService.statusForLegacyURL:` can be used to detect background-item disable state |
| macOS 12 | Legacy `/Library/LaunchDaemons` + `launchctl bootstrap system` (or `SMJobBless` if signature/authorization prerequisites are met) |
| Compile target 12.0 | Guard all `SMAppService` references with `#available(macOS 13.0, *)`; link ServiceManagement weakly |

Do not store the helper as a setuid binary; use launchd's job/plist ownership and
root daemon model instead.

---

## 3. What works unprivileged vs what needs root

Read-only probe compiled in `/tmp` and removed afterward (no system mutation):

```text
CTLIOCGINFO: OK ctl_id=5 name=com.apple.net.utun_control
getpeereid: OK uid=501 gid=20
LOCAL_PEERCRED: OK version=0 uid=501 gid=20 ngroups=16
LOCAL_PEERPID: OK pid=7611
LOCAL_PEERTOKEN: OK len=32 val[0..7]=501 501 20 501 20 7611 100025 955438
SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit): status=0 code=...
  signing info: identifier=present team=absent unique_len=20   (ad-hoc probe binary)
AF_ROUTE socket: OK (open only, no route written)
```

| Operation / API | Unprivileged app (uid 501) | Root helper |
|---|---|---|
| `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` + `CTLIOCGINFO` | **Works** (verified) | Works |
| `connect()` to `com.apple.net.utun_control` (create utun) | **Requires root** / privileged (XNU `utun_ctl_connect`; not live-tested to avoid creating interface) | Works |
| `getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ...)` after connect | Only after helper creates fd; app never holds utun fd | Works |
| `ioctl` `SIOCAIFADDR`, `SIOCAIFADDR_IN6`, `SIOCSIFMTU`, `SIOCSIFFLAGS`, `SIOCDIFADDR` | Requires root (EPERM) | Works |
| `socket(AF_ROUTE, SOCK_RAW, AF_UNSPEC)` open | **Works** (verified open only) | Works |
| Writing `RTM_ADD`/`RTM_DELETE`/`RTM_GET` on routing socket | Requires root (rtm write EPERM) | Works |
| Reading routes/interface list (`sysctl`, `getifaddrs`, `if_nametoindex`) | Works | Works |
| `SCDynamicStoreCreate` + `CopyValue` (e.g. `scutil --dns`) | Works (read-only) | Works |
| `SCDynamicStoreSetValue`/`SetMultiple`/`RemoveValue` on `State:/Network/Global/DNS` etc. | Requires root (not live-tested to avoid changing DNS) | Works |
| `SCPreferencesCommitChanges`/persistent network service edits | Requires admin/root authorization | Works, but mutates persistent config — avoid for VPN DNS |
| Unix socket peer creds `getpeereid`, `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` | **Works** (verified) | Works |
| Security `SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit` token | **Works** (verified) | Works |
| `SecRequirementCreateWithString` + `SecCodeCheckValidity` | Works for code signature validation; requirement against Developer ID cert needs Developer ID-signed peer | Works (helper verifies app) |
| `IORegisterForSystemPower` | likely allowed, but root daemon is the right owner; not live-tested | Recommended |
| Writing `/Library/LaunchDaemons`, `/Library/PrivilegedHelperTools` | Denied to uid 501 (admin group still needs authorization prompt) | Installer/root only |
| `SMAppService.register` (macOS 13+) | App can call it (signed app required); user/admin approval required | n/a |
| User Keychain, UI/menubar, file picker, config parsing | Works | Root daemon should not touch login Keychain; pass config over authenticated IPC |

---

## 4. Recommended secure IPC design

### 4.1 Transport and ownership

**Preferred: Unix-domain `SOCK_STREAM`** (works on macOS 12+, easy from Rust
without Swift/ObjC/XPC runtime; no Mach service entitlement/bundle complexity).

- Socket path: `/var/run/dev.amneziars.helper.sock` (root-owned `/var/run`;
  avoid `/tmp` symlink races) or `/Library/Application Support/
  dev.amneziars.helper/helper.sock` in a root-owned `0755`/`0700` directory.
- Create via launchd `Sockets` dictionary (`SockPathName`, `SockType=stream`,
  `SockPassive=true`, `SockPathOwner`, `SockPathGroup`, `SockPathMode`) and
  acquire the listening fd in the helper with
  `launch_activate_socket("listener", &fds, &cnt)` (`<launch.h>`, macOS 10.10+),
  or let the helper bind itself with `umask(077)`, `lstat`/refuse symlink
  (`O_NOFOLLOW`/`bind` on a verified root-owned directory), `chmod 0600`, and
  `chown` to the allowed app uid. Avoid stale-socket symlink attacks.
- **Do not make the socket root-only `0600` if the unprivileged app must
  connect**: make it reachable by the intended app uid only (e.g. helper
  `chown` socket to installing user's uid:gid and mode `0600`, or launchd
  `SockPathOwner` = that uid), or use `root:staff` mode `0660` and rely on
  strict peer validation. Root-owned directory + socket permissions + peer
  validation are layered defenses; the app must never be able to influence the
  socket path or helper executable path.
- Set `SO_NOSIGPIPE` (or write with `MSG_NOSIGNAL` if available) to avoid
  SIGPIPE killing the helper on client disconnect; set receive/send timeouts on
  accepted connections; `FD_CLOEXEC`.
- Optional alternative: **XPC** (`MachServices` plist + `xpc_connection_create_
  mach_service`, listener with `xpc_connection_set_peer_code_signing_
  requirement(listener, "...")`). `xpc_connection_set_peer_code_signing_
  requirement` is `API_AVAILABLE(macos(12.0))` in `<xpc/connection.h>`;
  entitlement/team/lightweight peer requirement helpers are macOS 14.4+ and
  not suitable for a 12.0 floor. XPC's C API is usable from Rust via FFI, but
  AF_UNIX + Security is simpler and version-neutral; if XPC is used, the same
  peer-identity rule applies and the listener must check all messages.

### 4.2 Peer credential + code-signature validation (on accepted fd, before reading payload)

Exact POSIX/macOS APIs (all verified in SDK and probe):

1. **Effective credentials:** `getpeereid(cfd, &uid, &gid)` (`<unistd.h>`,
   `SOCK_STREAM` only; man: credentials are those of peer at `connect()` time,
   reliable). Or `getsockopt(cfd, SOL_LOCAL, LOCAL_PEERCRED, &struct xucred,
   &len)` (`<sys/un.h>` `SOL_LOCAL=0`, `LOCAL_PEERCRED=0x001`,
   `<sys/ucred.h>`: `cr_version == XUCRED_VERSION (0)`, `cr_uid`, `cr_gid`,
   `cr_ngroups`, `cr_groups[]`). Reject if `uid` not in configured allowed uid
   set (MVP: the installing/console user; do not accept arbitrary local users).
2. **Audit token (recommended for code identity, avoids PID-reuse race):**
   `getsockopt(cfd, SOL_LOCAL, LOCAL_PEERTOKEN, &audit_token_t, &len)`
   (`LOCAL_PEERTOKEN=0x006`; `audit_token_t` is defined in
   `<mach/message.h>`). `LOCAL_PEERPID` (`0x002`) returns `pid_t` for logging
   only; `LOCAL_PEEREPID`/`LOCAL_PEERUUID`/`LOCAL_PEEREUUID` also exist in
   `sys/un.h`.
3. **Code identity:** convert audit token to CFData and call Security:
   ```c
   CFMutableDictionaryRef attrs = CFDictionaryCreateMutable(...);
   CFDataRef tok = CFDataCreate(NULL, (const UInt8 *)&audit, sizeof(audit));
   CFDictionaryAddValue(attrs, kSecGuestAttributeAudit, tok);
   SecCodeRef code = NULL;
   OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs,
                                                kSecCSDefaultFlags, &code);
   ```
   Then compile a requirement:
   `SecRequirementCreateWithString(CFSTR("identifier \"dev.amneziars.app\" and
   anchor apple generic and certificate leaf[subject.OU] = \"<TEAMID>\""),
   kSecCSDefaultFlags, &req)` (or a pinned cdhash requirement for ad-hoc dev
   builds) and call `SecCodeCheckValidity(code, kSecCSDefaultFlags, req)`
   (`<Security/SecCode.h>`, `<Security/SecRequirement.h>`; `kSecCSDefaultFlags`;
   use `SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info)`
   to inspect `kSecCodeInfoIdentifier`, `kSecCodeInfoTeamIdentifier`,
   `kSecCodeInfoUnique` (cdhash), `kSecCodeInfoDesignatedRequirement`).
   - **Ad-hoc/Personal-Team caveat:** ad-hoc signatures have no Team ID/cert
     chain (`kSecCodeInfoTeamIdentifier` absent, as probe showed for ad-hoc
     binary). A requirement using `anchor apple generic`/Team ID will reject
     the current ad-hoc app. For local dev builds, either (a) validate the
     pinned signing identifier + cdhash (`kSecCodeInfoUnique`) recorded at
     install time in a root-owned file, or (b) use a Team-ID/Developer-ID
     requirement once the app is properly signed. Do not skip signature
     validation entirely for production; uid check alone is insufficient if
     another process of the same user can connect.
   - On any failure close the connection before parsing; log only uid/pid/error
     kind, never request payload/secrets.
4. Multi-user note: `SCDynamicStoreCopyConsoleUser(store, &uid, &gid)`
   returns only the primary console user (header warns fast-user-switched/
   other consoles are not covered). For MVP, record the installing user's uid
   in root-owned helper config (no secrets) and restrict connections to that
   uid; if multi-user is added, isolate per-uid state and never let one user
   control another's tunnel.

### 4.3 Fixed command set / framing

Use a strict binary or length-prefixed JSON protocol; **no shell, no arbitrary
paths, no generic privileged commands**. Example fixed MVP command set:

| Opcode | Name | Request payload (validated) | Response |
|---|---|---|---|
| `0x01` | `HELLO` | protocol version, client version | protocol version, helper version, capabilities, state |
| `0x02` | `START` | single raw `.conf` UTF-8 bytes (≤ 64 KiB), optional schema version | state, ifname (`utunN`), mtu, error code |
| `0x03` | `STOP` | none | state, cleanup result (`ok`/error) |
| `0x04` | `STATUS` | none | state (`stopped/starting/running/error`), ifname, rx/tx bytes, last-handshake age ms, error code |
| `0x05` | `PING` | nonce | nonce (health check) |

Design rules:

- Frame: 4-byte big-endian length + 1-byte protocol version + 1-byte opcode +
  payload; reject length 0/>max (max = 64 KiB config + small header; use e.g.
  65536 + 64 bytes) before allocating; reject unknown version/opcode/trailing
  bytes; one request/response per connection or bounded persistent sessions.
- The helper **re-parses `START` config with the strict parser in-process**
  (same clean-room rules as app: reject unknown keys/sections, duplicates,
  PostUp/PostDown, ML-KEM keys, non-IP DNS, invalid CIDRs/endpoint, etc.;
  errors only line+key+kind, never values). Defense in depth; do not trust app
  parsing. Do not store raw config on disk; keep it in memory only, zeroize
  buffers after parsing (`zeroize`/explicit wipe), never log/print PrivateKey,
  PresharedKey, HeaderProtectionKey, or full config; set `RLIMIT_CORE=0` in
  helper; helper stdout/stderr must not receive secrets.
- Config transport: app reads user-selected `.conf` via file picker, parses
  strictly in memory, optionally stores in user Keychain (per prior audit), and
  sends bytes only over the authenticated local socket when starting. The
  helper does not need to read arbitrary files; no path-taking command. If
  Keychain persistence is implemented in app, helper restart simply waits for
  app to reconnect/re-send; do not write plaintext `.conf` to `/Library` or
  `Application Support`.
- Fixed operations only: helper maps config fields to fixed privileged actions
  (utun creation, interface addr/MTU/flags, AllowedIPs routes, endpoint bypass
  route, DNS keys). No client-provided route strings, no shell, no `execve`,
  no `system`/`popen`/`sh -c`, no `networksetup`/`scutil` subprocesses. Reject
  any command outside the enum. Never call `TunDevice::run_command` with
  config data; implementation must return `Unsupported`/error (and parser
  rejects PostUp/PostDown).
- Data path stays in helper: app does not receive/forward IP packets. Engine
  `Node<MacUtunDevice>` runs inside helper on a dedicated `smol` thread/executor;
  IPC only carries control/status. Stats from `node().peers_by_public_key`
  (`rx_bytes`/`tx_bytes AtomicU64`, `last_handshake_time AtomicI64` ms) are
  summarized without public-key/config/secret dumps. Log only counters/state/
  error kinds.
- Connection lifecycle: only one active tunnel instance; `START` while running
  is rejected or requires `STOP` first; on client disconnect/EOF during active
  tunnel, either stop after a short grace period or keep running only if
  explicitly documented (prefer stop/cleanup on app quit; handle helper
  SIGTERM/launchd bootout with full cleanup). Set `KeepAlive`/`ThrottleInterval`
  so helper restarts not spin; on restart reconcile stale routes/DNS (see §5/§6)
  and report clean stopped state until app reconnects. No world-writable state
  files; root-owned dirs/files with `0600` if any non-secret state is persisted.
- Helper runs as root with minimal privileges needed: no sandbox/shell env,
  clear environment, no inherited secrets, restrict open fds, validate every
  IPC message; consider state machine with explicit `starting/running/stopping/
  error` and rollback on partial `up()` failure (e.g., delete routes/DNS and
  close utun if any step fails).

---

## 5. Interface + routes without a shell

All of this runs in the root helper, called from `MacUtunDevice::up()/down()/
reload_routes()` or helper route manager; `run_command()` must not execute
anything.

### 5.1 Interface address, MTU, flags (ioctl)

Local headers:
- `<sys/sockio.h>`: `SIOCSIFADDR` (`_IOW('i',12,struct ifreq)`),
  `SIOCSIFNETMASK` (22), `SIOCSIFFLAGS` (16), `SIOCGIFFLAGS` (17),
  `SIOCDIFADDR` (25), `SIOCAIFADDR` (26, `struct ifaliasreq`),
  `SIOCSIFMTU` (52), `SIOCGIFMTU` (51).
- `<net/if.h>`: `struct ifreq`, `struct ifaliasreq { char ifra_name[IFNAMSIZ];
  struct sockaddr ifra_addr; struct sockaddr ifra_broadaddr;
  struct sockaddr ifra_mask; }`, flags `IFF_UP` (0x1), `IFF_POINTOPOINT`
  (0x10), `IFF_RUNNING` (0x40), `IFF_NOARP` (0x80), `if_nametoindex()`,
  `if_indextoname()`.
- IPv6: `<netinet6/in6_var.h>`: `struct in6_aliasreq { char ifra_name[IFNAMSIZ];
  struct sockaddr_in6 ifra_addr; struct sockaddr_in6 ifra_dstaddr;
  struct sockaddr_in6 ifra_prefixmask; int ifra_flags;
  struct in6_addrlifetime ifra_lifetime; }`; `SIOCAIFADDR_IN6`
  (`_IOW('i',26,struct in6_aliasreq)`), `SIOCDIFADDR_IN6` (25),
  `SIOCSIFADDR_IN6` (12).

Typical sequence per utun:
1. open `AF_INET` `SOCK_DGRAM` (for IPv4 ioctls) / `AF_INET6` `SOCK_DGRAM`
   (for IPv6 ioctls) — or one socket of appropriate family;
2. set MTU: `ifreq.ifr_name = ifname; ifr.ifr_mtu = config_mtu;
   ioctl(fd, SIOCSIFMTU, &ifr)`;
3. assign IPv4 address: build `ifaliasreq` with `ifra_name`, `ifra_addr` =
   local tunnel address (`sockaddr_in`), `ifra_mask` = prefix mask (commonly
   `/32`), `ifra_broadaddr`/dst = peer address or tunnel peer as appropriate;
   `ioctl(fd, SIOCAIFADDR, &ifra)`. For IPv6 use `in6_aliasreq` with
   `ifra_addr`, `ifra_prefixmask`, `ifra_dstaddr`/lifetime and
   `SIOCAIFADDR_IN6(n)`;
4. bring link up: `ioctl(fd, SIOCSIFFLAGS, &ifr)` with flags read via
   `SIOCGIFFLAGS` then set `IFF_UP | IFF_RUNNING` (utun is point-to-point;
   consider `IFF_POINTOPOINT`/`IFF_NOARP` semantics per measured behavior);
5. down/cleanup: `SIOCDIFADDR`/`SIOCDIFADDR_IN6`,
   `SIOCSIFFLAGS` clear `IFF_UP`, close utun fd.

Pitfalls:

- `ifaliasreq`/`in6_aliasreq` layout and family-specific sockaddr lengths must
  match headers exactly; `sa_len` fields must be set for BSD sockaddr.
- All of these ioctls require root; errors are `EPERM`, `EINVAL`, `ENXIO`,
  `EADDRNOTAVAIL`; check return value and roll back partial config.
- `SIOCAIFADDR` semantics differ from `SIOCSIFADDR` for aliases; prefer
  `SIOCAIFADDR`/`SIOCAIFADDR_IN6` for adding address/prefix.
- Do not use shell `ifconfig`/`route`/`networksetup`; no output parsing.

### 5.2 Routes via routing socket

Local header `<net/route.h>`: `PF_ROUTE`/`AF_ROUTE`; `socket(AF_ROUTE,
SOCK_RAW, AF_UNSPEC)` (open verified unprivileged; writes require root);
`struct rt_msghdr` fields `rtm_msglen`, `rtm_version` (`RTM_VERSION = 5`),
`rtm_type` (`RTM_ADD = 0x1`, `RTM_DELETE = 0x2`, `RTM_GET = 0x4`), `rtm_index`,
`rtm_flags`, `rtm_addrs`, `rtm_seq`, `rtm_errno`; `rtm_addrs` bitmask
`RTA_DST=0x1`, `RTA_GATEWAY=0x2`, `RTA_NETMASK=0x4`, `RTA_GENMASK=0x8`,
`RTA_IFP=0x10`, `RTA_IFA=0x20`, `RTA_BRD=0x80`; `RTAX_*` index constants;
route flags `RTF_UP=0x1`, `RTF_GATEWAY=0x2`, `RTF_HOST=0x4`, `RTF_STATIC=0x800`,
`RTF_REJECT=0x8`, `RTF_IFSCOPE=0x1000000`, etc.

Implementation outline:

- Build `rt_msghdr` + ordered sockaddrs according to `rtm_addrs` (destination,
  netmask, gateway, optionally interface `sockaddr_dl` via `RTA_IFP`), with
  correct `sa_len` and 4-byte alignment/padding; set `rtm_index =
  if_nametoindex(ifname)`, `rtm_version = RTM_VERSION`, `rtm_type = RTM_ADD`,
  `rtm_flags = RTF_UP | RTF_STATIC | RTF_GATEWAY` (for interface-scoped routes
  use a `sockaddr_dl` gateway / `RTF_GATEWAY` or the appropriate `-interface`
  form; verify with `netstat -rn` on a test host), `rtm_seq` unique.
- Write the message; read ack/reply on the routing socket and check `rtm_errno`
  / `rtm_type`; handle `ESRCH`, `EEXIST`, `ENETUNREACH`, `EPERM`.
- Order for full tunnel: create utun, set interface addr/MTU/up, add **endpoint
  /32 (and /128) bypass route via the current physical default gateway** first
  so tunnel UDP does not loop into utun; then add AllowedIPs routes (including
  `0.0.0.0/0`/`::/0` when full tunnel) pointing at utun; then apply DNS.
- Save existing default route (read via `RTM_GET`/routing dump or `sysctl
  net.route` read-only) before replacing it; on stop remove only routes we
  added (`RTM_DELETE` matching destination/netmask/gateway/index/RTF_STATIC)
  and restore previous default if needed. On BSD/macOS, deleting a replacement
  default does not necessarily restore the old one automatically — explicit
  restore is safer. Avoid clobbering routes owned by other VPN/NE software;
  consider `RTF_IFSCOPE`/scoped default behavior and test with existing utun
  interfaces present on this host.
- IPv6: same routing socket with `AF_INET6` sockaddrs; if IPv6 is not routed
  into tunnel, explicitly avoid IPv6 leaks (reject/handle v6 config per parser
  and policy); never silently drop v6 route cleanup.
- Crash/kill -9 leaves routes: on helper startup reconcile/remove stale routes
  (identify by our destination/gateway/index and/or a root-owned state marker
  with no secrets). Do not delete routes blindly that we did not create.
- Privilege: routing socket open is allowed unprivileged (verified), but
  `RTM_ADD`/`RTM_DELETE` writes are privileged; run in root helper only.
- `net/route.h` is BSD routing-message ABI; kernel may require `rtm_pid`/`rtm_seq`
  consistency and expects `rtm_msglen` exact total length; test on host (owner
  action, read-only check afterward via `netstat -rn`).

---

## 6. DNS without a shell

### 6.1 SystemConfiguration (`SCDynamicStore`) — recommended

Headers: `<SystemConfiguration/SCDynamicStore.h>`,
`SCDynamicStoreKey.h`, `SCDynamicStoreCopySpecific.h`,
`SCSchemaDefinitions.h` (framework `SystemConfiguration.framework`).

Symbols verified:

```c
SCDynamicStoreRef SCDynamicStoreCreate(CFAllocatorRef, CFStringRef name,
    SCDynamicStoreCallBack callout, SCDynamicStoreContext *context);
SCDynamicStoreRef SCDynamicStoreCreateWithOptions(..., CFDictionaryRef options, ...);
Boolean SCDynamicStoreSetValue(SCDynamicStoreRef store, CFStringRef key,
    CFPropertyListRef value);
Boolean SCDynamicStoreSetMultiple(SCDynamicStoreRef store,
    CFDictionaryRef keysToSet, CFArrayRef keysToRemove, CFArrayRef keysToNotify);
Boolean SCDynamicStoreRemoveValue(SCDynamicStoreRef store, CFStringRef key);
Boolean SCDynamicStoreNotifyValue(SCDynamicStoreRef store, CFStringRef key);
CFPropertyListRef SCDynamicStoreCopyValue(SCDynamicStoreRef store, CFStringRef key);
CFStringRef SCDynamicStoreKeyCreateNetworkGlobalEntity(CFAllocatorRef,
    CFStringRef domain, CFStringRef entity);
CFStringRef SCDynamicStoreKeyCreateNetworkServiceEntity(CFAllocatorRef,
    CFStringRef domain, CFStringRef serviceID, CFStringRef entity);
Boolean SCDynamicStoreSetNotificationKeys(SCDynamicStoreRef, CFArrayRef keys,
    CFArrayRef patterns);
CFStringRef SCDynamicStoreCopyConsoleUser(SCDynamicStoreRef, uid_t*, gid_t*);
```

Keys/constants verified in headers and observed on this host (read-only
`printf 'show State:/Network/Global/DNS\n...' | scutil`):

- `kSCDynamicStoreDomainState` → `"State:"`
  (`kSCDynamicStoreDomainSetup` → `"Setup:"`);
- `kSCCompNetwork` `"Network"`, `kSCCompGlobal` `"Global"`,
  `kSCCompService` `"Service"`;
- `kSCEntNetDNS` `"DNS"`;
- On host: `State:/Network/Global/DNS` is a CFDictionary with
  `SearchDomains`, `ServerAddresses`, and private/derived keys
  (`__CONFIGURATION_ID__`, `__FLAGS__`, `__ORDER__`); per-service key observed:
  `State:/Network/Service/<UUID>/DNS`. `SCDynamicStoreKeyCreateNetworkGlobalEntity
  (NULL, kSCDynamicStoreDomainState, kSCEntNetDNS)` builds
  `State:/Network/Global/DNS`.
- DNS dictionary property keys from `SCSchemaDefinitions.h`:
  `kSCPropNetDNSServerAddresses` (`"ServerAddresses"`, CFArray[CFString]),
  `kSCPropNetDNSSearchDomains` (`"SearchDomains"`),
  `kSCPropNetDNSDomainName` (`"DomainName"`),
  `kSCPropNetDNSSupplementalMatchDomains` (`"SupplementalMatchDomains"`),
  `kSCPropNetDNSSupplementalMatchOrders`, `kSCPropNetDNSServerPort`,
  `kSCPropNetDNSServerTimeout`.
- Typical VPN daemon approach: snapshot current `State:/Network/Global/DNS`
  (if any), write a dictionary with `ServerAddresses` = config DNS IPs,
  `SearchDomains` (only if config supports search domains; strict parser
  currently allows only IP DNS per audit), and `SupplementalMatchDomains`
  containing `""` (catch-all) when full-tunnel DNS must override; write to
  `State:/Network/Service/<id>/DNS` if using a per-service key, and/or
  `State:/Network/Global/DNS`; call `SCDynamicStoreSetMultiple(...,
  keysToNotify:)` or `SCDynamicStoreNotifyValue()` so configd/mDNSResponder
  pick up the change; verify with `SCDynamicStoreCopyValue`/`scutil --dns`
  (diagnostic only). On stop remove our keys / restore the saved snapshot.
- **Privilege:** `SCDynamicStoreSetValue` network-state writes require root
  (helper); read (`SCDynamicStoreCopyValue`) works unprivileged (observed).
  Do not use `SCPreferences`/`SCNetworkConfiguration` persistent edits for
  ephemeral VPN DNS unless intentionally creating a persistent network service
  (avoid: mutates preferences.plist, authorization required, survives crash).
- **Pitfalls:**
  - `State:` dynamic-store keys are ephemeral and can be overwritten/recomputed
    by configd on DHCP renew, network change, sleep/wake, or when multiple
    tunnels/other VPN software run. Re-apply after network-change notifications
    and verify using `SCDynamicStoreCopyValue`; don't assume one write lasts.
  - `State:/Network/Global/DNS` is global shared state; two agents writing it
    conflict. Save the previous dictionary at start and restore on stop; if
    helper crashes, stale DNS can persist until reboot or next helper startup
    cleanup. Persist a **non-secret** DNS snapshot/marker under root-owned
    path for crash reconciliation.
  - If only a per-service key is written and mDNSResponder/configd does not
    treat the synthetic service UUID as active, queries may still use Global
    DNS; test both patterns on the host and prefer whichever `scutil --dns`
    shows as default resolver. (No DNS write was performed in this audit.)
  - `SupplementalMatchDomains` semantics: an empty string `""` creates a
    default supplemental resolver; omitting it may leave split DNS/leak;
    including wrong match domains can bypass tunnel DNS. Handle IPv4+IPv6
    server addresses; if config DNS contains IPv6 but tunnel only routes IPv4,
    either route IPv6 DNS through tunnel or reject/warn to prevent leak.
  - `__FLAGS__`/`__ORDER__`/`__CONFIGURATION_ID__` are internal fields seen in
    current state; don't fabricate private keys unless required — test what
    configd requires on this macOS version.
  - mDNSResponder caches may retain entries briefly; DNS change is observed by
    new resolver queries, not instant in all processes; verify with `scutil
    --dns` and a direct query in tests.
  - `SCDynamicStoreCreate` name is for diagnostics ("dev.amneziars.helper");
    set dispatch queue `SCDynamicStoreSetDispatchQueue` for network-change
    callbacks.
- **Fallback comparison:**
  - `networksetup -setdnsservers <service> ...` / `-setsearchdomains`: spawns
    a subprocess, requires an existing named network service, writes
    **persistent** preferences for that service, modifies user-visible
    network settings, output is localized; violates no-shell/idempotent cleanup
    goals and risks clobbering Wi-Fi/Ethernet DNS. Not recommended for a
    transient utun tunnel.
  - `scutil --set ...` is for persistent preferences (`SCPreferences`), not
    temporary VPN DNS; interactive `scutil` dynamic-store commands are useful
    for diagnostics only. Using `scutil` in production as a subprocess is a
    shell/CLI dependency and output-parsing fragility; **use SystemConfiguration
    APIs directly in Rust/C** (`SCDynamicStore*` via SystemConfiguration FFI,
    or `security-framework` not applicable; `system-configuration` crate if
    available must be checked/pinned, else thin C shim).
  - Never edit `/etc/resolv.conf` directly: configd owns it; changes are
    overwritten and may be restricted by SIP.
  - `networksetup` man page shows only persistent network service commands;
    it has no concept of a temporary utun interface DNS state.

---

## 7. Sleep/wake and network-change notifications

### 7.1 Root LaunchDaemon helper — IOKit

Header `<IOKit/pwr_mgt/IOPMLib.h>`, `<IOKit/IOMessage.h>`,
`<IOKit/IOKitLib.h>`:

```c
io_connect_t IORegisterForSystemPower(void *refcon,
    IONotificationPortRef *thePortRef,
    IOServiceInterestCallback callback,
    io_object_t *notifier);
IOReturn IODeregisterForSystemPower(io_object_t *notifier);
IOReturn IOAllowPowerChange(io_connect_t kernelPort, intptr_t notificationID);
IOReturn IOCancelPowerChange(io_connect_t kernelPort, intptr_t notificationID);
```

Constants in `IOMessage.h`: `kIOMessageSystemWillSleep`, `kIOMessageSystemWillPowerOn`,
`kIOMessageSystemHasPoweredOn`, `kIOMessageCanSystemSleep`,
`kIOMessageSystemWillNotSleep`. Header semantics (quoted/condensed):
- `kIOMessageSystemWillSleep` must be acknowledged with `IOAllowPowerChange`
  (kernelPort, notificationID) or sleep continues after 30s timeout.
- `kIOMessageSystemWillPowerOn` / `kIOMessageSystemHasPoweredOn`: do **not**
  acknowledge; return from callback.
- `kIOMessageCanSystemSleep`: acknowledge with `IOAllowPowerChange` (or
  `IOCancelPowerChange` to veto idle sleep; MVP should not veto).
- `IORegisterForSystemPower` connects to root power domain; does not provide
  shutdown/restart notifications.
- Attach `IONotificationPortRef` to a dispatch queue via
  `IONotificationPortSetDispatchQueue(portRef, queue)` or runloop source
  `IONotificationPortGetRunLoopSource`; on success keep `io_connect_t`
  returned, close with `IOServiceClose()` **after** `IODeregisterForSystemPower`
  then `IONotificationPortDestroy(thePortRef)` (header order).
- `kIOMainPortDefault` is `API_AVAILABLE(macos(12.0))` and the replacement for
  deprecated `kIOMasterPortDefault` (deprecated at 12.0); not needed directly
  by `IORegisterForSystemPower` but use it if IOKit lookups are added.

Recommended helper behavior:
- on `WillSleep`: optionally stop/pause tunnel/close utun? At minimum set state
  sleeping, stop reasserting; acknowledge via `IOAllowPowerChange`; avoid
  network access during sleep teardown; do not hang acknowledgement (kernel
  timeout 30s);
- on `HasPoweredOn` (after hardware/drivers ready, 1–5+ s): re-resolve endpoint
  (if hostname), reapply utun up/routes/DNS if tunnel should remain active,
  restart UDP/engine if needed; verify interface/addresses survived; handle
  sleep between `WillPowerOn` and `HasPoweredOn`;
- also listen for `SCDynamicStore` changes (`SCDynamicStoreSetNotificationKeys`
  on `State:/Network/Global/IPv4`, `State:/Network/Global/IPv6`, and/or
  `State:/Network/Global/PrimaryService`; callback gets changed keys) and
  `SCNetworkReachability` if needed; reapply routes/DNS when primary interface
  or DHCP changes. Beware recursive notifications when our own DNS writes fire
  callbacks: filter our keys/state or debounce, else feedback loop;
- cleanup routes/DNS on `SIGTERM`/`SIGINT` (launchd bootout/stop) and on
  startup reconcile stale state from crash; no shell.
- not needed: `NSWorkspace` in root daemon. `NSWorkspaceWillSleepNotification`
  / `NSWorkspaceDidWakeNotification` (`<AppKit/NSWorkspace.h>`) exist in the
  GUI session and are appropriate only for the menubar app's UI state (and
  `NSWorkspaceSessionDidResignActiveNotification` for fast user switching);
  a system LaunchDaemon is not a GUI app and should not depend on AppKit.

---

## 8. macOS 12 target vs host and recommendations

- Host is macOS 26.7.3; existing `AmneziaRust.app` Info.plist generated by
  `app/make-app.sh` sets `LSMinimumSystemVersion` = `12.0` (seen read-only),
  and `docs/TECHNICAL_AUDIT.md` says floor 12.0 is provisional and runtime on
  12–14 is unverified. The audit was run on 26.7.3 only; no macOS 12 host/SDK
  runtime available here.
- **Keep deployment target 12.0 only if it is a real requirement:**
  - `SMAppService` is macOS 13+, `SMAppServiceErrorDomain` is 15+, Swift/ObjC
    API; compile with availability guards and weak link; use legacy daemon on
    12 (and as free/self-build fallback on 13+).
  - `xpc_connection_set_peer_code_signing_requirement` is macOS 12.0;
    entitlement/team XPC peer-requirement helpers are 14.4+; prefer AF_UNIX +
    Security APIs (available since 10.x) to keep 12 compatibility.
  - `kIOMainPortDefault` is 12.0+; `kIOMasterPortDefault` is deprecated at 12.
  - `CTLIOCGINFO`/utun API is ancient (10.x), available on 12+; if targeting
    12, compile helper with `MACOSX_DEPLOYMENT_TARGET=12.0`, link
    `-framework Security -framework SystemConfiguration -framework IOKit`
    (pinned SDK 27.3, `xcrun` clang, no Homebrew clang shadowing).
  - If product accepts raising floor to 13+, remove need for macOS 12
    fallback code paths and test only 13+/host; this also matches
    `SMAppService` modern path but still does not remove the notarization
    requirement for SMAppService LaunchDaemons.
- Recommend structured availability:
  `if #available(macOS 13.0, *) { SMAppService... } else { legacy install
  guidance / launchctl bootstrap ... }` in app, and helper plist/launchd paths
  selected accordingly. Do not silently call `SMAppService` on 12.
- Host current `AmneziaRust.app` is ad-hoc and has no Team ID/notarization; the
  owner must decide whether to pay for Developer ID/notarization or use the
  owner-authorized legacy daemon path for own-Mac/self-build. Even with paid
  signing, no live activation/install in this audit (would modify system).

---

## 9. Open questions / blockers / exact user actions

### Blockers / unverified (honest list)

1. **No live `utun` creation or routes/DNS/IPC test on a running tunnel** —
   would change system network state and helper creation requires root. The
   audit verified SDK symbols, kernel strings, unprivileged socket/credential
   APIs only.
2. **Root requirement for utun** is established from XNU/header/known behavior,
   not from an allowed live non-root `connect()` test (forbidden by constraint);
   helper design assumes root.
3. **`utun` 4-byte AF header byte order/width** is not documented in
   `net/if_utun.h`; ABI is known network-byte-order AF prefix, must be asserted
   in helper spike (read/write loopback or real server).
4. **SMAppService on this host/signing state** not exercised: header says
   LaunchDaemons require notarization and code-signed app; current app is
   ad-hoc, Personal Team cannot get NE profile, and notarization requires paid
   Developer ID. Whether a locally built signed app can register a daemon
   without notarization is unverified and must be tested by owner if that path
   is chosen (it would change login items/launchd state).
5. **macOS 12 runtime** unavailable; compile/availability guards must be
   validated by CI or a 12 machine if 12.0 floor is kept.
6. **DNS dynamic-store exact key pattern** (`State:/Network/Global/DNS` vs
   per-service synthetic key + supplemental match domains) not live-tested;
   needs owner-authorized host test after helper exists, checking `scutil
   --dns` and leak behavior.
7. **IPC code-signing requirement for ad-hoc dev builds:** `SecCodeCheckValidity`
   with Developer-ID requirement will reject ad-hoc; choose pinned cdhash/
   identifier policy for dev or paid signing for production. No production
   signing identity is available here.
8. **No `utun`-specific `man 4 utun` page / xnu source** on host; kernel binary
   strings confirm `if_utun.c` and checks but headers do not document
   privileges or framing.
9. **Existing system has active utun/NE VPN software** (`docs/SYSTEM_TUNNEL_
   NOTES.md` lists Proton/IPVanish/v2RayTun); route/DNS tests must avoid
   conflicting with them and cleanup must be exact.

### Exact user actions (owner only; agents cannot do these)

1. **Decide signing/distribution model:** for free/self-Mac use the legacy
   root LaunchDaemon path; for `SMAppService`/public distribution obtain paid
   Apple Developer Program Developer ID + notarization (network extension/NE
   path abandoned already). No paid enrollment is performed by agent.
2. **Install helper once with admin authorization** (after implementation):
   - Create `/Library/PrivilegedHelperTools/` (exists on macOS usually) and
     copy signed helper as `root:wheel` mode `0755`/`0700`;
   - Write `/Library/LaunchDaemons/dev.amneziars.helper.plist` as `root:wheel`
     mode `0644`, no group/world write; validate with `plutil -lint`;
   - Run as administrator (owner typing password; **not agent**):
     `sudo launchctl bootstrap system /Library/LaunchDaemons/dev.amneziars.helper.plist`
     then `sudo launchctl enable system/dev.amneziars.helper` and `sudo
     launchctl kickstart -k system/dev.amneziars.helper`;
   - Check read-only `launchctl print system/dev.amneziars.helper` and helper
     socket path ownership/mode before launching app.
3. **If using macOS 13+ SMAppService:** place helper and plist inside the
   signed `AmneziaRust.app` (`Contents/Library/LaunchDaemons/...`,
   `BundleProgram`), sign inside-out (same Team ID), notarize/staple if
   distributing, place app in `/Applications`; run app once and approve the
   background/helper item in System Settings (use `SMAppService.
   openSystemSettingsLoginItems()` / exact panel per host), then verify
   `SMAppService.status == .enabled`. Owner must approve; agent does not click
   System Settings/password prompts.
4. **Functional verification on host (after helper is built/installed):**
   - Verify helper creates `utunN`, reads/writes packets with correct 4-byte
     AF framing;
   - Run owner-authorized tunnel test and check `ifconfig`, `netstat -rn`,
     `scutil --dns`, `scripts/verify_tunnel.sh` (baseline/expect-vpn); confirm
     endpoint bypass route, AllowedIPs routes, DNS, and clean teardown;
   - Test sleep/wake, Wi-Fi change, app quit/crash, helper restart, and
     `kill -9` cleanup/reconciliation;
   - Verify no secrets in logs/stats/argv/files (grep + log audit), and uninstall
     via `launchctl bootout` + remove plist/helper/socket.
5. **For macOS 12 validation (if promised):** test compile with
   `MACOSX_DEPLOYMENT_TARGET=12.0` and run the legacy flow on a 12 machine;
   otherwise explicitly raise floor to 13+ and document.

---

## 10. Local references used (read-only)

- `$(xcrun --show-sdk-path)/usr/include/net/if_utun.h`
- `.../usr/include/sys/kern_control.h`, `sys/sys_domain.h`, `sys/socket.h`,
  `sys/un.h`, `sys/ucred.h`, `unistd.h` (`getpeereid`),
  `net/if.h`, `sys/sockio.h`, `net/route.h`, `netinet6/in6_var.h`
- `.../System/Library/Frameworks/ServiceManagement.framework/Headers/
  SMAppService.h`, `SMErrors.h`, `ServiceManagement.h` (`SMJobBless`)
- `.../Security.framework/Headers/SecCode.h`, `SecRequirement.h`
- `.../System/Library/Frameworks/SystemConfiguration.framework/Headers/
  SCDynamicStore.h`, `SCDynamicStoreKey.h`, `SCDynamicStoreCopySpecific.h`,
  `SCPreferences.h`, `SCNetworkConfiguration.h`, `SCSchemaDefinitions.h`
- `.../System/Library/Frameworks/IOKit.framework/Headers/pwr_mgt/IOPMLib.h`,
  `IOMessage.h`, `IOKitLib.h`; `AppKit.framework/Headers/NSWorkspace.h`
- `.../usr/include/xpc/connection.h`, `launch.h`
- `man 3 getpeereid`, `man 4 unix`, `man 4 route`, `man 5 launchd.plist`,
  `man 1 launchctl`, `man 8 scutil`, `man 8 networksetup`
- Host probes (read-only): `CTLIOCGINFO` probe, `AF_UNIX` credential/audit
  token/SecCode probe, `scutil` `show State:/Network/Global/DNS` and
  `State:/Network/Global/IPv4`; kernel strings in
  `/System/Library/Kernels/kernel.release.t8112` (`if_utun.c`, `utun_ctl_connect`,
  `com.apple.net.utun_control`); `xcodebuild -version`, `sw_vers`, `uname -a`.

**No changes were made to `app/`, `tunnel/`, `tunnel-core/`, system routes,
DNS, proxies, or launchd. This file is the only repository change.**
