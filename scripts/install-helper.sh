#!/bin/bash
# Install / uninstall the root AmneziaWG utun helper as a LaunchDaemon.
#
# TWO INSTALL MODES:
#   1) Normal user mode (terminal, owner-run):
#        scripts/install-helper.sh
#      Run as your normal macOS user (not with sudo): it validates everything
#      first, prints the exact plan, then calls sudo interactively for each
#      privileged step.
#   2) --as-root mode (used by AmneziaRust.app via its administrator prompt):
#        scripts/install-helper.sh --as-root --allowed-uid UID
#      Must be started with euid 0 (for example through osascript "with
#      administrator privileges"). It performs the same fixed-path install
#      WITHOUT calling sudo. It refuses to run if euid != 0 and changes nothing.
#
# Agents must never run this script (neither mode) and must never run sudo.
# The script never creates sudoers/NOPASSWD entries and never uses
# world-writable paths or symlinked fixed destinations.
#
# Default install path (legacy LaunchDaemon, works on macOS 12+ and 13+):
#   /usr/local/libexec/amneziars-helper                    root:wheel 0755
#   /Library/LaunchDaemons/dev.amneziars.helper.plist      root:wheel 0644
#   /var/log/amneziars-helper.log                          root:wheel 0640
#   socket created by helper at /var/run/amneziars-helper.sock (0600, chowned to the allowed uid)
#
# macOS 13+ SMAppService note:
#   SMAppService.daemon(plistName:) requires the plist/helper to live inside a
#   code-signed app bundle, and Apple requires apps containing LaunchDaemons to
#   be signed with a Developer ID and notarized. Ad-hoc or free Personal Team
#   signing is not sufficient/verifiable on this host (see docs/SYSTEM_TUNNEL_NOTES.md).
#   This script therefore installs the plist-based fallback, which works on
#   macOS 12+ and is the default until a signed/notarized app exists.
#
# Usage:
#   scripts/install-helper.sh                                  # user mode: install + bootstrap
#   scripts/install-helper.sh --as-root --allowed-uid UID      # app/admin mode: install + bootstrap
#   scripts/install-helper.sh --uninstall                      # user mode: bootout + remove fixed files
#   scripts/install-helper.sh --help
#
# Environment (normal user mode only):
#   HELPER_BIN=/path/to/binary   override helper binary source
#   (default: target/release/utun-helper, then
#             helper/target/release/amneziars-helper)
# In --as-root mode the source is fixed to, in order:
#   1. <script-dir>/utun-helper when this script ships inside the signed
#      app bundle (Contents/Resources, H3 bundle mode), else
#   2. <repo>/target/release/utun-helper
# and HELPER_BIN is deliberately ignored. The app passes
# --expected-{script,helper,plist}-sha256 values embedded at build time;
# in --as-root mode this root script re-verifies them (and, in bundle
# mode, the app bundle signature) immediately before installing, so a
# tampered file in ~/Applications makes installation fail closed even
# though the prompt itself runs as root.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"

# Bundle mode (H3): make-app.sh copies this script, the helper binary and
# the plist template into AmneziaRust.app/Contents/Resources/. When those
# siblings exist, they (inside the signed bundle) are the install sources.
BUNDLE_HELPER=""
BUNDLE_PLIST=""
if [ -f "$SCRIPT_DIR/utun-helper" ] && [ -f "$SCRIPT_DIR/dev.amneziars.helper.plist" ]; then
    BUNDLE_HELPER="$SCRIPT_DIR/utun-helper"
    BUNDLE_PLIST="$SCRIPT_DIR/dev.amneziars.helper.plist"
fi

LABEL="dev.amneziars.helper"
DEST_BIN="/usr/local/libexec/amneziars-helper"
DEST_PLIST="/Library/LaunchDaemons/dev.amneziars.helper.plist"
SOCKET="/var/run/amneziars-helper.sock"
LOG_FILE="/var/log/amneziars-helper.log"
PLIST_TEMPLATE="${BUNDLE_PLIST:-$ROOT_DIR/helper/launchd/dev.amneziars.helper.plist}"
PLACEHOLDER_ESC='&lt;ALLOWED_UID&gt;'
TMP_PLIST=""

AS_ROOT=0
ALLOWED_UID_ARG=""
EXPECTED_SCRIPT_SHA256=""
EXPECTED_HELPER_SHA256=""
EXPECTED_PLIST_SHA256=""

cleanup_tmp_plist() {
    if [ -n "$TMP_PLIST" ] && [ -f "$TMP_PLIST" ]; then
        rm -f "$TMP_PLIST"
    fi
}

usage() {
    cat <<'EOF'
Usage:
  scripts/install-helper.sh                              Install helper + LaunchDaemon, then bootstrap
  scripts/install-helper.sh --uninstall                  Bootout service and remove installed fixed files
  scripts/install-helper.sh --as-root --allowed-uid UID  App/admin install: same fixed install, no sudo
  scripts/install-helper.sh --help                       Show this help

Normal user mode: run as your normal macOS user, NOT with sudo. The script
validates first and then calls sudo interactively for each privileged step.

--as-root mode: intended for AmneziaRust.app's "Install Helper (admin)..."
menu item, which runs this script through macOS administrator authorization.
It requires euid 0 and a nonzero numeric --allowed-uid; it calls no sudo and
only installs the same fixed paths. Running --as-root without root privileges
exits with an error and changes nothing.

Installed paths (fixed):
  /usr/local/libexec/amneziars-helper                    root:wheel 0755
  /Library/LaunchDaemons/dev.amneziars.helper.plist      root:wheel 0644
  /var/log/amneziars-helper.log                          root:wheel 0640
  /var/run/amneziars-helper.sock                         created by helper, 0600, owner = allowed uid
Allowed UID in the plist = the invoking user's numeric uid (never root) in
normal mode, or the validated --allowed-uid value in --as-root mode.

macOS 13+ SMAppService is not used here: daemon registration through
SMAppService needs a bundled app signed with a Developer ID and notarized
(ad-hoc/free Personal Team is insufficient). The plist-based LaunchDaemon
installed by this script is the documented fallback that works on macOS 12+.
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_normal_user() {
    if [ "$(id -u)" -eq 0 ]; then
        printf 'ERROR: do not run this script as root or via sudo.\n' >&2
        printf 'Run it as your normal macOS user; it calls sudo for each privileged step.\n' >&2
        printf 'The app uses the explicit --as-root --allowed-uid UID form instead.\n' >&2
        exit 2
    fi
}

require_root_user() {
    if [ "$(id -u)" -ne 0 ]; then
        printf 'ERROR: --as-root requires root privileges (euid 0).\n' >&2
        printf 'Run this script as your normal user, or let AmneziaRust.app invoke it\n' >&2
        printf 'through the administrator prompt. Nothing was changed.\n' >&2
        exit 2
    fi
}

require_base_commands() {
    local cmd
    for cmd in install plutil launchctl stat file sed mktemp id uname shasum; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            die "required command not found: $cmd"
        fi
    done
    if [ "$(uname -s)" != "Darwin" ]; then
        die "this installer needs macOS (Darwin)"
    fi
    if [ "$AS_ROOT" -eq 0 ]; then
        if ! command -v sudo >/dev/null 2>&1; then
            die "required command not found: sudo"
        fi
    fi
}

# Run one privileged command: directly as root in --as-root mode, through
# interactive sudo in normal user mode. Never calls sudo in --as-root mode.
run_priv() {
    if [ "$AS_ROOT" -eq 1 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

# Refuse symlinks and non-directory objects at fixed paths.
require_not_symlink() {
    local path="$1"
    if [ -L "$path" ]; then
        die "refusing symbolic link at fixed path: $path"
    fi
}

# Verify a file against an expected lowercase sha256 (H3). Empty expected
# value means "not pinned by caller" and is a no-op; the app always pins.
verify_sha256_file() {
    local file="$1" expected="$2" label="$3" actual
    if [ -z "$expected" ]; then
        return 0
    fi
    if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
        die "invalid expected sha256 for $label (must be 64 lowercase hex chars)"
    fi
    actual="$(shasum -a 256 "$file")"
    actual="${actual%% *}"
    if [ "$actual" != "$expected" ]; then
        die "sha256 mismatch for $label ($file): expected $expected, got $actual — refusing to install"
    fi
}

# In bundle mode as root, verify the containing .app signature first: a
# tampered Resources/ script or binary breaks the bundle seal.
verify_bundle_signature_if_any() {
    if [ -z "$BUNDLE_HELPER" ] || [ "$AS_ROOT" -ne 1 ]; then
        return 0
    fi
    local bundle
    bundle="$(cd "$SCRIPT_DIR/../.." && pwd)"
    case "$bundle" in
        *.app)
            if ! command -v codesign >/dev/null 2>&1; then
                die "codesign not found; refusing bundle-mode install without signature check"
            fi
            if ! codesign --verify --strict "$bundle" >/dev/null 2>&1; then
                die "app bundle signature verification failed ($bundle) — refusing to install from a tampered bundle"
            fi
            ;;
        *)
            die "bundle-mode resources are not inside a .app bundle: $bundle"
            ;;
    esac
}

# Check a directory is root-owned and not world-writable.
# Optional second arg "strict" also refuses group-writable directories.
require_safe_root_dir() {
    local dir="$1"
    local strict="${2:-}"
    if [ ! -d "$dir" ]; then
        die "required directory is missing: $dir"
    fi
    local owner mode other_digit other_perm group_perm
    owner="$(stat -f '%Su' "$dir")"
    mode="$(stat -f '%OLp' "$dir")"
    if [ "$owner" != "root" ]; then
        die "directory is not owned by root: $dir (owner: $owner)"
    fi
    if ! [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
        die "cannot parse permissions for $dir: $mode"
    fi
    other_digit="${mode: -1}"
    other_perm=$(( 8#$other_digit ))
    if [ $(( other_perm & 2 )) -ne 0 ]; then
        die "directory is world-writable: $dir (mode $mode)"
    fi
    if [ "$strict" = "strict" ]; then
        local group_digit="${mode: -2:1}"
        group_perm=$(( 8#$group_digit ))
        if [ $(( group_perm & 2 )) -ne 0 ]; then
            die "directory is group-writable: $dir (mode $mode)"
        fi
    fi
}

find_helper_binary() {
    local fixed_bin="$ROOT_DIR/target/release/utun-helper"

    # --as-root (app admin prompt): bundle resource first (H3), then the
    # fixed repo build path; never an environment-supplied binary.
    if [ "$AS_ROOT" -eq 1 ]; then
        if [ -n "$BUNDLE_HELPER" ]; then
            printf '%s\n' "$BUNDLE_HELPER"
            return 0
        fi
        if [ ! -f "$fixed_bin" ] || [ ! -x "$fixed_bin" ]; then
            die "helper binary not found: $fixed_bin. Build it first (cargo build --release --locked --manifest-path utun-proto/Cargo.toml)"
        fi
        printf '%s\n' "$fixed_bin"
        return 0
    fi

    if [ -n "${HELPER_BIN:-}" ]; then
        if [ ! -f "$HELPER_BIN" ] || [ ! -x "$HELPER_BIN" ]; then
            die "HELPER_BIN is not an executable regular file: $HELPER_BIN"
        fi
        printf '%s\n' "$HELPER_BIN"
        return 0
    fi
    if [ -f "$fixed_bin" ] && [ -x "$fixed_bin" ]; then
        printf '%s\n' "$fixed_bin"
        return 0
    fi
    if [ -f "$ROOT_DIR/helper/target/release/amneziars-helper" ] &&
       [ -x "$ROOT_DIR/helper/target/release/amneziars-helper" ]; then
        printf '%s\n' "$ROOT_DIR/helper/target/release/amneziars-helper"
        return 0
    fi
    die "helper binary not found. Build it first (for example: cargo build --release --manifest-path utun-proto/Cargo.toml) or set HELPER_BIN=/path/to/binary"
}

do_install() {
    if [ "$AS_ROOT" -eq 1 ]; then
        require_root_user
    else
        require_normal_user
    fi
    require_base_commands

    local allowed_uid allowed_user src_bin bin_type placeholder_count tmp_plist
    if [ "$AS_ROOT" -eq 1 ]; then
        allowed_uid="$ALLOWED_UID_ARG"
        if [ -z "$allowed_uid" ]; then
            die "--as-root requires --allowed-uid UID"
        fi
        if ! [[ "$allowed_uid" =~ ^[1-9][0-9]*$ ]]; then
            die "invalid --allowed-uid (must be a positive nonzero integer): $allowed_uid"
        fi
        if [ "$allowed_uid" -gt 4294967295 ]; then
            die "invalid --allowed-uid (out of range): $allowed_uid"
        fi
        allowed_user="$(id -un "$allowed_uid" 2>/dev/null || true)"
        if [ -z "$allowed_user" ]; then
            allowed_user="uid $allowed_uid"
        fi
    else
        allowed_uid="$(id -u)"
        allowed_user="$(id -un)"
        if ! [[ "$allowed_uid" =~ ^[1-9][0-9]*$ ]]; then
            die "invalid invoking user uid: $allowed_uid"
        fi
    fi

    if [ ! -f "$PLIST_TEMPLATE" ]; then
        die "plist template missing: $PLIST_TEMPLATE"
    fi
    require_not_symlink "$PLIST_TEMPLATE"

    placeholder_count="$(grep -c "$PLACEHOLDER_ESC" "$PLIST_TEMPLATE" || true)"
    if [ "$placeholder_count" != "1" ]; then
        die "plist template must contain $PLACEHOLDER_ESC exactly once (found $placeholder_count): $PLIST_TEMPLATE"
    fi

    src_bin="$(find_helper_binary)"
    if [ ! -f "$src_bin" ] || [ ! -x "$src_bin" ]; then
        die "helper source is not an executable regular file: $src_bin"
    fi
    bin_type="$(file -b "$src_bin")"
    case "$bin_type" in
        *Mach-O*) ;;
        *) die "helper source is not a Mach-O executable: $src_bin ($bin_type)" ;;
    esac
    case "$bin_type" in
        *arm64*) ;;
        *) printf 'WARNING: helper binary does not report arm64: %s\n' "$bin_type" >&2 ;;
    esac

    # H3 trust chain, re-verified as root immediately before installing:
    # bundle signature (bundle mode only), then sha256 of this script, the
    # helper binary and the plist template against the values the app
    # embedded at build time. Any mismatch fails closed.
    verify_bundle_signature_if_any
    verify_sha256_file "$SCRIPT_PATH" "$EXPECTED_SCRIPT_SHA256" "install script"
    verify_sha256_file "$src_bin" "$EXPECTED_HELPER_SHA256" "helper binary"
    verify_sha256_file "$PLIST_TEMPLATE" "$EXPECTED_PLIST_SHA256" "plist template"

    require_safe_root_dir "/Library/LaunchDaemons" strict
    require_safe_root_dir "/usr/local"
    if [ -e "/usr/local/libexec" ] || [ -L "/usr/local/libexec" ]; then
        require_not_symlink "/usr/local/libexec"
        require_safe_root_dir "/usr/local/libexec" strict
    fi
    require_safe_root_dir "/var/run"
    require_not_symlink "$DEST_BIN"
    require_not_symlink "$DEST_PLIST"
    require_not_symlink "$LOG_FILE"
    if [ -e "$DEST_PLIST" ] && [ ! -f "$DEST_PLIST" ]; then
        die "existing plist path is not a regular file: $DEST_PLIST"
    fi

    # Render plist with the allowed uid, validate XML before touching /Library.
    if [ "$AS_ROOT" -eq 1 ]; then
        TMP_PLIST="$(mktemp /tmp/amneziars-helper.plist.XXXXXX)"
    else
        TMP_PLIST="$(mktemp "${TMPDIR:-/tmp}/amneziars-helper.plist.XXXXXX")"
    fi
    tmp_plist="$TMP_PLIST"
    chmod 0600 "$tmp_plist"
    trap cleanup_tmp_plist EXIT
    sed "s/$PLACEHOLDER_ESC/$allowed_uid/g" "$PLIST_TEMPLATE" > "$tmp_plist"
    if grep -q "$PLACEHOLDER_ESC" "$tmp_plist"; then
        die "failed to substitute ALLOWED_UID placeholder in rendered plist"
    fi
    if ! plutil -lint "$tmp_plist" >/dev/null; then
        die "rendered plist failed plutil -lint"
    fi

    if [ "$AS_ROOT" -eq 1 ]; then
        cat <<EOF
== Install plan (admin / --as-root) ==
  helper source : $src_bin
  helper target : $DEST_BIN  (root:wheel 0755)
  plist target  : $DEST_PLIST  (root:wheel 0644)
  log file      : $LOG_FILE  (root:wheel 0640)
  label         : $LABEL
  allowed uid   : $allowed_uid ($allowed_user)
  socket        : $SOCKET  (created by helper; /var/run is root-owned)

Steps (running as root; no sudo is called):
  1. Stop any existing system/$LABEL service
  2. Create /usr/local/libexec (root:wheel 0755) if needed
  3. Install the helper binary and rendered plist with root:wheel modes
  4. Create/chown/chmod the log file
  5. launchctl bootstrap system $DEST_PLIST
     (falls back to legacy launchctl load -w if bootstrap fails, then kickstart)
No sudoers/NOPASSWD entry is created. No world-writable paths are used.
This is the plist-based LaunchDaemon fallback (macOS 12+); SMAppService is
documented as future packaging for a signed/notarized app bundle.
EOF
    else
        cat <<EOF
== Install plan ==
  helper source : $src_bin
  helper target : $DEST_BIN  (root:wheel 0755)
  plist target  : $DEST_PLIST  (root:wheel 0644)
  log file      : $LOG_FILE  (root:wheel 0640)
  label         : $LABEL
  allowed uid   : $allowed_uid ($allowed_user)
  socket        : $SOCKET  (created by helper; /var/run is root-owned)

Steps (each privileged step uses sudo and may prompt for your password):
  1. Stop any existing system/$LABEL service
  2. Create /usr/local/libexec (root:wheel 0755) if needed
  3. Install the helper binary and rendered plist with root:wheel modes
  4. Create/chown/chmod the log file
  5. launchctl bootstrap system $DEST_PLIST
     (falls back to legacy launchctl load -w if bootstrap fails, then kickstart)
No sudoers/NOPASSWD entry is created. No world-writable paths are used.
This is the plist-based LaunchDaemon fallback (macOS 12+); SMAppService is
documented as future packaging for a signed/notarized app bundle.
EOF
    fi

    if [ "$AS_ROOT" -eq 1 ]; then
        printf '\nInstalling as root (--as-root); no sudo will be called.\n'
    else
        printf '\nAdministrator password may be requested by sudo now.\n'
        sudo -v
    fi

    printf '== Stopping existing service (if loaded) ==\n'
    run_priv /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true

    printf '== Installing helper binary and plist ==\n'
    run_priv /usr/bin/install -d -o root -g wheel -m 0755 /usr/local/libexec
    run_priv /usr/bin/install -o root -g wheel -m 0755 "$src_bin" "$DEST_BIN"
    run_priv /usr/bin/install -o root -g wheel -m 0644 "$tmp_plist" "$DEST_PLIST"

    printf '== Preparing log file ==\n'
    if [ ! -e "$LOG_FILE" ]; then
        run_priv /usr/bin/install -o root -g wheel -m 0640 /dev/null "$LOG_FILE"
    else
        run_priv /usr/sbin/chown root:wheel "$LOG_FILE"
        run_priv /bin/chmod 0640 "$LOG_FILE"
    fi

    printf '== Bootstrapping LaunchDaemon ==\n'
    local loaded=0
    if run_priv /bin/launchctl bootstrap system "$DEST_PLIST"; then
        loaded=1
    else
        printf 'bootstrap failed; trying legacy launchctl load -w ...\n' >&2
        if run_priv /bin/launchctl load -w "$DEST_PLIST"; then
            loaded=1
        fi
    fi
    if [ "$loaded" -ne 1 ]; then
        printf 'ERROR: launchctl could not load %s.\n' "$DEST_PLIST" >&2
        printf 'Inspect the error above, then run: %s --uninstall\n' "$0" >&2
        exit 1
    fi
    if ! run_priv /bin/launchctl kickstart -k "system/$LABEL"; then
        printf 'WARNING: launchctl kickstart failed for system/%s; the service was loaded and may start on its own.\n' "$LABEL" >&2
    fi

    # Give the helper a brief moment to create its socket; fail if it never
    # appears (launchd KeepAlive would otherwise restart a broken helper forever).
    local i socket_ready=0
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do
        if [ -S "$SOCKET" ]; then
            socket_ready=1
            break
        fi
        sleep 0.2
    done
    if [ "$socket_ready" -ne 1 ]; then
        printf 'ERROR: helper installed but socket %s did not appear within 5s.\n' "$SOCKET" >&2
        printf 'Recent log (%s):\n' "$LOG_FILE" >&2
        tail -n 20 "$LOG_FILE" 2>/dev/null >&2 || true
        printf 'Run: launchctl print system/%s  and then %s --uninstall\n' "$LABEL" "$0" >&2
        exit 1
    fi

    cat <<EOF

== Installed ==
Service: $LABEL

Use the app (recommended):
  1. cargo build --release --manifest-path utun-proto/Cargo.toml   (if not built)
  2. ./app/make-app.sh
  3. open AmneziaRust.app
  4. Click the menu bar icon: "Install Helper (admin)..." (once), then
     "Import .conf...", choose a profile, and "Connect".
  5. "Disconnect" or "Quit" stops the tunnel and restores routes/DNS.

The helper is now listening on $SOCKET for uid $allowed_uid only.

Verify (read-only):
  launchctl print system/$LABEL
  ls -l $SOCKET          # expect 0600, owner = allowed uid
  sudo tail -n 50 $LOG_FILE

Optional CLI diagnostics (target/release/utun-ctl):
  target/release/utun-ctl ping
  target/release/utun-ctl status
  target/release/utun-ctl stats

Uninstall:
  scripts/install-helper.sh --uninstall
EOF
}

do_uninstall() {
    require_normal_user
    require_base_commands

    cat <<EOF
== Uninstall plan ==
  1. sudo launchctl bootout system/$LABEL (and legacy unload fallback)
  2. Remove fixed installed paths:
       $DEST_BIN
       $DEST_PLIST
       $SOCKET (only if it is a socket)
       $LOG_FILE
No other files or directories are removed (/usr/local/libexec is kept).

Administrator password may be requested by sudo now.
EOF
    sudo -v

    printf '== Stopping service ==\n'
    sudo /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
    if [ -f "$DEST_PLIST" ]; then
        sudo /bin/launchctl unload -w "$DEST_PLIST" >/dev/null 2>&1 || true
    fi

    printf '== Removing installed fixed files ==\n'
    if [ -e "$DEST_BIN" ] || [ -L "$DEST_BIN" ]; then
        sudo /bin/rm -f "$DEST_BIN"
    fi
    if [ -e "$DEST_PLIST" ] || [ -L "$DEST_PLIST" ]; then
        sudo /bin/rm -f "$DEST_PLIST"
    fi
    if [ -S "$SOCKET" ]; then
        sudo /bin/rm -f "$SOCKET"
    fi
    if [ -e "$LOG_FILE" ] || [ -L "$LOG_FILE" ]; then
        sudo /bin/rm -f "$LOG_FILE"
    fi

    cat <<EOF

== Uninstalled ==
Removed service $LABEL and fixed helper files.
In AmneziaRust.app, "Install Helper (admin)..." will install it again if needed.
Check (read-only): launchctl print system/$LABEL (expected: not found)
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --as-root)
            AS_ROOT=1
            shift
            ;;
        --allowed-uid)
            if [ "$#" -lt 2 ]; then
                die "--allowed-uid requires a numeric UID argument"
            fi
            ALLOWED_UID_ARG="$2"
            shift 2
            ;;
        --expected-script-sha256)
            if [ "$#" -lt 2 ]; then
                die "--expected-script-sha256 requires a value"
            fi
            EXPECTED_SCRIPT_SHA256="$2"
            shift 2
            ;;
        --expected-helper-sha256)
            if [ "$#" -lt 2 ]; then
                die "--expected-helper-sha256 requires a value"
            fi
            EXPECTED_HELPER_SHA256="$2"
            shift 2
            ;;
        --expected-plist-sha256)
            if [ "$#" -lt 2 ]; then
                die "--expected-plist-sha256 requires a value"
            fi
            EXPECTED_PLIST_SHA256="$2"
            shift 2
            ;;
        --uninstall)
            if [ "$#" -ne 1 ] || [ "$AS_ROOT" -ne 0 ] || [ -n "$ALLOWED_UID_ARG" ]; then
                usage >&2
                exit 2
            fi
            do_uninstall
            exit 0
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

if [ "$AS_ROOT" -eq 1 ]; then
    do_install
else
    if [ -n "$ALLOWED_UID_ARG" ]; then
        die "--allowed-uid is only valid together with --as-root"
    fi
    do_install
fi
