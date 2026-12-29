#!/bin/bash
# One-command live utun prototype test.
#
# OWNER-RUN ONLY: this script invokes sudo interactively for the owner.
# Agents must never run it. It changes system routes/DNS through the helper
# while it is running and expects the helper to restore them on Ctrl-C.
#
# It never reads, copies, stores or prints the config file contents: the
# config path is only validated with filesystem metadata and passed as an
# argument to the helper.
#
# Usage:
#   scripts/run-utun-proto.sh /path/to/premium.conf
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PROTO_DIR="$ROOT_DIR/utun-proto"
HELPER_BIN="$PROTO_DIR/target/release/utun-helper"

usage() {
    printf 'Usage: %s <path-to-amneziawg.conf>\n' "${0##*/}" >&2
    printf '\n' >&2
    printf 'Builds utun-proto in release mode, then runs the helper as root:\n' >&2
    printf '  sudo ./utun-proto/target/release/utun-helper run <config>\n' >&2
    printf '\n' >&2
    printf 'The script only checks the config path (exists, readable, non-empty)\n' >&2
    printf 'and never prints or stores its contents. Ctrl-C stops the helper and\n' >&2
    printf 'should restore the network. Do not run this script with sudo; it asks\n' >&2
    printf 'for sudo itself.\n' >&2
}

if [ "$#" -ne 1 ]; then
    usage
    exit 2
fi
case "$1" in
    -h|--help)
        usage
        exit 0
        ;;
esac

if [ "$(uname -s)" != "Darwin" ]; then
    printf 'ERROR: this prototype needs macOS (Darwin); found %s.\n' "$(uname -s)" >&2
    exit 2
fi

if [ "$(id -u)" -eq 0 ]; then
    printf 'ERROR: do not run this script as root or via sudo.\n' >&2
    printf 'Run it as your normal macOS user; it calls sudo for the helper itself.\n' >&2
    exit 2
fi

CONF_ARG="$1"
if [ ! -e "$CONF_ARG" ]; then
    printf 'ERROR: config path does not exist: %s\n' "$CONF_ARG" >&2
    exit 2
fi
if [ ! -f "$CONF_ARG" ]; then
    printf 'ERROR: config path is not a regular file: %s\n' "$CONF_ARG" >&2
    exit 2
fi
if [ ! -r "$CONF_ARG" ]; then
    printf 'ERROR: config path is not readable by your user: %s\n' "$CONF_ARG" >&2
    exit 2
fi
if [ ! -s "$CONF_ARG" ]; then
    printf 'ERROR: config file is empty: %s\n' "$CONF_ARG" >&2
    exit 2
fi

# Make the path absolute without reading the file contents.
CONF_DIR="$(cd "$(dirname "$CONF_ARG")" && pwd)"
CONF_PATH="$CONF_DIR/$(basename "$CONF_ARG")"

if [ ! -f "$PROTO_DIR/Cargo.toml" ]; then
    printf 'ERROR: missing %s/Cargo.toml\n' "$PROTO_DIR" >&2
    printf 'The utun-proto crate is not present/merged yet. Nothing was built or run.\n' >&2
    exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
    printf 'ERROR: cargo not found in PATH. Install Rust first.\n' >&2
    exit 1
fi

if [ "$(uname -m)" != "arm64" ]; then
    printf 'WARNING: this prototype was written for macOS arm64; detected %s.\n' "$(uname -m)" >&2
fi

printf '== Building utun-proto (release) ==\n'
cargo build --release --manifest-path "$PROTO_DIR/Cargo.toml"

if [ ! -x "$HELPER_BIN" ]; then
    printf 'ERROR: expected helper binary not found or not executable:\n  %s\n' "$HELPER_BIN" >&2
    exit 1
fi

cat <<EOF
== What will happen ==
1. The script will run: sudo ./utun-proto/target/release/utun-helper run <your config>
   sudo will prompt for your password in this terminal. Nothing is installed
   permanently and no background service is created.
2. The helper runs as root for this one test, creates a utun interface, applies
   temporary routes/DNS through the vendored AmneziaWG engine, and carries
   traffic for the whole Mac until it exits.
3. Your config path is passed to the helper as a path argument only. This
   script never reads, copies, stores or prints the config contents, and the
   helper must not log keys or config contents either.
4. Keep this terminal open. Press Ctrl-C to stop the helper. It should remove
   its routes, DNS settings and utun interface before exiting.
5. Test from a SECOND terminal while it runs:
     curl --noproxy '*' https://ifconfig.me
     ping -c 3 1.1.1.1
     scutil --dns | head -n 20
   After Ctrl-C verify the original network is back (see printed steps).

Config path: $CONF_PATH
EOF

cd "$ROOT_DIR"
set +e
sudo ./utun-proto/target/release/utun-helper run "$CONF_PATH"
RUN_STATUS=$?
set -e

cat <<'EOF'

== After exit: restore / verify ==
The helper should have removed its routes, DNS settings and utun interface on
exit (including Ctrl-C). Verify from this or another terminal:

  curl --noproxy '*' https://ifconfig.me      # should show your normal IP again
  route -n get default                        # should use your normal interface
  ifconfig -l | tr ' ' '\n' | grep '^utun'    # no leftover utun from this run
  scutil --dns | head -n 20                   # normal resolver list

If networking is still broken after a hard kill (for example kill -9 or a
crash), do not run ad-hoc route commands: restart the Mac to clear kernel
routes/DNS state, then rerun this script to see whether the helper recovers.
EOF

exit "$RUN_STATUS"
