#!/bin/bash
# AmneziaRust one-command installer (macOS).
#
# Usage (H3: pinned to a specific commit, not a moving branch):
#   curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash
#   ./scripts/install.sh [--dir PATH] [--no-helper] [--no-open] [--uninstall]
#
# Environment:
#   AMNEZIARS_REPO       GitHub "owner/repo" (default: mikakostoev/amnezia-rs)
#   AMNEZIARS_REF        commit/tag to download (default: PINNED_COMMIT below;
#                        AMNEZIARS_BRANCH is accepted as a legacy alias)
#   AMNEZIARS_ARCHIVE_SHA256  expected sha256 of the downloaded archive.
#                        Required for any non-default ref/URL unless
#                        AMNEZIARS_ALLOW_UNPINNED=1 is set explicitly.
#   AMNEZIARS_ALLOW_UNPINNED=1  accept an unverified archive (loud warning)
#   AMNEZIARS_ARCHIVE_URL override source tarball URL (for mirrors/tests)
#   AMNEZIARS_INSTALL_DIR install directory (default: ~/Applications/AmneziaRust)
#   AMNEZIARS_SIGN_IDENTITY / AMNEZIARS_SIGN_ADHOC  forwarded to app/make-app.sh
#
# Release checklist: when cutting a release, update PINNED_COMMIT and
# PINNED_ARCHIVE_SHA256 below (sha256 of
# https://github.com/<repo>/archive/<commit>.tar.gz) in the same commit.
#
# The script never reads, prints, copies or stores .conf files or keys.
# It never uses sudo itself; helper installation uses scripts/install-helper.sh
# with interactive administrator approval.
set -euo pipefail

REPO="${AMNEZIARS_REPO:-mikakostoev/amnezia-rs}"
# H3 pin: exact commit + archive sha256. The default remote install
# downloads this commit's archive and refuses it on checksum mismatch.
PINNED_COMMIT="23b6d44a926c5200bd360c9c6d95bcd6e67098f2"
PINNED_ARCHIVE_SHA256="afab439d8974d528e700ba7ad82a36e6fdf7881898e3054ae0920e21f1613346"
REF="${AMNEZIARS_REF:-${AMNEZIARS_BRANCH:-$PINNED_COMMIT}}"
INSTALL_DIR="${AMNEZIARS_INSTALL_DIR:-$HOME/Applications/AmneziaRust}"
DO_HELPER=1
DO_OPEN=1
UNINSTALL=0

usage() {
    cat <<EOF
Usage: install.sh [options]

Options:
  --dir PATH       Install directory (default: ~/Applications/AmneziaRust)
  --no-helper      Build the app but skip root helper installation
  --no-open        Do not open the app at the end
  --uninstall      Stop/remove the helper and remove the install directory
  -h, --help       Show this help

One-command install (pinned commit):
  curl -fsSL https://raw.githubusercontent.com/${REPO}/${PINNED_COMMIT}/scripts/install.sh | bash
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)
            [ "$#" -ge 2 ] || die "--dir requires a path"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --no-helper)
            DO_HELPER=0
            shift
            ;;
        --no-open)
            DO_OPEN=0
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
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

[ -n "$INSTALL_DIR" ] || die "install directory is empty"
case "$INSTALL_DIR" in
    /|/System|/Library|/usr|/bin|/sbin|/Applications|"$HOME")
        die "refusing unsafe install directory: $INSTALL_DIR"
        ;;
esac

if [ "$UNINSTALL" -eq 1 ]; then
    echo "== AmneziaRust uninstall =="
    if [ -f "$INSTALL_DIR/scripts/install-helper.sh" ]; then
        ( cd "$INSTALL_DIR" && bash scripts/install-helper.sh --uninstall )
    else
        echo "Helper uninstall script not found in $INSTALL_DIR; removing only the install directory."
    fi
    rm -rf -- "$INSTALL_DIR"
    echo
    echo "Removed $INSTALL_DIR."
    echo "Imported profiles remain in Keychain (service dev.amneziars.menubar.profiles.v2);"
    echo "preferences remain in ~/Library/Application Support/AmneziaRust/. Delete them manually if desired."
    exit 0
fi

[ "$(uname -s)" = "Darwin" ] || die "AmneziaRust requires macOS (Darwin)."
ARCH="$(uname -m)"
case "$ARCH" in
    arm64) ;;
    x86_64) echo "warning: Apple Silicon arm64 is the primary supported platform; trying $ARCH anyway." >&2 ;;
    *) die "unsupported CPU architecture: $ARCH" ;;
esac

if ! xcode-select -p >/dev/null 2>&1; then
    die "Xcode Command Line Tools are required. Run: xcode-select --install"
fi

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
command -v shasum >/dev/null 2>&1 || die "shasum is required"

export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
    echo "== Installing Rust toolchain (rustup, minimal profile) =="
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
fi
command -v cargo >/dev/null 2>&1 || die "cargo is still not available after rustup install; open a new terminal and retry"

# Running app from the destination would be overwritten mid-build; ask user to quit it.
if pgrep -f "$INSTALL_DIR/AmneziaRust.app/Contents/MacOS/amnezia-menubar" >/dev/null 2>&1; then
    die "AmneziaRust is running from $INSTALL_DIR. Quit it from the menu bar (Quit) and run this installer again."
fi

# Find source: local checkout when this script is run from a file, otherwise
# download the GitHub branch tarball.
LOCAL_ROOT=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]:-}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    CANDIDATE="$(cd "$SCRIPT_DIR/.." && pwd)"
    if [ -f "$CANDIDATE/app/make-app.sh" ] && [ -f "$CANDIDATE/utun-proto/Cargo.toml" ]; then
        LOCAL_ROOT="$CANDIDATE"
    fi
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/amneziars-install.XXXXXX")"
cleanup() { rm -rf -- "$STAGE"; }
trap cleanup EXIT

if [ -n "$LOCAL_ROOT" ]; then
    echo "== Source: local checkout $LOCAL_ROOT =="
    SRC="$LOCAL_ROOT"
else
    echo "== Downloading $REPO ($REF) =="
    URL="${AMNEZIARS_ARCHIVE_URL:-https://github.com/${REPO}/archive/${REF}.tar.gz}"
    curl -fsSL "$URL" -o "$STAGE/repo.tar.gz" || die "download failed: $URL"
    # H3: verify the archive before extracting or building anything.
    EXPECTED_SHA256="${AMNEZIARS_ARCHIVE_SHA256:-}"
    if [ -z "$EXPECTED_SHA256" ] && [ -z "${AMNEZIARS_ARCHIVE_URL:-}" ] && [ "$REF" = "$PINNED_COMMIT" ]; then
        EXPECTED_SHA256="$PINNED_ARCHIVE_SHA256"
    fi
    if [ -n "$EXPECTED_SHA256" ]; then
        ACTUAL_SHA256="$(shasum -a 256 "$STAGE/repo.tar.gz")"
        ACTUAL_SHA256="${ACTUAL_SHA256%% *}"
        if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
            die "archive sha256 mismatch: expected $EXPECTED_SHA256, got $ACTUAL_SHA256 - refusing to install"
        fi
        echo "Archive sha256 verified: $ACTUAL_SHA256"
    elif [ "${AMNEZIARS_ALLOW_UNPINNED:-0}" = "1" ]; then
        echo "WARNING: installing UNVERIFIED archive (AMNEZIARS_ALLOW_UNPINNED=1): $URL" >&2
    else
        die "refusing unverified download: set AMNEZIARS_ARCHIVE_SHA256=<sha256 of $URL> or use the default pinned ref"
    fi
    mkdir -p "$STAGE/extract"
    tar -xzf "$STAGE/repo.tar.gz" -C "$STAGE/extract"
    SRC="$(find "$STAGE/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    [ -n "$SRC" ] && [ -f "$SRC/app/make-app.sh" ] || die "downloaded archive does not look like AmneziaRust"
fi

# Copy only source files into a staging tree, excluding build artifacts, VCS
# data and any local profile files (never copy .conf contents anywhere).
mkdir -p "$STAGE/tree"
tar -C "$SRC" -cf - \
    --exclude='.git' \
    --exclude='target' \
    --exclude='./target' \
    --exclude='AmneziaRust.app' \
    --exclude='.DS_Store' \
    --exclude='*.log' \
    --exclude='*.conf' \
    --exclude='*.key' \
    . | tar -C "$STAGE/tree" -xf -

mkdir -p "$(dirname "$INSTALL_DIR")"
rm -rf -- "$INSTALL_DIR"
mv "$STAGE/tree" "$INSTALL_DIR"
echo "== Installed source to $INSTALL_DIR =="

echo "== Building app and helper (release) =="
( cd "$INSTALL_DIR" && ./app/make-app.sh )

HELPER_INSTALLED=0
if [ "$DO_HELPER" -eq 1 ]; then
    if [ -r /dev/tty ]; then
        echo "== Installing root helper (you will be asked for your Mac password once) =="
        if ( cd "$INSTALL_DIR" && ./scripts/install-helper.sh ); then
            HELPER_INSTALLED=1
        else
            echo "warning: helper installation did not complete." >&2
            echo "         Open the app and click 'Install Helper (admin)...' to finish." >&2
        fi
    else
        echo "warning: no interactive terminal; skipping helper installation." >&2
        echo "         Open the app and click 'Install Helper (admin)...' to finish." >&2
    fi
fi

echo
if [ "$HELPER_INSTALLED" -eq 1 ]; then
    echo "== AmneziaRust is installed and the helper is running =="
else
    echo "== AmneziaRust is installed =="
fi
echo "App: $INSTALL_DIR/AmneziaRust.app"
echo
echo "Next:"
echo "  1. Click the AWG menu bar icon."
echo "  2. Import .conf... and choose your Amnezia Premium configuration."
echo "  3. Press Connect."
echo
echo "Uninstall:"
echo "  curl -fsSL https://raw.githubusercontent.com/${REPO}/${PINNED_COMMIT}/scripts/install.sh | bash -s -- --uninstall"

if [ "$DO_OPEN" -eq 1 ] && [ -d "$INSTALL_DIR/AmneziaRust.app" ]; then
    open "$INSTALL_DIR/AmneziaRust.app" || true
fi
