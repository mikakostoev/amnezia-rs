#!/bin/sh
# Build AmneziaRust.app (menu bar helper client) and the root helper binary.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# Stable signing identity: the Keychain ACL pins this app's designated
# requirement (bundle identifier + code-signing certificate), so rebuilds
# signed with the same identity keep access without Keychain prompts. Ad-hoc
# signing (`-`) makes the requirement a cdhash that changes every build, so
# macOS may ask for Keychain access again after an update.
#
# Identity selection:
#   1. AMNEZIARS_SIGN_IDENTITY (name or SHA-1) if set (must be valid);
#   2. otherwise the first valid "Apple Development" identity in the login
#      Keychain;
#   3. otherwise ad-hoc with a warning (until the app is rebuilt, or the
#      identity changes). Set AMNEZIARS_SIGN_ADHOC=1 to force ad-hoc, or
#      AMNEZIARS_SIGN_STRICT=1 to fail instead of falling back.
SIGN_IDENTITY="${AMNEZIARS_SIGN_IDENTITY:-}"
SIGN_ADHOC=0
IDENTITIES=$(security find-identity -v -p codesigning 2>/dev/null || true)

if [ "${AMNEZIARS_SIGN_ADHOC:-0}" = "1" ]; then
    SIGN_ADHOC=1
    echo "warning: AMNEZIARS_SIGN_ADHOC=1 is for development only; ad-hoc signing" >&2
    echo "         changes the Keychain designated requirement on every rebuild." >&2
else
    if [ -z "$SIGN_IDENTITY" ]; then
        SIGN_IDENTITY=$(printf '%s\n' "$IDENTITIES" | sed -n 's/.*"\(Apple Development: .*\)".*/\1/p' | head -n 1)
    fi
    if [ -z "$SIGN_IDENTITY" ] || ! printf '%s\n' "$IDENTITIES" | grep -Fq "$SIGN_IDENTITY"; then
        if [ -n "${AMNEZIARS_SIGN_IDENTITY:-}" ] || [ "${AMNEZIARS_SIGN_STRICT:-0}" = "1" ]; then
            echo "error: valid codesigning identity not found: ${SIGN_IDENTITY:-<none>}" >&2
            echo "       Unlock the login Keychain or set AMNEZIARS_SIGN_IDENTITY to a" >&2
            echo "       valid identity name or SHA-1 hash from:" >&2
            echo "         security find-identity -v -p codesigning" >&2
            exit 1
        fi
        SIGN_ADHOC=1
        echo "warning: no valid Apple Development identity found; signing ad-hoc." >&2
        echo "         The app works, but macOS may ask for Keychain access after" >&2
        echo "         a rebuild/update. See docs/KEYCHAIN.md." >&2
    else
        echo "Signing identity: $SIGN_IDENTITY"
    fi
fi

# H3 trust chain: build the helper first, hash the exact install inputs,
# and embed those sha256 values into the app binary at compile time
# (AMNEZIARS_*_SHA256 env -> option_env! in app/src/main.rs). The app
# refuses to run its installer when a bundled resource does not match,
# and the root install script re-verifies as root. --locked keeps the
# build on the committed Cargo.lock.
cargo build --release --locked --manifest-path utun-proto/Cargo.toml

sha256_of() {
    shasum -a 256 "$1" | cut -d' ' -f1
}
INSTALL_SCRIPT_SHA256=$(sha256_of scripts/install-helper.sh)
HELPER_BINARY_SHA256=$(sha256_of target/release/utun-helper)
HELPER_PLIST_SHA256=$(sha256_of helper/launchd/dev.amneziars.helper.plist)
echo "Install trust hashes: script=$INSTALL_SCRIPT_SHA256 helper=$HELPER_BINARY_SHA256 plist=$HELPER_PLIST_SHA256"

export AMNEZIARS_INSTALL_SCRIPT_SHA256="$INSTALL_SCRIPT_SHA256"
export AMNEZIARS_HELPER_BINARY_SHA256="$HELPER_BINARY_SHA256"
export AMNEZIARS_HELPER_PLIST_SHA256="$HELPER_PLIST_SHA256"
cargo build --release --locked --manifest-path app/Cargo.toml

APP="AmneziaRust.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/amnezia-menubar "$APP/Contents/MacOS/amnezia-menubar"
# Canonical CLI-first binary (docs/CLI.md); same library, no engine.
cp target/release/amnezia "$APP/Contents/MacOS/amnezia"
chmod 0755 "$APP/Contents/MacOS/amnezia"
# H3: ship the installer inputs INSIDE the signed bundle instead of
# running a script from the user-writable repo tree at ~/Applications.
cp scripts/install-helper.sh "$APP/Contents/Resources/install-helper.sh"
cp target/release/utun-helper "$APP/Contents/Resources/utun-helper"
cp helper/launchd/dev.amneziars.helper.plist "$APP/Contents/Resources/dev.amneziars.helper.plist"
chmod 0755 "$APP/Contents/Resources/install-helper.sh" "$APP/Contents/Resources/utun-helper"
chmod 0644 "$APP/Contents/Resources/dev.amneziars.helper.plist"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>AmneziaRust</string>
    <key>CFBundleDisplayName</key>
    <string>AmneziaRust</string>
    <key>CFBundleIdentifier</key>
    <string>dev.amneziars.menubar</string>
    <key>CFBundleExecutable</key>
    <string>amnezia-menubar</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

sign_code() {
    if [ "$SIGN_ADHOC" = "1" ]; then
        codesign --force --sign - "$1"
    else
        codesign --force --timestamp=none --sign "$SIGN_IDENTITY" "$1"
    fi
}

# No --deep: sign nested code first if any exists, then the app bundle.
# There are currently no nested bundles/frameworks/dylibs in the app.
NESTED_CODE=$(find "$APP/Contents" -type d \( -name '*.app' -o -name '*.framework' -o -name '*.bundle' -o -name '*.xpc' \) -o -type f -name '*.dylib' 2>/dev/null || true)
if [ -n "$NESTED_CODE" ]; then
    printf '%s\n' "$NESTED_CODE" | while IFS= read -r nested; do
        [ -n "$nested" ] && sign_code "$nested"
    done
fi

# Sign the nested helper binary explicitly; the script/plist resources
# are sealed by the app bundle signature below.
sign_code "$APP/Contents/Resources/utun-helper"
# The CLI binary lives in MacOS/ alongside the menu bar app; sign it
# explicitly so it is valid standalone (e.g. symlinked into PATH).
sign_code "$APP/Contents/MacOS/amnezia"

sign_code "$APP"
codesign --verify --strict "$APP"

if [ "$SIGN_ADHOC" != "1" ]; then
    REQUIREMENT=$(codesign -d -r - "$APP" 2>&1)
    printf '%s\n' "$REQUIREMENT"
    if printf '%s\n' "$REQUIREMENT" | grep -q 'cdhash'; then
        echo "error: ad-hoc/cdhash designated requirement; refusing build" >&2
        exit 1
    fi
fi

echo "Done: $APP"
echo "Run:  open $APP"
