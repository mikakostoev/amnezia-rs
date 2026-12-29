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

cargo build --release --manifest-path app/Cargo.toml
cargo build --release --manifest-path utun-proto/Cargo.toml

APP="AmneziaRust.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp app/target/release/amnezia-menubar "$APP/Contents/MacOS/amnezia-menubar"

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
