#!/bin/bash
# Static, unprivileged check: suspicious secret-logging / secret-literal patterns.
#
# It scans new Rust/helper/script/plist sources only when present. It NEVER
# reads any .conf file and never prints matching line contents (only file:line
# and the rule name), so a real secret cannot leak through this check.
#
# Scope:
#   app/, helper/, utun-proto/, core/, client/  *.rs (skips target/ and tests/fixtures)
#   scripts/*.sh, app/**/*.sh, helper/**/*.sh    shell scripts
#   app/**/*.plist, helper/launchd/*.plist       plist files
#
# Exit 0 when clean, 1 when a suspicious pattern is found.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# Logging/print calls that mention secret key names or raw config buffers.
LOG_PATTERN='(println!|eprintln!|print!|log::(trace|debug|info|warn|error)!|tracing::(trace|debug|info|warn|error)!|dbg!).*(PrivateKey|PresharedKey|HeaderProtectionKey|private_key|preshared_key|header_protection_key|raw_config|config_text|config_bytes|config_contents)'
# Literal key assignment with an actual base64-like value (never expected in
# source/scripts). Format placeholders such as `PrivateKey = {}` are ignored.
SECRET_ASSIGN_PATTERN='(PrivateKey|PresharedKey|HeaderProtectionKey)[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{20,}={0,2}'

FAIL=0
SCANNED=0

report_hits() {
    local rule="$1"
    local file="$2"
    local pattern="$3"
    local lines
    lines="$(grep -nE "$pattern" "$file" 2>/dev/null | cut -d: -f1 | tr '\n' ',' | sed 's/,$//' || true)"
    if [ -n "$lines" ]; then
        printf 'FAIL [%s] %s:%s\n' "$rule" "$file" "$lines" >&2
        FAIL=1
    fi
}

scan_rust_file() {
    local file="$1"
    SCANNED=$((SCANNED + 1))
    report_hits "secret-in-log-call" "$file" "$LOG_PATTERN"
    report_hits "secret-key-literal" "$file" "$SECRET_ASSIGN_PATTERN"
}

scan_text_file() {
    local file="$1"
    SCANNED=$((SCANNED + 1))
    report_hits "secret-key-literal" "$file" "$SECRET_ASSIGN_PATTERN"
}

for crate in app utun-proto core client helper; do
    crate_dir="$ROOT_DIR/$crate"
    if [ ! -d "$crate_dir" ]; then
        printf 'SKIP: %s/ not present\n' "$crate"
        continue
    fi
    while IFS= read -r -d '' file; do
        scan_rust_file "$file"
    done < <(find "$crate_dir" \
        \( -type d \( -name target -o -name .git -o -name fixtures -o -name tests \) -prune \) -o \
        \( -type f -name '*.rs' -print0 \))
    while IFS= read -r -d '' file; do
        if [ "$file" = "$SCRIPT_DIR/check_no_secrets.sh" ]; then
            continue
        fi
        scan_text_file "$file"
    done < <(find "$crate_dir" \
        \( -type d \( -name target -o -name .git \) -prune \) -o \
        \( -type f \( -name '*.sh' -o -name '*.plist' \) -print0 \))
done

while IFS= read -r -d '' file; do
    if [ "$file" = "$SCRIPT_DIR/check_no_secrets.sh" ]; then
        continue
    fi
    scan_text_file "$file"
done < <(find "$SCRIPT_DIR" -maxdepth 1 -type f -name '*.sh' -print0)

# Name-only check: no unexpected .conf files in scripts/ or helper/ (we never
# open them, so a real config would still not be read/printed).
while IFS= read -r -d '' file; do
    printf 'FAIL [conf-in-new-dirs] %s\n' "$file" >&2
    FAIL=1
done < <(find "$SCRIPT_DIR" "$ROOT_DIR/helper" -type f -name '*.conf' -print0 2>/dev/null || true)

if [ "$FAIL" -ne 0 ]; then
    printf 'check_no_secrets: FAILED (scanned %d files; review findings above)\n' "$SCANNED" >&2
    exit 1
fi
printf 'check_no_secrets: OK (scanned %d files; no suspicious secret-logging patterns)\n' "$SCANNED"
