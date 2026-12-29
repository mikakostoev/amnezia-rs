#!/bin/bash
# Read-only tunnel verification: prints where traffic goes right now.
#
# ALWAYS read-only: no sudo, no proxy/route changes, no files written,
# no extension activation. Every section is a probe; a failed probe is
# reported in place and does not abort the rest of the report.
#
# Usage:
#   scripts/verify_tunnel.sh
#       Baseline snapshot (run with VPN/proxy tunnel OFF): external IP,
#       default route, utun interfaces, system SOCKS proxy, port 10808.
#
#   scripts/verify_tunnel.sh --expect-vpn [--baseline <IP>]
#       Same snapshot, then compares the current external IP with the
#       direct baseline and warns if they are the same (traffic is not
#       going through the VPN). Baseline comes from, in order:
#         --baseline <IP> | $BASELINE_IP | --baseline-file <path> |
#         $BASELINE_FILE  | scripts/.vpn-baseline (if present)
#       This script never writes the baseline file. To create one, run
#       WITHOUT the VPN and save the printed External IP by hand, e.g.:
#         curl -s --noproxy '*' https://api.ipify.org > scripts/.vpn-baseline
#       Exits 1 under --expect-vpn if the check cannot pass (no current
#       IP, no baseline, or current IP == baseline); 0 otherwise.
set -uo pipefail

EXPECT_VPN=0
BASELINE_IP="${BASELINE_IP:-}"
BASELINE_SOURCE=""
BASELINE_FILE="${BASELINE_FILE:-}"

usage() {
    echo "Usage: $0 [--expect-vpn] [--baseline <IP>] [--baseline-file <path>]" >&2
    echo "Read-only. No changes to proxies, routes, extensions or files." >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --expect-vpn)
            EXPECT_VPN=1
            shift
            ;;
        --baseline)
            if [ $# -lt 2 ]; then
                echo "ERROR: --baseline needs an IP argument" >&2
                usage
                exit 2
            fi
            BASELINE_IP="$2"
            BASELINE_SOURCE="--baseline"
            shift 2
            ;;
        --baseline-file)
            if [ $# -lt 2 ]; then
                echo "ERROR: --baseline-file needs a path argument" >&2
                usage
                exit 2
            fi
            BASELINE_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "$BASELINE_FILE" ]; then
    BASELINE_FILE="${SCRIPT_DIR}/scripts/.vpn-baseline"
fi
if [ -z "$BASELINE_IP" ] && [ -f "$BASELINE_FILE" ]; then
    BASELINE_IP="$(head -n 1 "$BASELINE_FILE" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "$BASELINE_IP" ]; then
        BASELINE_SOURCE="$BASELINE_FILE"
    fi
fi

STATUS=0

echo "== External IP (current path) =="
# --noproxy '*' keeps any ambient curl proxy env out of this one probe;
# a real system tunnel still applies, which is exactly the point.
CURRENT_IP="$(curl -s --noproxy '*' --max-time 15 https://api.ipify.org 2>/dev/null || true)"
if [ -n "$CURRENT_IP" ]; then
    echo "$CURRENT_IP"
else
    echo "(failed: curl -s --noproxy '*' https://api.ipify.org)"
    CURRENT_IP="$(curl -s --noproxy '*' --max-time 15 https://ifconfig.me 2>/dev/null || true)"
    if [ -n "$CURRENT_IP" ]; then
        echo "$CURRENT_IP   (via fallback https://ifconfig.me)"
    else
        echo "(fallback https://ifconfig.me also failed; network unreachable?)"
    fi
fi

echo ""
echo "== Default route =="
ROUTE_OUT="$(route -n get default 2>/dev/null || true)"
IFACE="$(printf '%s\n' "$ROUTE_OUT" | awk '/interface:/{print $2; exit}')"
GATEWAY="$(printf '%s\n' "$ROUTE_OUT" | awk '/gateway:/{print $2; exit}')"
echo "interface: ${IFACE:-unknown}"
echo "gateway:   ${GATEWAY:-unknown}"

echo ""
echo "== Tunnel interfaces (utun*) =="
UTUNS="$(ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^utun' || true)"
if [ -z "$UTUNS" ]; then
    echo "(none found)"
else
    for i in $UTUNS; do
        ifconfig "$i" 2>/dev/null | awk 'NR==1 || /inet /'
    done
fi

echo ""
echo "== System SOCKS proxy (default service) =="
SERVICE=""
if [ -n "$IFACE" ]; then
    SERVICE="$(networksetup -listallhardwareports 2>/dev/null | awk -v dev="$IFACE" '
        /^Hardware Port:/ { port=$0; sub(/^Hardware Port:[[:space:]]*/, "", port) }
        $0 == "Device: " dev { print port; exit }')"
fi
if [ -z "$SERVICE" ]; then
    SERVICE="Wi-Fi"
    echo "service: $SERVICE (fallback; could not map interface ${IFACE:-?} to a service)"
else
    echo "service: $SERVICE"
fi
networksetup -getsocksfirewallproxy "$SERVICE" 2>/dev/null | grep -E '^(Enabled|Server|Port):' || echo "(unavailable: networksetup -getsocksfirewallproxy $SERVICE)"

echo ""
echo "== Local proxy port 10808 =="
PORT_OUT="$(lsof -nP -iTCP:10808 -sTCP:LISTEN 2>/dev/null || true)"
if [ -n "$PORT_OUT" ]; then
    printf '%s\n' "$PORT_OUT"
else
    echo "not listening (lsof -nP -iTCP:10808 -sTCP:LISTEN found no process)"
fi

echo ""
echo "== System extension dev.amneziars.tunnel =="
if command -v systemextensionsctl >/dev/null 2>&1; then
    systemextensionsctl list 2>/dev/null | grep -F "dev.amneziars.tunnel" || echo "(not listed: not activated, or activation not submitted by the app yet)"
else
    echo "(systemextensionsctl not found)"
fi

echo ""
if [ "$EXPECT_VPN" -eq 1 ]; then
    echo "== --expect-vpn check =="
    if [ -z "$CURRENT_IP" ]; then
        echo "WARN: could not determine current external IP; cannot confirm VPN routing."
        STATUS=1
    elif [ -n "$BASELINE_IP" ]; then
        if [ "$CURRENT_IP" = "$BASELINE_IP" ]; then
            echo "WARN: current IP ($CURRENT_IP) is the SAME as the direct baseline ($BASELINE_IP, from $BASELINE_SOURCE)."
            echo "      Traffic does not appear to go through the VPN (tunnel down, not connected, or extension not approved)."
            STATUS=1
        else
            echo "OK: current IP ($CURRENT_IP) differs from direct baseline ($BASELINE_IP, from $BASELINE_SOURCE) -- traffic is leaving via a different path."
        fi
    else
        echo "WARN: no direct baseline IP available, so a change cannot be confirmed."
        echo "      Run WITHOUT the VPN, then save the External IP printed above by hand:"
        echo "        curl -s --noproxy '*' https://api.ipify.org > scripts/.vpn-baseline"
        echo "      (this script is read-only and never writes that file), or pass --baseline <IP>."
        STATUS=1
    fi
else
    echo "== Baseline hint =="
    echo "With the VPN disconnected, the External IP above is your direct baseline."
    echo "Save it manually (this script writes nothing):"
    echo "  curl -s --noproxy '*' https://api.ipify.org > scripts/.vpn-baseline"
    echo "Then after Connect, re-run with --expect-vpn to compare."
fi

exit "$STATUS"
