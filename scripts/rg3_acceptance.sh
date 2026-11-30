#!/usr/bin/env bash
set -euo pipefail
umask 077
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
iface="${CAPTURE_IFACE:?Set dedicated capture interface}"
root="${RG3_ROOT:-$HOME/research/RG3}"
[[ "$iface" != any && "$iface" != lo && "$iface" != */* ]]
for tool in ip tcpdump capinfos tshark uv flock git; do
    command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 1; }
done
[[ "$(cat "/sys/class/net/$iface/carrier")" == 1 ]] || { echo 'No capture carrier' >&2; exit 1; }
[[ -z "$(ip -o addr show dev "$iface")" ]] || { echo 'Capture interface has addresses' >&2; exit 1; }
[[ -z "$(ip -4 route show table all dev "$iface")" && -z "$(ip -6 route show table all dev "$iface")" ]] || {
    echo 'Capture interface has routes' >&2
    exit 1
}
mkdir -p -- "$root"
df -h -- "$root"
ip -s -s link show dev "$iface"
bash "$repo/scripts/rg3-capture.sh" preflight
echo 'PASS: passive host prerequisites; live capture acceptance still required.'
