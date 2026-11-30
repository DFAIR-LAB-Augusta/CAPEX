#!/usr/bin/env bash
set -euo pipefail
umask 077

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
root="${RG3_ROOT:-$HOME/research/RG3}"
iface="${CAPTURE_IFACE:-}"
min_free="${RG3_MIN_FREE_MIB:-10240}"

usage() {
    printf '%s\n' 'Usage: rg3-capture.sh status|preflight|smoke|pilot|short|baseline|extended [--dry-run]'
    printf '%s\n' 'Usage: rg3-capture.sh extract|verify|account|quality SESSION_DIRECTORY'
    printf '%s\n' 'Set CAPTURE_IFACE to the dedicated mirror interface before running a capture.'
}
command="${1:-}"
if [[ "$command" == status ]]; then
    printf 'Repository: %s\nRoot: %s\nInterface: %s\n' "$repo" "$root" "${iface:-UNSET}"
    git -C "$repo" rev-parse HEAD
    ip -br link
    exit 0
fi
if [[ "$command" == extract || "$command" == verify || "$command" == account || "$command" == quality ]]; then
    [[ $# == 2 ]] || { usage; exit 2; }
    session="$(realpath -e -- "$2")"
    sessions="$(realpath -e -- "$root/sessions")"
    [[ "$(dirname -- "$session")" == "$sessions" ]] || { echo 'Not an RG3 session directory.' >&2; exit 2; }
    exec 9>"$root/.capture.lock"
    flock -n 9 || { echo 'A capture or verification is already running.' >&2; exit 1; }
    cd "$repo"
    if [[ "$command" == quality ]]; then
        exec uv run --locked --group scripting python scripts/rg3_quality_report.py "$session"
    fi
    exec uv run --locked --group scripting python scripts/verify_rg3.py "$command" "$session"
fi
case "$command" in
    preflight|smoke) duration=60 ;;
    pilot) duration=900 ;;
    short) duration=3600 ;;
    baseline) duration=28800 ;;
    extended) duration=86400 ;;
    *) usage; exit 2 ;;
esac
[[ $# -le 2 ]] || { usage; exit 2; }
[[ $# -lt 2 || "$2" == --dry-run ]] || { usage; exit 2; }
[[ -n "$iface" && "$iface" != any ]] || { echo 'Set CAPTURE_IFACE to a specific dedicated NIC.' >&2; exit 2; }
cd "$repo"
args=(--capture-only --interface "$iface" --duration-seconds "$duration" --min-free-mib "$min_free")
if [[ "${2:-}" == --dry-run ]]; then
    exec uv run --locked --group scripting capex "${args[@]}" --dry-run
fi
mkdir -p -- "$root"
exec 9>"$root/.capture.lock"
flock -n 9 || { echo 'A capture or preflight is already running.' >&2; exit 1; }
if [[ "$command" == preflight ]]; then
    exec uv run --locked --group scripting capex "${args[@]}" --output-dir "$root" --log-dir "$root" --preflight
fi
[[ -z "$(git status --porcelain)" ]] || { echo 'CAPEX checkout must be clean.' >&2; exit 1; }
mkdir -p -- "$root/sessions"
session="$(mktemp -d "$root/sessions/$(date -u +%Y%m%dT%H%M%SZ)-$command-XXXXXXXX")"
mkdir -- "$session/raw" "$session/logs"
git rev-parse HEAD > "$session/capex-revision.txt"
cp -- uv.lock pyproject.toml "$session/"
printf '%s\n' "$command" > "$session/profile.txt"
printf 'Session: %s\n' "$session"
exec uv run --locked --group scripting capex "${args[@]}" --output-dir "$session/raw" --log-dir "$session/logs"
