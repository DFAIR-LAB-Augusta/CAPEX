#!/usr/bin/env bash
# Finite passive collection with durable per-stage logs.
set -euo pipefail
umask 077
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
root="${RG3_ROOT:-$HOME/research/RG3}"
iface="${CAPTURE_IFACE:-}"
launcher="$repo/scripts/rg3-capture.sh"
[[ $# -gt 0 ]] || { echo 'Usage: rg3-chain.sh PROFILE [PROFILE ...]' >&2; exit 2; }
for profile in "$@"; do
    case "$profile" in
        smoke|pilot|short|baseline|extended) ;;
        *) echo "Unsupported passive profile: $profile" >&2; exit 2 ;;
    esac
done
[[ -n "$iface" && "$iface" != any && "$iface" != */* ]] || { echo 'Dedicated interface required.' >&2; exit 2; }
mkdir -p -- "$root"
exec 8>"$root/.chain.lock"
flock -n 8 || { echo 'Another passive chain is running.' >&2; exit 1; }
[[ -z "$(git -C "$repo" status --porcelain)" ]] || { echo 'CAPEX checkout must be clean.' >&2; exit 1; }
revision="$(git -C "$repo" rev-parse HEAD)"
queue="$(mktemp -d "$root/queue-XXXXXXXX")"
printf '%s\n' "$@" >"$queue/profiles.txt"
printf '%s\n' "$revision" >"$queue/revision.txt"
printf '%s\n' "$iface" >"$queue/interface.txt"
printf 'Queue: %s\n' "$queue"
stage=initializing
index=0
record() {
    printf '%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$index" "$stage" "$1" >>"$queue/events.tsv"
}
finish() {
    local rc=$?
    if (( rc == 0 )); then record complete; else record "failed:$rc"; fi
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
record started
stage=preflight
bash "$launcher" preflight >"$queue/preflight.log" 2>&1
record passed
for profile in "$@"; do
    index=$((index + 1))
    step="$queue/$(printf '%04d' "$index")-$profile"
    mkdir -- "$step"
    stage=revision
    [[ "$(git -C "$repo" rev-parse HEAD)" == "$revision" && -z "$(git -C "$repo" status --porcelain)" ]]
    stage=preflight
    bash "$launcher" preflight >"$step/preflight.log" 2>&1
    stage=before
    ip -s -s link show dev "$iface" >"$step/before-link.txt"
    stage=capture
    record started
    bash "$launcher" "$profile" >"$step/capture.log" 2>&1
    session="$(sed -n 's/^Session: //p' "$step/capture.log")"
    [[ -n "$session" && "$session" != *$'\n'* && -d "$session" ]]
    printf '%s\n' "$session" >"$step/session.txt"
    stage=after
    ip -s -s link show dev "$iface" >"$step/after-link.txt"
    for stage in verify extract verify-final account; do
        action="$stage"
        [[ "$stage" != verify-final ]] || action=verify
        record started
        bash "$launcher" "$action" "$session" >"$step/$stage.log" 2>&1
        record passed
    done
    stage=quality
    record started
    bash "$launcher" quality "$session" >"$step/quality.json.incomplete" 2>"$step/quality.stderr.log"
    mv -- "$step/quality.json.incomplete" "$step/quality.json"
    record passed
    stage=session
    record complete
    printf 'Completed: %s\n' "$session"
done
stage=queue
