#!/usr/bin/env bash
# Run a finite sequence of passive RG3 sessions, validating each before continuing.
set -euo pipefail
umask 077
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
root="${RG3_ROOT:-$HOME/research/RG3}"
launcher="$repo/scripts/rg3-capture.sh"
if [[ $# -eq 0 ]]; then
    echo 'Usage: rg3-chain.sh PROFILE [PROFILE ...]' >&2
    exit 2
fi
for profile in "$@"; do
    case "$profile" in
        smoke|pilot|short|baseline|extended) ;;
        *) echo "Unsupported passive profile: $profile" >&2; exit 2 ;;
    esac
done
mkdir -p -- "$root"
exec 8>"$root/.chain.lock"
flock -n 8 || { echo 'Another passive chain is running.' >&2; exit 1; }
bash "$launcher" preflight
for profile in "$@"; do
    # Capture output in a private log; do not guess the session from directory order.
    log="$(mktemp "$root/chain-XXXXXXXX.log")"
    printf 'Starting %s (log: %s)\n' "$profile" "$log"
    bash "$launcher" "$profile" >"$log" 2>&1 || { cat "$log" >&2; exit 1; }
    session="$(sed -n 's/^Session: //p' "$log")"
    [[ -n "$session" && "$session" != *$'\n'* && -d "$session" ]] || {
        echo 'Capture did not report exactly one session directory.' >&2
        exit 1
    }
    bash "$launcher" verify "$session"
    bash "$launcher" extract "$session"
    bash "$launcher" verify "$session"
    bash "$launcher" account "$session"
    printf 'Completed: %s\n' "$session"
done
