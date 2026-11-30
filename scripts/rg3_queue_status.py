from __future__ import annotations

import argparse
import fcntl
import json

from pathlib import Path


def summarize(root: Path, queue: Path) -> dict:
    profiles = (queue / 'profiles.txt').read_text(encoding='utf-8').splitlines()
    events = (queue / 'events.tsv').read_text(encoding='utf-8').splitlines()
    completed = set()
    last = None
    for line in events:
        timestamp, index, stage, result = line.split('\t')
        last = {'timestamp': timestamp, 'index': int(index), 'stage': stage, 'result': result}
        if stage == 'session' and result == 'complete':
            completed.add(int(index))
    with (root / '.chain.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            active = True
        else:
            active = False
    if last and last['stage'] == 'queue' and last['result'] == 'complete':
        state = 'complete'
    elif last and last['result'].startswith('failed:'):
        state = 'failed'
    elif active:
        state = 'possibly_running'
    else:
        state = 'interrupted'
    return {
        'queue': queue.name,
        'state': state,
        'planned': len(profiles),
        'completed': len(completed),
        'last_event': last,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    queues = sorted(args.root.glob('queue-*'))
    print(json.dumps([summarize(args.root, queue) for queue in queues if queue.is_dir()], indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
