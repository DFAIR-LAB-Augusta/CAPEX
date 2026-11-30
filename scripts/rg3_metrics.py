from __future__ import annotations

import argparse
import os
import tempfile
import time

from collections import Counter
from pathlib import Path

from rg3_health import running
from rg3_queue_status import summarize


def metrics(root: Path, interface: str) -> str:
    queues = [summarize(root, queue) for queue in sorted(root.glob('queue-*')) if queue.is_dir()]
    states = Counter(queue['state'] for queue in queues)
    lines = ['# TYPE rg3_queues gauge']
    for state in ('complete', 'failed', 'interrupted', 'possibly_running'):
        lines.append(f'rg3_queues{{state="{state}"}} {states[state]}')
    lines.extend(
        [
            '# TYPE rg3_sessions_planned gauge',
            f'rg3_sessions_planned {sum(queue["planned"] for queue in queues)}',
            '# TYPE rg3_sessions_completed gauge',
            f'rg3_sessions_completed {sum(queue["completed"] for queue in queues)}',
        ],
    )
    lines.extend(['# TYPE rg3_observer_timestamp_seconds gauge', f'rg3_observer_timestamp_seconds {time.time()}'])
    lines.extend(['# TYPE rg3_capture_running gauge', f'rg3_capture_running {int(running(root, interface))}'])
    fs = os.statvfs(root)
    lines.extend(['# TYPE rg3_storage_free_bytes gauge', f'rg3_storage_free_bytes {fs.f_bavail * fs.f_frsize}'])
    return '\n'.join(lines) + '\n'


def publish(root: Path, destination: Path, interface: str) -> None:
    content = metrics(root, interface)
    with tempfile.NamedTemporaryFile(
        mode='w',
        encoding='utf-8',
        dir=destination.parent,
        prefix='.rg3-',
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            temporary.chmod(0o644)
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('interface')
    args = parser.parse_args()
    publish(args.root, args.destination, args.interface)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
