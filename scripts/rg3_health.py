from __future__ import annotations

import argparse
import json

from pathlib import Path


def running(root: Path, interface: str, proc: Path = Path('/proc')) -> bool:
    root = root.resolve()
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            args = (entry / 'cmdline').read_bytes().decode().rstrip('\0').split('\0')
            stat = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
            if stat[0] in ('Z', 'X', 'T', 't'):
                continue
            if Path(args[0]).name != 'tcpdump':
                continue
            if args[args.index('-i') + 1] != interface:
                continue
            output = Path(args[args.index('-w') + 1]).resolve()
            if output.is_relative_to(root / 'sessions') and output.parent.name == 'raw':
                return True
        except (OSError, ValueError, IndexError, UnicodeError):
            continue
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('interface')
    args = parser.parse_args()
    active = running(args.root, args.interface)
    print(json.dumps({'event': 'rg3_capture_health', 'capture_running': int(active)}, sort_keys=True))
    return 0 if active else 1


if __name__ == '__main__':
    raise SystemExit(main())
