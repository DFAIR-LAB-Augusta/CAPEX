from __future__ import annotations

import argparse
import json
import subprocess

from decimal import Decimal
from pathlib import Path

from verify_rg3 import digest, packet_accounting, verify_capture


def timestamp_report(pcap: Path) -> dict:
    previous = None
    reversals = 0
    largest = Decimal(0)
    count = 0
    with subprocess.Popen(
        ['tshark', '-n', '-r', str(pcap), '-T', 'fields', '-e', 'frame.time_epoch'],
        stdout=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stdout is not None
            for line in process.stdout:
                current = Decimal(line.strip())
                if not current.is_finite():
                    raise ValueError('Nonfinite packet timestamp.')
                if previous is not None and current < previous:
                    reversals += 1
                    largest = max(largest, previous - current)
                previous = current
                count += 1
        except BaseException:
            if process.poll() is None:
                process.terminate()
            raise
        if process.wait() != 0:
            raise RuntimeError('Timestamp decoding failed.')
    if not count:
        raise ValueError('No packet timestamps.')
    return {'packets': count, 'reversals': reversals, 'largest_reversal_seconds': str(largest)}


def report(session: Path) -> dict:
    pcap = verify_capture(session)
    flows = session / 'flows'
    csv_path = flows / f'{pcap.stem}.csv'
    hashes = {'pcap': digest(pcap), 'csv': digest(csv_path)}
    if json.loads((flows / 'sha256.json').read_text(encoding='utf-8')) != hashes:
        raise ValueError('Extraction checksum mismatch.')
    return {
        'session': session.name,
        'hashes': hashes,
        'accounting': packet_accounting(pcap, csv_path),
        'timestamps': timestamp_report(pcap),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('session', type=Path)
    args = parser.parse_args()
    print(json.dumps(report(args.session), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
