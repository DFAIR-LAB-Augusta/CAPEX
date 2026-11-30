from __future__ import annotations

import argparse
import json

from datetime import datetime
from pathlib import Path


def validate(records: list[dict]) -> dict:
    seen = set()
    hashes = {}
    counts = {}
    for record in records:
        session = record['session_id']
        digest = record['pcap_sha256']
        split = record['split']
        condition = record['condition']
        if not isinstance(session, str) or not session.strip() or session in seen:
            raise ValueError('Missing or duplicate session ID.')
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Invalid PCAP digest.')
        if digest in hashes:
            raise ValueError('Duplicate PCAP content across dataset sessions.')
        if split not in ('train', 'calibration', 'test', 'held_out'):
            raise ValueError('Invalid dataset split.')
        if condition not in ('baseline', 'benign_drift', 'external_labeled'):
            raise ValueError('Invalid collection condition.')
        if record['quality'] != 'passed':
            raise ValueError('Unaccepted session cannot enter dataset.')
        start = datetime.fromisoformat(record['started_at_utc'])
        end = datetime.fromisoformat(record['ended_at_utc'])
        if start.utcoffset() is None or end.utcoffset() is None or end <= start:
            raise ValueError('Invalid session interval.')
        if not record.get('inventory_revision') or not record.get('software_revision'):
            raise ValueError('Missing provenance.')
        if condition in ('benign_drift', 'external_labeled') and not record.get('evidence_reference'):
            raise ValueError('Missing independent condition evidence.')
        seen.add(session)
        hashes[digest] = split
        counts[split] = counts.get(split, 0) + 1
    return {'sessions': len(seen), 'splits': counts}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('manifest', type=Path)
    args = parser.parse_args()
    records = json.loads(args.manifest.read_text(encoding='utf-8'))
    if not isinstance(records, list) or not records:
        raise ValueError('Expected nonempty session manifest.')
    print(json.dumps(validate(records), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
