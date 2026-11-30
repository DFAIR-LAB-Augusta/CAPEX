from __future__ import annotations

import argparse
import csv
import json

from collections import Counter
from pathlib import Path


def audit(path: Path, allowed: set[str]) -> dict:
    if not allowed or '' in allowed:
        raise ValueError('Expected nonempty class vocabulary.')
    counts: Counter[str] = Counter()
    splits: dict[str, str] = {}
    unknown = 0
    with path.open(newline='', encoding='utf-8') as handle:
        reader = csv.DictReader(handle)
        if not {'session_id', 'split', 'label'}.issubset(reader.fieldnames or []):
            raise ValueError('Missing required label audit columns.')
        for row in reader:
            session = row['session_id']
            split = row['split']
            label = row['label']
            if not session or split not in ('train', 'calibration', 'test', 'held_out'):
                raise ValueError('Invalid session or split.')
            if splits.setdefault(session, split) != split:
                raise ValueError('Session appears in multiple splits.')
            if label not in allowed:
                unknown += 1
            else:
                counts[label] += 1
    if not splits:
        raise ValueError('Empty dataset.')
    return {
        'sessions': len(splits),
        'class_counts': dict(sorted(counts.items())),
        'unknown_rows': unknown,
        'missing_classes': sorted(allowed - counts.keys()),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('csv_path', type=Path)
    parser.add_argument('vocabulary', type=Path)
    args = parser.parse_args()
    vocabulary = json.loads(args.vocabulary.read_text(encoding='utf-8'))
    if not isinstance(vocabulary, list) or any(not isinstance(label, str) for label in vocabulary):
        raise ValueError('Expected JSON array of class names.')
    report = audit(args.csv_path, set(vocabulary))
    print(json.dumps(report, sort_keys=True))
    return int(bool(report['unknown_rows'] or report['missing_classes']))


if __name__ == '__main__':
    raise SystemExit(main())
