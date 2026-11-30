from __future__ import annotations

import json
import subprocess
import sys

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_dataset_manifest.py'


@pytest.mark.parametrize('case', ['valid', 'duplicate', 'failed', 'drift_without_evidence'])
def test_manifest(tmp_path, case) -> None:
    record = {
        'session_id': 'one',
        'pcap_sha256': 'a' * 64,
        'split': 'train',
        'condition': 'baseline',
        'quality': 'passed',
        'started_at_utc': '2026-01-01T00:00:00+00:00',
        'ended_at_utc': '2026-01-01T01:00:00+00:00',
        'inventory_revision': 'inventory',
        'software_revision': 'revision',
    }
    records = [record]
    if case == 'duplicate':
        records.append({**record, 'session_id': 'two', 'split': 'test'})
    elif case == 'failed':
        record['quality'] = 'failed'
    elif case == 'drift_without_evidence':
        record['condition'] = 'benign_drift'
    path = tmp_path / 'manifest.json'
    path.write_text(json.dumps(records))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) == (case == 'valid')
