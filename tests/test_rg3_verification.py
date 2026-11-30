from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'verify_rg3.py'


@pytest.mark.parametrize(
    ('status', 'drops', 'corrupt', 'packet_count', 'expected'),
    [
        ('complete', 0, False, 1, 0),
        ('complete', 0, False, 2, 1),
        ('failed', 0, False, 1, 1),
        ('complete', 1, False, 1, 1),
        ('complete', None, False, 1, 1),
        ('complete', 0, True, 1, 1),
    ],
)
def test_verify_capture(tmp_path, status, drops, corrupt, packet_count, expected) -> None:
    raw = tmp_path / 'raw'
    logs = tmp_path / 'logs'
    raw.mkdir()
    logs.mkdir()
    pcap = raw / 'test.pcap'
    pcap.write_bytes(b'test capture')
    metadata = {
        'mode': 'passive',
        'status': status,
        'pcap_sha256': hashlib.sha256(pcap.read_bytes()).hexdigest(),
        'capture_statistics': {'dropped_by_kernel': drops, 'captured': 1},
    }
    (logs / 'test_metadata.json').write_text(json.dumps(metadata))
    if corrupt:
        pcap.write_bytes(b'changed')
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    capinfos = fake_bin / 'capinfos'
    capinfos.write_text(f'#!/bin/sh\nprintf "File name\\tNumber of packets\\nfixture\\t{packet_count}\\n"\n')
    capinfos.chmod(0o755)
    result = subprocess.run(
        [sys.executable, str(SCRIPT), 'verify', str(tmp_path)],
        env={**os.environ, 'PATH': f'{fake_bin}:{os.environ["PATH"]}'},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected
    assert not (tmp_path / 'flows').exists()
