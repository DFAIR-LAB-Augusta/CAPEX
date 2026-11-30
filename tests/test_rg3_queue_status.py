from __future__ import annotations

import json
import subprocess
import sys

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_queue_status.py'


@pytest.mark.parametrize(
    ('event', 'state'),
    [
        ('1\tsession\tcomplete\n2026-01-01T00:00:01Z\t1\tqueue\tcomplete', 'complete'),
        ('1\textract\tfailed:1', 'failed'),
        ('1\tcapture\tstarted', 'interrupted'),
    ],
)
def test_queue_status(tmp_path, event, state) -> None:
    queue = tmp_path / 'queue-test'
    queue.mkdir()
    (queue / 'profiles.txt').write_text('smoke\n')
    (queue / 'events.tsv').write_text(f'2026-01-01T00:00:00Z\t{event}\n')
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    (status,) = json.loads(result.stdout)
    assert status['state'] == state
    assert status['planned'] == 1
    assert status['completed'] == int(state == 'complete')
