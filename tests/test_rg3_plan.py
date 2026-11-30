from __future__ import annotations

import json
import subprocess
import sys

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_plan.py'


@pytest.mark.parametrize('case', ['valid', 'unknown', 'oversize', 'empty', 'negative'])
def test_plan(tmp_path, case) -> None:
    plan = {
        'profiles': ['smoke', 'pilot'],
        'capture_bytes_per_second': 100,
        'storage_multiplier': 2,
        'reserve_mib': 1,
    }
    if case == 'unknown':
        plan['profiles'] = ['unknown']
    elif case == 'oversize':
        plan['capture_bytes_per_second'] = 10**15
    elif case == 'empty':
        plan['profiles'] = []
    elif case == 'negative':
        plan['reserve_mib'] = -1
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(plan))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(path), str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) == (case == 'valid')
    if case == 'valid':
        assert json.loads(result.stdout)['capture_seconds'] == 960
