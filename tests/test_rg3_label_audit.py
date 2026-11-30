from __future__ import annotations

import json
import subprocess
import sys

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_label_audit.py'


@pytest.mark.parametrize(
    ('rows', 'expected'),
    [
        ('a,train,class_a\nb,test,class_b\n', 0),
        ('a,train,class_a\na,test,class_b\n', 1),
        ('a,train,class_a\nb,test,unknown\n', 1),
        ('a,train,class_a\n', 1),
    ],
)
def test_offline_label_audit(tmp_path, rows, expected) -> None:
    dataset = tmp_path / 'dataset.csv'
    dataset.write_text('session_id,split,label\n' + rows)
    vocabulary = tmp_path / 'classes.json'
    vocabulary.write_text(json.dumps(['class_a', 'class_b']))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(dataset), str(vocabulary)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == expected
