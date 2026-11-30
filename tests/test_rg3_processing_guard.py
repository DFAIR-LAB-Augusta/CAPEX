from __future__ import annotations

import importlib.util
import shutil

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'verify_rg3.py'


def test_extraction_refuses_low_storage(tmp_path, monkeypatch) -> None:
    spec = importlib.util.spec_from_file_location('verify_rg3', SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.shutil, 'disk_usage', lambda _: shutil._ntuple_diskusage(100, 99, 1))
    with pytest.raises(RuntimeError, match='storage reserve breached'):
        module.guarded_extract(tmp_path / 'input.pcap', tmp_path / 'output.csv', 2)
    assert not (tmp_path / 'output.csv').exists()
