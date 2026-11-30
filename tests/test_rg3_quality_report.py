from __future__ import annotations

import importlib.util

from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def test_timestamp_report(tmp_path, monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location('rg3_quality_report', SCRIPTS / 'rg3_quality_report.py')
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    decoder = tmp_path / 'tshark'
    decoder.write_text('#!/bin/sh\nprintf "1.000002\\n1.000001\\n2.0\\n"\n')
    decoder.chmod(0o755)
    monkeypatch.setenv('PATH', str(tmp_path))
    assert module.timestamp_report(tmp_path / 'sample.pcap') == {
        'packets': 3,
        'reversals': 1,
        'largest_reversal_seconds': '0.000001',
    }
