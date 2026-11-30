from __future__ import annotations

import importlib.util

from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def test_metrics(tmp_path, monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location('rg3_metrics', SCRIPTS / 'rg3_metrics.py')
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, 'running', lambda *_: False)
    target = tmp_path / 'rg3.prom'
    module.publish(tmp_path, target, 'mirror0')
    content = target.read_text()
    assert 'rg3_capture_running 0\n' in content
    assert 'rg3_sessions_completed 0\n' in content
    assert 'rg3_observer_timestamp_seconds ' in content
    assert not list(tmp_path.glob('.rg3-*'))
