from __future__ import annotations

import importlib.util
import json

from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


@pytest.mark.parametrize('valid', [True, False])
def test_launch(tmp_path, monkeypatch, valid) -> None:
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location('rg3_launch', SCRIPTS / 'rg3_launch.py')
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plan = {
        'profiles': ['smoke', 'pilot'] if valid else ['invalid'],
        'capture_bytes_per_second': 100,
        'storage_multiplier': 2,
        'reserve_mib': 1,
    }
    path = tmp_path / 'plan.json'
    path.write_text(json.dumps(plan))
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return module.subprocess.CompletedProcess(args, 0 if kwargs['check'] else 7)

    monkeypatch.setattr(module.subprocess, 'run', fake_run)
    if valid:
        assert module.launch(path, tmp_path) == 7
        assert len(calls) == 2
        assert calls[0][0][1].endswith('rg3_acceptance.sh')
        assert calls[1][0][-2:] == ['smoke', 'pilot']
        assert calls[1][1]['env']['RG3_MIN_FREE_MIB'] == '1'
    else:
        with pytest.raises(ValueError, match='passive profile'):
            module.launch(path, tmp_path)
        assert not calls
