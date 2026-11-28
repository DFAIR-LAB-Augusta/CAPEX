from subprocess import CompletedProcess

import pytest

from capex.exceptions import ValidationError
from capex.models import CaptureConfig
from capex.preflight import validate_passive_preflight


def test_passive_preflight(tmp_path, monkeypatch) -> None:
    config = CaptureConfig(interface='mirror0', capture_only=True, output_dir=tmp_path, log_dir=tmp_path)
    monkeypatch.setattr('capex.preflight.socket.if_nametoindex', lambda _: 1)
    monkeypatch.setattr('capex.preflight.shutil.which', lambda _: '/usr/bin/tcpdump')
    calls = []

    def probe(args, **kwargs):
        calls.append(args)
        return CompletedProcess(args, 0, '', '')

    monkeypatch.setattr('capex.preflight.subprocess.run', probe)
    validate_passive_preflight(config, 1)
    assert calls == [['tcpdump', '-i', 'mirror0', '-L']]
    with pytest.raises(ValidationError, match='Insufficient free space'):
        validate_passive_preflight(config, 10**30)


def test_missing_interface_is_rejected(tmp_path, monkeypatch) -> None:
    config = CaptureConfig(interface='mirror0', capture_only=True, output_dir=tmp_path, log_dir=tmp_path)

    def missing(_):
        raise OSError('No such device')

    monkeypatch.setattr('capex.preflight.socket.if_nametoindex', missing)
    with pytest.raises(ValidationError, match='Capture interface not found'):
        validate_passive_preflight(config, 1)
