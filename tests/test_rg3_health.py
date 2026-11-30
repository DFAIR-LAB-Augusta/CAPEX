from __future__ import annotations

import importlib.util

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3_health.py'


@pytest.mark.parametrize(
    ('state', 'interface', 'expected'),
    [('S', 'mirror0', True), ('Z', 'mirror0', False), ('S', 'other', False)],
)
def test_health(tmp_path, state, interface, expected) -> None:
    spec = importlib.util.spec_from_file_location('rg3_health', SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    proc = tmp_path / 'proc'
    process = proc / '123'
    process.mkdir(parents=True)
    output = tmp_path / 'sessions' / 'one' / 'raw' / 'capture.pcap'
    (process / 'cmdline').write_bytes(f'tcpdump\0-i\0{interface}\0-w\0{output}\0'.encode())
    (process / 'stat').write_text(f'123 (tcpdump) {state} 1')
    assert module.running(tmp_path, 'mirror0', proc) is expected
