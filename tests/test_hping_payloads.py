from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = [
    ROOT / 'configs' / 'attacks.yaml',
    ROOT / 'configs' / 'rg3' / 'attacks_known.yaml',
    ROOT / 'configs' / 'rg3' / 'attacks_heldout.yaml',
]


def _hping_commands():
    for path in CONFIGS:
        for attack in yaml.safe_load(path.read_text(encoding='utf-8'))['attacks']:
            command = attack.get('command') or []
            if command and command[0] == 'hping3' and '-E' in command:
                yield pytest.param(command, id=f'{path.name}:{attack["name"]}')


@pytest.mark.parametrize('command', list(_hping_commands()))
def test_hping_payload_file_has_matching_data_size(command) -> None:
    # hping3 refuses -E without -d ("-E option useless without -d") and sends nothing.
    payload = ROOT / command[command.index('-E') + 1]
    assert '-d' in command, 'hping3 -E requires -d <payload size>'
    assert int(command[command.index('-d') + 1]) == payload.stat().st_size
