from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _labels(name: str) -> set[str]:
    data = yaml.safe_load((ROOT / 'configs' / 'rg3' / name).read_text(encoding='utf-8'))
    return {a['label'] for a in data['attacks'] if a.get('enabled', True)}


def test_known_and_heldout_sets_are_disjoint_and_complete() -> None:
    known = _labels('attacks_known.yaml')
    heldout = _labels('attacks_heldout.yaml')
    assert len(known) == 12
    assert len(heldout) == 8
    assert not known & heldout


def test_heldout_set_uses_lab_addressing() -> None:
    text = (ROOT / 'configs' / 'rg3' / 'attacks_heldout.yaml').read_text(encoding='utf-8')
    body = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
    assert '192.168.1.' not in body
    assert 'eth0' not in body
