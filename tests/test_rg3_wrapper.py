from __future__ import annotations

import os
import subprocess

from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3-capture.sh'


@pytest.mark.parametrize(
    ('profile', 'seconds'),
    [('smoke', '60'), ('pilot', '900'), ('short', '3600'), ('baseline', '28800'), ('extended', '86400')],
)
def test_profile_dry_run(tmp_path, profile, seconds) -> None:
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    uv = bin_dir / 'uv'
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    uv.chmod(0o700)
    root = tmp_path / 'research'
    env = {
        **os.environ,
        'PATH': f'{bin_dir}:{os.environ["PATH"]}',
        'CAPTURE_IFACE': 'mirror-test',
        'RG3_ROOT': str(root),
    }
    result = subprocess.run(
        ['bash', str(SCRIPT), profile, '--dry-run'],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    args = result.stdout.splitlines()
    assert '--capture-only' in args
    assert args[args.index('--interface') + 1] == 'mirror-test'
    assert args[args.index('--duration-seconds') + 1] == seconds
    assert '--dry-run' in args
    assert '--locked' in args
    assert not root.exists()


@pytest.mark.parametrize('interface', ['', 'any'])
def test_missing_or_ambiguous_interface_rejected(tmp_path, interface) -> None:
    result = subprocess.run(
        ['bash', str(SCRIPT), 'smoke', '--dry-run'],
        env={**os.environ, 'CAPTURE_IFACE': interface, 'RG3_ROOT': str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert 'specific dedicated NIC' in result.stderr
