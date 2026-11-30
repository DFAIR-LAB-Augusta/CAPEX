from __future__ import annotations

import os
import shutil
import subprocess

from pathlib import Path

import pytest


@pytest.mark.parametrize('failure', ['', 'extract', 'quality'])
def test_chain_stops_on_failure(tmp_path: Path, failure: str) -> None:
    repo = tmp_path / 'repo'
    scripts = repo / 'scripts'
    scripts.mkdir(parents=True)
    source = Path(__file__).resolve().parents[1] / 'scripts' / 'rg3-chain.sh'
    shutil.copyfile(source, scripts / source.name)
    launcher = scripts / 'rg3-capture.sh'
    launcher.write_text(
        '#!/bin/bash\n'
        'set -eu\n'
        'echo "$1" >> "$RG3_ROOT/calls"\n'
        'if [[ "$1" == "$FAIL_STAGE" ]]; then exit 9; fi\n'
        'case "$1" in smoke|pilot)\n'
        '  session=$(mktemp -d "$RG3_ROOT/session-XXXXXXXX")\n'
        '  echo "Session: $session";;\n'
        'quality) echo "{}";;\n'
        'esac\n',
        encoding='utf-8',
    )
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    ip = fake_bin / 'ip'
    ip.write_text('#!/bin/sh\necho counters\n', encoding='utf-8')
    ip.chmod(0o755)
    git = fake_bin / 'git'
    git.write_text(
        '#!/bin/sh\ncase "$*" in *rev-parse*) echo revision;; esac\n',
        encoding='utf-8',
    )
    git.chmod(0o755)
    root = tmp_path / 'data'
    env = {
        **os.environ,
        'PATH': f'{fake_bin}:{os.environ["PATH"]}',
        'RG3_ROOT': str(root),
        'CAPTURE_IFACE': 'mirror0',
        'FAIL_STAGE': failure,
    }
    result = subprocess.run(
        ['bash', str(scripts / source.name), 'smoke', 'pilot'],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    (queue,) = root.glob('queue-*')
    calls = (root / 'calls').read_text().splitlines()
    events = (queue / 'events.tsv').read_text()
    if failure:
        assert result.returncode == 9
        expected = ['preflight', 'preflight', 'smoke', 'verify', 'extract']
        if failure == 'quality':
            expected.extend(['verify', 'account', 'quality'])
            assert (queue / '0001-smoke' / 'quality.json.incomplete').exists()
            assert not (queue / '0001-smoke' / 'quality.json').exists()
        assert calls == expected
        assert 'failed:9' in events
        assert not (queue / '0002-pilot').exists()
    else:
        assert result.returncode == 0
        assert calls == [
            'preflight',
            'preflight',
            'smoke',
            'verify',
            'extract',
            'verify',
            'account',
            'quality',
            'preflight',
            'pilot',
            'verify',
            'extract',
            'verify',
            'account',
            'quality',
        ]
        assert '\tqueue\tcomplete' in events
        assert (queue / '0001-smoke' / 'quality.json').read_text().strip() == '{}'
        assert (queue / '0002-pilot' / 'quality.json').read_text().strip() == '{}'
